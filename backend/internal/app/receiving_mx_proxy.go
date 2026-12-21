package app

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// The pinned Maddy read timeout already bounds DATA from the DATA command, but
// resets between commands (including chunks). Bound the whole TCP session too.
const mxSessionLifetime = 2 * time.Minute

func mxSocket(stateDir string) string { return filepath.Join(stateDir, "mx-smtp.sock") }

func mxFeedbackSocket(stateDir string) string {
	return filepath.Join(stateDir, "mx-feedback-smtp.sock")
}

func checkMXSocketDir(stateDir string) error {
	info, err := os.Lstat(stateDir)
	if err == nil && info.IsDir() && info.Mode().Perm() == 0o700 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) == os.Geteuid() {
			return nil
		}
	}
	return errors.New("hosted MX STATE_DIR must be an existing owner-only directory")
}

func parseMXProxyArgs(args []string) (primary, feedback netip.AddrPort, err error) {
	if len(args) != 1 && (len(args) != 3 || args[1] != "--feedback") {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("usage: receiving mx-proxy <IP:port> [--feedback <IP:port>]")
	}
	primary, err = netip.ParseAddrPort(args[0])
	if err != nil || primary.Port() == 0 || primary.Addr().Zone() != "" {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("MX proxy requires a literal IP and nonzero port")
	}
	if len(args) == 3 {
		feedback, err = netip.ParseAddrPort(args[2])
		if err != nil || feedback.Port() == 0 || feedback.Addr().Zone() != "" {
			return netip.AddrPort{}, netip.AddrPort{}, errors.New("MX feedback proxy requires a literal IP and nonzero port")
		}
		if feedback == primary {
			return netip.AddrPort{}, netip.AddrPort{}, errors.New("MX feedback proxy must listen on a different address than the mailbox proxy")
		}
	}
	return primary, feedback, nil
}

func runMXProxy(args []string) error {
	addr, feedbackAddr, err := parseMXProxyArgs(args)
	if err != nil {
		return err
	}
	remote, err := loadReceivingRemote()
	if err != nil {
		return err
	}
	if remote == nil {
		return errors.New("MX proxy requires the hosted receiving profile")
	}
	global, perIP, err := mxConcurrency(true)
	if err != nil {
		return err
	}
	if err := checkMXSocketDir(config.StateDir()); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	defer listener.Close()
	// The feedback listener gets its own slice of the session budget, the same split the
	// generated Maddy profile uses (partitionLimit), so idle feedback connections can never
	// take a mailbox slot, nor mailbox connections a feedback one.
	feedback := 0
	if feedbackAddr.IsValid() {
		_, feedback = partitionLimit(global, 4)
	}
	admission := newMXProxyAdmission(global, perIP, feedback)
	if !feedbackAddr.IsValid() {
		return serveMXProxyWithAdmission(listener, mxSocket(config.StateDir()), admission, mxSessionLifetime)
	}
	feedbackListener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(feedbackAddr))
	if err != nil {
		return err
	}
	defer feedbackListener.Close()
	errs := make(chan error, 2)
	go func() {
		errs <- serveMXProxyWithAdmission(listener, mxSocket(config.StateDir()), admission, mxSessionLifetime)
	}()
	go func() {
		errs <- serveMXProxyWithAdmission(feedbackListener, mxFeedbackSocket(config.StateDir()), admission, mxSessionLifetime)
	}()
	return <-errs
}

// mxProxyAdmission counts TCP sessions, which the proxy takes on accept, before any SMTP
// command. Each listener has its own ceiling (mailbox: global minus feedback), so one
// listener's idle connections cannot exhaust the other's; the per-peer cap spans both.
type mxProxyAdmission struct {
	mu            sync.Mutex
	active        int
	listeners     map[string]int // sessions in use per listener
	ceilings      map[string]int
	peers         map[netip.Prefix]int
	global, perIP int
	log           *slog.Logger
}

// newMXProxyAdmission splits global sessions: feedback for the feedback listener (0 when the
// host has none) and the rest for mailbox mail.
func newMXProxyAdmission(global, perIP, feedback int) *mxProxyAdmission {
	return &mxProxyAdmission{
		listeners: make(map[string]int),
		ceilings:  map[string]int{"mailbox": global - feedback, "feedback": feedback},
		peers:     make(map[netip.Prefix]int),
		global:    global,
		perIP:     perIP,
		log:       slog.Default(),
	}
}

// admit takes a session slot for peer on target's listener and reports whether it did.
func (a *mxProxyAdmission) admit(peer netip.Prefix, target string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.listeners[target] >= a.ceilings[target]:
		a.logSession("refuse", target, "listener")
		return false
	case a.active >= a.global: // unreachable while the ceilings sum to global; kept as the host bound
		a.logSession("refuse", target, "global")
		return false
	case a.peers[peer] >= a.perIP:
		a.logSession("refuse", target, "peer")
		return false
	}
	a.active++
	a.listeners[target]++
	a.peers[peer]++
	a.logSession("admit", target, "")
	return true
}

func (a *mxProxyAdmission) release(peer netip.Prefix, target string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active--
	a.listeners[target]--
	a.peers[peer]--
	if a.peers[peer] == 0 {
		delete(a.peers, peer)
	}
	a.logSession("release", target, "")
}

// logSession writes one count-only line per admit, refuse and release, which the MX host's
// metrics collector (scripts/mx-proxy-metrics.py) turns into counters. It never names the
// peer, an address or a domain: target is the listener ("mailbox" or "feedback"), and
// sessions is the count in use afterwards. Called under a.mu, so lines are in count order.
func (a *mxProxyAdmission) logSession(action, target, reason string) {
	attrs := []any{"actor", "mx-proxy", "task_id", "native-receiving", "action", action, "target", target, "sessions", strconv.Itoa(a.active)}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	a.log.Info("mx proxy session", attrs...)
}

func serveMXProxyWithAdmission(listener *net.TCPListener, socket string, admission *mxProxyAdmission, lifetime time.Duration) error {
	target := "mailbox"
	if filepath.Base(socket) == filepath.Base(mxFeedbackSocket("")) {
		target = "feedback"
	}
	for {
		client, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		deadline := time.Now().Add(lifetime)
		peer := mxPeer(client.RemoteAddr().(*net.TCPAddr).AddrPort().Addr())
		if !admission.admit(peer, target) {
			// No workers or buffers are allocated for over-budget clients.
			_ = client.Close()
			continue
		}
		go func() {
			defer func() {
				_ = client.Close()
				admission.release(peer, target)
			}()
			bridgeMX(client, socket, deadline)
		}()
	}
}

// mxPeer is the per-peer cap's unit: an IPv4 address (IPv4-mapped included, as the
// dual-stack [::] socket reports IPv4 senders), or an IPv6 /64, one site's usual allocation.
// Every other IPv6 form (IPv4-compatible ::a.b.c.d, 6to4 2002::/16, NAT64 64:ff9b::/96) is
// keyed by its own /64 too.
// ponytail: one /64 is one peer, so a sender with a delegated /56 gets up to 256 per-peer
// budgets (a /48, 65,536), bounded only by the global ceiling. Upgrade path: a second,
// aggregate cap per /56 or /48 alongside this one.
func mxPeer(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func bridgeMX(client *net.TCPConn, socket string, deadline time.Time) {
	dial := net.Dialer{Deadline: deadline}
	backend, err := dial.Dial("unix", socket)
	if err != nil {
		return
	}
	upstream := backend.(*net.UnixConn)
	defer upstream.Close()
	if client.SetDeadline(deadline) != nil || upstream.SetDeadline(deadline) != nil {
		return
	}
	// Only the private socket trusts PROXY. The public stream, including TLS,
	// follows this header unchanged. The sender never supplies the peer IP.
	src := client.RemoteAddr().(*net.TCPAddr).AddrPort()
	dst := client.LocalAddr().(*net.TCPAddr).AddrPort()
	family := "TCP4"
	if src.Addr().Unmap().Is6() {
		family = "TCP6"
	}
	if _, err := fmt.Fprintf(upstream, "PROXY %s %s %s %d %d\r\n", family, src.Addr().Unmap().WithZone(""), dst.Addr().Unmap().WithZone(""), src.Port(), dst.Port()); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(upstream, client); err == nil {
			_ = upstream.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	<-done
}
