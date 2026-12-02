package app

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// The pinned Maddy read timeout already bounds DATA from the DATA command, but
// resets between commands (including chunks). Bound the whole TCP session too.
const mxSessionLifetime = 2 * time.Minute

func mxSocket(stateDir string) string { return filepath.Join(stateDir, "mx-smtp.sock") }

func checkMXSocketDir(stateDir string) error {
	info, err := os.Lstat(stateDir)
	if err == nil && info.IsDir() && info.Mode().Perm() == 0o700 {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) == os.Geteuid() {
			return nil
		}
	}
	return errors.New("hosted MX STATE_DIR must be an existing owner-only directory")
}

func runMXProxy(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: receiving mx-proxy <IP:port>")
	}
	addr, err := netip.ParseAddrPort(args[0])
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return errors.New("MX proxy requires a literal IP and nonzero port")
	}
	remote, err := loadReceivingRemote()
	if err != nil {
		return err
	}
	if remote == nil {
		return errors.New("MX proxy requires the hosted receiving profile")
	}
	global, err := mxLimit(config.ReceivingConcurrency, true)
	if err != nil {
		return err
	}
	perIP, err := mxLimit(config.ReceivingIPConcurrency, true)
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
	return serveMXProxy(listener, mxSocket(config.StateDir()), global, perIP, mxSessionLifetime)
}

func serveMXProxy(listener *net.TCPListener, socket string, global, perIP int, lifetime time.Duration) error {
	var mu sync.Mutex
	active, peers := 0, make(map[netip.Prefix]int)
	for {
		client, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		deadline := time.Now().Add(lifetime)
		ip := client.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		bits := 32
		if ip.Is6() {
			bits = 64
		}
		peer := netip.PrefixFrom(ip, bits).Masked()
		mu.Lock()
		if active >= global || peers[peer] >= perIP {
			mu.Unlock()
			// No workers or buffers are allocated for over-budget clients.
			_ = client.Close()
			continue
		}
		active++
		peers[peer]++
		mu.Unlock()
		go func() {
			defer func() {
				_ = client.Close()
				mu.Lock()
				active--
				peers[peer]--
				if peers[peer] == 0 {
					delete(peers, peer)
				}
				mu.Unlock()
			}()
			bridgeMX(client, socket, deadline)
		}()
	}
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
