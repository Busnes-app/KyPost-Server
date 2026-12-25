//go:build linux

package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

func serveMXProxy(listener *net.TCPListener, socket string, global, perIP int, lifetime time.Duration) error {
	return serveMXProxyWithAdmission(listener, socket, newMXProxyAdmission(global, perIP, 0), lifetime)
}

func waitMXSocket(t *testing.T, root string) {
	t.Helper()
	limit := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(mxSocket(root)); err == nil {
			return
		}
		if time.Now().After(limit) {
			t.Fatal("pinned Maddy did not open its Unix socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHostedMXWire(t *testing.T) {
	binary := os.Getenv("MADDY_PROOF_BINARY")
	if binary == "" {
		t.Skip("set MADDY_PROOF_BINARY to the pinned Maddy")
	}
	b, err := os.ReadFile(binary)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != "c4f9fe43caac9f193679f97f8763337ea17cb02748dba0ef22d955ebb9c3a242" {
		t.Fatalf("cannot use unqualified Maddy: %v", err)
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, leaf := receivingTestCertificate(t, root)
	check := filepath.Join(root, "check")
	// The stand-in only acknowledges complete input and checks the forwarded peer.
	if err := os.WriteFile(check, []byte("#!/bin/sh\ncase \"$2\" in\n  bind) [ \"$6\" = 127.0.0.2 ];;\n  accept) exec dd of=/dev/null status=none;;\nesac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(mxProfileEnv, "16gib")
	var profile bytes.Buffer
	if err := writeReceivingConfig(context.Background(), check, root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, "", hostedBindCodes, hostedAcceptCodes, false, func(context.Context) (receivingConfigReply, error) {
		return receivingConfigReply{Destinations: []string{"example.test"}}, nil
	}, &profile); err != nil {
		t.Fatal(err)
	}
	// Shorter test clocks, same directives and binary as the hosted profile.
	cfg := strings.Replace(profile.String(), "read_timeout 30s", "read_timeout 500ms", 1)
	conf := filepath.Join(root, "maddy.conf")
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(root, "maddy.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	cmd := exec.Command(binary, "--config", conf, "run")
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			log, _ := os.ReadFile(logFile.Name())
			t.Logf("Maddy: %s", log)
		}
	}()
	waitMXSocket(t, root)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const lifetime = 2 * time.Second
	go func() { _ = serveMXProxy(ln, mxSocket(root), 4, 1, lifetime) }()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	connect := func(t *testing.T) *smtp.Client {
		t.Helper()
		dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: time.Second}
		conn, err := dial.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		c, err := smtp.NewClient(conn, leaf.DNSNames[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := c.StartTLS(&tls.Config{RootCAs: roots, ServerName: leaf.DNSNames[0], MinVersion: tls.VersionTLS12}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	data := func(t *testing.T, c *smtp.Client) io.WriteCloser {
		t.Helper()
		if err := c.Mail("sender@outside.test"); err != nil {
			t.Fatal(err)
		}
		if err := c.Rcpt("recipient@example.test"); err != nil {
			t.Fatal("RCPT or forwarded peer check failed:", err)
		}
		w, err := c.Data()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, "From: sender@outside.test\r\nSubject: fixture\r\n\r\nBody\r\n"); err != nil {
			t.Fatal(err)
		}
		return w
	}
	t.Run("complete", func(t *testing.T) {
		c := connect(t)
		if err := data(t, c).Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.Quit(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("peer-share", func(t *testing.T) {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() { _ = serveMXProxy(ln, mxSocket(root), 4, 1, lifetime) }()
		greet := func(peer byte) (string, error) {
			t.Helper()
			dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, peer)}, Timeout: time.Second}
			conn, err := dial.Dial("tcp", ln.Addr().String())
			if err != nil {
				return "", err
			}
			t.Cleanup(func() { _ = conn.Close() })
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			return bufio.NewReader(conn).ReadString('\n')
		}
		if line, err := greet(3); err != nil || !strings.HasPrefix(line, "220 ") {
			t.Fatal("first peer was refused:", line, err)
		}
		if line, _ := greet(3); line != "" {
			t.Fatal("second connection from the busy peer reached Maddy:", line)
		}
		if line, err := greet(4); err != nil || !strings.HasPrefix(line, "220 ") {
			t.Fatal("another peer could not connect:", line, err)
		}
	})
	t.Run("data", func(t *testing.T) {
		c := connect(t)
		w := data(t, c)
		if err := c.Text.W.Flush(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		// Keep the connection busy with bounded fixture bytes. Maddy must end
		// the incomplete DATA before the otherwise independent session cap.
		done := make(chan struct{})
		defer func() { _ = c.Close(); <-done }()
		go func() {
			defer close(done)
			ticker := time.NewTicker(70 * time.Millisecond)
			defer ticker.Stop()
			for range 12 {
				<-ticker.C
				if _, err := io.WriteString(w, "fixture\r\n"); err != nil || c.Text.W.Flush() != nil {
					return
				}
			}
		}()
		code, reply, err := c.Text.ReadResponse(0)
		if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 1200*time.Millisecond || err != nil || code < 400 || code > 499 {
			t.Fatalf("incomplete DATA did not get a timely temporary failure: %s %d %s %v", elapsed, code, reply, err)
		}
	})
	t.Run("session", func(t *testing.T) {
		start := time.Now()
		c := connect(t)
		for c.Noop() == nil {
			time.Sleep(60 * time.Millisecond)
		}
		if elapsed := time.Since(start); elapsed < lifetime-250*time.Millisecond || elapsed > lifetime+750*time.Millisecond {
			t.Fatalf("session expiry not independent of command progress: %s", elapsed)
		}
	})
}

func TestParseMXProxyArgs(t *testing.T) {
	p, fb, err := parseMXProxyArgs([]string{"127.0.0.1:2525"})
	if err != nil || p.String() != "127.0.0.1:2525" || fb.IsValid() {
		t.Fatalf("single listener failed: %v %v %v", p, fb, err)
	}
	p, fb, err = parseMXProxyArgs([]string{"127.0.0.1:2525", "--feedback", "127.0.0.1:2526"})
	if err != nil || p.String() != "127.0.0.1:2525" || fb.String() != "127.0.0.1:2526" {
		t.Fatalf("dual listener failed: %v %v %v", p, fb, err)
	}
	for _, bad := range [][]string{
		nil,
		{"127.0.0.1:2525", "--feedback"},
		{"127.0.0.1:2525", "--other", "127.0.0.1:2526"},
		{"127.0.0.1:2525", "--feedback", "127.0.0.1:2525"},
		{"127.0.0.1:2525", "--feedback", "127.0.0.1:0"},
		{"127.0.0.1:2525", "--feedback", "localhost:2526"},
	} {
		if _, _, err := parseMXProxyArgs(bad); err == nil {
			t.Fatalf("expected parseMXProxyArgs(%v) to fail", bad)
		}
	}
}

// Each listener has its own TCP ceiling out of the host budget (8 sessions: 6 mailbox and
// 2 feedback, the profile's partitionLimit split), so idle feedback connections that never
// send MAIL FROM cannot take a mailbox slot. The per-peer cap spans both listeners.
func TestDualListenerMXProxySharedAdmission(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "mxp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	sockA := mxSocket(root)
	sockB := mxFeedbackSocket(root)
	hold := make(chan struct{})
	defer close(hold)
	startStub := func(path string) {
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = conn.Write([]byte("OK\n"))
					<-hold
				}(c)
			}
		}()
	}
	startStub(sockA)
	startStub(sockB)

	lnA, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	mailbox, feedback := partitionLimit(8, 4)
	if mailbox != 6 || feedback != 2 {
		t.Fatalf("split %d/%d", mailbox, feedback)
	}
	admission := newMXProxyAdmission(8, 2, feedback)
	admission.log = slog.New(slog.DiscardHandler)
	go func() { _ = serveMXProxyWithAdmission(lnA, sockA, admission, 5*time.Second) }()
	go func() { _ = serveMXProxyWithAdmission(lnB, sockB, admission, 5*time.Second) }()

	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	dialFrom := func(peer byte, ln *net.TCPListener) bool {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, peer)}, Timeout: time.Second}
		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 3)
		if n, err := io.ReadFull(c, buf); err != nil || string(buf[:n]) != "OK\n" {
			_ = c.Close()
			return false
		}
		held = append(held, c)
		return true
	}

	// The per-peer cap (2) spans both listeners.
	if !dialFrom(2, lnA) || !dialFrom(2, lnB) {
		t.Fatal("peer 2's first mailbox and feedback sessions were refused")
	}
	if dialFrom(2, lnA) {
		t.Fatal("peer 2 bypassed the per-peer cap across listeners")
	}
	// Idle feedback sessions fill only the feedback ceiling.
	if !dialFrom(3, lnB) {
		t.Fatal("the second feedback session was refused")
	}
	if dialFrom(4, lnB) {
		t.Fatal("a third feedback session exceeded the feedback ceiling")
	}
	// Mailbox capacity stays whole: five more sessions reach the mailbox ceiling of 6.
	for _, peer := range []byte{5, 5, 6, 6, 7} {
		if !dialFrom(peer, lnA) {
			t.Fatalf("mailbox session from peer %d refused while feedback is full", peer)
		}
	}
	if dialFrom(8, lnA) {
		t.Fatal("a seventh mailbox session exceeded the mailbox ceiling")
	}
}

// The hosted MX listens on one dual-stack [::] socket (docker-compose.mx-host.yml). An IPv4
// sender reaches it as an IPv4-mapped address and must reach Maddy as PROXY TCP4 with plain
// IPv4 addresses; an IPv6 sender as PROXY TCP6. The per-peer cap counts an IPv4 address or an
// IPv6 /64.
func TestMXProxyDualStack(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"192.0.2.7", "192.0.2.7/32"},
		{"::ffff:192.0.2.7", "192.0.2.7/32"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		// Only ::ffff:0:0/96 is IPv4; the other IPv4-embedding forms stay IPv6 /64 peers.
		{"::192.0.2.7", "::/64"},
		{"2002:c000:207::1", "2002:c000:207::/64"},
		{"64:ff9b::192.0.2.7", "64:ff9b::/64"},
		// Two /64s of one /56 are separate peers (the documented ponytail ceiling).
		{"2001:db8:1:100::1", "2001:db8:1:100::/64"},
		{"2001:db8:1:1ff::1", "2001:db8:1:1ff::/64"},
	} {
		if got := mxPeer(netip.MustParseAddr(tc.ip)).String(); got != tc.want {
			t.Fatalf("mxPeer(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}

	if probe, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI needs IPv6 loopback for the dual-stack proof: %v", err)
		}
		t.Skipf("no IPv6 loopback here: %v", err)
	} else {
		_ = probe.Close()
	}
	root, err := os.MkdirTemp("/tmp", "mxp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	socket := mxSocket(root)
	backend, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write([]byte(line))
			}(c)
		}
	}()
	// The same listen call as runMXProxy, on the hosted MX's unspecified IPv6 address.
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.MustParseAddrPort("[::]:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	admission := newMXProxyAdmission(4, 2, 0)
	admission.log = slog.New(slog.DiscardHandler)
	go func() { _ = serveMXProxyWithAdmission(listener, socket, admission, 5*time.Second) }()

	for _, tc := range []struct{ dial, family, addr string }{
		{"127.0.0.1", "TCP4", "127.0.0.1"},
		{"::1", "TCP6", "::1"},
	} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(tc.dial, strconv.Itoa(port)), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		src := c.LocalAddr().(*net.TCPAddr).Port
		want := fmt.Sprintf("PROXY %s %s %s %d %d\r\n", tc.family, tc.addr, tc.addr, src, port)
		if err != nil || line != want {
			t.Fatalf("%s sender: PROXY line %q (%v), want %q", tc.dial, line, err, want)
		}
	}
}

// lockedBuffer collects log output written from the proxy's goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A scripted run of admits, refusals and releases on both listeners gives the expected
// counters through the host collector (scripts/mx-proxy-metrics.py), and neither the log
// lines nor the metrics name a peer address (shared MX design, "Ops").
func TestMXProxySessionCountsAndCollector(t *testing.T) {
	logs := &lockedBuffer{}
	logger, err := logging.NewWithOutput(logs)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	stub := func(socket string) {
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = c.Write([]byte("OK\n"))
					_, _ = io.Copy(io.Discard, c)
				}(c)
			}
		}()
	}
	stub(mxSocket(root))
	stub(mxFeedbackSocket(root))
	listen := func() *net.TCPListener {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	mailbox, feedback := listen(), listen()
	admission := newMXProxyAdmission(2, 1, 1)
	admission.log = slog.New(logger.Handler())
	go func() { _ = serveMXProxyWithAdmission(mailbox, mxSocket(root), admission, 5*time.Second) }()
	go func() { _ = serveMXProxyWithAdmission(feedback, mxFeedbackSocket(root), admission, 5*time.Second) }()
	dial := func(from byte, ln *net.TCPListener) (net.Conn, bool) {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, from)}, Timeout: time.Second}
		c, err := d.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 3)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "OK\n" {
			_ = c.Close()
			return nil, false
		}
		return c, true
	}
	c1, ok := dial(2, mailbox)
	if !ok {
		t.Fatal("first mailbox session refused")
	}
	if c, ok := dial(2, feedback); ok {
		_ = c.Close()
		t.Fatal("per-peer cap not applied")
	}
	c2, ok := dial(3, feedback)
	if !ok {
		t.Fatal("feedback session refused")
	}
	if c, ok := dial(4, mailbox); ok {
		_ = c.Close()
		t.Fatal("mailbox ceiling not applied")
	}
	_ = c1.Close()
	_ = c2.Close()
	limit := time.Now().Add(5 * time.Second)
	for strings.Count(logs.String(), `"action":"release"`) < 2 {
		if time.Now().After(limit) {
			t.Fatalf("releases not logged:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	collector, err := filepath.Abs("../../../scripts/mx-proxy-metrics.py")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", collector)
	cmd.Stdin = strings.NewReader(logs.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`kypost_mx_proxy_sessions{listener="mailbox",event="admit"} 1`,
		`kypost_mx_proxy_sessions{listener="feedback",event="admit"} 1`,
		`kypost_mx_proxy_sessions{listener="mailbox",event="refuse"} 1`,
		`kypost_mx_proxy_sessions{listener="feedback",event="refuse"} 1`,
		`kypost_mx_proxy_sessions{listener="mailbox",event="release"} 1`,
		`kypost_mx_proxy_sessions{listener="feedback",event="release"} 1`,
		`kypost_mx_proxy_refusals{listener="mailbox",reason="listener"} 1`,
		`kypost_mx_proxy_refusals{listener="mailbox",reason="global"} 0`,
		`kypost_mx_proxy_refusals{listener="mailbox",reason="peer"} 0`,
		`kypost_mx_proxy_refusals{listener="feedback",reason="peer"} 1`,
		`kypost_mx_proxy_refusals{listener="feedback",reason="global"} 0`,
		"kypost_mx_proxy_sessions_in_use 0",
		"kypost_mx_proxy_bad_lines 0",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	if strings.Count(logs.String(), `"message":"mx proxy session"`) != 6 {
		t.Errorf("want one line per admit, refuse and release:\n%s", logs.String())
	}
	// Malformed proxy-shaped lines, and text lines naming an event (a non-JSON logger), are
	// skipped and counted; other lines and junk are skipped; nothing stops the collector.
	proxyLine := func(fields string) string {
		return `{"message":"mx proxy session","actor":"mx-proxy","action":"admit","target":"mailbox",` + fields + "}\n"
	}
	malformed := proxyLine(`"sessions":"²"`) + proxyLine(`"sessions":"`+strings.Repeat("9", 5000)+`"`) +
		proxyLine(`"sessions":"65"`) + proxyLine(`"sessions":1`) + proxyLine(`"sessions":"-1"`) + proxyLine(`"sessions":"1","reason":"peer"`) +
		strings.Replace(proxyLine(`"sessions":"1"`), `"admit"`, `"steal"`, 1) + strings.Replace(proxyLine(`"sessions":"1"`), `"mailbox"`, `"192.0.2.1"`, 1) +
		strings.Replace(proxyLine(`"sessions":"1"`), `"action":"admit"`, `"action":"refuse","reason":"192.0.2.1"`, 1) +
		strings.Replace(proxyLine(`"sessions":"1"`), `"mx-proxy"`, `"other"`, 1)
	junk := "not json\n" + strings.Repeat("[", 100000) + "\n" + `{"message":"other"}` + "\n" + "\xff\xfe\n" + `["mx proxy session"]` + "\n" +
		`time=2026-12-17T10:00:00Z level=INFO msg="mx proxy session" action=admit target=mailbox sessions=1` + "\n" +
		`2026/12/17 10:00:00 INFO mx dnsbl lookup target=brbl result=listed` + "\n"
	cmd = exec.Command("python3", "-I", collector, "--ceiling", "64")
	cmd.Stdin = strings.NewReader(logs.String() + malformed + junk)
	bad, err := cmd.Output()
	if err != nil {
		t.Fatalf("collector stopped on malformed input: %v", err)
	}
	if !strings.Contains(string(bad), "kypost_mx_proxy_bad_lines 12\n") || !strings.Contains(string(bad), `kypost_mx_proxy_sessions{listener="mailbox",event="admit"} 1`+"\n") ||
		strings.Contains(string(bad), "192.0.2.1") {
		t.Fatalf("malformed lines counted wrong or leaked:\n%s", bad)
	}
	for _, text := range []string{logs.String(), string(out)} {
		if strings.Contains(text, "127.0.0.") || strings.Contains(text, root) {
			t.Fatalf("an address or path reached the logs or metrics:\n%s", text)
		}
	}
}
