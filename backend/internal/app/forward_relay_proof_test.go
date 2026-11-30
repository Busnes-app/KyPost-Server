//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/emersion/go-msgauth/dkim"
)

func TestForwardSMTPWireFixture(t *testing.T) {
	binary := os.Getenv("MADDY_PROOF_BINARY")
	if binary == "" {
		t.Skip("set MADDY_PROOF_BINARY to pinned Maddy 0.9.5")
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	if hex.EncodeToString(digest[:]) != "6ea4b951f15b91fd81d98957e4d4bad7a0cec6d6e1d66b011c765cc9a14e05db" {
		t.Fatal("unqualified Maddy binary")
	}
	const destination = "final@recipient.test"
	receiver, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	observed := make(chan forwardWireReceipt, 1)
	go func() {
		conn, err := receiver.Accept()
		if err != nil {
			observed <- forwardWireReceipt{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		observed <- receiveForwardProof(conn)
	}()
	root := t.TempDir()
	cert, keyPath, leaf := receivingTestCertificate(t, root)
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := port.Addr().String()
	_ = port.Close()
	config := fmt.Sprintf(`hostname relay.example.test
state_dir %q
runtime_dir %q
log stderr
tls file %q %q {
}
target.smtp pickup {
    targets tcp://%s
    starttls no
}
smtp tcp://%s {
    destination %s {
        deliver_to &pickup
    }
    default_destination {
        reject
    }
}
`, filepath.Join(root, "state"), filepath.Join(root, "run"), cert, keyPath, receiver.Addr(), address, destination)
	for _, name := range []string{"state", "run"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(root, "maddy.conf")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(filepath.Join(root, "maddy.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", configPath, "run")
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	defer func() { cancel(); <-exited }()
	client, err := connectForwardProof(ctx, address, exited)
	if err != nil {
		data, _ := os.ReadFile(out.Name())
		t.Fatalf("Maddy startup: %v\n%s", err, data)
	}
	_ = client.Close()
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	const from, origin, returns = "one@origin.test", "origin.test", "returns.example.test"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed := signedFixture(t, key, origin, from, "")
	forwardKey := bytes.Repeat([]byte{11}, 32)
	wire, err := mailmsg.PrepareForwardMIME(signed, "private-mailbox", "hidden@example.test", destination, forwardKey)
	if err != nil {
		t.Fatal(err)
	}
	returnPath, err := mailmsg.ForwardSRS(from, returns, forwardKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := mailmsg.SendForwardSMTP(ctx, address, "wrong-identity.test", pool, nil, returnPath, destination, wire); got != mailmsg.ForwardSMTPFailed {
		t.Fatalf("relay with the wrong identity was not refused: %s", got)
	}
	if got := mailmsg.SendForwardSMTP(ctx, address, leaf.DNSNames[0], pool, nil, returnPath, destination, wire); got != mailmsg.ForwardSMTPAccepted {
		t.Fatalf("qualified relay attempt was not accepted: %s", got)
	}
	var got forwardWireReceipt
	select {
	case got = <-observed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got.err != nil || got.sender != returnPath || !mailmsg.ValidForwardSRS(got.sender, returns, forwardKey, time.Now()) ||
		len(got.recipients) != 1 || got.recipients[0] != destination || !bytes.HasSuffix(got.raw, wire) || bytes.Contains(got.raw, []byte("hidden@example.test")) {
		t.Fatalf("recipient-observed sender, scope or MIME changed: %v", got.err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(public)
	verify := func(raw []byte) bool {
		t.Helper()
		v, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
			if name != "sel._domainkey."+origin {
				return nil, &net.DNSError{IsNotFound: true}
			}
			return []string{record}, nil
		}})
		return err == nil && len(v) == 1 && v[0].Domain == origin && v[0].Err == nil
	}
	if !verify(got.raw) || verify(bytes.Replace(got.raw, []byte("Subject: proof"), []byte("Subject: changed"), 1)) {
		t.Fatal("recipient DKIM did not distinguish unmodified wire from a signed-header rewrite")
	}
	t.Run("spf-dmarc", func(t *testing.T) {
		if os.Getenv("RSPAMD_PROOF") != "true" {
			t.Skip("set RSPAMD_PROOF=true for pinned recipient-side SPF and DMARC")
		}
		verifyForwardRelayAuthentication(t, got, origin, returns, record, destination)
	})
	t.Run("feedback", func(t *testing.T) {
		proveForwardFeedback(t, got, returns, forwardKey)
	})
}

func TestForwardSMTPAttempts(t *testing.T) {
	certFile, keyFile, leaf := receivingTestCertificate(t, t.TempDir())
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	for _, tc := range []struct {
		name, rcpt, final string
		startTLS          bool
		want              mailmsg.ForwardSMTPResult
	}{
		{"starttls-required", "", "", false, mailmsg.ForwardSMTPFailed},
		{"temporary-recipient-failure", "450 wait", "", true, mailmsg.ForwardSMTPRetry},
		{"permanent-recipient-failure", "550 refused", "", true, mailmsg.ForwardSMTPFailed},
		{"lost-final-reply", "250 ok", "", true, mailmsg.ForwardSMTPUncertain},
		{"negative-final-reply", "250 ok", "450 refused", true, mailmsg.ForwardSMTPFailed},
		{"accepted-without-quit", "250 ok", "250 accepted", true, mailmsg.ForwardSMTPAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if err := ln.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			wire := []byte("From: sender@origin.test\r\n\r\n.leading dot\r\n")
			server := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					server <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				server <- answerForwardSMTPAttempt(conn, certificate, tc.startTLS, tc.rcpt, tc.final, wire)
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if got := mailmsg.SendForwardSMTP(ctx, ln.Addr().String(), leaf.DNSNames[0], pool, nil, "sender@origin.test", "dest@recipient.test", wire); got != tc.want {
				t.Errorf("SMTP outcome = %s, want %s", got, tc.want)
			}
			if err := <-server; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func answerForwardSMTPAttempt(conn net.Conn, cert tls.Certificate, startTLS bool, rcpt, final string, want []byte) error {
	txt := textproto.NewConn(conn)
	if err := txt.PrintfLine("220 relay.test"); err != nil {
		return err
	}
	step := func(prefix, reply string) error {
		line, err := txt.ReadLine()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, prefix) {
			return fmt.Errorf("unexpected SMTP command: expected %s", prefix)
		}
		return txt.PrintfLine("%s", reply)
	}
	if !startTLS {
		if err := step("EHLO ", "250 relay.test"); err != nil {
			return err
		}
		if _, err := txt.ReadLine(); err != io.EOF {
			return fmt.Errorf("SMTP client did not close the unencrypted session")
		}
		return nil
	}
	if err := step("EHLO ", "250-relay.test\r\n250 STARTTLS"); err != nil {
		return err
	}
	if err := step("STARTTLS", "220 TLS ready"); err != nil {
		return err
	}
	txt = textproto.NewConn(tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	for _, exchange := range [][2]string{{"EHLO ", "250 relay.test"}, {"MAIL FROM:<sender@origin.test>", "250 ok"}, {"RCPT TO:<dest@recipient.test>", rcpt}} {
		if err := step(exchange[0], exchange[1]); err != nil {
			return err
		}
	}
	if rcpt != "250 ok" {
		return nil
	}
	if err := step("DATA", "354 continue"); err != nil {
		return err
	}
	body, err := txt.ReadDotBytes()
	if err != nil || !bytes.Equal(body, bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
		return fmt.Errorf("SMTP DATA changed: %w", err)
	}
	if final == "" {
		return nil
	}
	return txt.PrintfLine("%s", final)
}

func proveForwardFeedback(t *testing.T, delivered forwardWireReceipt, returnDomain string, key []byte) {
	t.Helper()
	now := time.Now()
	scope := mailmsg.ForwardFeedbackScope{ReturnPath: delivered.sender, Recipient: delivered.recipients[0]}
	foreignPath, err := mailmsg.ForwardSRS("two@origin.test", returnDomain, key, now)
	if err != nil {
		t.Fatal(err)
	}
	bounce := "Reporting-MTA: dns; recipient.test\r\n\r\nFinal-Recipient: rfc822; " + scope.Recipient + "\r\nAction: failed\r\nStatus: 5.1.1"
	complaint := "Feedback-Type: abuse\r\nUser-Agent: Loopback fixture\r\nVersion: 1\r\nOriginal-Rcpt-To: " + scope.Recipient
	for _, tc := range []struct {
		name, report, fields, from, to, want string
		at                                   time.Time
	}{
		{"bounce", "delivery-status", bounce, "", scope.ReturnPath, "bounce", now},
		{"complaint", "feedback-report", complaint, "feedback@recipient.test", scope.ReturnPath, "complaint", now},
		{"foreign-attempt", "delivery-status", bounce, "", foreignPath, "", now},
		{"foreign-recipient", "delivery-status", strings.ReplaceAll(bounce, scope.Recipient, "other@recipient.test"), "", scope.ReturnPath, "", now},
		{"duplicate-recipient", "feedback-report", complaint + "\r\nOriginal-Rcpt-To: other@recipient.test", "feedback@recipient.test", scope.ReturnPath, "", now},
		{"non-null-bounce", "delivery-status", bounce, "feedback@recipient.test", scope.ReturnPath, "", now},
		{"expired", "delivery-status", bounce, "", scope.ReturnPath, "", now.Add(7 * 24 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			observed := make(chan forwardWireReceipt, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					observed <- forwardWireReceipt{err: err}
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				observed <- receiveForwardProof(conn)
			}()
			conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			client, err := smtp.NewClient(conn, "recipient.test")
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.Mail(tc.from); err != nil {
				t.Fatal(err)
			}
			if err := client.Rcpt(tc.to); err != nil {
				t.Fatal(err)
			}
			writer, err := client.Data()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(writer, "From: feedback@recipient.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=%s; boundary=notice\r\n\r\n--notice\r\nContent-Type: text/plain\r\n\r\nFixture feedback\r\n--notice\r\nContent-Type: message/%s\r\n\r\n%s\r\n--notice--\r\n", tc.report, tc.report, tc.fields); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			got := <-observed
			if got.err != nil || len(got.recipients) != 1 {
				t.Fatalf("feedback receipt invalid: %v", got.err)
			}
			if result := mailmsg.ForwardFeedback(scope, got.sender, got.recipients[0], returnDomain, key, tc.at, got.raw); result != tc.want {
				t.Fatalf("feedback = %q, want %q", result, tc.want)
			}
		})
	}
}

func connectForwardProof(ctx context.Context, address string, exited <-chan struct{}) (*smtp.Client, error) {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			client, err := smtp.NewClient(conn, "relay.example.test")
			if err == nil {
				return client, nil
			}
			_ = conn.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-exited:
			return nil, fmt.Errorf("Maddy exited before accepting a connection")
		case <-ticker.C:
		}
	}
}

type forwardWireReceipt struct {
	sender     string
	recipients []string
	raw        []byte
	err        error
}

func receiveForwardProof(conn net.Conn) (got forwardWireReceipt) {
	p := textproto.NewConn(conn)
	reply := func(code int) { _ = p.PrintfLine("%d fixture", code) }
	reply(220)
	for {
		line, err := p.ReadLine()
		if err != nil {
			got.err = err
			return
		}
		after := func(prefix string) string {
			return strings.SplitN(strings.TrimPrefix(line[len(prefix):], "<"), ">", 2)[0]
		}
		switch upper := strings.ToUpper(line); {
		case strings.HasPrefix(upper, "MAIL FROM:"):
			got.sender = after("MAIL FROM:")
		case strings.HasPrefix(upper, "RCPT TO:"):
			got.recipients = append(got.recipients, after("RCPT TO:"))
		case upper == "DATA":
			reply(354)
			data, err := io.ReadAll(io.LimitReader(p.DotReader(), (1<<20)+1))
			if err != nil {
				got.err = err
				reply(554)
				return
			}
			if len(data) > 1<<20 {
				got.err = fmt.Errorf("fixture DATA is too large")
				reply(554)
				return
			}
			got.raw = bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
			reply(250)
			return
		}
		reply(250)
	}
}

func verifyForwardRelayAuthentication(t *testing.T, got forwardWireReceipt, origin, returns, record, recipient string) {
	t.Helper()
	const ip = "127.0.0.1"
	dns := serveAuthDNS(t, map[string]string{
		"sel._domainkey." + origin + ".": record,
		"_dmarc." + origin + ".":         "v=DMARC1; p=reject; adkim=s; aspf=s",
		origin + ".":                     "v=spf1 -all",
		returns + ".":                    "v=spf1 ip4:" + ip + " -all",
	})
	original, err := os.ReadFile("../../../scripts/rspamd/rspamd.conf")
	if err != nil {
		t.Fatal(err)
	}
	const previous = "dns { timeout = 1s; retransmits = 2; }"
	policy := strings.Replace(string(original), previous, `check_local = true; dns { timeout = 1s; retransmits = 2; nameserver = ["`+dns+`"]; }`, 1)
	if policy == string(original) {
		t.Fatal("pinned scanner DNS configuration changed")
	}
	dir := t.TempDir()
	config, resolv := filepath.Join(dir, "rspamd.conf"), filepath.Join(dir, "resolv.conf")
	for name, value := range map[string]string{config: policy, resolv: "nameserver 192.0.2.1\n"} {
		if err := os.WriteFile(name, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	startReceivingRspamdProof(t, config, "--mount", "type=bind,source="+resolv+",target=/etc/resolv.conf,readonly")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, receivingRspamdURL, bytes.NewReader(got.raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("IP", ip)
	req.Header.Set("Helo", "relay.example.test")
	req.Header.Set("From", got.sender)
	req.Header.Set("Rcpt", recipient)
	req.Header.Set("Pass", "all")
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		Symbols map[string]json.RawMessage `json:"symbols"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&result) != nil {
		t.Fatal("recipient-side authentication response is invalid")
	}
	for _, symbol := range []string{"R_SPF_ALLOW", "R_DKIM_ALLOW", "DMARC_POLICY_ALLOW"} {
		if _, ok := result.Symbols[symbol]; !ok {
			t.Errorf("recipient-side verifier did not report %s (symbols: %v)", symbol, slices.Sorted(maps.Keys(result.Symbols)))
		}
	}
	delivery := ingress.Delivery{ID: "actual-relay-proof", Gateway: receivingGateway, Sender: got.sender, Bindings: []ingress.Binding{{Address: recipient}}}
	scan, err := scanReceivingSpam(t.Context(), got.raw, delivery, ip, "relay.example.test", receivingRspamdURL)
	if err != nil || scan.verdict != ingress.ScanClean {
		t.Fatalf("pinned scanner did not produce a definitive clean receipt verdict: verdict=%v err=%v", scan.verdict, err)
	}

}
