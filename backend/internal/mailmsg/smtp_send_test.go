package mailmsg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
)

func TestNormalizeSMTPMessage(t *testing.T) {
	got, err := NormalizeSMTPMessage([]byte("Subject: hi\n\nbody\rmore\n"))
	if err != nil {
		t.Fatalf("NormalizeSMTPMessage: %v", err)
	}
	want := []byte("Subject: hi\r\n\r\nbody\r\nmore\r\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("normalized message = %q, want %q", got, want)
	}
	if _, err := NormalizeSMTPMessage([]byte("Subject: hi\x00\r\n\r\nbody")); err == nil {
		t.Fatal("NUL byte accepted")
	}
	if _, err := NormalizeSMTPMessage([]byte("Subject: " + strings.Repeat("x", 999) + "\r\n\r\nbody")); err == nil {
		t.Fatal("overlong SMTP line accepted")
	}
}

func TestValidateSMTPEnvelopeRejectsCommandInjection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		from       string
		recipients []string
	}{
		{"sender CRLF", "sender@example.com\r\nRCPT TO:<attacker@example.com>", []string{"victim@example.com"}},
		{"recipient CRLF", "sender@example.com", []string{"victim@example.com\r\nX-Injected: yes"}},
		{"sender display name", "Sender <sender@example.com>", []string{"victim@example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSMTPEnvelope(tc.from, tc.recipients); err == nil {
				t.Fatal("accepted an unsafe SMTP envelope")
			}
		})
	}

	if err := validateSMTPEnvelope("sender@example.com", []string{"victim@example.com"}); err != nil {
		t.Fatalf("rejected a valid SMTP envelope: %v", err)
	}
}

func TestSMTPTransportsRejectUnsafeEnvelopeBeforeConnecting(t *testing.T) {
	if err := SMTPSendWithTimeout("not-a-host:25", nil,
		"sender@example.com\r\nRCPT TO:<attacker@example.com>",
		[]string{"victim@example.com"}, nil, time.Second); err == nil {
		t.Fatal("SMTPSendWithTimeout accepted an unsafe envelope")
	}
	if err := SMTPSendWithImplicitTLS("not-a-host", 465, "", "",
		"sender@example.com", []string{"victim@example.com\r\nX-Injected: yes"}, nil, time.Second); err == nil {
		t.Fatal("SMTPSendWithImplicitTLS accepted an unsafe envelope")
	}
}

// Account SMTP hosts are user-supplied: internal destinations are refused at
// dial, on both transports.
func TestSMTPAccountSendRefusesInternalHosts(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "localhost"} {
		err := SMTPSendWithTimeout(net.JoinHostPort(host, "587"), nil, "a@example.com", []string{"b@example.com"}, nil, time.Second)
		if !errors.Is(err, netguard.ErrInternalAddress) {
			t.Errorf("STARTTLS to %s: err = %v, want ErrInternalAddress", host, err)
		}
		err = SMTPSendWithImplicitTLS(host, 465, "u", "p", "a@example.com", []string{"b@example.com"}, nil, time.Second)
		if !errors.Is(err, netguard.ErrInternalAddress) {
			t.Errorf("implicit TLS to %s: err = %v, want ErrInternalAddress", host, err)
		}
	}
}

// TestResolveSMTPTarget covers the fallback chain shared by every
// outbound-send call site: payload.SMTPHost, then SMTP_HOST env var, then
// deriveSMTPHost(payload.Host), then a hardcoded default port of 587 (or an
// error when no host can be determined at all).
func TestResolveSMTPTarget(t *testing.T) {
	t.Run("uses payload SMTPHost directly", func(t *testing.T) {
		payload := IMAPConfigPayload{
			Host:     "imap.example.com",
			SMTPHost: "smtp.explicit.example.com",
			SMTPPort: 2525,
		}
		host, port, addr, err := ResolveSMTPTarget(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if host != "smtp.explicit.example.com" {
			t.Errorf("host = %q, want smtp.explicit.example.com", host)
		}
		if port != 2525 {
			t.Errorf("port = %d, want 2525", port)
		}
		if addr != "smtp.explicit.example.com:2525" {
			t.Errorf("addr = %q, want smtp.explicit.example.com:2525", addr)
		}
	})

	t.Run("falls back to SMTP_HOST env var when payload host empty", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "smtp.fromenv.example.com")
		payload := IMAPConfigPayload{
			Host: "imap.example.com",
		}
		host, port, addr, err := ResolveSMTPTarget(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if host != "smtp.fromenv.example.com" {
			t.Errorf("host = %q, want smtp.fromenv.example.com", host)
		}
		if port != 587 {
			t.Errorf("port = %d, want default 587", port)
		}
		if addr != "smtp.fromenv.example.com:587" {
			t.Errorf("addr = %q, want smtp.fromenv.example.com:587", addr)
		}
	})

	t.Run("falls back to deriveSMTPHost(payload.Host) when payload and env both empty", func(t *testing.T) {
		payload := IMAPConfigPayload{
			Host: "imap.example.com",
		}
		host, port, addr, err := ResolveSMTPTarget(payload)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := deriveSMTPHost("imap.example.com")
		if host != want {
			t.Errorf("host = %q, want %q (from deriveSMTPHost)", host, want)
		}
		if port != 587 {
			t.Errorf("port = %d, want default 587", port)
		}
		if addr != want+":587" {
			t.Errorf("addr = %q, want %s:587", addr, want)
		}
	})

	t.Run("errors when completely unconfigured", func(t *testing.T) {
		payload := IMAPConfigPayload{
			Host: "",
		}
		_, _, _, err := ResolveSMTPTarget(payload)
		if err == nil {
			t.Fatal("expected error when no smtp host can be determined, got nil")
		}
	})
}

// TestSMTPSendWithTimeoutDoesNotLeakOnHang is the check for the timeout
// rewrite. Against a server that accepts the TCP connection and then never
// speaks, the old goroutine+time.After version returned to the caller on
// time but left the goroutine blocked in smtp.SendMail forever, holding the
// socket and the message bytes. This asserts the goroutine count returns to
// baseline, which only holds if the timeout actually tears the connection
// down rather than abandoning it.
func TestSMTPSendWithTimeoutDoesNotLeakOnHang(t *testing.T) {
	allowLoopbackAccountDial(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c // accept, then say nothing at all
		}
	}()

	before := runtime.NumGoroutine()

	start := time.Now()
	err = SMTPSendWithTimeout(ln.Addr().String(), nil, "a@example.com",
		[]string{"b@example.com"}, []byte("Subject: hi\r\n\r\nbody"), 300*time.Millisecond)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected a timeout error from a server that never responds")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("took %s, want the send to give up near the 300ms deadline", elapsed)
	}

	select {
	case c := <-accepted:
		defer c.Close()
	default:
		t.Fatal("server never saw the connection; test did not exercise the hang")
	}

	// Allow the runtime a moment to reap anything that is genuinely finishing.
	for i := 0; i < 50; i++ {
		if runtime.NumGoroutine() <= before {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines: before=%d after=%d — the timed-out send leaked", before, runtime.NumGoroutine())
}

func TestSMTPInvalidRecipientErrorPreservesCodeWithoutLoggingAddress(t *testing.T) {
	cause := &textproto.Error{Code: 550, Msg: "5.1.2 provider-private-reply"}
	err := &SMTPInvalidRecipientError{Recipient: "private-recipient@example.com", reason: "the recipient domain could not be found", cause: cause}
	if strings.Contains(err.Error(), "private-recipient") || strings.Contains(err.Error(), "provider-private-reply") {
		t.Fatalf("diagnostic leaks correspondence: %s", err)
	}
	if !strings.Contains(err.UserMessage(), "private-recipient@example.com") {
		t.Fatal("sender cannot identify the rejected recipient")
	}
	var reply *textproto.Error
	if !errors.As(err, &reply) || reply != cause || !errors.Is(err, cause) {
		t.Fatal("SMTP refusal code lost; retry classification would change")
	}
}

func TestSMTPErrorKindRedactsRemoteRepliesAndAddresses(t *testing.T) {
	const canary = "canary-recipient@test.invalid"
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"remote 550 echoing recipient", &textproto.Error{Code: 550, Msg: "5.7.1 <" + canary + ">: User unknown"}, "smtp_550"},
		{"wrapped remote 451", fmt.Errorf("rcpt: %w", &textproto.Error{Code: 451, Msg: "try later <" + canary + ">"}), "smtp_451"},
		{"invalid recipient", &SMTPInvalidRecipientError{Recipient: canary, reason: "no mailbox", cause: &textproto.Error{Code: 550, Msg: canary}}, "smtp_invalid_recipient"},
		{"acceptance uncertain", smtpAcceptanceUncertainError{cause: errors.New(canary)}, "smtp_acceptance_uncertain"},
		{"accepted teardown failed", fmt.Errorf("%w: %s", ErrSMTPAcceptedThenFailed, canary), "smtp_accepted_teardown_failed"},
		{"invalid address sentinel", ErrInvalidSMTPAddress, "invalid_smtp_address"},
		{"starttls required", ErrSTARTTLSRequired, "smtp_starttls_required"},
		{"deadline exceeded", context.DeadlineExceeded, "smtp_timeout"},
		{"arbitrary error with email", errors.New("failed for " + canary), "smtp_transport_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SMTPErrorKind(tc.err)
			if got != tc.want {
				t.Fatalf("SMTPErrorKind = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, canary) {
				t.Fatalf("SMTPErrorKind leaked address: %q", got)
			}
		})
	}

	err := SMTPSendWithTimeout("bad-host-without-port", nil, "a@example.com", []string{"b@example.com"}, nil, time.Second)
	if !errors.Is(err, ErrInvalidSMTPAddress) {
		t.Fatalf("invalid addr err = %v, want ErrInvalidSMTPAddress", err)
	}
	if strings.Contains(err.Error(), "bad-host-without-port") {
		t.Fatalf("invalid smtp address error echoed raw address: %v", err)
	}
}
