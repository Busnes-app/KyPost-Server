package mailmsg

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
)

// IMAPConfigPayload is a user's stored IMAP/SMTP mail credentials, encrypted
// at rest on disk. Moved here (from package api) so the SMTP-send helpers
// below — used by both the API's outbound-send handlers and the mail
// poller's own notification path — can share one definition without an
// api->processor->api import cycle.
type IMAPConfigPayload struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	Mailbox  string `json:"mailbox"`
	SMTPHost string `json:"smtpHost,omitempty"`
	SMTPPort int    `json:"smtpPort,omitempty"`
	// Managed is set only by an admin (handleAdminUserIMAPConfig). While true
	// the owning user's own POST/DELETE refuse, and their settings tab renders
	// read-only. The poller ignores it.
	Managed   bool   `json:"managed,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// PreparedSMTPMessage is a message that has passed NormalizeSMTPMessage.
// Callers receiving complete MIME from an end-to-end client must prepare it
// before it can enter an SMTP delivery call.
type PreparedSMTPMessage struct {
	data []byte
}

// PrepareSMTPMessage validates and normalizes a complete MIME message before
// it crosses the SMTP transport boundary.
func PrepareSMTPMessage(msg []byte) (PreparedSMTPMessage, error) {
	normalized, err := NormalizeSMTPMessage(msg)
	if err != nil {
		return PreparedSMTPMessage{}, err
	}
	return PreparedSMTPMessage{data: normalized}, nil
}

// NormalizeIMAPPayload applies default values and trimming to an IMAP config
// payload.
func NormalizeIMAPPayload(p IMAPConfigPayload) IMAPConfigPayload {
	p.Host = strings.TrimSpace(p.Host)
	p.Username = strings.TrimSpace(p.Username)
	p.Password = strings.TrimSpace(p.Password)
	p.Mailbox = strings.TrimSpace(p.Mailbox)
	p.SMTPHost = strings.TrimSpace(p.SMTPHost)
	if p.Port <= 0 {
		p.Port = 993
	}
	if p.Mailbox == "" {
		p.Mailbox = "INBOX"
	}
	if p.SMTPHost != "" && p.SMTPPort <= 0 {
		p.SMTPPort = 587
	}
	return p
}

func deriveSMTPHost(imapHost string) string {
	host := strings.TrimSpace(imapHost)
	if host == "" {
		return ""
	}
	lower := strings.ToLower(host)
	if strings.HasPrefix(lower, "imap.") {
		return "smtp." + host[len("imap."):]
	}
	if strings.Contains(lower, ".imap.") {
		return strings.Replace(host, ".imap.", ".smtp.", 1)
	}
	return host
}

// ResolveSMTPTarget derives the SMTP host/port/address to use for a user's
// outbound mail from their stored IMAP config, applying the same fallback
// chain every outbound-send call site needs: the payload's own SMTPHost/
// SMTPPort, then SMTP_HOST/SMTP_PORT env vars, then a heuristic derived from
// the IMAP host, then a hardcoded default port of 587. Returns an error
// (rather than picking a call-site-specific HTTP status) when no host can be
// determined at all — callers translate that into whatever response is
// appropriate for their context.
func ResolveSMTPTarget(payload IMAPConfigPayload) (smtpHost string, smtpPort int, addr string, err error) {
	smtpHost = strings.TrimSpace(payload.SMTPHost)
	if smtpHost == "" {
		smtpHost = strings.TrimSpace(config.EnvOrDefault("SMTP_HOST", ""))
	}
	if smtpHost == "" {
		smtpHost = deriveSMTPHost(payload.Host)
	}
	if smtpHost == "" {
		return "", 0, "", fmt.Errorf("smtp host is not configured")
	}
	smtpPort = payload.SMTPPort
	if smtpPort <= 0 {
		if smtpPort, err = config.SMTPPort.Get(); err != nil {
			return "", 0, "", err
		}
	}
	return smtpHost, smtpPort, fmt.Sprintf("%s:%d", smtpHost, smtpPort), nil
}

// SMTPSendWithTimeout delivers msg over a STARTTLS (or, for a server that
// does not advertise it, plain) SMTP connection with a hard timeout on the
// whole conversation.
//
// It does NOT wrap smtp.SendMail in a goroutine with a select on
// time.After. That pattern times out the *caller* while the goroutine stays
// blocked in SendMail forever, holding its TCP connection, its TLS session,
// and its copy of msg — which can be MaxInboundMessageBytes (25 MiB). One
// unresponsive upstream then leaks a goroutine and 25 MiB per send attempt,
// and the poller and the user both retry. Setting a deadline on the
// connection instead makes every subsequent operation time-bounded, which
// is what "hard timeout" has to mean.
//
// STARTTLS is used whenever the server advertises it. If it does not,
// smtp.Auth's own refusal to send credentials over an unencrypted link
// (net/smtp returns "unencrypted connection") fails the send closed rather
// than leaking the password.
// AllowInsecureSMTP opts an operator out of the mandatory-STARTTLS rule below,
// for a genuinely plaintext relay on a trusted LAN. Off by default, and there
// is deliberately no per-request way to set it: a downgrade has to be a
// deployment decision, not something a caller or a remote server can trigger.
// A malformed value reads as false here; config.CheckEnv refuses it at startup.
var AllowInsecureSMTP, _ = config.EnvBool("ALLOW_INSECURE_SMTP")

// requireSTARTTLS decides whether a submission session that did not negotiate
// TLS may proceed to DATA.
//
// Opportunistic STARTTLS is not enough for submission. The capability check is
// advertised by the server, so an on-path attacker strips STARTTLS from the
// EHLO response and the session silently continues in cleartext. Stripping
// AUTH as well means client.Auth is never called, which is what would
// otherwise trigger net/smtp's own refusal to send credentials over an
// unencrypted link — so the one safety net that existed does not fire either,
// and the full message goes to the attacker while the user is shown a
// successful send. Thunderbird defaults new accounts to "STARTTLS, required"
// for the same reason.
// Sentinel errors for SMTP submission failures that callers log via
// SMTPErrorKind without echoing untrusted remote replies or addresses.
var (
	ErrInvalidSMTPAddress   = errors.New("invalid smtp address")
	ErrSTARTTLSRequired     = errors.New("smtp submission refused: server did not offer STARTTLS and ALLOW_INSECURE_SMTP is not set")
	ErrInvalidSMTPEnvelope  = errors.New("invalid smtp envelope")
	ErrSMTPMessageMalformed = errors.New("invalid smtp message")
)

func requireSTARTTLS(negotiatedTLS, allowInsecure bool) error {
	if negotiatedTLS || allowInsecure {
		return nil
	}
	return ErrSTARTTLSRequired
}

// AccountDial opens SMTP connections to a user's account server. The host is
// user-supplied, so it goes through netguard; only tests reassign it.
var AccountDial = netguard.DialContext

// relayDial opens the admin-configured domain relay, which may be on the LAN.
var relayDial = (&net.Dialer{}).DialContext

func SMTPSendWithTimeout(addr string, auth smtp.Auth, from string, recipients []string, msg []byte, timeout time.Duration) error {
	if err := validateSMTPEnvelope(from, recipients); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ErrInvalidSMTPAddress
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := AccountDial(dialCtx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	// One deadline for the entire conversation: dial, greeting, STARTTLS,
	// auth, and the DATA body all have to finish inside it.
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()

	negotiatedTLS := false
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
		negotiatedTLS = true
	}
	if err := requireSTARTTLS(negotiatedTLS, AllowInsecureSMTP); err != nil {
		return err
	}
	if auth != nil {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(auth); err != nil {
				return err
			}
		}
	}
	return writeSMTPMessage(client, from, recipients, msg)
}

// ErrSMTPAcceptedThenFailed marks a send that the receiving server ACCEPTED
// before the session failed. Wrapped into the returned error so callers can
// tell it apart from a message that never got in.
//
// It exists for callers that undo work when a send fails. The pickup path
// deletes its stored record on failure, so that a link nobody received does not
// hold one of the sender's quota slots for seven days — but deleting on this
// error would throw away a message whose "you have mail" link is already in the
// recipient's inbox, leaving them a 410 and no way to ask for it again. Losing
// a quota slot is an annoyance; losing the message is not.
//
// The window is small and specific: net/smtp's data writer returning nil from
// Close() means the server answered 250 to the body, and QUIT is sent after
// that. Anything that breaks in between is a delivered message reported as a
// failure.
var ErrSMTPAcceptedThenFailed = errors.New("smtp: message was accepted but the session did not close cleanly")

// ErrSMTPAcceptanceUncertain means DATA ended without a definitive server
// response. Preserve delivery evidence and reconcile before retrying: the
// relay may have committed the message even though its answer was lost.
var ErrSMTPAcceptanceUncertain = errors.New("smtp: acceptance uncertain; message may already have arrived; check provider evidence before retrying to avoid duplicates")

// Keep an untrusted relay response out of caller logs and HTTP errors while
// retaining the cause for programmatic inspection with errors.Is/As.
type smtpAcceptanceUncertainError struct{ cause error }

func (e smtpAcceptanceUncertainError) Error() string { return ErrSMTPAcceptanceUncertain.Error() }
func (e smtpAcceptanceUncertainError) Unwrap() []error {
	return []error{ErrSMTPAcceptanceUncertain, e.cause}
}

// ErrSMTPSenderRefused means the server refused MAIL FROM: it has seen no recipient and no content.
var ErrSMTPSenderRefused = errors.New("smtp: sender refused")

type smtpSenderRefusedError struct{ cause error }

func (e smtpSenderRefusedError) Error() string   { return e.cause.Error() }
func (e smtpSenderRefusedError) Unwrap() []error { return []error{ErrSMTPSenderRefused, e.cause} }

// SMTPInvalidRecipientError is a definite RCPT refusal, before any DATA.
// Keep the original SMTP code for retry classification without rendering the
// provider's untrusted reply (which can echo credentials or other recipients).
type SMTPInvalidRecipientError struct {
	Recipient string
	reason    string
	cause     error
}

func (e *SMTPInvalidRecipientError) Error() string {
	return "smtp: invalid recipient: " + e.reason
}

// UserMessage is for the sending user's response only, never instance logs.
func (e *SMTPInvalidRecipientError) UserMessage() string {
	return fmt.Sprintf("The mail server rejected %s: %s. Check the recipient address and try again.", e.Recipient, e.reason)
}

func (e *SMTPInvalidRecipientError) Unwrap() error { return e.cause }

// writeSMTPMessage runs the MAIL/RCPT/DATA/QUIT half of a send, shared by
// the STARTTLS and implicit-TLS paths.
func writeSMTPMessage(client *smtp.Client, from string, recipients []string, msg []byte) error {
	_, err := writeSMTPMessageReply(client, from, recipients, msg)
	return err
}

// sesMessageIDPattern is the shape of the ID SES returns as "250 Ok <id>".
var sesMessageIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{10,100}$`)

// writeSMTPMessageReply is writeSMTPMessage that also returns the last token
// of the server's 250 answer to the body when it is ID-shaped: SES's message
// ID, which its bounce and complaint notifications carry. Otherwise "".
func writeSMTPMessageReply(client *smtp.Client, from string, recipients []string, msg []byte) (string, error) {
	normalized, err := NormalizeSMTPMessage(msg)
	if err != nil {
		return "", err
	}
	if err := client.Mail(from); err != nil {
		return "", smtpSenderRefusedError{err}
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient); err != nil {
			var reply *textproto.Error
			if errors.As(err, &reply) && reply.Code >= 500 && reply.Code <= 599 {
				// Some providers quote the entire enhanced-status reply.
				fields := strings.Fields(strings.Trim(reply.Msg, "\""))
				if len(fields) > 0 {
					var reason string
					switch fields[0] {
					case "5.1.1":
						reason = "the mailbox does not exist"
					case "5.1.2":
						reason = "the recipient domain could not be found"
					case "5.1.3":
						reason = "the recipient address is invalid"
					}
					if reason != "" {
						return "", &SMTPInvalidRecipientError{Recipient: recipient, reason: reason, cause: err}
					}
				}
			}
			return "", err
		}
	}
	// smtp.Client.Data, driven by hand so the 250 text is kept, not discarded.
	id, err := client.Text.Cmd("DATA")
	if err != nil {
		return "", err
	}
	client.Text.StartResponse(id)
	_, _, err = client.Text.ReadResponse(354)
	client.Text.EndResponse(id)
	if err != nil {
		return "", err
	}
	writer := client.Text.DotWriter()
	if _, err := writer.Write(normalized); err != nil {
		_ = writer.Close()
		return "", err
	}
	// A 250 here is the acceptance: the server has taken the message body.
	// Everything after this point is teardown, and a failure in teardown does
	// not un-deliver the message.
	err = writer.Close()
	var answer string
	if err == nil {
		_, answer, err = client.Text.ReadResponse(250)
	}
	if err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) && reply.Code >= 400 && reply.Code <= 599 {
			return "", err
		}
		return "", smtpAcceptanceUncertainError{cause: err}
	}
	messageID := ""
	if fields := strings.Fields(answer); len(fields) > 0 && sesMessageIDPattern.MatchString(fields[len(fields)-1]) {
		messageID = fields[len(fields)-1]
	}
	if err := client.Quit(); err != nil {
		return messageID, fmt.Errorf("%w: %w", ErrSMTPAcceptedThenFailed, err)
	}
	return messageID, nil
}

// NormalizeSMTPMessage makes caller-provided message bytes safe for the SMTP
// DATA stream. MIME bodies may legitimately contain line breaks, so removing
// CR/LF would corrupt mail; instead, all line endings are made RFC 5322 CRLF.
// NUL bytes and overlong physical lines are rejected because they are not
// valid message data and can make different SMTP/MIME parsers disagree about
// where content ends. The returned slice is a copy when normalization is
// needed and otherwise aliases msg.
func NormalizeSMTPMessage(msg []byte) ([]byte, error) {
	if bytes.IndexByte(msg, 0) >= 0 {
		return nil, fmt.Errorf("%w: contains NUL byte", ErrSMTPMessageMalformed)
	}

	var normalized []byte
	for i := 0; i < len(msg); i++ {
		if msg[i] == '\r' && (i+1 >= len(msg) || msg[i+1] != '\n') {
			if normalized == nil {
				normalized = make([]byte, 0, len(msg)+1)
				normalized = append(normalized, msg[:i]...)
			}
			normalized = append(normalized, '\r', '\n')
			continue
		}
		if msg[i] == '\n' && (i == 0 || msg[i-1] != '\r') {
			if normalized == nil {
				normalized = make([]byte, 0, len(msg)+1)
				normalized = append(normalized, msg[:i]...)
			}
			normalized = append(normalized, '\r', '\n')
			continue
		}
		if normalized != nil {
			normalized = append(normalized, msg[i])
		}
	}
	if normalized == nil {
		normalized = msg
	}

	lineStart := 0
	for i, b := range normalized {
		if b == '\n' {
			if i-lineStart > 998 {
				return nil, fmt.Errorf("%w: line longer than 998 bytes", ErrSMTPMessageMalformed)
			}
			lineStart = i + 1
		}
	}
	if len(normalized)-lineStart > 998 {
		return nil, fmt.Errorf("%w: line longer than 998 bytes", ErrSMTPMessageMalformed)
	}
	return normalized, nil
}

// SMTPSendWithImplicitTLS delivers msg over an implicit-TLS (port 465 style)
// SMTP connection, since net/smtp only supports STARTTLS natively.
func SMTPSendWithImplicitTLS(host string, port int, username, password, from string, recipients []string, msg []byte, timeout time.Duration) error {
	return smtpSendWithImplicitTLS(AccountDial, host, port, username, password, from, recipients, msg, timeout, false)
}

var errSMTPRelayAuthUnavailable = errors.New("domain relay submission refused: server did not offer AUTH; check the configured SMTP endpoint")

func smtpSendWithImplicitTLS(dial func(context.Context, string, string) (net.Conn, error), host string, port int, username, password, from string, recipients []string, msg []byte, timeout time.Duration, requireAuth bool) error {
	if err := validateSMTPEnvelope(from, recipients); err != nil {
		return err
	}
	return withImplicitTLSSMTP(context.Background(), dial, host, port, username, password, timeout, requireAuth, func(client *smtp.Client) error {
		return writeSMTPMessage(client, from, recipients, msg)
	})
}

// Both delivery and the no-mail check use the same certificate and AUTH policy.
func withImplicitTLSSMTP(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, username, password string, timeout time.Duration, requireAuth bool, action func(*smtp.Client) error) error {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := dial(dialCtx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	defer conn.Close()
	if err := conn.HandshakeContext(dialCtx); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(timeout)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()
	if ok, _ := client.Extension("AUTH"); ok {
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			return err
		}
	} else if requireAuth {
		return errSMTPRelayAuthUnavailable
	}
	return action(client)
}

// SMTPDeliver sends msg over SMTP to recipients, choosing implicit TLS (port
// 465) or STARTTLS/plain auth otherwise.
func SMTPDeliver(smtpHost string, smtpPort int, addr, smtpUsername, smtpPassword, from string, recipients []string, msg []byte) error {
	if err := validateSMTPEnvelope(from, recipients); err != nil {
		return err
	}
	if smtpPort == 465 {
		return SMTPSendWithImplicitTLS(smtpHost, smtpPort, smtpUsername, smtpPassword, from, recipients, msg, 45*time.Second)
	}
	auth := smtp.PlainAuth("", smtpUsername, smtpPassword, smtpHost)
	return SMTPSendWithTimeout(addr, auth, from, recipients, msg, 45*time.Second)
}

// SMTPDeliverPrepared relays a complete MIME message after its caller has
// explicitly passed it through PrepareSMTPMessage.
func SMTPDeliverPrepared(smtpHost string, smtpPort int, addr, smtpUsername, smtpPassword, from string, recipients []string, msg PreparedSMTPMessage) error {
	if err := validateSMTPEnvelope(from, recipients); err != nil {
		return err
	}
	if smtpPort == 465 {
		return SMTPSendWithImplicitTLS(smtpHost, smtpPort, smtpUsername, smtpPassword, from, recipients, msg.data, 45*time.Second)
	}
	auth := smtp.PlainAuth("", smtpUsername, smtpPassword, smtpHost)
	return SMTPSendWithTimeout(addr, auth, from, recipients, msg.data, 45*time.Second)
}

// validateSMTPEnvelope keeps request/config-derived values out of the SMTP
// command stream. net/smtp formats these strings into MAIL FROM and RCPT TO
// commands; accepting a display name, CR/LF, or an invalid address here would
// let different SMTP servers parse a caller-controlled envelope differently.
func validateSMTPEnvelope(from string, recipients []string) error {
	if err := validateSMTPAddress("sender", from); err != nil {
		return err
	}
	for _, recipient := range recipients {
		if err := validateSMTPAddress("recipient", recipient); err != nil {
			return err
		}
	}
	return nil
}

func validateSMTPAddress(kind, value string) error {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("%w: invalid smtp %s address", ErrInvalidSMTPEnvelope, kind)
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value {
		return fmt.Errorf("%w: invalid smtp %s address", ErrInvalidSMTPEnvelope, kind)
	}
	return nil
}

// SMTPErrorKind returns a bounded constant or SMTP reply code classifying err
// for instance-wide logs. Remote SMTP reply text (which routinely echoes
// `<recipient@domain>` or credentials) and user-supplied addresses are never
// included.
func SMTPErrorKind(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrSMTPAcceptedThenFailed) {
		return "smtp_accepted_teardown_failed"
	}
	if errors.Is(err, ErrSMTPAcceptanceUncertain) {
		return "smtp_acceptance_uncertain"
	}
	var invalid *SMTPInvalidRecipientError
	if errors.As(err, &invalid) {
		return "smtp_invalid_recipient"
	}
	var reply *textproto.Error
	if errors.As(err, &reply) {
		if reply.Code >= 100 && reply.Code <= 599 {
			return "smtp_" + strconv.Itoa(reply.Code)
		}
		return "smtp_reply_error"
	}
	switch {
	case errors.Is(err, netguard.ErrInternalAddress):
		return "smtp_internal_address_refused"
	case errors.Is(err, ErrInvalidSMTPAddress):
		return "invalid_smtp_address"
	case errors.Is(err, ErrSTARTTLSRequired):
		return "smtp_starttls_required"
	case errors.Is(err, ErrInvalidSMTPEnvelope):
		return "invalid_smtp_envelope"
	case errors.Is(err, ErrSMTPMessageMalformed):
		return "invalid_smtp_message"
	case errors.Is(err, errSMTPRelayAuthUnavailable):
		return "smtp_auth_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		return "smtp_timeout"
	case errors.Is(err, context.Canceled):
		return "smtp_canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "smtp_timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "smtp_dns_error"
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalidCert) {
		return "smtp_tls_error"
	}
	return "smtp_transport_error"
}

// ErrIMAPConfigNotEncrypted is returned by ReadIMAPConfigPayload when the
// stored config is not a valid encryption envelope. The message names the
// remedy because an operator hitting this needs to know it is fixable.
var ErrIMAPConfigNotEncrypted = errors.New(
	"IMAP config is not encrypted (written before encryption-at-rest, or corrupt); " +
		"re-save your IMAP/SMTP settings to rewrite it encrypted")

// ReadIMAPConfigPayload reads and decrypts the IMAP/SMTP config payload
// stored at path, decrypting it with the master key at keyPath. exists is
// false (with a nil error) when no config file has been saved yet.
func ReadIMAPConfigPayload(path, keyPath string) (IMAPConfigPayload, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return IMAPConfigPayload{}, false, nil
		}
		return IMAPConfigPayload{}, false, err
	}

	plain, err := cryptutil.OpenBytes(b, keyPath)
	if errors.Is(err, cryptutil.ErrNotEncrypted) {
		return IMAPConfigPayload{}, false, fmt.Errorf("%s: %w", path, ErrIMAPConfigNotEncrypted)
	}
	if err != nil {
		return IMAPConfigPayload{}, false, err
	}

	var payload IMAPConfigPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return IMAPConfigPayload{}, false, err
	}
	return NormalizeIMAPPayload(payload), true, nil
}
