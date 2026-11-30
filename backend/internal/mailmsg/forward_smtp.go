package mailmsg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/smtp"
	"net/textproto"
	"time"
)

type ForwardSMTPResult string

const (
	ForwardSMTPAccepted  ForwardSMTPResult = "accepted"
	ForwardSMTPRetry     ForwardSMTPResult = "pre-data-retry"
	ForwardSMTPFailed    ForwardSMTPResult = "failed"
	ForwardSMTPUncertain ForwardSMTPResult = "uncertain"
)

// SendForwardSMTP sends the already prepared wire bytes to one recipient via
// a fixed, operator-qualified relay. It never normalizes or rebuilds MIME.
// Results deliberately exclude SMTP reply text and recipient data.
func SendForwardSMTP(ctx context.Context, relay, serverName string, roots *x509.CertPool, auth smtp.Auth, from, to string, raw []byte) ForwardSMTPResult {
	if serverName == "" || len(raw) == 0 || validateSMTPEnvelope(from, []string{to}) != nil {
		return ForwardSMTPFailed
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := relayDial(ctx, "tcp", relay)
	if err != nil {
		return ForwardSMTPRetry
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return ForwardSMTPRetry
	}
	client, err := smtp.NewClient(conn, serverName)
	if err != nil {
		return forwardBeforeDATA(err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return ForwardSMTPFailed
	}
	if err := client.StartTLS(&tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12}); err != nil {
		return ForwardSMTPFailed
	}
	if auth != nil {
		if ok, _ := client.Extension("AUTH"); !ok {
			return ForwardSMTPFailed
		}
		if err := client.Auth(auth); err != nil {
			return forwardBeforeDATA(err)
		}
	}
	if err := client.Mail(from); err != nil {
		return forwardBeforeDATA(err)
	}
	if err := client.Rcpt(to); err != nil {
		return forwardBeforeDATA(err)
	}
	data, err := client.Data()
	if err != nil {
		return forwardBeforeDATA(err)
	}
	if _, err := data.Write(raw); err != nil {
		// Closing the writer would send the end-of-DATA marker for a partial body.
		return ForwardSMTPUncertain
	}
	if err := data.Close(); err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) && reply.Code >= 400 && reply.Code <= 599 {
			return ForwardSMTPFailed
		}
		return ForwardSMTPUncertain
	}
	return ForwardSMTPAccepted
}

func forwardBeforeDATA(err error) ForwardSMTPResult {
	var reply *textproto.Error
	if errors.As(err, &reply) && (reply.Code < 400 || reply.Code >= 500) {
		return ForwardSMTPFailed
	}
	return ForwardSMTPRetry
}
