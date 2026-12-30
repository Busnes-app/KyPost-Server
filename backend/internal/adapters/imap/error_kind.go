package imap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"

	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
)

// ErrorKind classifies an IMAP, rule-action, or mailbox error into a
// bounded constant for instance-wide logs. Raw IMAP errors often embed
// user-defined keywords, folder names, or remote server replies and belong
// only in the owning user's private Decision record.
func ErrorKind(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "imap_timeout"
	case errors.Is(err, context.Canceled):
		return "imap_canceled"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "imap_eof"
	case errors.Is(err, ErrUnsafeKeyword):
		return "imap_invalid_keyword"
	case errors.Is(err, ErrUnsafeMailbox):
		return "imap_invalid_mailbox"
	case errors.Is(err, ErrUnsafeHeaderField):
		return "imap_invalid_header"
	case errors.Is(err, ErrMessageNotFound):
		return "imap_message_not_found"
	case errors.Is(err, ErrCASMismatch):
		return "imap_cas_mismatch"
	case errors.Is(err, ErrCondstoreUnsupported):
		return "imap_condstore_unsupported"
	case errors.Is(err, ErrBodyLost):
		return "body_lost"
	case errors.Is(err, ErrOpenBusy):
		return "open_busy"
	case errors.Is(err, ErrMalformedMIME):
		return "imap_malformed_mime"
	case errors.Is(err, ErrNoMessageID):
		return "imap_no_message_id"
	case errors.Is(err, netguard.ErrInternalAddress):
		return "imap_internal_address_refused"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "imap_timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "imap_dns_error"
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &invalidCert) {
		return "imap_tls_error"
	}
	return "imap_error"
}
