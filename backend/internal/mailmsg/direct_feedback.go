package mailmsg

import (
	"bytes"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
)

// DirectDeliveryID is stable across retries, separate for each immutable mailbox,
// job and recipient slot. The native relay key never appears in the wire token.
func DirectDeliveryID(key []byte, source, job string, sequence int) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "kypost:direct-feedback:v1\x00%s\x00%s\x00%d", source, job, sequence)
	return hex.EncodeToString(mac.Sum(nil)[:24])
}

func stampDirectHeaders(raw []byte, id, feedback string) ([]byte, error) {
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return nil, ErrDomainRelay
	}
	out := []byte("X-KyPost-Delivery-ID: " + id + "\r\n")
	if feedback != "" {
		out = append(out, "Feedback-ID: "+feedback+"\r\n"...)
	}
	drop := false
	for line := range bytes.SplitSeq(head, []byte("\r\n")) {
		if len(line) == 0 || line[0] != ' ' && line[0] != '\t' {
			name, _, _ := strings.Cut(string(line), ":")
			name = strings.TrimSpace(name)
			drop = strings.EqualFold(name, "X-KyPost-Delivery-ID") || feedback != "" && strings.EqualFold(name, "Feedback-ID")
		}
		if !drop {
			out = append(append(out, line...), '\r', '\n')
		}
	}
	return append(append(out, '\r', '\n'), body...), nil
}

// FeedbackSigner is the private signing identity for one hosted cell.
type FeedbackSigner struct {
	domain, cell, selector string
	key                    *rsa.PrivateKey
}

func (s FeedbackSigner) Domain() string { return s.domain }

// LoadFeedbackSigner opens an owner-only RSA-2048 PKCS #8 PEM file supplied by
// the cell operator. The key is never copied into a customer's relay profile.
func LoadFeedbackSigner(path, domain, code, selector string) (FeedbackSigner, error) {
	bad := errors.New("feedback-dkim.pem must be an owner-only regular RSA-2048 PKCS #8 PEM file in SECRET_DIR")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return FeedbackSigner{}, bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return FeedbackSigner{}, bad
	}
	const maxKeyBytes = 4096
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	if err != nil || len(raw) > maxKeyBytes {
		return FeedbackSigner{}, bad
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return FeedbackSigner{}, bad
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() != 2048 {
		return FeedbackSigner{}, bad
	}
	return FeedbackSigner{domain: domain, cell: code, selector: selector, key: key}, nil
}

// SignFeedback stamps the final wire copy, then signs under the customer key
// (required in direct mode) and the cell key. A local delivery can have no
// customer transport profile, in which case only the cell signs.
func (c DomainRelay) SignFeedback(from string, raw []byte, id string, system bool, signer FeedbackSigner) ([]byte, error) {
	normalized, err := NormalizeSMTPMessage(raw)
	if err != nil {
		return nil, err
	}
	return c.signFeedback(from, normalized, id, system, signer)
}

func (c DomainRelay) signFeedback(from string, raw []byte, id string, system bool, signer FeedbackSigner) ([]byte, error) {
	if !directfeedback.ValidID(id) || signer.key == nil {
		return nil, ErrDomainRelay
	}
	stream := "user"
	if system {
		stream = "system"
	}
	stamped, err := stampDirectHeaders(raw, id, stream+":"+signer.cell+":kypost:krotri")
	if err != nil {
		return nil, err
	}
	_, domain, _ := strings.Cut(from, "@")
	domain = strings.ToLower(domain)
	if _, ok := c.dkimKey(domain, DKIMActive); ok || c.Mode == "direct" {
		stamped, err = c.dkimSign(domain, stamped)
		if err != nil {
			return nil, err
		}
	}
	return signDKIM(signer.domain, signer.selector, signer.key, stamped)
}
