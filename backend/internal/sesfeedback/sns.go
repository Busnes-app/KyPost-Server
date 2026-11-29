// Package sesfeedback verifies Amazon SNS messages carrying SES bounce and
// complaint notifications, and reads those notifications (design:
// docs/superpowers/specs/2026-11-28-ses-feedback-design.md).
package sesfeedback

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/Busnes-app/kypost-server/backend/internal/netguard"
)

// MaxBody bounds an SNS POST: SNS's 256 KiB payload plus JSON escaping.
const MaxBody = 320 << 10

const (
	maxCert  = 16 << 10
	maxCerts = 16
	// A cache miss costs an outbound fetch, so misses share one budget: a
	// burst of 4, then one every 15 s. SNS signs with a handful of certificates.
	fetchBurst   = 4
	fetchEvery   = 15 * time.Second
	maxAge       = 24 * time.Hour
	maxSkew      = 5 * time.Minute
	fetchTimeout = 10 * time.Second
)

var (
	// ErrSignature is a message whose signature or signing certificate fails.
	ErrSignature = errors.New("sns: signature not verified")
	// ErrCertUnavailable is a signing certificate that could not be fetched
	// (network, DNS, non-200): retryable, unlike a bad signature.
	ErrCertUnavailable = errors.New("sns: signing certificate unavailable")
	// ErrMessage is a message refused before its signature is checked.
	ErrMessage = errors.New("sns: message refused")

	topicARN = regexp.MustCompile(`^arn:aws:sns:([a-z]{2}(?:-[a-z]+)+-[0-9]):[0-9]{12}:[A-Za-z0-9_-]{1,256}$`)
	// ConfigSetName is an SES configuration set name.
	ConfigSetName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// certPath is the only shape of an SNS signing certificate URL's path.
	certPath = regexp.MustCompile(`^/SimpleNotificationService-[0-9a-f]{16,64}\.pem$`)
)

// Message is a verified SNS message.
type Message struct {
	Type             string `json:"Type"`
	MessageID        string `json:"MessageId"`
	TopicARN         string `json:"TopicArn"`
	Subject          string `json:"Subject"`
	Message          string `json:"Message"`
	Timestamp        string `json:"Timestamp"`
	Token            string `json:"Token"`
	SubscribeURL     string `json:"SubscribeURL"`
	SignatureVersion string `json:"SignatureVersion"`
	Signature        string `json:"Signature"`
	SigningCertURL   string `json:"SigningCertURL"`
}

// Verifier accepts messages of one topic only, and Ours notices of one
// configuration set: the cell's own (owner D4).
type Verifier struct {
	topic, host, configSet string
	// get fetches an https URL already checked by allowedURL.
	get     func(ctx context.Context, url string, limit int64) ([]byte, error)
	now     func() time.Time
	mu      sync.Mutex
	certs   map[string]*cachedCert // LRU, at most maxCerts
	tokens  float64                // the fetch budget, refilled from refilled
	refill  time.Time
	flights singleflight.Group
}

type cachedCert struct {
	c    *x509.Certificate
	used time.Time
}

// NewVerifier checks the topic ARN, whose region fixes the only SNS host, and
// the configuration set name the relay stamps on this cell's mail.
func NewVerifier(arn, configSet string) (*Verifier, error) {
	m := topicARN.FindStringSubmatch(arn)
	if m == nil {
		return nil, fmt.Errorf("KYPOST_SES_SNS_TOPIC_ARN=%q is not an SNS topic ARN (arn:aws:sns:<region>:<account>:<topic>)", arn)
	}
	if !ConfigSetName.MatchString(configSet) {
		return nil, fmt.Errorf("KYPOST_SES_CONFIGURATION_SET=%q is not an SES configuration set name (1 to 64 letters, digits, - or _), and SES feedback needs one", configSet)
	}
	return &Verifier{topic: arn, host: "sns." + m[1] + ".amazonaws.com", configSet: configSet, get: guardedGet, now: time.Now, certs: map[string]*cachedCert{}, tokens: fetchBurst}, nil
}

// SetFetchForTest replaces the certificate and confirmation fetch and the
// clock. Panics outside tests.
func (v *Verifier) SetFetchForTest(get func(ctx context.Context, url string, limit int64) ([]byte, error), now func() time.Time) {
	if !testing.Testing() {
		panic("sns fetch replaced outside tests")
	}
	v.get, v.now = get, now
}

// guardedClient reaches public addresses only, follows no redirects and gives up after 10 s.
var guardedClient = &http.Client{
	Timeout: fetchTimeout,
	Transport: &http.Transport{
		DialContext:     netguard.Dialer(nil),
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func guardedGet(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := guardedClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sns: GET returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(body)) > limit {
		err = errors.New("sns: response too large")
	}
	return body, err
}

// allowedURL is an https URL on the topic region's SNS host, nothing else.
func (v *Verifier) allowedURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == v.host && u.User == nil && u.Opaque == ""
}

// VerifySNS parses body and returns it only if it is a fresh, correctly signed
// message of the allowlisted topic.
func (v *Verifier) VerifySNS(ctx context.Context, body []byte) (Message, error) {
	var m Message
	if len(body) > MaxBody || json.Unmarshal(body, &m) != nil {
		return Message{}, ErrMessage
	}
	if m.TopicARN != v.topic {
		return Message{}, fmt.Errorf("%w: topic not allowed", ErrMessage)
	}
	var signed []string
	switch m.Type {
	case "Notification":
		signed = []string{"Message", m.Message, "MessageId", m.MessageID}
		if m.Subject != "" {
			signed = append(signed, "Subject", m.Subject)
		}
		signed = append(signed, "Timestamp", m.Timestamp, "TopicArn", m.TopicARN, "Type", m.Type)
	case "SubscriptionConfirmation", "UnsubscribeConfirmation":
		if !v.allowedURL(m.SubscribeURL) {
			return Message{}, fmt.Errorf("%w: subscribe URL not allowed", ErrMessage)
		}
		signed = []string{"Message", m.Message, "MessageId", m.MessageID, "SubscribeURL", m.SubscribeURL,
			"Timestamp", m.Timestamp, "Token", m.Token, "TopicArn", m.TopicARN, "Type", m.Type}
	default:
		return Message{}, fmt.Errorf("%w: type not allowed", ErrMessage)
	}
	at, err := time.Parse(time.RFC3339, m.Timestamp)
	if now := v.now(); err != nil || at.Before(now.Add(-maxAge)) || at.After(now.Add(maxSkew)) {
		return Message{}, fmt.Errorf("%w: timestamp out of range", ErrMessage)
	}
	if m.MessageID == "" {
		return Message{}, ErrMessage
	}
	if m.SignatureVersion != "2" {
		return Message{}, fmt.Errorf("%w: signature version must be 2", ErrSignature)
	}
	if u, err := url.Parse(m.SigningCertURL); err != nil || !v.allowedURL(m.SigningCertURL) || u.RawQuery != "" || u.Fragment != "" || !certPath.MatchString(u.Path) {
		return Message{}, fmt.Errorf("%w: certificate URL not allowed", ErrSignature)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return Message{}, ErrSignature
	}
	cert, err := v.cert(ctx, m.SigningCertURL)
	if errors.Is(err, ErrCertUnavailable) {
		return Message{}, err
	}
	if err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return Message{}, ErrSignature
	}
	var b strings.Builder
	for _, s := range signed {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	digest := sha256.Sum256([]byte(b.String()))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return Message{}, ErrSignature
	}
	return m, nil
}

// cert returns the signing certificate at u: from the LRU cache while valid,
// else fetched once however many callers ask at the same time, within the
// fetch budget. A fetch that fails or is over budget is ErrCertUnavailable.
func (v *Verifier) cert(ctx context.Context, u string) (*x509.Certificate, error) {
	now := v.now()
	v.mu.Lock()
	e := v.certs[u]
	if e != nil && now.Before(e.c.NotAfter) {
		e.used = now
		v.mu.Unlock()
		return e.c, nil
	}
	v.mu.Unlock()
	c, err, _ := v.flights.Do(u, func() (any, error) { return v.fetchCert(ctx, u) })
	if err != nil {
		return nil, err
	}
	return c.(*x509.Certificate), nil
}

func (v *Verifier) fetchCert(ctx context.Context, u string) (*x509.Certificate, error) {
	now := v.now()
	v.mu.Lock()
	v.tokens = min(fetchBurst, v.tokens+now.Sub(v.refill).Seconds()/fetchEvery.Seconds())
	v.refill = now
	ok := v.tokens >= 1
	if ok {
		v.tokens--
	}
	v.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: fetch budget spent", ErrCertUnavailable)
	}
	raw, err := v.get(ctx, u, maxCert)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertUnavailable, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return nil, errors.New("certificate not valid now")
	}
	v.mu.Lock()
	if len(v.certs) >= maxCerts {
		var oldest string
		for k, e := range v.certs {
			if oldest == "" || e.used.Before(v.certs[oldest].used) {
				oldest = k
			}
		}
		delete(v.certs, oldest)
	}
	v.certs[u] = &cachedCert{c: c, used: now}
	v.mu.Unlock()
	return c, nil
}

// Confirm completes a verified SubscriptionConfirmation, which VerifySNS only
// returns for the allowlisted topic and a SubscribeURL on its SNS host.
func (v *Verifier) Confirm(ctx context.Context, m Message) error {
	if m.Type != "SubscriptionConfirmation" || !v.allowedURL(m.SubscribeURL) {
		return ErrMessage
	}
	_, err := v.get(ctx, m.SubscribeURL, maxCert)
	return err
}

// ConfigSet is the configuration set the relay stamps on this cell's mail.
func (v *Verifier) ConfigSet() string { return v.configSet }

// Ours reports whether n came from this cell's configuration set. Anything
// else (another cell's, an identity notification) is dropped unstored.
func (v *Verifier) Ours(n Notice) bool { return n.ConfigSet == v.configSet }

// Event is one recipient's outcome in an SES notification.
type Event struct {
	Kind    string // state SES event kind
	Address string
}

// Notice is the part of an SES notification KyPost acts on.
type Notice struct {
	MessageID string // the SES message ID, as the relay's 250 answer gave it
	ConfigSet string // the mail's ses:configuration-set tag; "" for an identity notification
	Events    []Event
}

// ParseNotice reads an SNS Notification's Message as an SES bounce or
// complaint, from identity notifications (notificationType) or a
// configuration set's event destination (eventType). Anything else has no events.
func ParseNotice(message string) (Notice, error) {
	var n struct {
		NotificationType string `json:"notificationType"`
		EventType        string `json:"eventType"`
		Mail             struct {
			MessageID string              `json:"messageId"`
			Tags      map[string][]string `json:"tags"`
		} `json:"mail"`
		Bounce struct {
			BounceType        string `json:"bounceType"`
			BounceSubType     string `json:"bounceSubType"`
			BouncedRecipients []struct {
				EmailAddress string `json:"emailAddress"`
			} `json:"bouncedRecipients"`
		} `json:"bounce"`
		Complaint struct {
			ComplainedRecipients []struct {
				EmailAddress string `json:"emailAddress"`
			} `json:"complainedRecipients"`
		} `json:"complaint"`
	}
	if err := json.Unmarshal([]byte(message), &n); err != nil {
		return Notice{}, err
	}
	out := Notice{MessageID: n.Mail.MessageID}
	if set := n.Mail.Tags["ses:configuration-set"]; len(set) == 1 && n.EventType != "" {
		out.ConfigSet = set[0]
	}
	switch n.NotificationType + n.EventType {
	case "Bounce":
		kind := "soft"
		if n.Bounce.BounceType == "Permanent" {
			kind = "hard"
			if n.Bounce.BounceSubType == "OnAccountSuppressionList" {
				kind = "listed"
			}
		}
		for _, r := range n.Bounce.BouncedRecipients {
			out.Events = append(out.Events, Event{Kind: kind, Address: r.EmailAddress})
		}
	case "Complaint":
		// SES can list multiple candidates for one report. Suppress them, but
		// do not treat candidates as distinct complainants for a breaker.
		kind := "complaint"
		if len(n.Complaint.ComplainedRecipients) != 1 {
			kind = "complaint_unattributed"
		}
		for _, r := range n.Complaint.ComplainedRecipients {
			if address := strings.TrimSpace(r.EmailAddress); address != "" {
				out.Events = append(out.Events, Event{Kind: kind, Address: address})
			}
		}
	}
	return out, nil
}
