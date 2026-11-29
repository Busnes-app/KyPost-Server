package sesfeedback

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

const (
	testTopic = "arn:aws:sns:eu-central-1:123456789012:ses-feedback"
	certURL   = "https://sns.eu-central-1.amazonaws.com/SimpleNotificationService-abc.pem"
)

var testNow = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// Signer is a fake SNS: an RSA key, its certificate, and a Verifier that
// fetches that certificate only from certURL.
type signer struct {
	key     *rsa.PrivateKey
	pem     []byte
	v       *Verifier
	fetched []string
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sns.amazonaws.com"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := &signer{key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	if s.v, err = NewVerifier(testTopic); err != nil {
		t.Fatal(err)
	}
	s.v.SetFetchForTest(func(_ context.Context, u string, _ int64) ([]byte, error) {
		s.fetched = append(s.fetched, u)
		if u == certURL {
			return s.pem, nil
		}
		return []byte("<ConfirmSubscriptionResponse/>"), nil
	}, func() time.Time { return testNow })
	return s
}

// sign fills in the signature fields the way SNS does, over AWS's canonical string.
func (s *signer) sign(t *testing.T, m map[string]string) []byte {
	t.Helper()
	keys := []string{"Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"}
	if m["Type"] != "Notification" {
		keys = []string{"Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"}
	}
	var b strings.Builder
	for _, k := range keys {
		if v, ok := m[k]; ok {
			b.WriteString(k + "\n" + v + "\n")
		}
	}
	digest := sha256.Sum256([]byte(b.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m["SignatureVersion"]; !ok {
		m["SignatureVersion"] = "2"
	}
	if _, ok := m["SigningCertURL"]; !ok {
		m["SigningCertURL"] = certURL
	}
	m["Signature"] = base64.StdEncoding.EncodeToString(sig)
	raw, _ := json.Marshal(m)
	return raw
}

func notification(message string) map[string]string {
	return map[string]string{"Type": "Notification", "MessageId": "sns-1", "TopicArn": testTopic,
		"Message": message, "Timestamp": testNow.Add(-time.Minute).Format(time.RFC3339)}
}

func TestVerifyAcceptsSignedNotification(t *testing.T) {
	s := newSigner(t)
	m, err := s.v.VerifySNS(context.Background(), s.sign(t, notification(`{"notificationType":"Bounce"}`)))
	if err != nil || m.MessageID != "sns-1" {
		t.Fatalf("good notification: %+v %v", m, err)
	}
	// Cached: a second message does not fetch the certificate again.
	n := notification("two")
	n["Subject"] = "Amazon SES Email Event Notification"
	if _, err := s.v.VerifySNS(context.Background(), s.sign(t, n)); err != nil || len(s.fetched) != 1 {
		t.Fatalf("second notification: %v, fetched %v", err, s.fetched)
	}
}

func TestVerifyRefusesBadSignature(t *testing.T) {
	s := newSigner(t)
	var m map[string]string
	_ = json.Unmarshal(s.sign(t, notification("original")), &m)
	m["Message"] = "tampered"
	raw, _ := json.Marshal(m)
	if _, err := s.v.VerifySNS(context.Background(), raw); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered message: %v", err)
	}
	other := newSigner(t) // signed by a key whose certificate is not at certURL
	if _, err := s.v.VerifySNS(context.Background(), other.sign(t, notification("x"))); !errors.Is(err, ErrSignature) {
		t.Fatalf("foreign key: %v", err)
	}
}

func TestVerifyRefusesWrongCertificateHost(t *testing.T) {
	for _, u := range []string{
		"https://sns.us-east-1.amazonaws.com/SimpleNotificationService-abc.pem", // another region
		"https://sns.eu-central-1.amazonaws.com.evil.test/a.pem",
		"https://evil.test/sns.eu-central-1.amazonaws.com/a.pem",
		"http://sns.eu-central-1.amazonaws.com/a.pem",
		"https://sns.eu-central-1.amazonaws.com:8443/a.pem",
		"https://user@sns.eu-central-1.amazonaws.com/a.pem",
		"https://sns.eu-central-1.amazonaws.com/a.pem?x=1",
		"https://sns.eu-central-1.amazonaws.com/a.txt",
	} {
		s := newSigner(t)
		m := notification("x")
		m["SigningCertURL"] = u
		if _, err := s.v.VerifySNS(context.Background(), s.sign(t, m)); !errors.Is(err, ErrSignature) || len(s.fetched) != 0 {
			t.Fatalf("%s: %v, fetched %v", u, err, s.fetched)
		}
	}
}

func TestVerifyRefusesWrongTopicAndShape(t *testing.T) {
	s := newSigner(t)
	cases := map[string]func(m map[string]string){
		"wrong topic":   func(m map[string]string) { m["TopicArn"] = "arn:aws:sns:eu-central-1:123456789012:other" },
		"unknown type":  func(m map[string]string) { m["Type"] = "Other" },
		"version 1":     func(m map[string]string) { m["SignatureVersion"] = "1" },
		"stale":         func(m map[string]string) { m["Timestamp"] = testNow.Add(-25 * time.Hour).Format(time.RFC3339) },
		"future":        func(m map[string]string) { m["Timestamp"] = testNow.Add(10 * time.Minute).Format(time.RFC3339) },
		"no message id": func(m map[string]string) { m["MessageId"] = "" },
	}
	for name, edit := range cases {
		m := notification("x")
		edit(m)
		if _, err := s.v.VerifySNS(context.Background(), s.sign(t, m)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if len(s.fetched) != 0 {
		t.Fatalf("certificate fetched for a refused message: %v", s.fetched)
	}
	if _, err := s.v.VerifySNS(context.Background(), make([]byte, MaxBody+1)); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestConfirmOnlyAllowedSubscribeURL(t *testing.T) {
	s := newSigner(t)
	sub := map[string]string{"Type": "SubscriptionConfirmation", "MessageId": "sns-2", "TopicArn": testTopic, "Token": "tok",
		"Message": "confirm", "Timestamp": testNow.Format(time.RFC3339),
		"SubscribeURL": "https://sns.eu-central-1.amazonaws.com/?Action=ConfirmSubscription&Token=tok"}
	m, err := s.v.VerifySNS(context.Background(), s.sign(t, sub))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.v.Confirm(context.Background(), m); err != nil || s.fetched[len(s.fetched)-1] != sub["SubscribeURL"] {
		t.Fatalf("confirm: %v %v", err, s.fetched)
	}
	sub["SubscribeURL"] = "https://169.254.169.254/latest/meta-data/"
	if _, err := s.v.VerifySNS(context.Background(), s.sign(t, sub)); !errors.Is(err, ErrMessage) {
		t.Fatalf("foreign subscribe URL: %v", err)
	}
	if err := s.v.Confirm(context.Background(), Message{Type: "SubscriptionConfirmation", SubscribeURL: sub["SubscribeURL"]}); err == nil {
		t.Fatal("Confirm fetched a foreign URL")
	}
}

func TestNewVerifierChecksARN(t *testing.T) {
	for _, arn := range []string{"", "arn:aws:sqs:eu-central-1:123456789012:q", "arn:aws:sns:eu-central-1:1234:t", "arn:aws:sns:EU:123456789012:t"} {
		if _, err := NewVerifier(arn); err == nil {
			t.Fatalf("%q accepted", arn)
		}
	}
	v, err := NewVerifier(testTopic)
	if err != nil || v.host != "sns.eu-central-1.amazonaws.com" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestParseNotice(t *testing.T) {
	cases := []struct {
		json string
		want []Event
	}{
		{`{"notificationType":"Bounce","mail":{"messageId":"m1"},"bounce":{"bounceType":"Permanent","bouncedRecipients":[{"emailAddress":"a@x.test"},{"emailAddress":"b@x.test"}]}}`,
			[]Event{{"hard", "a@x.test"}, {"hard", "b@x.test"}}},
		{`{"eventType":"Bounce","mail":{"messageId":"m1"},"bounce":{"bounceType":"Transient","bouncedRecipients":[{"emailAddress":"a@x.test"}]}}`,
			[]Event{{"soft", "a@x.test"}}},
		{`{"notificationType":"Bounce","mail":{"messageId":"m1"},"bounce":{"bounceType":"Permanent","bounceSubType":"OnAccountSuppressionList","bouncedRecipients":[{"emailAddress":"a@x.test"}]}}`,
			[]Event{{"listed", "a@x.test"}}},
		{`{"notificationType":"Complaint","mail":{"messageId":"m1"},"complaint":{"complainedRecipients":[{"emailAddress":"c@x.test"}]}}`,
			[]Event{{"complaint", "c@x.test"}}},
		{`{"notificationType":"Delivery","mail":{"messageId":"m1"}}`, nil},
	}
	for _, c := range cases {
		n, err := ParseNotice(c.json)
		if err != nil || n.MessageID != "m1" || len(n.Events) != len(c.want) {
			t.Fatalf("%s: %+v %v", c.json, n, err)
		}
		for i := range c.want {
			if n.Events[i] != c.want[i] {
				t.Fatalf("%s: %+v", c.json, n.Events)
			}
		}
	}
}

// A certificate that cannot be fetched is retryable, not a bad signature, and
// is not cached: the next delivery fetches again.
func TestVerifyCertificateUnavailableIsRetryable(t *testing.T) {
	s := newSigner(t)
	calls := 0
	s.v.SetFetchForTest(func(context.Context, string, int64) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("dns timeout")
		}
		return s.pem, nil
	}, func() time.Time { return testNow })
	body := s.sign(t, notification("x"))
	if _, err := s.v.VerifySNS(context.Background(), body); !errors.Is(err, ErrCertUnavailable) || errors.Is(err, ErrSignature) {
		t.Fatalf("fetch failure: %v", err)
	}
	if _, err := s.v.VerifySNS(context.Background(), body); err != nil || calls != 2 {
		t.Fatalf("retry: %v after %d fetches", err, calls)
	}
}
