package mailmsg

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

func TestPlatformFeedbackSignsBothHeadersAndUsesCellBounceDomain(t *testing.T) {
	const domain = "krotrimail.com"
	const platform = "a.fb.krotrimail.com"
	const sender = "sender@" + domain

	id := strings.Repeat("a", 48)
	relay := DomainRelay{Mode: "direct", Generation: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Domains: []string{domain}, Host: "mx.customer.test", Issuer: "https://id.example.test", FeedbackDomain: "legacy.customer.test"}
	customer, err := relay.newDKIMKey(domain, DKIMActive, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cell, err := relay.newDKIMKey(platform, DKIMActive, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	relay.DKIM = []DKIMKey{customer}
	path := filepath.Join(t.TempDir(), "feedback-dkim.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cell.Private}), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadFeedbackSigner(path, platform, "a", cell.Selector)
	if err != nil {
		t.Fatal(err)
	}
	records := make(map[string][]string)
	for _, k := range []DKIMKey{customer, cell} {
		record, err := k.publicRecord()
		if err != nil {
			t.Fatal(err)
		}
		records[k.recordName()] = []string{record}
	}

	// Routing is downstream of the direct signer. Cover a local hosted
	// recipient, a peer recipient and an external recipient with the same wire checks.
	for _, recipient := range []string{"local@krotrimail.com", "peer@krotrimail.com", "recipient@receiver.test"} {
		raw := []byte("From: " + sender + "\r\nTo: " + recipient + "\r\nSubject: test\r\nX-KyPost-Delivery-ID: fake\r\nFeedback-ID: org:account\r\nfeedback-id : duplicate\r\n folded\r\n\r\nBody\r\n")
		for _, stream := range []string{"user", "system"} {
			t.Run(recipient+"/"+stream, func(t *testing.T) {
				var wire []byte
				SetDirectTransportForTest(func(from string, to []string, raw []byte) error {
					if from != "b+"+id+"@"+platform || !slices.Equal(to, []string{recipient}) {
						t.Fatalf("wire envelope %s %v", from, to)
					}
					wire = bytes.Clone(raw)
					return nil
				})
				t.Cleanup(func() { SetDirectTransportForTest(nil) })
				if err := relay.DeliverDirect(sender, []string{recipient}, raw, id, stream == "system", signer); err != nil {
					t.Fatal(err)
				}
				head, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(wire))).ReadMIMEHeader()
				if err != nil || !slices.Equal(head.Values("Feedback-ID"), []string{stream + ":a:kypost:krotri"}) || !slices.Equal(head.Values("X-KyPost-Delivery-ID"), []string{id}) {
					t.Fatalf("server-owned headers got %v, %v", head, err)
				}
				verify := func(wire []byte) []*dkim.Verification {
					t.Helper()
					sigs, err := dkim.VerifyWithOptions(bytes.NewReader(wire), &dkim.VerifyOptions{LookupTXT: func(q string) ([]string, error) { return records[q], nil }})
					if err != nil || len(sigs) != 2 || sigs[0].Domain != platform || sigs[1].Domain != domain {
						t.Fatalf("two signing domains required, got %v, %v", sigs, err)
					}
					return sigs
				}
				for _, sig := range verify(wire) {
					if sig.Err != nil {
						t.Fatal(sig.Domain, sig.Err)
					}
					for _, field := range []string{"From", "To", "Subject", "X-KyPost-Delivery-ID", "Feedback-ID"} {
						if !slices.Contains(sig.HeaderKeys, field) {
							t.Error(sig.Domain, "missing signed field", field)
						}
					}
				}
				injected := append([]byte("Feedback-ID: user:a:forged:krotri\r\n"), wire...)
				for _, sig := range verify(injected) {
					if sig.Err == nil {
						t.Error(sig.Domain, "verified a duplicate Feedback-ID")
					}
				}
			})
		}
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFeedbackSigner(path, platform, "a", cell.Selector); err == nil {
		t.Fatal("accepted group/world-readable key")
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFeedbackSigner(path, platform, "a", cell.Selector); err == nil {
		t.Fatal("accepted key outside the RSA-2048 policy")
	}
}
