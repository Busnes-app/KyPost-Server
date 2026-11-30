package mailmsg

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

func TestForwardSRSExpiryAndScope(t *testing.T) {
	now := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)
	key := bytes.Repeat([]byte{19}, 32)
	const returnDomain = "returns.example.test"
	const sender = "bob+work@origin.test"
	address, err := ForwardSRS(sender, returnDomain, key, now)
	if err != nil || !ValidForwardSRS(address, returnDomain, key, now) || !strings.HasPrefix(address, "SRS0=") {
		t.Fatal("generated return address did not validate", err)
	}
	second, err := ForwardSRS(sender, returnDomain, key, now)
	if err != nil || address == second {
		t.Fatal("separate attempts used the same return address", err)
	}
	for _, tc := range []struct {
		name, address, domain string
		key                   []byte
		now                   time.Time
	}{
		{"tampered", strings.Replace(address, "bob+work", "bob+home", 1), returnDomain, key, now},
		{"foreign-key", address, returnDomain, bytes.Repeat([]byte{21}, 32), now},
		{"foreign-domain", strings.Replace(address, returnDomain, "returns.another.test", 1), "returns.another.test", key, now},
		{"expired", address, returnDomain, key, now.Add(7 * 24 * time.Hour)},
		{"future", address, returnDomain, key, now.Add(-time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ValidForwardSRS(tc.address, tc.domain, tc.key, tc.now) {
				t.Fatal("unsafe return address validated")
			}
		})
	}
	for _, invalid := range []string{"", "<>", "Bob <bob@origin.test>", "x\n@example.test", strings.Repeat("x", 55) + "@origin.test"} {
		if _, err := ForwardSRS(invalid, returnDomain, key, now); err == nil {
			t.Fatal("unsafe sender was rewritten")
		}
	}
}

func TestForwardWireSignedTraceAndPrivacy(t *testing.T) {
	const domain = "origin.test"
	key := testDKIMKey(domain)
	signer, err := key.signer()
	if err != nil {
		t.Fatal(err)
	}
	record, err := key.publicRecord()
	if err != nil {
		t.Fatal(err)
	}
	const original = "From: bob@origin.test\r\nTo: visible@example.test\r\nSubject: unchanged\r\nMessage-ID: <fixture@origin.test>\r\n\r\n.body line\r\n"
	sign := func(names []string) []byte {
		t.Helper()
		var signed bytes.Buffer
		if err := dkim.Sign(&signed, strings.NewReader(original), &dkim.SignOptions{Domain: domain, Selector: key.Selector, Signer: signer, HeaderKeys: names}); err != nil {
			t.Fatal(err)
		}
		return signed.Bytes()
	}
	traceKey := bytes.Repeat([]byte{27}, 32)
	prepare := func(raw []byte, id string) ([]byte, error) {
		return PrepareForwardMIME(raw, id, "hidden@example.test", "target@remote.test", traceKey)
	}
	signed := sign([]string{"From", "To", "Subject", "Message-ID"})
	wire, err := prepare(signed, "private-mailbox-id")
	if err != nil || !bytes.HasSuffix(wire, signed) || bytes.Contains(wire, []byte("private-mailbox-id")) || bytes.Contains(wire, []byte("hidden@example.test")) {
		t.Fatal("did not preserve signed message without leaking scope", err)
	}
	verified, err := dkim.VerifyWithOptions(bytes.NewReader(wire), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		if name != key.Selector+"._domainkey."+domain {
			t.Errorf("unexpected DKIM selector %q", name)
		}
		return []string{record}, nil
	}})
	if err != nil || len(verified) != 1 || verified[0].Err != nil {
		t.Fatalf("wire DKIM: %v %v", verified, err)
	}
	if _, err := prepare(wire, "private-mailbox-id"); err == nil {
		t.Fatal("repeat mailbox allowed")
	}
	for _, id := range []string{"second", "third"} {
		wire, err = prepare(wire, id)
		if err != nil {
			t.Fatal("forward within hop limit refused", err)
		}
	}
	if _, err := prepare(wire, "fourth"); err == nil {
		t.Fatal("hop limit not enforced")
	}
	if _, err := prepare([]byte("X-Loop: ky1.not-authenticated.999.invalid\r\n"+original), "new"); err != nil {
		t.Fatal("an untrusted hop count was treated as authenticated", err)
	}
	for _, header := range []string{"Delivered-To: hidden@example.test", "Delivered-To: target@remote.test", "Auto-Submitted: auto-generated"} {
		if _, err := prepare([]byte(header+"\r\n"+original), "new"); err == nil {
			t.Fatalf("unsafe header forwarded: %s", header)
		}
	}
	private := append([]byte("Received: by example.test\r\n\tfor <hidden@example.test>; Tue, 01 Sep 2026 10:00:00 +0000\r\nBcc: hidden@example.test\r\n"), signed...)
	filtered, err := prepare(private, "new")
	if err != nil || bytes.Contains(filtered, []byte("hidden@example.test")) || !bytes.HasSuffix(filtered, signed) {
		t.Fatal("unsigned envelope trace not stripped without altering original signed bytes", err)
	}
	oversigned := append([]byte("Received: by example.test for <hidden@example.test>\r\n"), sign([]string{"From", "Subject", "Received"})...)
	if _, err := prepare(oversigned, "new"); err == nil {
		t.Fatal("oversigned Received would require altering signature coverage")
	}
	if _, err := prepare(sign([]string{"From", "Subject", "X-Loop"}), "new"); err == nil {
		t.Fatal("oversigned trace would break sender DKIM")
	}
}
