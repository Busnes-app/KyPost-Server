package mailmsg

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// signingRelayProfile is a hosted-style relay profile (out1: implicit TLS 465)
// on which KyPost signs.
func signingRelayProfile() DomainRelay {
	return DomainRelay{Generation: "12345678-1234-4234-8234-123456789abc", Domains: []string{"example.test"}, Issuer: "https://identity.example.test", Host: "out1.example.test", Port: 465, Username: "cell", Password: "secret", SignRelay: true}
}

// captureRelay replaces the relay session and returns the submitted bytes.
func captureRelay(t *testing.T) *[]byte {
	t.Helper()
	wire := new([]byte)
	calls := 0
	SetRelayTransportForTest(func(_ string, _ []string, w []byte) (string, error) {
		calls++
		if calls > 1 {
			t.Fatal("more than one relay submission")
		}
		*wire = bytes.Clone(w)
		return "", nil
	})
	t.Cleanup(func() { SetRelayTransportForTest(nil) })
	return wire
}

// verifyAll checks every DKIM-Signature on wire against records and returns
// the d= of each passing signature.
func verifyAll(t *testing.T, records map[string]string, wire []byte) ([]string, error) {
	t.Helper()
	result, err := dkim.VerifyWithOptions(bytes.NewReader(wire), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		if v, ok := records[name]; ok {
			return []string{v}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}})
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, v := range result {
		if v.Err != nil {
			return domains, v.Err
		}
		domains = append(domains, v.Domain)
	}
	return domains, nil
}

func profileRecords(c DomainRelay) map[string]string {
	records := map[string]string{}
	for _, r := range c.DKIMRecords(time.Now()) {
		if r.RecordValue != "" {
			records[r.RecordName] = r.RecordValue
		}
	}
	return records
}

// A self-hosted relay keeps today's behaviour: no keys, no records and the
// relay receives exactly the normalized bytes.
func TestRelayProfileUnsignedUnlessConfigured(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, keyPath := filepath.Join(dir, "native-relay.json"), filepath.Join(dir, "native-relay.key")
	plain := signingRelayProfile()
	plain.SignRelay = false
	saved, err := SaveDomainRelay(ctx, path, keyPath, plain)
	if err != nil || len(saved.DKIM) != 0 || saved.Signs() || len(saved.DKIMRecords(time.Now())) != 0 {
		t.Fatal("plain relay got keys or records", err, saved.DKIM)
	}
	wire := captureRelay(t)
	if err := saved.Deliver("mailbox@example.test", []string{"visible@example.org"}, []byte(relayProofMIME)); err != nil {
		t.Fatal(err)
	}
	if string(*wire) != relayProofMIME {
		t.Fatal("plain relay submission changed", string(*wire))
	}
	if _, _, err := rotationOn(path, keyPath).Tick(ctx, time.Now()); err != nil {
		t.Fatal("tick on a plain relay", err)
	}
}

// rotationOn is a test shorthand for a rotation on one file.
func rotationOn(path, keyPath string) DKIMRotation {
	return DKIMRotation{Path: path, KeyPath: keyPath, Fence: filepath.Join(filepath.Dir(path), "native-domains.json"), Resolver: &fakeDNS{txt: map[string][]string{}, errs: map[string]error{}, ptr: map[string][]string{}}}
}

// Saving a signing relay keys every sending domain, a custom domain added
// later gets its own key under the same generation, and each domain's mail
// is signed d=<From domain> before it reaches the relay.
func TestRelayProfileSignsEachDomainIncludingCustom(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, keyPath := filepath.Join(dir, "native-relay.json"), filepath.Join(dir, "native-relay.key")
	saved, err := SaveDomainRelay(ctx, path, keyPath, signingRelayProfile())
	if err != nil {
		t.Fatal(err)
	}
	requireDKIMKeys(t, saved, "example.test")
	custom, err := SetDomainRelayDomains(ctx, path, keyPath, []string{"custom.example", "example.test"})
	if err != nil || custom.Generation != saved.Generation || !custom.SignRelay {
		t.Fatal("custom domain changed generation or signing", err)
	}
	requireDKIMKeys(t, custom, "custom.example", "example.test")
	if !sameDKIM(custom.DKIM[1], saved.DKIM[0]) {
		t.Fatal("adding a domain replaced the existing key")
	}
	if n := len(custom.DKIMRecords(time.Now())); n != 2 {
		t.Fatal("records for a signing relay", n)
	}
	records := profileRecords(custom)
	for _, domain := range []string{"example.test", "custom.example"} {
		wire := captureRelay(t)
		msg := strings.ReplaceAll(relayProofMIME, "example.test", domain)
		if err := custom.Deliver("mailbox@"+domain, []string{"visible@example.org"}, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		got, err := verifyAll(t, records, *wire)
		if err != nil || len(got) != 1 || got[0] != domain {
			t.Fatal("relay wire signature", domain, got, err)
		}
		tags, rest := signatureField(t, string(*wire))
		k, _ := custom.dkimKey(domain, DKIMActive)
		if tags["s"] != k.Selector || tags["c"] != "relaxed/relaxed" || rest != msg {
			t.Fatal("signature tags or message bytes", tags)
		}
	}
}

// relayHop applies what a forwarding MTA such as out1's Postfix may do to a
// message: trace and result fields above the signature, refolded or
// re-cased header fields, and whitespace the relaxed algorithms ignore.
// Each case states whether the customer signature must still verify.
var relayHops = []struct {
	name     string
	survives bool
	hop      func(string) string
}{
	{"trace fields prepended", true, func(m string) string {
		return "Received: from cell (cell [10.0.0.2]) by out1.example.test (Postfix) with ESMTPSA id ABC123\r\n\tfor <visible@example.org>; Wed, 17 Dec 2026 10:00:00 +0000\r\nReturn-Path: <mailbox@example.test>\r\nAuthentication-Results: out1.example.test; none\r\n" + m
	}},
	{"missing Date and Message-ID added", true, func(m string) string {
		return strings.Replace(m, "\r\n\r\n", "\r\nDate: Wed, 17 Dec 2026 10:00:00 +0000\r\nMessage-ID: <added@out1.example.test>\r\n\r\n", 1)
	}},
	{"signed field refolded", true, func(m string) string {
		return strings.Replace(m, "Subject: relay proof", "Subject: relay\r\n  proof", 1)
	}},
	{"header names re-cased", true, func(m string) string {
		return strings.Replace(strings.Replace(m, "\r\nSubject:", "\r\nSUBJECT:", 1), "\r\nTo:", "\r\nto:", 1)
	}},
	{"body trailing whitespace and blank lines", true, func(m string) string {
		return strings.TrimSuffix(m, "\r\n") + "  \r\n\r\n\r\n"
	}},
	{"unsigned field appended", true, func(m string) string {
		return strings.Replace(m, "\r\n\r\n", "\r\nX-Spam-Status: No\r\n\r\n", 1)
	}},
	{"subject rewritten", false, func(m string) string {
		return strings.Replace(m, "Subject: relay proof", "Subject: [EXTERNAL] relay proof", 1)
	}},
	{"second From added", false, func(m string) string {
		return strings.Replace(m, "\r\n\r\n", "\r\nFrom: other@example.org\r\n\r\n", 1)
	}},
	// out1 must not downgrade or re-encode MIME (Postfix
	// disable_mime_output_conversion = yes): a content conversion breaks the
	// body hash.
	{"body re-encoded", false, func(m string) string {
		return strings.Replace(m, ".test MIME", "=2Etest MIME", 1)
	}},
	{"footer appended", false, func(m string) string { return m + "-- \r\nsent via relay\r\n" }},
}

func TestRelayProfileSignatureAcrossRelayHop(t *testing.T) {
	c := signingRelayProfile()
	c.DKIM = []DKIMKey{testDKIMKey("example.test")}
	wire := captureRelay(t)
	if err := c.Deliver("mailbox@example.test", []string{"visible@example.org"}, []byte(relayProofMIME)); err != nil {
		t.Fatal(err)
	}
	records := profileRecords(c)
	if _, err := verifyAll(t, records, *wire); err != nil {
		t.Fatal("signature does not verify before the hop", err)
	}
	signature, rest := signatureField(t, string(*wire))
	head := string(*wire)[:len(*wire)-len(rest)]
	if signature["d"] != "example.test" {
		t.Fatal("d=", signature)
	}
	for _, h := range relayHops {
		t.Run(h.name, func(t *testing.T) {
			// The hop sees the whole wire, signature included; trace fields
			// go above it, everything else into the signed message.
			hopped := h.hop(string(*wire))
			if !strings.HasPrefix(h.name, "trace") {
				hopped = head + h.hop(rest)
			}
			got, err := verifyAll(t, records, []byte(hopped))
			if h.survives && (err != nil || len(got) != 1 || got[0] != "example.test") {
				t.Fatal("signature broke across a benign hop", got, err)
			}
			if !h.survives && err == nil {
				t.Fatal("signature survived an altering hop")
			}
		})
	}
}

// No usable key for the From domain is a temporary refusal before any
// relay session: hosted mail is never relayed unsigned.
func TestRelayProfileFailsClosedWithoutUsableKey(t *testing.T) {
	broken := testDKIMKey("example.test")
	broken.Private = []byte("not a key")
	for name, keys := range map[string][]DKIMKey{"missing": nil, "other-domain": {testDKIMKey("a.test")}, "broken": {broken}} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			SetRelayTransportForTest(func(string, []string, []byte) (string, error) { calls++; return "", nil })
			t.Cleanup(func() { SetRelayTransportForTest(nil) })
			c := signingRelayProfile()
			c.DKIM = keys
			if name == "other-domain" {
				c.Domains = []string{"a.test", "example.test"}
			}
			_, err := c.DeliverID("mailbox@example.test", []string{"visible@example.org"}, []byte(relayProofMIME))
			var reply *textproto.Error
			if !errors.As(err, &reply) || reply.Code != 451 || calls != 0 {
				t.Fatal("unsigned relay mail not refused before the relay", err, calls)
			}
		})
	}
}

// Rotation runs on a signing relay exactly as in direct mode: the active key
// signs until Confirm sees the next record live, then the next key signs and
// the old one is retiring; the tick advances the window.
func TestRelayProfileKeyRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, keyPath := filepath.Join(dir, "native-relay.json"), filepath.Join(dir, "native-relay.key")
	f := rotationFixture{dns: &fakeDNS{txt: map[string][]string{}, errs: map[string]error{}, ptr: map[string][]string{}}}
	f.r = DKIMRotation{Path: path, KeyPath: keyPath, Fence: filepath.Join(dir, "native-domains.json"), Resolver: f.dns}
	saved, err := SaveDomainRelay(ctx, path, keyPath, signingRelayProfile())
	if err != nil {
		t.Fatal(err)
	}
	f.gen = saved.Generation
	relaySelector := func() string {
		t.Helper()
		c := f.load(t)
		wire := captureRelay(t)
		if err := c.Deliver("mailbox@example.test", []string{"visible@example.org"}, []byte(relayProofMIME)); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyAll(t, profileRecords(c), *wire); err != nil {
			t.Fatal(err)
		}
		tags, _ := signatureField(t, string(*wire))
		return tags["s"]
	}
	old := f.key(t, DKIMActive)
	_, next, _, err := f.r.Rotate(ctx, time.Now(), "example.test")
	if err != nil || next.Selector == "" {
		t.Fatal("rotate on a signing relay", err)
	}
	if s := relaySelector(); s != old.Selector {
		t.Fatal("next key signed before confirm", s)
	}
	if _, _, _, err := f.r.Confirm(ctx, time.Now(), "example.test"); !errors.Is(err, ErrDKIMNotLive) {
		t.Fatal("confirm without a live record", err)
	}
	f.publish(t, next)
	now := time.Now().Add(time.Hour)
	f.confirm(t, now)
	if s := relaySelector(); s != next.Selector {
		t.Fatal("confirmed key does not sign", s)
	}
	if k := f.key(t, DKIMRetiring); k.Selector != old.Selector {
		t.Fatal("old key not retiring", k)
	}
	if events := f.tick(t, now.Add(8*24*time.Hour)); len(events) != 1 || events[0].Phase != "destroy" {
		t.Fatal("tick did not advance the retire window", events)
	}
	if _, _, err := f.r.RotateNow(ctx, now, "example.test"); err != nil {
		t.Fatal("emergency rotation on a signing relay", err)
	}
	// Turning signing off keeps every key for a switch back, and rotation
	// then refuses as for a provider-signed relay.
	plain := signingRelayProfile()
	plain.SignRelay = false
	off, err := SaveDomainRelay(ctx, path, keyPath, plain)
	if err != nil || len(off.DKIM) == 0 || len(off.DKIMRecords(now)) != 0 {
		t.Fatal("switching signing off", err)
	}
	f.gen = off.Generation
	if _, _, _, err := f.r.Rotate(ctx, now, "example.test"); !errors.Is(err, ErrDKIMNotDirect) {
		t.Fatal("rotation on a non-signing relay", err)
	}
}

// SignRelay is a relay-mode field, survives sealing, and DeliverSignedID adds
// no second customer signature after SignFeedback.
func TestRelayProfileSealAndPresigned(t *testing.T) {
	key := make([]byte, 32)
	direct := directTestProfile()
	direct.SignRelay = true
	if direct.Validate() == nil {
		t.Fatal("direct profile with SignRelay accepted")
	}
	c := signingRelayProfile()
	c.DKIM = []DKIMKey{testDKIMKey("example.test")}
	raw, err := SealDomainRelay(c, key)
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := DecodeDomainRelay(raw, key)
	if err != nil || !back.Equal(c) || !back.SignRelay {
		t.Fatal("SignRelay did not round-trip", err)
	}
	plain := c
	plain.SignRelay = false
	if plain.Equal(c) {
		t.Fatal("Equal ignores SignRelay")
	}

	const platform = "a.fb.example.net"
	cell, err := c.newDKIMKey(platform, DKIMActive, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(t.TempDir(), "feedback-dkim.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: cell.Private}), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadFeedbackSigner(pemPath, platform, "a", cell.Selector)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := c.SignFeedback("mailbox@example.test", []byte(relayProofMIME), strings.Repeat("a", 48), false, signer)
	if err != nil {
		t.Fatal(err)
	}
	wire := captureRelay(t)
	if _, err := c.DeliverSignedID("mailbox@example.test", []string{"peer@example.org"}, signed); err != nil {
		t.Fatal(err)
	}
	records := profileRecords(c)
	cellRecord, _ := cell.publicRecord()
	records[cell.recordName()] = cellRecord
	got, err := verifyAll(t, records, *wire)
	if err != nil || len(got) != 2 || bytes.Count(*wire, []byte("DKIM-Signature:")) != 2 {
		t.Fatal("presigned relay mail signed again or does not verify", got, err)
	}
	if _, err := directTestProfile().DeliverSignedID("mailbox@example.test", []string{"peer@example.org"}, signed); err == nil {
		t.Fatal("DeliverSignedID accepted a direct profile")
	}
}
