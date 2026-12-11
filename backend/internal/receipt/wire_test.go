package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sample(now time.Time, kid string) Payload {
	return Payload{
		Binding: Binding{"a", "owner", "mailbox", CopyID("mx", "delivery", "mailbox")},
		KeyID:   kid, Time: now.Unix(), IP: netip.MustParseAddr("2001:db8::2"), IPSource: MXAsserted,
		Sender: "sender@example.test", Recipient: "r;=cpt@example.test", Generation: 3,
		DKIMDomains: []string{"example.test"}, SPFPass: true, SourceCell: "a",
		DeliveryID: strings.Repeat("1a", 24), Digest: sha256.Sum256([]byte("raw")), Length: 3,
	}
}

func TestWire(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := sample(time.Now(), "key")
	header, err := sign(p, private)
	if err != nil {
		t.Fatal(err)
	}
	got, raw, sig, err := parse(header)
	p.Nonce = got.Nonce
	if err != nil || !reflect.DeepEqual(got, p) || !ed25519.Verify(public, append([]byte(signaturePrefix), raw...), sig) {
		t.Fatalf("round trip failed: %+v %v", got, err)
	}
	payload, _, _ := strings.Cut(strings.TrimPrefix(header, prefix), "; s=")
	bad := map[string]string{
		"duplicate":              header + "; v=1",
		"unknown":                strings.Replace(header, "; s=", "; x=a; s=", 1),
		"trailing":               header + " ",
		"folded":                 strings.Replace(header, "; s=", ";\r\n s=", 1),
		"too large":              prefix + strings.Repeat("a", MaxHeader) + "; s=" + strings.Repeat("a", 86),
		"padding":                strings.Replace(header, "; s=", "=; s=", 1),
		"wrong alphabet":         strings.Replace(header, payload, "+"+payload[1:], 1),
		"noncanonical tail bits": header[:len(header)-1] + string("BRZh"[strings.IndexByte("AQgw", header[len(header)-1])]),
		"trailing payload byte":  strings.Replace(header, payload, wireEncoding.EncodeToString(append(raw, 0)), 1),
		"truncated payload":      strings.Replace(header, payload, wireEncoding.EncodeToString(raw[:len(raw)-1]), 1),
	}
	for name, h := range bad {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := parse(h); err == nil {
				t.Fatal("malformed header parsed")
			}
		})
	}
}

func TestReceiptSizeAndStripping(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clean := []byte("From: sender@example.test\r\nX-Large: " + strings.Repeat("a", 128<<10-64) + "\r\n\r\n")
	body := append([]byte("X-KyPost-Receipt: body stays\n"), bytes.Repeat([]byte("a"), MaxMessage-len(clean)-len("X-KyPost-Receipt: body stays\n"))...)
	clean = append(clean, body...)
	forged := []byte("x-kypost-receipt: injected\r\n\tfolded\r\nX-KyPost-Receipt : again\n folded\n")
	raw := append(append([]byte{}, forged...), clean...)
	if got := Strip(raw); !bytes.Equal(got, clean) {
		t.Fatal("did not preserve MIME while removing all inbound stamps")
	}
	p := sample(time.Now(), strings.Repeat("a", 32))
	p.Cell, p.SourceCell = strings.Repeat("a", 32), strings.Repeat("s", 32)
	p.OwnerID, p.MailboxID = strings.Repeat("o", 64), strings.Repeat("m", 64)
	p.CopyID = strings.Repeat("c", 64)
	p.Sender, p.Recipient = strings.Repeat("s", 320), strings.Repeat(";=", 160)
	p.DKIMDomains = NormalizeDomains([]string{strings.Repeat("A", 63) + "." + strings.Repeat("B", 63) + "." + strings.Repeat("C", 63) + "." + strings.Repeat("D", 61), strings.Repeat("E", 63), "ＦOO.TEST", "foo..test"})
	p.Digest, p.Length = sha256.Sum256(clean), uint64(len(clean))
	header, err := sign(p, key)
	if err != nil {
		t.Fatal(err)
	}
	if got := Prepend(clean, header); !bytes.Equal(Strip(got), clean) || !ContentMatches(header, p.CopyID, clean) {
		t.Fatal("large message did not retain its exact pre-stamp bytes")
	}
}

func TestLocalSignerMintsIndependentNonces(t *testing.T) {
	s := Local(t.TempDir() + "/signer")
	p := sample(time.Now(), "")
	hs, err := s.Stamp(t.Context(), []Payload{p, p})
	if err != nil {
		t.Fatal(err)
	}
	a, _, _, err := parse(hs[0])
	if err != nil {
		t.Fatal(err)
	}
	b, _, _, err := parse(hs[1])
	if err != nil || a.Nonce == b.Nonce || a.KeyID != b.KeyID {
		t.Fatal("same signer did not mint a distinct nonce for each copy", err)
	}
}

func FuzzParse(f *testing.F) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	header, err := sign(sample(time.Unix(1700000000, 0), "key"), key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(header)
	f.Add(HeaderName)
	f.Fuzz(func(t *testing.T, input string) {
		p, raw, sig, err := parse(input)
		if err == nil && input != prefix+wireEncoding.EncodeToString(p.encode())+"; s="+wireEncoding.EncodeToString(sig) {
			t.Fatalf("noncanonical receipt accepted (%d payload bytes)", len(raw))
		}
	})
}
