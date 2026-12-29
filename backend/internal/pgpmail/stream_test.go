package pgpmail

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// The envelope holds the same armour as a message encrypted in one piece, and all of the content.
func TestEncryptedEnvelopeHoldsTheWholeMessage(t *testing.T) {
	id, err := crypto.PGP().KeyGeneration().AddUserId("a", "a@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.GetArmoredPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 300, 3 << 20} {
		raw := []byte("From: a@example.com\r\nSubject: s\r\n\r\n" + strings.Repeat("x", size))
		out, err := EncryptArrivalMIME(raw, public)
		if err != nil {
			t.Fatal(err)
		}
		if cap(out) > 2*len(out)+32<<10 || size > 1<<20 && cap(out) > len(out)*11/10 {
			t.Errorf("%d bytes: %d in a buffer of %d", size, len(out), cap(out))
		}
		start, end := bytes.Index(out, []byte("-----BEGIN PGP MESSAGE-----")), bytes.Index(out, []byte("-----END PGP MESSAGE-----"))
		if start < 0 || end < start {
			t.Fatalf("%d bytes: no armour in %q", size, out[:min(len(out), 900)])
		}
		message, err := crypto.NewPGPMessageFromArmored(string(out[start:end]) + "-----END PGP MESSAGE-----")
		if err != nil {
			t.Fatal(err)
		}
		again, err := message.Armor()
		if err != nil {
			t.Fatal(err)
		}
		if got := string(out[start:end]) + "-----END PGP MESSAGE-----"; strings.TrimSpace(again) != got {
			t.Errorf("%d bytes: the armour differs: ends %q, in one piece %q", size, got[max(0, len(got)-120):], again[max(0, len(again)-120):])
		}
		dec, err := crypto.PGP().Decryption().DecryptionKey(id).New()
		if err != nil {
			t.Fatal(err)
		}
		plain, err := dec.Decrypt(out[start:end+len("-----END PGP MESSAGE-----")], crypto.Armor)
		if err != nil || !bytes.Contains(plain.Bytes(), append([]byte("\r\n"), raw...)) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}
