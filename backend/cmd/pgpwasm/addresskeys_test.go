//go:build js && wasm

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"

	"github.com/Busnes-app/ky-primitives/addresskey"
)

func TestAddressKeysOpenTheirMail(t *testing.T) {
	member, fp, err := newAddressSecret()
	if err != nil {
		t.Fatal(err)
	}
	if other, _, err := newAddressSecret(); err != nil || other == member {
		t.Fatalf("two secrets are equal: %v", err)
	}
	info, err := inspect([]byte(member))
	if err != nil || !info.AddressSecret || !info.IsPrivate || info.Locked || info.Fingerprint != fp || info.EncryptionKey != "" || len(info.Fingerprints) != 1 {
		t.Fatalf("member: %+v %v", info, err)
	}
	for _, version := range []int{4, 6} {
		priv, fp, subkey, certificate, err := addressKey([]byte(member), "Quiet@Example.test", version)
		if err != nil {
			t.Fatal(err)
		}
		again, fpAgain, _, certificateAgain, err := addressKey([]byte(member), "quiet@example.test", version)
		if err != nil || again != priv || fpAgain != fp || !bytes.Equal(certificateAgain, certificate) {
			t.Fatalf("v%d: not the same key for the same address: %v", version, err)
		}
		info, err := inspect([]byte(priv))
		if err != nil || info.AddressSecret || info.Version != version || info.Fingerprint != fp || info.EncryptionKey != subkey {
			t.Fatalf("v%d: %+v %v", version, info, err)
		}
		public, err := inspect(certificate)
		if err != nil || public.IsPrivate || public.Fingerprint != fp || public.EncryptionKey != subkey {
			t.Fatalf("v%d certificate: %+v %v", version, public, err)
		}
		msg, err := encrypt([]byte("hello"), [][]byte{certificate}, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := messageKeys([]byte(msg))
		if err != nil || len(keys) != 1 {
			t.Fatalf("v%d: %+v %v", version, keys, err)
		}
		if k := keys[0]; k.Fingerprint != "" && k.Fingerprint != subkey || k.KeyID != "" && !strings.HasPrefix(subkey, k.KeyID) && !strings.HasSuffix(subkey, k.KeyID) || k.KeyID == k.Fingerprint {
			t.Fatalf("v%d: message names %+v, subkey %s", version, k, subkey)
		}
		if got, _, err := decrypt([]byte(msg), [][]byte{[]byte(priv)}, nil, 1<<20, false); err != nil || string(got) != "hello" {
			t.Fatalf("v%d: %q %v", version, got, err)
		}
	}
}

func TestMessageKeysOfAHiddenRecipient(t *testing.T) {
	for profile, algorithm := range map[string]int{"v4": int(packet.PubKeyAlgoECDH), "v6": int(packet.PubKeyAlgoMlkem768X25519)} {
		named, hidden := gen(t, profile, "a@example.test"), gen(t, profile, "b@example.test")
		load := func(p pair) *crypto.KeyRing {
			ring, _, err := loadKeys([][]byte{[]byte(p.pub)}, false, true)
			if err != nil {
				t.Fatal(err)
			}
			return ring
		}
		version := map[string]int{"v4": 4, "v6": 6}[profile]
		h, err := handleFor(version).Encryption().Recipients(load(named)).HiddenRecipients(load(hidden)).New()
		if err != nil {
			t.Fatal(err)
		}
		msg, err := h.Encrypt([]byte("bcc"))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := messageKeys(msg.Bytes())
		if err != nil || len(keys) != 2 {
			t.Fatalf("%s: %+v %v", profile, keys, err)
		}
		blank := 0
		for _, k := range keys {
			if k.Algorithm != algorithm {
				t.Fatalf("%s: algorithm %d", profile, k.Algorithm)
			}
			if k.KeyID == "" && k.Fingerprint == "" {
				blank++
			}
		}
		if blank != 1 {
			t.Fatalf("%s: %d hidden recipients in %+v", profile, blank, keys)
		}
	}
	if _, err := messageKeys([]byte("no message")); err == nil {
		t.Fatal("read recipients from plain text")
	}
}

// The member is no key for mail: every operation that would use it as one refuses it.
func TestTheAddressSecretIsNoMailKey(t *testing.T) {
	member, _, err := newAddressSecret()
	if err != nil {
		t.Fatal(err)
	}
	v6 := gen(t, "v6", "me@example.test")
	if _, _, _, err := importPrivate([]byte(member), nil); !errors.Is(err, errAddressSecret) {
		t.Errorf("import: %v", err)
	}
	if _, err := encrypt([]byte("x"), [][]byte{[]byte(v6.pub)}, []byte(member)); !errors.Is(err, errAddressSecret) {
		t.Errorf("sign a message: %v", err)
	}
	if _, err := encrypt([]byte("x"), [][]byte{[]byte(member)}, nil); !errors.Is(err, errAddressSecret) {
		t.Errorf("encrypt to it: %v", err)
	}
	if _, _, err := signDetached([]byte("x"), []byte(member)); !errors.Is(err, errAddressSecret) {
		t.Errorf("sign: %v", err)
	}
}

func TestAddressKeyRefusesOtherKeys(t *testing.T) {
	member, _, err := newAddressSecret()
	if err != nil {
		t.Fatal(err)
	}
	v6 := gen(t, "v6", "me@example.test")
	// A key of the same form that isn't one: it was made at another time.
	entity, err := openpgp.NewEntity(addresskey.MemberUserID, "", "", &packet.Config{V6Keys: true, Algorithm: packet.PubKeyAlgoEd25519})
	if err != nil {
		t.Fatal(err)
	}
	entity.Subkeys = nil
	var likeness bytes.Buffer
	if err := entity.SerializePrivateWithoutSigning(&likeness, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := inspect(likeness.Bytes()); err != nil || !info.AddressSecret {
		t.Fatalf("likeness: %+v %v", info, err)
	}
	for name, c := range map[string]struct {
		key     string
		address string
		version int
	}{
		"an ordinary key": {v6.priv, "a@example.test", 6},
		"a public key":    {v6.pub, "a@example.test", 6},
		"a likeness":      {likeness.String(), "a@example.test", 6},
		"no address":      {member, "nobody", 6},
		"version 5":       {member, "a@example.test", 5},
	} {
		if _, _, _, _, err := addressKey([]byte(c.key), c.address, c.version); err == nil {
			t.Errorf("%s: gave a key", name)
		}
	}
}
