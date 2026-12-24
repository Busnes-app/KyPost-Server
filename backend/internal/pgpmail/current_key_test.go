package pgpmail_test

import (
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

func encryptedTo(t *testing.T, hidden bool, armored string) pgpmail.EncryptedPacketSummary {
	t.Helper()
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		t.Fatal(err)
	}
	b := crypto.PGPWithProfile(profile.RFC9580()).Encryption()
	if hidden {
		b = b.HiddenRecipient(key)
	} else {
		b = b.Recipient(key)
	}
	enc, err := b.New()
	if err != nil {
		t.Fatal(err)
	}
	message, err := enc.Encrypt([]byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := message.Armor()
	if err != nil {
		t.Fatal(err)
	}
	summary, err := pgpmail.InspectEncryptedPackets(out)
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestOpensWithCurrentKey(t *testing.T) {
	one, err := pgpmailtest.GenerateIdentity("one", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	two, err := pgpmailtest.GenerateIdentity("one", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	v6, err := pgpmailtest.GenerateV6PublicKey("one", "one@example.test", true)
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := pgpmailtest.GenerateExpiringV6PublicKey("one", "one@example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	v4 := one.ArmoredPublicKey
	for name, tt := range map[string]struct {
		hidden   bool
		to, cert string
		want     bool
	}{
		"v4":                      {false, v4, v4, true},
		"v6":                      {false, v6, v6, true},
		"not yet expired":         {false, expiring, expiring, true},
		"another key":             {false, two.ArmoredPublicKey, v4, false},
		"the v4 key, asked of v6": {false, v4, v6, false},
		"a v4 key not named":      {true, v4, v4, false},
		"a v6 key not named":      {true, v6, v6, false},
		"no certificate":          {false, v4, "text", false},
	} {
		if got := pgpmail.OpensWithCurrentKey(encryptedTo(t, tt.hidden, tt.to), tt.cert); got != tt.want {
			t.Errorf("%s: %t", name, got)
		}
	}
	// A session key for the certificate's primary key doesn't open the mail.
	key, err := crypto.NewKeyFromArmored(v4)
	if err != nil {
		t.Fatal(err)
	}
	primary := pgpmail.EncryptedPacketSummary{PKESKs: []pgpmail.PKESKInfo{{Version: 3, KeyID: key.GetKeyID()}}}
	if pgpmail.OpensWithCurrentKey(primary, v4) {
		t.Error("a key that only signs counts")
	}
}
