package pgpmail_test

import (
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// A signature counts only while its certificate can still sign, whenever it was made.
func TestSignedByNeedsACurrentCertificate(t *testing.T) {
	born := time.Now().Add(-2 * time.Hour)
	pgp := crypto.PGPWithProfile(profile.PQC())
	data := []byte("data")
	for name, tc := range map[string]struct {
		lifetime int32
		revoke   bool
		want     bool
	}{
		"current": {0, false, true},
		"expired": {3600, false, false},
		"revoked": {0, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := pgp.KeyGeneration().AddUserId("Ring", "ring@example.invalid").GenerationTime(born.Unix()).Lifetime(tc.lifetime).New().GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := pgp.Sign().SigningKey(key).SignTime(born.Add(time.Minute).Unix()).Detached().New()
			if err != nil {
				t.Fatal(err)
			}
			signature, err := signer.Sign(data, crypto.Armor)
			if err != nil {
				t.Fatal(err)
			}
			if tc.revoke {
				if err := key.GetEntity().Revoke(packet.NoReason, "", &packet.Config{}); err != nil {
					t.Fatal(err)
				}
			}
			public, err := key.GetArmoredPublicKey()
			if err != nil {
				t.Fatal(err)
			}
			if got := pgpmail.SignedBy(public, data, signature); got != tc.want {
				t.Fatalf("SignedBy = %v, want %v", got, tc.want)
			}
			if pgpmail.SignedBy(public, []byte("other"), signature) {
				t.Fatal("counted for other data")
			}
		})
	}
}
