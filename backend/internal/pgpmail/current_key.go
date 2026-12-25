package pgpmail

import (
	"encoding/hex"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// OpensWithCurrentKey reports whether message can be opened with the certificate armored: one of
// its session keys names a key of it that mail can be encrypted to now. A session key that
// names no key doesn't count. AddressedTo also accepts a key that is expired or was replaced.
func OpensWithCurrentKey(message EncryptedPacketSummary, armored string) bool {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil || !EncryptsNow(armored) {
		return false
	}
	for _, pub := range encryptionKeys(key.GetEntity(), time.Now()) {
		fingerprint := strings.ToUpper(hex.EncodeToString(pub.Fingerprint))
		for _, p := range message.PKESKs {
			if p.Fingerprint == fingerprint || p.Version == 3 && p.KeyID != 0 && p.KeyID == pub.KeyId {
				return true
			}
		}
	}
	return false
}

// encryptionKeys are all the keys of e a client may choose; Entity.EncryptionKey names the
// newest only.
func encryptionKeys(e *openpgp.Entity, now time.Time) []*packet.PublicKey {
	var out []*packet.PublicKey
	for i := range e.Subkeys {
		sk := &e.Subkeys[i]
		if sig, err := sk.Verify(now, nil); err == nil && sig.FlagsValid && sig.FlagEncryptCommunications && sk.PublicKey.PubKeyAlgo.CanEncrypt() {
			out = append(out, sk.PublicKey)
		}
	}
	if best, ok := e.EncryptionKey(now, nil); ok && len(out) == 0 {
		out = append(out, best.PublicKey)
	}
	return out
}
