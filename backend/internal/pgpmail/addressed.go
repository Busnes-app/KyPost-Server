package pgpmail

import (
	"bytes"
	"encoding/hex"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// AddressedTo reports whether the armored message inside a PGP/MIME mail parses, is
// integrity protected and names one of publicKey's own keys as a recipient. Nothing is
// decrypted: it shows who can open the message, not that its content is right.
func AddressedTo(mail []byte, publicKey string) bool {
	key, err := crypto.NewKeyFromArmored(publicKey)
	if err != nil {
		return false
	}
	const begin, end = "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"
	from := bytes.Index(mail, []byte(begin))
	to := bytes.Index(mail, []byte(end))
	if from < 0 || to < from {
		return false
	}
	summary, err := InspectEncryptedPackets(string(mail[from : to+len(end)]))
	if err != nil || !summary.SEIPDIntegrityProtected {
		return false
	}
	entity := key.GetEntity()
	ids, prints := map[uint64]bool{}, map[string]bool{}
	add := func(k *packet.PublicKey) {
		ids[k.KeyId], prints[strings.ToUpper(hex.EncodeToString(k.Fingerprint))] = true, true
	}
	add(entity.PrimaryKey)
	for _, sub := range entity.Subkeys {
		add(sub.PublicKey)
	}
	for _, p := range summary.PKESKs {
		if p.KeyID != 0 && ids[p.KeyID] || prints[p.Fingerprint] {
			return true
		}
	}
	return false
}
