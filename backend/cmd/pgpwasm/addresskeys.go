//go:build js && wasm

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/Busnes-app/ky-primitives/addresskey"
	"github.com/ProtonMail/go-crypto/openpgp/ed25519"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// errAddressSecret refuses the address secret wherever an ordinary key is meant.
var errAddressSecret = errors.New("this key only calculates address keys")

const privateKeyArmor = "PGP PRIVATE KEY BLOCK"

// isAddressSecret is the one place that says what an address secret looks like: a v6 Ed25519
// key without subkeys, whose only user ID is addresskey.MemberUserID.
func isAddressSecret(key *crypto.Key) bool {
	e := key.GetEntity()
	if e == nil || e.PrimaryKey.Version != 6 || e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEd25519 || len(e.Subkeys) != 0 || len(e.Identities) != 1 {
		return false
	}
	_, ok := e.Identities[addresskey.MemberUserID]
	return ok
}

// newAddressSecret makes a ring member that carries a fresh secret. The secret itself stays here.
func newAddressSecret() (privateArmor, fingerprint string, err error) {
	secret := make([]byte, addresskey.SecretBytes)
	defer clear(secret)
	if _, err := rand.Read(secret); err != nil {
		return "", "", err
	}
	member, err := addresskey.Member(secret)
	if err != nil {
		return "", "", err
	}
	defer clear(member.Private)
	privateArmor, err = armorBytes(member.Private, privateKeyArmor)
	return privateArmor, fmt.Sprintf("%X", member.Fingerprint), err
}

// addressKey calculates one address's key from the ring member that carries the secret. The
// member is calculated again first: a key that only looks like one gives no address key.
// The certificate is the exact bytes that get published, always the same for the same address.
func addressKey(member []byte, address string, version int) (privateArmor, fingerprint, subkey string, certificate []byte, err error) {
	key, err := crypto.NewKey(member)
	if err != nil {
		return "", "", "", nil, err
	}
	defer key.ClearPrivateParams()
	if !key.IsPrivate() || !isAddressSecret(key) {
		return "", "", "", nil, errors.New("not an address secret")
	}
	private := key.GetEntity().PrivateKey
	if private == nil || private.Encrypted || private.Dummy() {
		return "", "", "", nil, errors.New("not an address secret")
	}
	ed, ok := private.PrivateKey.(*ed25519.PrivateKey)
	if !ok {
		return "", "", "", nil, errors.New("not an address secret")
	}
	secret := bytes.Clone(ed.Seed())
	defer clear(secret)
	again, err := addresskey.Member(secret)
	if err != nil {
		return "", "", "", nil, err
	}
	defer clear(again.Private)
	if !bytes.Equal(again.Fingerprint, private.PublicKey.Fingerprint) {
		return "", "", "", nil, errors.New("not an address secret")
	}
	var out *addresskey.Key
	switch version {
	case 4:
		out, err = addresskey.V4(secret, address)
	case 6:
		out, err = addresskey.V6(secret, address)
	default:
		err = fmt.Errorf("address key: unknown key version %d", version)
	}
	if err != nil {
		return "", "", "", nil, err
	}
	defer clear(out.Private)
	privateArmor, err = armorBytes(out.Private, privateKeyArmor)
	return privateArmor, fmt.Sprintf("%X", out.Fingerprint), fmt.Sprintf("%X", out.Subkey), out.Certificate, err
}

// messageKey is one key a message is encrypted to. KeyID and Fingerprint are both "" when the
// sender left them out, as is usual for Bcc.
type messageKey struct {
	KeyID       string
	Fingerprint string
	Algorithm   int
}

// messageKeys reads the unencrypted envelope only. A session key packet this build can't read
// is passed over: it is no reason to miss one it can.
func messageKeys(message []byte) ([]messageKey, error) {
	reader := bytes.NewReader(bytesOrUnarmored(message))
	var out []messageKey
	for {
		p, err := packet.Read(reader)
		if err != nil {
			var unsupported pgperrors.UnsupportedError
			var unknown pgperrors.UnknownPacketTypeError
			if errors.As(err, &unsupported) || errors.As(err, &unknown) {
				continue
			}
			return nil, err
		}
		switch p := p.(type) {
		case *packet.EncryptedKey:
			k := messageKey{Algorithm: int(p.Algo)}
			if len(p.KeyFingerprint) > 0 {
				k.Fingerprint = fmt.Sprintf("%X", p.KeyFingerprint)
			} else if p.Version == 3 && p.KeyId != 0 {
				k.KeyID = fmt.Sprintf("%016X", p.KeyId)
			}
			out = append(out, k)
		case *packet.Marker, *packet.Padding:
		case *packet.SymmetricallyEncrypted, *packet.AEADEncrypted:
			return out, nil
		default:
			return nil, errors.New("not an encrypted message")
		}
	}
}
