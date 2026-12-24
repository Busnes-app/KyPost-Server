package pgpmail

import (
	"errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/armor"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"strings"
	"time"
)

// InspectPQCKey narrows the public-key allowlist to the account's P4 profile.
func InspectPQCKey(armored string) (PublicKeyInfo, error) {
	trimmed := strings.TrimSpace(armored)
	if !strings.HasPrefix(trimmed, "-----BEGIN PGP PUBLIC KEY BLOCK-----") || !strings.HasSuffix(trimmed, "-----END PGP PUBLIC KEY BLOCK-----") || strings.Count(trimmed, "-----BEGIN PGP ") != 1 {
		return PublicKeyInfo{}, errors.New("expected one public PQ certificate")
	}
	binary, err := armor.Unarmor(trimmed)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	ring, err := crypto.NewKeyRingFromBinary(binary)
	if err != nil || ring.CountEntities() != 1 {
		return PublicKeyInfo{}, errors.New("expected one public PQ certificate")
	}
	info, err := InspectPublicKey(armored)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	e := key.GetEntity()
	status, err := CheckKeyStatus(armored)
	if err != nil || !status.Usable() || !info.CanEncrypt || e.PrimaryKey.Version != 6 ||
		e.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoMldsa65Ed25519 || len(e.Subkeys) != 1 ||
		e.Subkeys[0].PublicKey.PubKeyAlgo != packet.PubKeyAlgoMlkem768X25519 {
		return PublicKeyInfo{}, errors.New("expected a usable v6 ML-DSA-65+Ed25519 / ML-KEM-768+X25519 certificate")
	}
	return info, nil
}

// EncryptsNow reports whether armored can be encrypted to at this moment:
// parseable, not revoked or expired, with a currently valid encryption subkey.
func EncryptsNow(armored string) bool {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	return !key.IsRevoked(now) && !key.IsExpired(now) && key.CanEncrypt(now)
}

// EncryptsStrongly is EncryptsNow for a key the incoming seal may add beside others: it
// must also pass the RSA minimum, or the whole message would fail to encrypt.
func EncryptsStrongly(armored string) bool {
	key, err := crypto.NewKeyFromArmored(armored)
	return err == nil && EncryptsNow(armored) && requireStrongRSA(key, false) == nil
}

// KeyVersion is armored's OpenPGP key version (4 or 6), 0 when it does not parse.
func KeyVersion(armored string) int {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return 0
	}
	return key.GetVersion()
}

// SignsNow reports whether armored can sign at this moment:
// parseable, not revoked or expired, with a currently valid signing key.
func SignsNow(armored string) bool {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	return !key.IsRevoked(now) && !key.IsExpired(now) && key.CanVerify(now)
}

// SignedBy reports whether signature is a valid detached signature over data by armoredPublicKey,
// which can also sign now: a signature made before it expired or was revoked does not count.
func SignedBy(armoredPublicKey string, data, armoredSignature []byte) bool {
	key, err := crypto.NewKeyFromArmored(armoredPublicKey)
	if err != nil || !SignsNow(armoredPublicKey) {
		return false
	}
	verifier, err := crypto.PGP().Verify().VerificationKey(key).New()
	if err != nil {
		return false
	}
	result, err := verifier.VerifyDetached(data, armoredSignature, crypto.Armor)
	return err == nil && result.SignatureError() == nil
}
