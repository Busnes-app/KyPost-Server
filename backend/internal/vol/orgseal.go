package vol

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

var errOrgSeal = errors.New("vol: org-sealed data does not open")

// OrgSealOverhead is what SealOrg adds to its input: the GCM random nonce and tag.
const OrgSealOverhead = 12 + 16

// SealOrg encrypts plain under org's data key (OrgKey, under root) with AES-256-GCM bound
// to aad. The receiving edge holds a keyless owner's mail this way, so PostgreSQL holds
// ciphertext under a key the volume master key wraps (edge-seal design). aad must name
// its use: the same key seals message bodies under their own binding.
func SealOrg(ctx context.Context, root, issuer, subject, org string, aad, plain []byte) ([]byte, error) {
	aead, err := orgAEAD(ctx, root, issuer, subject, org)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plain, aad), nil
}

// OpenOrg reverses SealOrg.
func OpenOrg(ctx context.Context, root, issuer, subject, org string, aad, sealed []byte) ([]byte, error) {
	aead, err := orgAEAD(ctx, root, issuer, subject, org)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, errOrgSeal
	}
	return plain, nil
}

func orgAEAD(ctx context.Context, root, issuer, subject, org string) (cipher.AEAD, error) {
	key, err := OrgKey(ctx, root, issuer, subject, org)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errOrgSeal
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
