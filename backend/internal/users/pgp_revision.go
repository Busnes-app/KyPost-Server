package users

import (
	"errors"
	"strings"
)

// MaxPGPRevision keeps the JSON counter exactly representable in browser numbers.
const MaxPGPRevision uint64 = 1<<53 - 1

var ErrPGPRevisionChanged = errors.New("PGP state changed; reload before preparing the update again")
var ErrInvalidPGPRevision = errors.New("invalid expected PGP revision")

// Capture values, not the envelope slice: a mutation may edit that slice in place.
// Device deliveries are independent of the identity/recovery material and do not
// advance this counter. Credential changes (including admin reset) always do.
type pgpRevisionState struct {
	keyringVersion                                                                    int
	materialGeneration                                                                uint64
	publicKeyV6, fingerprintV6, createdAtV6                                           string
	keyInventory, primaryInventory, addressSecret                                     string
	fingerprint, keyID, publicKey, privateKey, wrapped, protection, source, createdAt string
	passwordHash, authDerivation, loginSalt                                           string
	loginIterations                                                                   int
	recovery                                                                          WrappedEnvelope
}

func pgpState(u User) pgpRevisionState {
	state := pgpRevisionState{
		publicKeyV6: u.PGPPublicKeyV6, fingerprintV6: u.PGPFingerprintV6, createdAtV6: u.PGPKeyCreatedAtV6,
		fingerprint: u.PGPFingerprint, keyID: u.PGPKeyID, publicKey: u.PGPPublicKey,
		privateKey: u.PGPPrivateKeyEnc, wrapped: u.PGPPrivateKeyWrapped,
		protection: u.PGPKeyProtection, source: u.PGPKeySource, createdAt: u.PGPKeyCreatedAt,
		passwordHash: u.PasswordHash, authDerivation: u.AuthDerivation,
		loginSalt: u.LoginSalt, loginIterations: u.LoginIterations,
	}
	if u.PGPKeyring != nil {
		state.keyringVersion = u.PGPKeyring.Version
		state.materialGeneration = u.PGPKeyring.MaterialGeneration
		state.keyInventory = strings.Join(u.PGPKeyring.KeyFingerprints, ",")
		state.primaryInventory = strings.Join(u.PGPKeyring.PrimaryFingerprints, ",")
		state.addressSecret = u.PGPKeyring.AddressSecret
	}
	for _, envelope := range u.PGPWrappedEnvelopes {
		if envelope.Slot == EnvelopeSlotRecovery {
			state.recovery = envelope
			break
		}
	}
	return state
}

// Optional only for compatibility with existing single-key callers. New callers
// supply the revision from the snapshot used to prepare their ciphertext. Zero
// is a real expectation for records predating revisions, not "skip the guard".
func (s *Store) mutatePGP(id string, expected *uint64, fn func(*User) error) (User, error) {
	return s.mutateGuarded(id, pgpRevisionGuard(expected), fn)
}

// CheckPGPRevision is the check every change of the account's PGP state makes with its write,
// for a caller that has something else to do before it.
func (s *Store) CheckPGPRevision(id string, expected *uint64) error {
	u, err := s.Get(id)
	if err != nil {
		return err
	}
	return pgpRevisionGuard(expected)(nil, u)
}

func pgpRevisionGuard(expected *uint64) func([]User, User) error {
	return func(_ []User, u User) error {
		if u.PGPKeyring != nil && ((u.PGPKeyring.Version != 1 && u.PGPKeyring.Version != 2) || expected == nil) {
			return ErrPGPKeyringUpgradeRequired
		}
		if expected != nil {
			if *expected > MaxPGPRevision {
				return ErrInvalidPGPRevision
			}
			if *expected != u.PGPRevision {
				return ErrPGPRevisionChanged
			}
		}
		return nil
	}
}
