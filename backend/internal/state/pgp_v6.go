package state

import (
	"context"
	"slices"
	"strings"
	"time"
)

// expiredPhoneMargin is how long past its end a hosted phone still counts. Replicas' clocks
// differ a little, and a request accepted just before the end may still renew the phone, so
// without it one replica could leave out a phone another has just kept alive.
const expiredPhoneMargin = time.Hour

// PGPV6Ready is computed on each use, never persisted as a rollout flag. A
// codec report alone is not possession: every paired device must have confirmed
// the current complete ring over PQ transport. Unknown and failed reads close
// the gate, including devices whose previous enrollment was cleared by growth.
//
// hosted (the account belongs to an organisation) leaves out phones that can no longer be
// used: every request of theirs is refused until they sign in again, and an expired row stays
// until its slot is needed, so it would otherwise hold the account on the older key.
func (s *Store) PGPV6Ready(generation uint64, fingerprint string, hosted bool) (bool, error) {
	return s.PGPV6ReadyContext(context.Background(), generation, fingerprint, hosted)
}

// PGPV6ReadyContext is PGPV6Ready within ctx, for a caller that may hold a fence.
func (s *Store) PGPV6ReadyContext(ctx context.Context, generation uint64, fingerprint string, hosted bool) (bool, error) {
	devices, err := s.listNativeDevices(ctx)
	if err != nil {
		return false, err
	}
	cutoff := time.Now().Add(-expiredPhoneMargin).Unix()
	for _, d := range devices {
		// Signed in, never handed mail keys (it moves on before they leave the server): it opens no encrypted mail in either format until it
		// enrolls, and enrolling hands it the current ring or refuses it. A recorded delivery means
		// a replica older than this column gave it keys without moving it on.
		if d.NativeSignIn == NativeSignInNoKeys && d.EnrolledVersion == 0 {
			continue
		}
		if hosted {
			if idleExp, hardExp, ok := HostedNativeDeviceBounds(d); !ok || cutoff >= idleExp || cutoff >= hardExp {
				continue
			}
		}
		if !slices.Contains(d.OpenPGP, "v6") || !slices.Contains(d.OpenPGP, "rfc9980") ||
			!d.EncryptionEnrolled || d.EnrolledVersion != 6 || d.EnrolledGeneration != generation ||
			!strings.EqualFold(d.EnrolledFingerprint, fingerprint) {
			return false, nil
		}
	}
	return true, nil
}
