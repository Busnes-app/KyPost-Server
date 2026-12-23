package state

import (
	"slices"
	"strings"
	"time"
)

// PGPV6Ready is computed on each use, never persisted as a rollout flag. A
// codec report alone is not possession: every paired device must have confirmed
// the current complete ring over PQ transport. Unknown and failed reads close
// the gate, including devices whose previous enrollment was cleared by growth.
//
// hosted (the account belongs to an organisation) leaves out phones past their end time:
// every request of theirs is refused until they sign in again, and an expired row stays
// until its slot is needed, so it would otherwise hold the account on the older key.
func (s *Store) PGPV6Ready(generation uint64, fingerprint string, hosted bool) (bool, error) {
	devices, err := s.ListNativeDevicesStrict()
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	for _, d := range devices {
		if hosted {
			if idleExp, hardExp, ok := HostedNativeDeviceBounds(d); !ok || now >= idleExp || now >= hardExp {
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
