package state

import (
	"strings"
	"testing"
	"time"
)

// DeliverLikeAnOlderServer is RecordNativeDeviceDelivery as written before native_signin.
func (s *Store) DeliverLikeAnOlderServer(deviceID string, e DeviceEnrollment) error {
	_, err := s.run(`UPDATE native_devices
		 SET encryption_enrolled = 0, enrolled_version = ?, enrolled_generation = ?, enrolled_fingerprint = ?, updated_at = ?
		 WHERE device_id = ?`, strings.Replace(sharedRecordDelivery, " native_signin = 0,", "", 1),
		e.Version, e.Generation, e.Fingerprint, time.Now().UTC().Format(time.RFC3339), deviceID)
	return err
}

// During a rollout an older server writes the same rows without knowing native_signin.
func TestNativeSignInBesideAnOlderReplica(t *testing.T) {
	const fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	s := enrollmentTestStore(t)
	ready := func(want bool) {
		t.Helper()
		if got, err := s.PGPV6Ready(1, fp, false); err != nil || got != want {
			t.Fatalf("ready = %v, %v; want %v", got, err, want)
		}
	}
	// Its insert names no such column: the phone counts, as before.
	if _, err := s.db.Exec(`INSERT INTO native_devices(device_id, platform, sso_issuer, seq) VALUES('old', 'android', 'https://id', 1)`); err != nil {
		t.Fatal(err)
	}
	if d, _, err := s.GetNativeDevice("old"); err != nil || d.NativeSignIn != NativeSignInNone {
		t.Fatal(d.NativeSignIn, err)
	}
	ready(false)
	if _, err := s.RemoveNativeDevice("old"); err != nil {
		t.Fatal(err)
	}
}
