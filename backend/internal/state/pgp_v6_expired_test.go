package state

import (
	"testing"
	"time"
)

// A hosted phone past its end time (and a margin for clocks) is refused everywhere, so it must not hold the account
// on the older key. Whether it once confirmed makes no difference, and signing in again
// makes it count again. Self-hosted phones have no end time and always count.
func TestPGPV6ReadySkipsExpiredHostedPhones(t *testing.T) {
	const fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	now := time.Now().UTC()
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	const day = 24 * time.Hour
	confirm := func(t *testing.T, s *Store, id string, generation uint64) {
		t.Helper()
		caps := []string{"v4", "v6", "rfc9980"}
		if _, err := s.SetNativeDeviceEnrollmentKey(id, "KEY", "now", []int{6}, caps); err != nil {
			t.Fatal(err)
		}
		delivery := DeviceEnrollment{Version: 6, Generation: generation, Fingerprint: fp}
		if err := s.RecordNativeDeviceDelivery(id, delivery); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.ConfirmNativeDeviceEnrollment(id, delivery, caps); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	// A live hosted phone always carries the sign-in it came from.
	signedIn := func(d NativeDevice, ago time.Duration) NativeDevice {
		d.SSOSubject, d.SSOIssuedAt = "sub", at(-ago)
		return d
	}
	for name, tc := range map[string]struct {
		phone            NativeDevice
		confirmed        uint64 // generation, 0 for never
		hosted, selfHost bool   // wanted answer in each mode
	}{
		"expired, never confirmed":  {signedIn(NativeDevice{ExpiresAt: at(-day), HardExpiresAt: at(day)}, 15*day), 0, true, false},
		"expired, confirmed before": {signedIn(NativeDevice{ExpiresAt: at(-day), HardExpiresAt: at(day)}, 15*day), 1, true, false},
		"past the hard limit":       {signedIn(NativeDevice{ExpiresAt: at(day), HardExpiresAt: at(-day)}, 29*day), 0, true, false},
		"expired, no sign-in":       {NativeDevice{ExpiresAt: at(-day), HardExpiresAt: at(-day)}, 0, true, false},
		"just inside the margin":    {signedIn(NativeDevice{ExpiresAt: at(time.Minute - expiredPhoneMargin), HardExpiresAt: at(day)}, 15*day), 0, false, false},
		"just past the margin":      {signedIn(NativeDevice{ExpiresAt: at(-time.Minute - expiredPhoneMargin), HardExpiresAt: at(day)}, 15*day), 0, true, false},
		"live, never confirmed":     {signedIn(NativeDevice{ExpiresAt: at(day), HardExpiresAt: at(2 * day)}, day), 0, false, false},
		"live, confirmed before":    {signedIn(NativeDevice{ExpiresAt: at(day), HardExpiresAt: at(2 * day)}, day), 1, false, false},
		"live, confirmed":           {signedIn(NativeDevice{ExpiresAt: at(day), HardExpiresAt: at(2 * day)}, day), 2, true, true},
		"no end time, long unused":  {signedIn(NativeDevice{RegisteredAt: stamp(-31 * day)}, 31*day), 0, true, false},
		"no end time, just paired":  {signedIn(NativeDevice{RegisteredAt: stamp(-time.Minute)}, time.Minute), 0, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := enrollmentTestStore(t)
			tc.phone.DeviceID, tc.phone.Platform, tc.phone.PushToken = "phone", "android", "tok"
			if err := s.UpsertNativeDevice(tc.phone); err != nil {
				t.Fatal(err)
			}
			if tc.confirmed > 0 {
				confirm(t, s, "phone", tc.confirmed)
			}
			for hosted, want := range map[bool]bool{true: tc.hosted, false: tc.selfHost} {
				if ready, err := s.PGPV6Ready(2, fp, hosted); err != nil || ready != want {
					t.Errorf("hosted=%v: ready=%v, want %v (%v)", hosted, ready, want, err)
				}
			}
			// A live phone still decides, whatever expired ones do.
			if err := s.UpsertNativeDevice(signedIn(NativeDevice{DeviceID: "other", Platform: "ios", PushToken: "tok2", ExpiresAt: at(day), HardExpiresAt: at(2 * day)}, day)); err != nil {
				t.Fatal(err)
			}
			if ready, err := s.PGPV6Ready(2, fp, true); err != nil || ready {
				t.Errorf("a live unconfirmed phone was skipped: %v %v", ready, err)
			}
		})
	}
	t.Run("signs in again", func(t *testing.T) {
		s := enrollmentTestStore(t)
		phone := signedIn(NativeDevice{DeviceID: "phone", Platform: "android", PushToken: "tok", ExpiresAt: at(-day), HardExpiresAt: at(-day)}, 31*day)
		if err := s.UpsertNativeDevice(phone); err != nil {
			t.Fatal(err)
		}
		if ready, err := s.PGPV6Ready(2, fp, true); err != nil || !ready {
			t.Fatal("expired phone counted", ready, err)
		}
		phone.ExpiresAt, phone.HardExpiresAt, phone.SSOIssuedAt = at(day), at(2*day), at(0)
		if err := s.UpsertNativeDevice(phone); err != nil {
			t.Fatal(err)
		}
		if ready, err := s.PGPV6Ready(2, fp, true); err != nil || ready {
			t.Fatal("renewed phone skipped", ready, err)
		}
	})
}
