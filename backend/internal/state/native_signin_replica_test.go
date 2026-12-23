package state

import "testing"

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
	// Its delivery to a phone that signed in here leaves the value behind: the record still counts.
	if err := s.AddNativeSignInDevice(NativeDevice{DeviceID: "new", Platform: "android"}); err != nil {
		t.Fatal(err)
	}
	ready(true)
	if _, err := s.db.Exec(`UPDATE native_devices SET encryption_enrolled = 0, enrolled_version = 6, enrolled_generation = 1, enrolled_fingerprint = '` + fp + `' WHERE device_id = 'new'`); err != nil {
		t.Fatal(err)
	}
	ready(false)
}
