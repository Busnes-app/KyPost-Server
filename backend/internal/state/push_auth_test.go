package state

import (
	"strings"
	"testing"
)

func rawAuth(t *testing.T, s *Store, table, idCol, id string) string {
	t.Helper()
	var v string
	if err := s.db.QueryRow(`SELECT auth FROM `+table+` WHERE `+idCol+` = ?`, id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func newPushStore(t *testing.T) *Store {
	t.Helper()
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestPushAuthSealedRoundTrip(t *testing.T) {
	s := newPushStore(t)
	const secret = "c2VjcmV0LWF1dGgtMTY"
	if err := s.UpsertNotificationSubscription(NotificationSubscription{Endpoint: "https://push/e1", Auth: secret, P256DH: "pk"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNativeDevice(NativeDevice{DeviceID: "d1", Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: secret, SecretHash: "h"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"notifications", "endpoint", "https://push/e1"}, {"native_devices", "device_id", "d1"}} {
		raw := rawAuth(t, s, c[0], c[1], c[2])
		if strings.Contains(raw, secret) || !strings.HasPrefix(raw, pushAuthPrefix) {
			t.Fatalf("%s stored %q", c[0], raw)
		}
	}
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 || subs[0].Auth != secret {
		t.Fatalf("subs %+v %v", subs, err)
	}
	devs, err := s.ListNativeDevicesStrict()
	if err != nil || len(devs) != 1 || devs[0].Auth != secret {
		t.Fatalf("devs %+v %v", devs, err)
	}
	if ok, err := s.SetNativeDevicePush("d1", "h", "unifiedpush", "tok", "pk", "bmV3LWF1dGg"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if raw := rawAuth(t, s, "native_devices", "device_id", "d1"); strings.Contains(raw, "bmV3LWF1dGg") {
		t.Fatal("SetNativeDevicePush stored plaintext")
	}
	if devs, _ = s.ListNativeDevicesStrict(); devs[0].Auth != "bmV3LWF1dGg" {
		t.Fatal("auth not updated")
	}
}

func TestPushAuthRowSwapFails(t *testing.T) {
	s := newPushStore(t)
	for _, e := range []string{"https://push/a", "https://push/b"} {
		if err := s.UpsertNotificationSubscription(NotificationSubscription{Endpoint: e, Auth: "auth-" + e}); err != nil {
			t.Fatal(err)
		}
	}
	a := rawAuth(t, s, "notifications", "endpoint", "https://push/a")
	if _, err := s.db.Exec(`UPDATE notifications SET auth = ? WHERE endpoint = ?`, a, "https://push/b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListNotificationSubscriptionsStrict(); err == nil {
		t.Fatal("a sealed value moved to another row opened")
	}
	// The same blob under the other table's AAD must not open either.
	if _, err := openPushAuth("native_devices", "https://push/a", a); err == nil {
		t.Fatal("table is not bound")
	}
}

func TestPushAuthMigrationUpgradesAndIsIdempotent(t *testing.T) {
	s := newPushStore(t)
	if _, err := s.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('e1','plain-1','p',0),('e2','plain-2','p',1),('e3','','p',2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO native_devices(device_id, auth, seq) VALUES('d1','plain-d',0)`); err != nil {
		t.Fatal(err)
	}
	// Crash halfway: e1 already sealed, the rest still plaintext.
	sealed, err := sealPushAuth("notifications", "e1", "plain-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE notifications SET auth = ? WHERE endpoint = 'e1'`, sealed); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sealStoredPushAuth(s.db); err != nil {
			t.Fatal(err)
		}
	}
	if got := rawAuth(t, s, "notifications", "endpoint", "e1"); got != sealed {
		t.Fatal("an already sealed row was sealed again")
	}
	if got := rawAuth(t, s, "notifications", "endpoint", "e3"); got != "" {
		t.Fatalf("empty auth became %q", got)
	}
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 3 || subs[0].Auth != "plain-1" || subs[1].Auth != "plain-2" {
		t.Fatalf("%+v %v", subs, err)
	}
	devs, err := s.ListNativeDevicesStrict()
	if err != nil || devs[0].Auth != "plain-d" || strings.Contains(rawAuth(t, s, "native_devices", "device_id", "d1"), "plain-d") {
		t.Fatalf("%+v %v", devs, err)
	}
}

func TestPushAuthLegacyRowStillReadable(t *testing.T) {
	s := newPushStore(t)
	if _, err := s.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('e1','legacy','p',0)`); err != nil {
		t.Fatal(err)
	}
	if subs, err := s.ListNotificationSubscriptionsStrict(); err != nil || subs[0].Auth != "legacy" {
		t.Fatalf("%+v %v", subs, err)
	}
}
