package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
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
	// The same blob under the other table's or another store's AAD must not open either.
	scope, err := loadPushAuthScope(s.db)
	if err != nil || scope == "" {
		t.Fatalf("loadPushAuthScope = %q, %v", scope, err)
	}
	if _, err := openPushAuth(scope, "native_devices", "https://push/a", a); err == nil {
		t.Fatal("table is not bound")
	}
	if _, err := openPushAuth("other-store-scope", "notifications", "https://push/a", a); err == nil {
		t.Fatal("store scope is not bound")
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
	scope, err := ensurePushAuthScope(s.db)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealPushAuth(scope, "notifications", "e1", "plain-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE notifications SET auth = ? WHERE endpoint = 'e1'`, sealed); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sealStoredPushAuth(t.Context(), s.db); err != nil {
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

func TestPushAuthUpgradeOutlivesItsCaller(t *testing.T) {
	dbbackend.RequirePostgres(t)
	s := newPushStore(t)
	if _, err := s.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('e1','plain-1','p',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE FUNCTION slowly() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(1); RETURN NEW; END'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER slowly BEFORE UPDATE ON notifications FOR EACH ROW EXECUTE FUNCTION slowly()`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := sealStoredPushAuth(ctx, s.db); err != nil {
		t.Fatalf("the upgrade was cut off: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("the upgrade was not slower than its caller")
	}
	if got := rawAuth(t, s, "notifications", "endpoint", "e1"); !strings.HasPrefix(got, pushAuthPrefix) {
		t.Fatalf("auth is %q", got)
	}
	if err := sealStoredPushAuth(ctx, s.db); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the question outlived its caller: %v", err)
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

func TestPushAuthMigratedStateFileSealed(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	const (
		notifSecret  = "notif-legacy-auth-secret-16b"
		deviceSecret = "device-legacy-auth-secret-16b"
	)

	dir := t.TempDir()
	sf := stateFile{
		LastCheckpoint: "42",
		SubscriberID:   "sub-1",
		Notifications: []NotificationSubscription{
			{Endpoint: "https://push.example/e1", Auth: notifSecret, P256DH: "pk-n1", UserAgent: "UA", UpdatedAt: "2026-01-01T00:00:00Z"},
		},
		NativeDevices: []NativeDevice{
			{DeviceID: "dev-1", Platform: "android", Transport: "unifiedpush", PushToken: "tok-1", P256DH: "pk-d1", Auth: deviceSecret, SecretHash: "h1"},
		},
	}
	writeJSON(t, filepath.Join(dir, "state.json"), sf)

	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// DB rows must be sealed and still readable as plaintext.
	for _, c := range [][4]string{
		{"notifications", "endpoint", "https://push.example/e1", notifSecret},
		{"native_devices", "device_id", "dev-1", deviceSecret},
	} {
		raw := rawAuth(t, s, c[0], c[1], c[2])
		if strings.Contains(raw, c[3]) || !strings.HasPrefix(raw, pushAuthPrefix) {
			t.Fatalf("%s DB row leaked or unsealed: %q", c[0], raw)
		}
	}
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 || subs[0].Auth != notifSecret {
		t.Fatalf("subs = %+v, %v", subs, err)
	}
	devs, err := s.ListNativeDevicesStrict()
	if err != nil || len(devs) != 1 || devs[0].Auth != deviceSecret {
		t.Fatalf("devs = %+v, %v", devs, err)
	}
	_ = s.Close()

	// Retained state.json.migrated must exist, keep non-sensitive recovery data,
	// and contain neither plaintext auth secret. Neither should any on-disk DB file.
	for _, name := range []string{"state.db", "state.db-wal", "state.json.migrated"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if name == "state.json.migrated" {
				t.Fatalf("read %s: %v", name, err)
			}
			continue
		}
		for _, secret := range []string{notifSecret, deviceSecret} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("%s still contains plaintext secret %q", name, secret)
			}
		}
	}
	migratedPath := filepath.Join(dir, "state.json.migrated")
	rawMigrated, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatalf("read state.json.migrated: %v", err)
	}

	var got stateFile
	if err := json.Unmarshal(rawMigrated, &got); err != nil {
		t.Fatalf("unmarshal state.json.migrated: %v", err)
	}
	if got.LastCheckpoint != "42" || got.SubscriberID != "sub-1" {
		t.Fatalf("non-sensitive recovery fields lost: %+v", got)
	}
	if len(got.Notifications) != 1 || !strings.HasPrefix(got.Notifications[0].Auth, pushAuthPrefix) {
		t.Fatalf("migrated notification auth not sealed: %+v", got.Notifications)
	}
	if len(got.NativeDevices) != 1 || !strings.HasPrefix(got.NativeDevices[0].Auth, pushAuthPrefix) {
		t.Fatalf("migrated native device auth not sealed: %+v", got.NativeDevices)
	}

	// Sealed values in state.json.migrated must use a file scope + table/row AAD.
	if got.PushAuthScope == "" {
		t.Fatal("migrated state.json.migrated missing pushAuthScope")
	}
	if plain, err := openPushAuth(got.PushAuthScope, "notifications", "https://push.example/e1", got.Notifications[0].Auth); err != nil || plain != notifSecret {
		t.Fatalf("open migrated notification auth: %q %v", plain, err)
	}
	if _, err := openPushAuth(got.PushAuthScope, "notifications", "https://push.example/other", got.Notifications[0].Auth); err == nil {
		t.Fatal("migrated notification auth opened under wrong row AAD")
	}
	if _, err := openPushAuth("other-scope", "notifications", "https://push.example/e1", got.Notifications[0].Auth); err == nil {
		t.Fatal("migrated notification auth opened under wrong store scope AAD")
	}
	if plain, err := openPushAuth(got.PushAuthScope, "native_devices", "dev-1", got.NativeDevices[0].Auth); err != nil || plain != deviceSecret {
		t.Fatalf("open migrated native device auth: %q %v", plain, err)
	}
	if _, err := openPushAuth(got.PushAuthScope, "native_devices", "dev-other", got.NativeDevices[0].Auth); err == nil {
		t.Fatal("migrated native device auth opened under wrong row AAD")
	}

	// Reopening must be idempotent (must not rewrite / double-seal state.json.migrated).
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = s2.Close()
	afterReopen, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawMigrated, afterReopen) {
		t.Fatal("reopening rewrote an already-sealed state.json.migrated")
	}

	// Recovery round-trip: restoring state.json.migrated as state.json on the same
	// install imports cleanly and recovers both auth secrets.
	restoreDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(restoreDir, "state.json"), rawMigrated, 0o600); err != nil {
		t.Fatal(err)
	}
	sr, err := New(restoreDir)
	if err != nil {
		t.Fatalf("New on restored state.json: %v", err)
	}
	defer sr.Close()
	if rSubs, err := sr.ListNotificationSubscriptionsStrict(); err != nil || len(rSubs) != 1 || rSubs[0].Auth != notifSecret {
		t.Fatalf("restored subs = %+v, %v", rSubs, err)
	}
	if rDevs, err := sr.ListNativeDevicesStrict(); err != nil || len(rDevs) != 1 || rDevs[0].Auth != deviceSecret {
		t.Fatalf("restored devs = %+v, %v", rDevs, err)
	}
}

func TestPushAuthPreExistingMigratedStateFileSealed(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	// Simulate an install that already migrated to SQLite before this change,
	// leaving a plaintext state.json.migrated on disk alongside state.db.
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	const (
		notifSecret  = "preexisting-notif-secret"
		deviceSecret = "preexisting-device-secret"
	)
	migratedPath := filepath.Join(dir, "state.json.migrated")
	writeJSON(t, migratedPath, stateFile{
		LastCheckpoint: "99",
		Notifications:  []NotificationSubscription{{Endpoint: "https://push.example/old", Auth: notifSecret, P256DH: "p1"}},
		NativeDevices:  []NativeDevice{{DeviceID: "dev-old", Platform: "android", Auth: deviceSecret}},
	})

	s2, err := New(dir)
	if err != nil {
		t.Fatalf("reopen with pre-existing state.json.migrated: %v", err)
	}
	_ = s2.Close()

	raw, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{notifSecret, deviceSecret} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("pre-existing state.json.migrated still contains plaintext %q", secret)
		}
	}
	var got stateFile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.LastCheckpoint != "99" {
		t.Fatalf("LastCheckpoint = %q, want 99", got.LastCheckpoint)
	}
	if got.PushAuthScope == "" {
		t.Fatal("pre-existing state.json.migrated missing pushAuthScope")
	}
	if plain, err := openPushAuth(got.PushAuthScope, "notifications", "https://push.example/old", got.Notifications[0].Auth); err != nil || plain != notifSecret {
		t.Fatalf("open notification auth: %q %v", plain, err)
	}
	if plain, err := openPushAuth(got.PushAuthScope, "native_devices", "dev-old", got.NativeDevices[0].Auth); err != nil || plain != deviceSecret {
		t.Fatalf("open device auth: %q %v", plain, err)
	}
}

func TestPushAuthOpenDoesNotCreateKeyWhenMissing(t *testing.T) {
	s := newPushStore(t)
	if err := s.UpsertNotificationSubscription(NotificationSubscription{Endpoint: "https://push/e1", Auth: "notif-secret-16b", P256DH: "pk"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNativeDevice(NativeDevice{DeviceID: "d1", Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: "dev-secret-16b", SecretHash: "h"}); err != nil {
		t.Fatal(err)
	}

	emptySecrets := t.TempDir()
	t.Setenv("SECRET_DIR", emptySecrets)
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	keyPath := filepath.Join(emptySecrets, "totp-secret.key")

	if _, err := s.ListNotificationSubscriptionsStrict(); err == nil {
		t.Fatal("ListNotificationSubscriptionsStrict succeeded with missing key")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("ListNotificationSubscriptionsStrict created %s (stat err=%v)", keyPath, err)
	}
	if _, err := s.ListNativeDevicesStrict(); err == nil {
		t.Fatal("ListNativeDevicesStrict succeeded with missing key")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("ListNativeDevicesStrict created %s (stat err=%v)", keyPath, err)
	}
	if _, ok, err := s.GetNativeDevice("d1"); err == nil || ok {
		t.Fatalf("GetNativeDevice with missing key = ok:%v err:%v, want ok:false err!=nil", ok, err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("GetNativeDevice created %s (stat err=%v)", keyPath, err)
	}
}

func TestGetNativeDeviceReturnsDecryptionError(t *testing.T) {
	s := newPushStore(t)
	if err := s.UpsertNativeDevice(NativeDevice{DeviceID: "d1", Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: "secret-1", SecretHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNativeDevice(NativeDevice{DeviceID: "d2", Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: "secret-2", SecretHash: "h2"}); err != nil {
		t.Fatal(err)
	}
	// Missing device returns (zero, false, nil).
	if _, ok, err := s.GetNativeDevice("does-not-exist"); ok || err != nil {
		t.Fatalf("missing device = ok:%v err:%v, want ok:false err:nil", ok, err)
	}
	// Valid device returns (dev, true, nil).
	if d, ok, err := s.GetNativeDevice("d1"); err != nil || !ok || d.Auth != "secret-1" {
		t.Fatalf("valid device = %+v ok:%v err:%v", d, ok, err)
	}
	// Swapped row ciphertext must return a decryption error, never "not found".
	d1Raw := rawAuth(t, s, "native_devices", "device_id", "d1")
	if _, err := s.db.Exec(`UPDATE native_devices SET auth = ? WHERE device_id = ?`, d1Raw, "d2"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetNativeDevice("d2"); ok || err == nil {
		t.Fatalf("swapped ciphertext GetNativeDevice = ok:%v err:%v, want ok:false err!=nil", ok, err)
	}
}

func TestPushAuthSweepRetriesBlockedCheckpoint(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "SQLite WAL checkpoint scrub is SQLite-only")
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	rootDir := t.TempDir()
	userDir := filepath.Join(rootDir, "users", "u1")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	userStore, err := New(userDir)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "blocked-wal-checkpoint-secret-16b"
	if _, err := userStore.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push/blocked', ?, 'pk', 0)`, secret); err != nil {
		t.Fatal(err)
	}
	_ = userStore.Close()

	// Hold an open read transaction on the user's SQLite DB so WAL truncation
	// is blocked by an active reader.
	userDBPath := filepath.Join(userDir, "state.db")
	reader, err := dbbackend.OpenSQLiteFile(userDBPath, "_pragma=busy_timeout(1000)&mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := reader.Begin()
	if err != nil {
		_ = reader.Close()
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM notifications`).Scan(&count); err != nil || count != 1 {
		_ = tx.Rollback()
		_ = reader.Close()
		t.Fatalf("reader count=%d err=%v", count, err)
	}

	rootStore, err := New(rootDir)
	if err != nil {
		_ = tx.Rollback()
		_ = reader.Close()
		t.Fatal(err)
	}
	defer rootStore.Close()

	// Attempt 1: WAL truncation is blocked; sweep must fail and NOT stamp completion.
	if err := rootStore.SealAllPushAuth(context.Background()); err == nil {
		_ = tx.Rollback()
		_ = reader.Close()
		t.Fatal("SealAllPushAuth succeeded despite blocked WAL checkpoint")
	}
	if swept, err := metaString(rootStore.db, metaPushAuthSweptAt); err != nil || swept != "" {
		_ = tx.Rollback()
		_ = reader.Close()
		t.Fatalf("push_auth_swept_at = %q (err=%v), want empty after blocked checkpoint", swept, err)
	}

	// Release the blocking reader and retry; even though the rows are already
	// sealed (updated == 0), retry must still scrub and truncate the WAL.
	_ = tx.Rollback()
	_ = reader.Close()

	if err := rootStore.SealAllPushAuth(context.Background()); err != nil {
		t.Fatalf("retry SealAllPushAuth after reader closed: %v", err)
	}
	if swept, err := metaString(rootStore.db, metaPushAuthSweptAt); err != nil || swept == "" {
		t.Fatalf("push_auth_swept_at = %q (err=%v), want recorded after retry", swept, err)
	}
	for _, name := range []string{"state.db", "state.db-wal"} {
		b, err := os.ReadFile(filepath.Join(userDir, name))
		if err != nil {
			if name == "state.db" {
				t.Fatal(err)
			}
			continue
		}
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("%s still contains plaintext %q after retry scrub", name, secret)
		}
	}
	reopened, err := New(userDir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if subs, err := reopened.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth != secret {
		t.Fatalf("subs after retry = %+v, %v", subs, err)
	}
}

func TestPushAuthPostgresScrub(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	rootDir := t.TempDir()
	userDir := filepath.Join(rootDir, "users", "pg-scrub")
	userStore, err := New(userDir)
	if err != nil {
		t.Fatal(err)
	}
	const (
		notifMarker = "pg-scrub-notif-plaintext-marker-16b"
		devMarker   = "pg-scrub-device-plaintext-marker-16b"
	)
	if _, err := userStore.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push/pg-scrub', ?, 'pk', 0)`, notifMarker); err != nil {
		t.Fatal(err)
	}
	if _, err := userStore.db.Exec(`INSERT INTO native_devices(device_id, auth, seq) VALUES('dev-pg-scrub', ?, 0)`, devMarker); err != nil {
		t.Fatal(err)
	}

	readRelFile := func(table string) (uint32, []byte) {
		t.Helper()
		if _, err := userStore.db.ExecContext(pgdialect.AtomicWrite(context.Background()), `CHECKPOINT`); err != nil {
			t.Fatalf("CHECKPOINT: %v", err)
		}
		var relfilenode uint32
		var relpath string
		if err := userStore.db.QueryRow(`SELECT relfilenode, pg_relation_filepath(oid) FROM pg_class WHERE oid = to_regclass(?)`, table).Scan(&relfilenode, &relpath); err != nil {
			t.Fatalf("relfilenode(%s): %v", table, err)
		}
		var raw []byte
		if err := userStore.db.QueryRow(`SELECT pg_read_binary_file(?)`, relpath).Scan(&raw); err != nil {
			t.Fatalf("pg_read_binary_file(%s, %s): %v", table, relpath, err)
		}
		return relfilenode, raw
	}

	// Confirm the physical relation files hold the plaintext markers before sweeping.
	notifNodeBefore, notifRawBefore := readRelFile("notifications")
	devNodeBefore, devRawBefore := readRelFile("native_devices")
	if !bytes.Contains(notifRawBefore, []byte(notifMarker)) {
		t.Fatalf("pre-sweep notifications heap file did not contain plaintext marker")
	}
	if !bytes.Contains(devRawBefore, []byte(devMarker)) {
		t.Fatalf("pre-sweep native_devices heap file did not contain plaintext marker")
	}

	rootStore, err := New(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer rootStore.Close()
	defer userStore.Close()

	// While another transaction could still need an older row version, the sweep seals the
	// rows, does not fail or wait, and stays open. The first holds a snapshot and never
	// touches the tables. The others hold one table, or only its TOAST table, and no
	// snapshot, so only that table's rewrite is left out: the root store, swept before it,
	// comes out clean.
	ctx := context.Background()
	other, err := pgx.Connect(ctx, os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx)
	var table, toast string
	if err := userStore.db.QueryRow(`SELECT quote_ident(current_schema()) || '.notifications', reltoastrelid::regclass::text FROM pg_class WHERE oid = to_regclass('notifications')`).Scan(&table, &toast); err != nil {
		t.Fatal(err)
	}
	for _, hold := range []struct{ name, begin, stmt string }{
		{"a snapshot", `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`, `SELECT 1 FROM pg_class LIMIT 1`},
		{"a held table", `BEGIN`, `LOCK TABLE ` + table + ` IN ACCESS SHARE MODE`},
		{"a held TOAST table", `BEGIN`, `SELECT count(*) FROM ` + toast},
	} {
		name := hold.name
		for _, q := range []string{hold.begin, hold.stmt} {
			if _, err := other.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if _, err := userStore.db.Exec(`UPDATE notifications SET auth = ?`, notifMarker); err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(ctx, 30*time.Second)
		sweepErr := rootStore.SealAllPushAuth(short)
		cancel()
		_, raw := readRelFile("notifications")
		if _, err := other.Exec(ctx, `ROLLBACK`); err != nil {
			t.Fatal(err)
		}
		if sweepErr != nil {
			t.Fatalf("%s: SealAllPushAuth = %v, want the sweep left open", name, sweepErr)
		}
		if !bytes.Contains(raw, []byte(notifMarker)) {
			t.Fatalf("%s kept no older row version: the case proves nothing", name)
		}
		for _, key := range []string{metaPushAuthSweptAt, metaPushAuthCheckedAt} {
			if v, err := metaString(rootStore.db, key); err != nil || v != "" {
				t.Fatalf("%s: %s = %q (err=%v), want empty", name, key, v, err)
			}
		}
		if pending, err := metaString(userStore.db, metaPushAuthScrubPending); err != nil || pending != "1" {
			t.Fatalf("%s: push_auth_scrub_pending = %q (err=%v), want 1", name, pending, err)
		}
		if sealed := rawAuth(t, userStore, "notifications", "endpoint", "https://push/pg-scrub"); !strings.HasPrefix(sealed, pushAuthPrefix) {
			t.Fatalf("%s: the row was not sealed", name)
		}
	}

	// Nobody holds anything here any more: rows are already sealed (updated == 0), so the
	// pending marker must drive the rewrite before completion is recorded.
	sweepUntilRecorded(t, rootStore)
	if pending, err := metaString(userStore.db, metaPushAuthScrubPending); err != nil || pending != "" {
		t.Fatalf("push_auth_scrub_pending = %q (err=%v), want cleared after rewrite", pending, err)
	}

	notifNodeAfter, notifRawAfter := readRelFile("notifications")
	devNodeAfter, devRawAfter := readRelFile("native_devices")
	if notifNodeAfter == notifNodeBefore {
		t.Fatalf("notifications relfilenode unchanged (%d); table was not rewritten", notifNodeAfter)
	}
	if devNodeAfter == devNodeBefore {
		t.Fatalf("native_devices relfilenode unchanged (%d); table was not rewritten", devNodeAfter)
	}
	if bytes.Contains(notifRawAfter, []byte(notifMarker)) {
		t.Fatal("post-sweep notifications physical heap file still contains plaintext marker")
	}
	if bytes.Contains(devRawAfter, []byte(devMarker)) {
		t.Fatal("post-sweep native_devices physical heap file still contains plaintext marker")
	}

	// Sealed rows must still decrypt cleanly.
	if subs, err := userStore.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth != notifMarker {
		t.Fatalf("subs after postgres scrub = %+v, %v", subs, err)
	}
	if devs, err := userStore.ListNativeDevicesStrict(); err != nil || len(devs) != 1 || devs[0].Auth != devMarker {
		t.Fatalf("devs after postgres scrub = %+v, %v", devs, err)
	}
}

// A plain vacuum between a rewrite that kept an older version and the look at the table
// moves the cut-off and leaves the kept bytes. The sweep must not take that for clean.
func TestPushAuthPostgresScrubPlainVacuumBetween(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	root, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	atomic := pgdialect.AtomicWrite(ctx)
	// Long and stored outside the row, uncompressed: the bytes are in the TOAST table only.
	secret := strings.Repeat("pg-scrub-toast-marker-", 200)
	if _, err := root.db.ExecContext(atomic, `ALTER TABLE notifications ALTER auth SET STORAGE EXTERNAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := root.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push/pg-toast', ?, 'pk', 0)`, secret); err != nil {
		t.Fatal(err)
	}
	stored := func() bool {
		t.Helper()
		if _, err := root.db.ExecContext(atomic, `CHECKPOINT`); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := root.db.QueryRow(`SELECT pg_read_binary_file(pg_relation_filepath(reltoastrelid)) FROM pg_class WHERE oid = to_regclass('notifications')`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(raw, []byte("pg-scrub-toast-marker-"))
	}
	if !stored() {
		t.Fatal("the secret is not in the TOAST table")
	}
	other, err := pgx.Connect(ctx, os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx)
	for _, q := range []string{`BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`, `SELECT 1 FROM pg_class LIMIT 1`} {
		if _, err := other.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterPushAuthRewrite = func(string) {} })
	rewrites := 0
	afterPushAuthRewrite = func(table string) {
		if rewrites++; rewrites > 1 || table != "notifications" {
			return
		}
		if !stored() {
			t.Error("the first rewrite kept nothing: the case proves nothing")
		}
		if _, err := other.Exec(ctx, `ROLLBACK`); err != nil {
			t.Error(err)
		}
		if _, err := root.db.ExecContext(atomic, `VACUUM (FREEZE, PROCESS_TOAST FALSE) notifications`); err != nil {
			t.Error(err)
		}
		if !stored() {
			t.Error("the plain vacuum removed the bytes: the case proves nothing")
		}
	}
	sweepUntilRecorded(t, root)
	if rewrites == 0 {
		t.Fatal("nothing was rewritten")
	}
	if stored() {
		t.Fatal("completion was recorded with the plaintext still in the TOAST table")
	}
}

// sweepUntilRecorded sweeps until completion is recorded. Other packages' tests share the
// database, and a transaction of theirs may rightly keep a sweep open; whatever is
// recorded must then hold, so the callers check the files once.
func sweepUntilRecorded(t *testing.T, root *Store) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if err := root.SealAllPushAuth(context.Background()); err != nil {
			t.Fatalf("SealAllPushAuth: %v", err)
		}
		checked, err := metaString(root.db, metaPushAuthCheckedAt)
		if err != nil {
			t.Fatal(err)
		}
		if checked != "" {
			if swept, err := metaString(root.db, metaPushAuthSweptAt); err != nil || swept == "" {
				t.Fatalf("push_auth_swept_at = %q (err=%v), want it recorded for an older release", swept, err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the sweep never completed")
		}
	}
}

// An install an older release recorded as swept is swept once more, its sealed stores included.
func TestPushAuthPostgresRechecksOlderSweep(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	rootDir := t.TempDir()
	user, err := New(filepath.Join(rootDir, "users", "pg-recheck"))
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	root, err := New(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := setMeta(root.db, metaPushAuthSweptAt, "2026-12-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	node := func() (n uint32) {
		t.Helper()
		if err := user.db.QueryRow(`SELECT relfilenode FROM pg_class WHERE oid = to_regclass('native_devices')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := node()
	sweepUntilRecorded(t, root)
	after := node()
	if after == before {
		t.Fatal("a store recorded as swept by an older release was not rewritten")
	}
	// Once completion is recorded, no store is looked at again.
	if err := setMeta(user.db, metaPushAuthRewrittenAt, ""); err != nil {
		t.Fatal(err)
	}
	if err := root.SealAllPushAuth(context.Background()); err != nil {
		t.Fatal(err)
	}
	if node() != after {
		t.Fatal("a checked store was rewritten again")
	}
	if err := setMeta(user.db, metaPushAuthRewrittenAt, "2026-12-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Another store held the sweep up: this one's checked rewrite is not repeated.
	if _, err := root.db.Exec(`DELETE FROM meta WHERE key = ?`, metaPushAuthCheckedAt); err != nil {
		t.Fatal(err)
	}
	sweepUntilRecorded(t, root)
	if node() != after {
		t.Fatal("an open sweep rewrote a finished store again")
	}
}

// Another replica in the middle of its rewrite holds a table exclusively for longer than
// the lock timeout. Opening the store and sweeping leave the work for later, whether the
// lock is met reading the rows or sealing them.
func TestPushAuthPostgresHeldByAnotherReplica(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	rootDir := t.TempDir()
	userDir := filepath.Join(rootDir, "users", "pg-held")
	user, err := New(userDir)
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	root, err := New(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const secret = "pg-held-plaintext"
	if _, err := sealPushAuth("scope", "notifications", "id", "x"); err != nil { // creates the key, as the other replica's sweep did
		t.Fatal(err)
	}
	if _, err := user.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push/pg-held', ?, 'pk', 0)`, secret); err != nil {
		t.Fatal(err)
	}
	var table string
	if err := user.db.QueryRow(`SELECT quote_ident(current_schema()) || '.notifications'`).Scan(&table); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	other, err := pgx.Connect(ctx, os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx)
	for _, mode := range []string{"ACCESS EXCLUSIVE", "SHARE"} { // SHARE lets the rows be read, not written
		if _, err := other.Exec(ctx, `BEGIN; LOCK TABLE `+table+` IN `+mode+` MODE`); err != nil {
			t.Fatal(err)
		}
		var openErr, sweepErr error
		var both sync.WaitGroup
		both.Go(func() {
			s, err := New(userDir)
			if openErr = err; err == nil {
				_ = s.Close()
			}
		})
		both.Go(func() { sweepErr = root.SealAllPushAuth(ctx) })
		both.Wait()
		if _, err := other.Exec(ctx, `ROLLBACK`); err != nil {
			t.Fatal(err)
		}
		if openErr != nil || sweepErr != nil {
			t.Fatalf("%s: New = %v, SealAllPushAuth = %v, want the work left open", mode, openErr, sweepErr)
		}
		if raw := rawAuth(t, user, "notifications", "endpoint", "https://push/pg-held"); raw != secret {
			t.Fatalf("%s: the row was sealed: the case proves nothing", mode)
		}
		if subs, err := user.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth != secret {
			t.Fatalf("%s: subs = %+v, %v", mode, subs, err)
		}
		if checked, err := metaString(root.db, metaPushAuthCheckedAt); err != nil || checked != "" {
			t.Fatalf("%s: push_auth_checked_at = %q (err=%v), want empty", mode, checked, err)
		}
	}
	sweepUntilRecorded(t, root)
	if raw := rawAuth(t, user, "notifications", "endpoint", "https://push/pg-held"); !strings.HasPrefix(raw, pushAuthPrefix) {
		t.Fatal("the row was not sealed once the lock was gone")
	}
}

// Each held store costs a start the lock timeout: after a few the rest waits for the next one.
func TestPushAuthPostgresManyHeldStores(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	rootDir := t.TempDir()
	root, err := New(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := sealPushAuth("scope", "notifications", "id", "x"); err != nil { // creates the key
		t.Fatal(err)
	}
	for i := range pushAuthHeldStores + 2 {
		s, err := New(filepath.Join(rootDir, "users", fmt.Sprintf("pg-many-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
	}
	paths, err := dbbackend.StoresUnder(context.Background(), Kind, filepath.Join(rootDir, "users"))
	if err != nil || len(paths) != pushAuthHeldStores+2 {
		t.Fatalf("stores = %v, %v", paths, err)
	}
	var stores []*Store // in the sweep's order
	for _, p := range paths {
		s, err := New(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores = append(stores, s)
	}
	last := stores[len(stores)-1]
	const id, secret = "https://push/pg-many", "pg-many-plaintext"
	plain := func() {
		t.Helper()
		if _, err := last.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES(?, ?, 'pk', 0) ON CONFLICT(endpoint) DO UPDATE SET auth = excluded.auth`, id, secret); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	other, err := pgx.Connect(ctx, os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx)
	for _, c := range []struct {
		held   int
		sealed bool
	}{{pushAuthHeldStores - 1, true}, {pushAuthHeldStores, false}} {
		plain()
		if _, err := other.Exec(ctx, `BEGIN`); err != nil {
			t.Fatal(err)
		}
		for _, s := range stores[:c.held] {
			var table string
			if err := s.db.QueryRow(`SELECT quote_ident(current_schema()) || '.notifications'`).Scan(&table); err != nil {
				t.Fatal(err)
			}
			if _, err := other.Exec(ctx, `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
		}
		sweepErr := root.SealAllPushAuth(ctx)
		if _, err := other.Exec(ctx, `ROLLBACK`); err != nil {
			t.Fatal(err)
		}
		if sweepErr != nil {
			t.Fatalf("%d held stores: SealAllPushAuth = %v, want the work left open", c.held, sweepErr)
		}
		if raw := rawAuth(t, last, "notifications", "endpoint", id); strings.HasPrefix(raw, pushAuthPrefix) != c.sealed {
			t.Fatalf("%d held stores: last store sealed = %v, want %v", c.held, !c.sealed, c.sealed)
		}
		if checked, err := metaString(root.db, metaPushAuthCheckedAt); err != nil || checked != "" {
			t.Fatalf("%d held stores: push_auth_checked_at = %q (err=%v), want empty", c.held, checked, err)
		}
	}
	sweepUntilRecorded(t, root)
	if raw := rawAuth(t, last, "notifications", "endpoint", id); !strings.HasPrefix(raw, pushAuthPrefix) {
		t.Fatal("the row was not sealed once the locks were gone")
	}
}

// Past its time budget the sweep still seals every row and leaves the rewrites.
func TestPushAuthPostgresSweepBudget(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	rootDir := t.TempDir()
	user, err := New(filepath.Join(rootDir, "users", "pg-budget"))
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	root, err := New(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	sweepUntilRecorded(t, root) // the root store's own rewrite is done and holds nothing up below
	if _, err := user.db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push/pg-budget', 'pg-budget-plaintext', 'pk', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := root.db.Exec(`DELETE FROM meta WHERE key = ?`, metaPushAuthCheckedAt); err != nil {
		t.Fatal(err)
	}
	budget := pushAuthRewriteBudget
	t.Cleanup(func() { pushAuthRewriteBudget = budget })
	t.Cleanup(func() { afterPushAuthRewrite = func(string) {} })
	rewrites := 0
	afterPushAuthRewrite = func(string) { rewrites++ }
	pushAuthRewriteBudget = -1
	if err := root.SealAllPushAuth(context.Background()); err != nil {
		t.Fatal(err)
	}
	checked, err := metaString(root.db, metaPushAuthCheckedAt)
	if err != nil || checked != "" || rewrites != 0 {
		t.Fatalf("push_auth_checked_at = %q (err=%v) after %d rewrites, want none and the sweep open", checked, err, rewrites)
	}
	if raw := rawAuth(t, user, "notifications", "endpoint", "https://push/pg-budget"); !strings.HasPrefix(raw, pushAuthPrefix) {
		t.Fatal("the row was not sealed")
	}
	pushAuthRewriteBudget = budget
	sweepUntilRecorded(t, root)
	if rewrites == 0 {
		t.Fatal("the next sweep rewrote nothing")
	}
}

func TestPushAuthCrossAccountScopeIsolation(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	alice, err := New(filepath.Join(t.TempDir(), "users", "alice"))
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := New(filepath.Join(t.TempDir(), "users", "bob"))
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()

	const (
		endpoint   = "https://push.example/shared-endpoint"
		deviceID   = "dev-shared-id"
		notifPlain = "alice-notif-secret"
		devPlain   = "alice-device-secret"
	)
	if err := alice.UpsertNotificationSubscription(NotificationSubscription{Endpoint: endpoint, Auth: notifPlain, P256DH: "pk"}); err != nil {
		t.Fatal(err)
	}
	if err := alice.UpsertNativeDevice(NativeDevice{DeviceID: deviceID, Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: devPlain, SecretHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	aliceNotifSealed := rawAuth(t, alice, "notifications", "endpoint", endpoint)
	aliceDevSealed := rawAuth(t, alice, "native_devices", "device_id", deviceID)

	// Runtime writers must never pass through caller-supplied kpps1: ciphertext.
	if err := bob.UpsertNotificationSubscription(NotificationSubscription{Endpoint: endpoint, Auth: aliceNotifSealed, P256DH: "pk"}); err != nil {
		t.Fatal(err)
	}
	if raw := rawAuth(t, bob, "notifications", "endpoint", endpoint); raw == aliceNotifSealed {
		t.Fatal("UpsertNotificationSubscription passed through caller-supplied kpps1: value verbatim")
	}
	if subs, err := bob.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth == notifPlain || subs[0].Auth != aliceNotifSealed {
		t.Fatalf("bob subs = %+v, %v", subs, err)
	}

	if err := bob.UpsertNativeDevice(NativeDevice{DeviceID: deviceID, Platform: "android", Transport: "unifiedpush", P256DH: "pk", Auth: aliceDevSealed, SecretHash: "h2"}); err != nil {
		t.Fatal(err)
	}
	if raw := rawAuth(t, bob, "native_devices", "device_id", deviceID); raw == aliceDevSealed {
		t.Fatal("UpsertNativeDevice passed through caller-supplied kpps1: value verbatim")
	}
	if d, ok, err := bob.GetNativeDevice(deviceID); err != nil || !ok || d.Auth == devPlain || d.Auth != aliceDevSealed {
		t.Fatalf("bob GetNativeDevice = %+v, ok=%v, err=%v", d, ok, err)
	}

	if ok, err := bob.SetNativeDevicePush(deviceID, "h2", "unifiedpush", "tok", "pk", aliceDevSealed); err != nil || !ok {
		t.Fatalf("bob SetNativeDevicePush: ok=%v err=%v", ok, err)
	}
	if raw := rawAuth(t, bob, "native_devices", "device_id", deviceID); raw == aliceDevSealed {
		t.Fatal("SetNativeDevicePush passed through caller-supplied kpps1: value verbatim")
	}
	if d, ok, err := bob.GetNativeDevice(deviceID); err != nil || !ok || d.Auth == devPlain || d.Auth != aliceDevSealed {
		t.Fatalf("bob GetNativeDevice after SetNativeDevicePush = %+v, ok=%v, err=%v", d, ok, err)
	}

	// Even copying Alice's raw sealed rows directly into Bob's database must fail
	// authentication on every read path because AAD binds each store's scope.
	if _, err := bob.db.Exec(`UPDATE notifications SET auth = ? WHERE endpoint = ?`, aliceNotifSealed, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.ListNotificationSubscriptionsStrict(); err == nil {
		t.Fatal("Alice's notification ciphertext opened in Bob's store")
	}
	if _, err := bob.db.Exec(`UPDATE native_devices SET auth = ? WHERE device_id = ?`, aliceDevSealed, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.ListNativeDevicesStrict(); err == nil {
		t.Fatal("Alice's device ciphertext opened in Bob's ListNativeDevicesStrict")
	}
	if _, _, err := bob.GetNativeDevice(deviceID); err == nil {
		t.Fatal("Alice's device ciphertext opened in Bob's GetNativeDevice")
	}
	if err := bob.WithNativeSendDevice(context.Background(), deviceID, func(NativeDevice) error { return nil }); err == nil {
		t.Fatal("Alice's device ciphertext opened in Bob's WithNativeSendDevice")
	}

	// Alice's own store still opens both secrets cleanly.
	if subs, err := alice.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth != notifPlain {
		t.Fatalf("alice subs = %+v, %v", subs, err)
	}
	if d, ok, err := alice.GetNativeDevice(deviceID); err != nil || !ok || d.Auth != devPlain {
		t.Fatalf("alice device = %+v, ok=%v, err=%v", d, ok, err)
	}
}
