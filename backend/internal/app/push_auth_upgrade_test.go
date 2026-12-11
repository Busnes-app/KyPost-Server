package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func seedDormantPlaintextStore(t *testing.T, dir, notifMarker, deviceMarker string) {
	t.Helper()
	st, err := state.New(dir)
	if err != nil {
		t.Fatalf("seed state.New(%s): %v", dir, err)
	}
	_ = st.Close()

	var db *sql.DB
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(filepath.Join(dir, "state.db"), "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("seed open raw db(%s): %v", dir, err)
	}
	if notifMarker != "" {
		if _, err := db.Exec(`INSERT INTO notifications(endpoint, auth, p256dh, seq) VALUES('https://push.example/dormant', ?, 'pk-n', 0)`, notifMarker); err != nil {
			_ = db.Close()
			t.Fatalf("seed notification: %v", err)
		}
	}
	if deviceMarker != "" {
		if _, err := db.Exec(`INSERT INTO native_devices(device_id, auth, seq) VALUES('dev-dormant', ?, 0)`, deviceMarker); err != nil {
			_ = db.Close()
			t.Fatalf("seed native_device: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close seeded db: %v", err)
	}
}

func readRawAuthFromStateDB(t *testing.T, dir, table, idCol, id string) string {
	t.Helper()
	var db *sql.DB
	var err error
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(filepath.Join(dir, "state.db"), "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("open raw db(%s): %v", dir, err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT auth FROM `+table+` WHERE `+idCol+` = ?`, id).Scan(&v); err != nil {
		t.Fatalf("select %s.auth: %v", table, err)
	}
	return v
}

func readMetaFromStateDB(t *testing.T, dir, key string) string {
	t.Helper()
	var db *sql.DB
	var err error
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(filepath.Join(dir, "state.db"), "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("open raw db(%s): %v", dir, err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v); err != nil {
		if err == sql.ErrNoRows {
			return ""
		}
		t.Fatalf("select meta %s: %v", key, err)
	}
	return v
}

func TestAppUpgradeSealsDormantAccountPushAuth(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	secretDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("SECRET_DIR", secretDir)
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	accounts, err := users.LoadOrMigrate(context.Background(), configDir, filepath.Join(configDir, "admin.env"))
	if err != nil {
		t.Fatalf("LoadOrMigrate: %v", err)
	}
	dormant, err := accounts.Create(context.Background(), "dormant", "a-long-enough-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create dormant user: %v", err)
	}
	if _, err := accounts.Deactivate(dormant.ID); err != nil {
		t.Fatalf("deactivate dormant user: %v", err)
	}

	const (
		dbNotifMarker   = "dormant-db-notif-marker-secret-16b"
		dbDeviceMarker  = "dormant-db-device-marker-secret-16b"
		jsonNotifMarker = "dormant-json-notif-marker-secret-16b"
		jsonDevMarker   = "dormant-json-device-marker-secret-16b"
		mbxNotifMarker  = "mailbox-db-notif-marker-secret-16b"
	)

	dormantDir := filepath.Join(stateDir, "users", dormant.ID)
	seedDormantPlaintextStore(t, dormantDir, dbNotifMarker, dbDeviceMarker)
	migratedPayload, err := json.MarshalIndent(map[string]any{
		"lastCheckpoint": "77",
		"notifications": []map[string]any{
			{"endpoint": "https://push.example/legacy", "auth": jsonNotifMarker, "p256dh": "pk-l1"},
		},
		"nativeDevices": []map[string]any{
			{"deviceId": "dev-legacy", "platform": "android", "auth": jsonDevMarker, "p256dh": "pk-l2"},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	migratedPath := filepath.Join(dormantDir, "state.json.migrated")
	if err := os.WriteFile(migratedPath, migratedPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	mbxDir := filepath.Join(stateDir, "mailboxes", "shared-mbx")
	seedDormantPlaintextStore(t, mbxDir, mbxNotifMarker, "")

	// Start the application store initialization without ever accessing the
	// inactive account or extra mailbox.
	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	_, rootStore, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false)
	if err != nil {
		t.Fatalf("openStores: %v", err)
	}
	defer rootStore.Close()

	// Completion must be recorded in the root state store.
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept == "" {
		t.Fatal("root state store did not record push_auth_swept_at completion")
	}

	// Dormant user's DB rows must be sealed (no plaintext markers).
	if raw := readRawAuthFromStateDB(t, dormantDir, "notifications", "endpoint", "https://push.example/dormant"); strings.Contains(raw, dbNotifMarker) || !strings.HasPrefix(raw, "kpps1:") {
		t.Fatalf("dormant notifications.auth not sealed: %q", raw)
	}
	if raw := readRawAuthFromStateDB(t, dormantDir, "native_devices", "device_id", "dev-dormant"); strings.Contains(raw, dbDeviceMarker) || !strings.HasPrefix(raw, "kpps1:") {
		t.Fatalf("dormant native_devices.auth not sealed: %q", raw)
	}
	// Extra mailbox DB row must also be sealed.
	if raw := readRawAuthFromStateDB(t, mbxDir, "notifications", "endpoint", "https://push.example/dormant"); strings.Contains(raw, mbxNotifMarker) || !strings.HasPrefix(raw, "kpps1:") {
		t.Fatalf("mailbox notifications.auth not sealed: %q", raw)
	}

	// On SQLite, neither state.db nor state.db-wal may still contain plaintext markers.
	if !dbbackend.Postgres() {
		for _, check := range []struct {
			dir     string
			markers []string
		}{
			{dormantDir, []string{dbNotifMarker, dbDeviceMarker}},
			{mbxDir, []string{mbxNotifMarker}},
		} {
			for _, name := range []string{"state.db", "state.db-wal"} {
				raw, err := os.ReadFile(filepath.Join(check.dir, name))
				if err != nil {
					if name == "state.db" {
						t.Fatalf("read %s/%s: %v", check.dir, name, err)
					}
					continue
				}
				for _, m := range check.markers {
					if bytes.Contains(raw, []byte(m)) {
						t.Fatalf("%s/%s still contains plaintext marker %q", check.dir, name, m)
					}
				}
			}
		}
	}

	// Dormant user's state.json.migrated must preserve recovery data and hold no plaintext markers.
	rawMigrated, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatalf("read state.json.migrated: %v", err)
	}
	for _, m := range []string{jsonNotifMarker, jsonDevMarker} {
		if bytes.Contains(rawMigrated, []byte(m)) {
			t.Fatalf("dormant state.json.migrated still contains plaintext marker %q", m)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawMigrated, &parsed); err != nil {
		t.Fatalf("unmarshal state.json.migrated: %v", err)
	}
	if parsed["lastCheckpoint"] != "77" {
		t.Fatalf("non-sensitive recovery field lost: %+v", parsed)
	}

	// Sealed DB rows must still decrypt cleanly if the dormant account is later opened.
	dormantStore, err := state.New(dormantDir)
	if err != nil {
		t.Fatalf("open dormant store after sweep: %v", err)
	}
	defer dormantStore.Close()
	if subs, err := dormantStore.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].Auth != dbNotifMarker {
		t.Fatalf("dormant subs after sweep = %+v, %v", subs, err)
	}
	if devs, err := dormantStore.ListNativeDevicesStrict(); err != nil || len(devs) != 1 || devs[0].Auth != dbDeviceMarker {
		t.Fatalf("dormant devs after sweep = %+v, %v", devs, err)
	}
}

func TestAppUpgradePushAuthSweepSurfacesFailureAndRetries(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	secretDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	t.Setenv("SECRET_DIR", secretDir)
	t.Setenv("TOTP_SECRET_KEY_FILE", "")

	accounts, err := users.LoadOrMigrate(context.Background(), configDir, filepath.Join(configDir, "admin.env"))
	if err != nil {
		t.Fatalf("LoadOrMigrate: %v", err)
	}
	dormant, err := accounts.Create(context.Background(), "dormant", "a-long-enough-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create dormant user: %v", err)
	}
	if _, err := accounts.Deactivate(dormant.ID); err != nil {
		t.Fatalf("deactivate dormant user: %v", err)
	}

	const marker = "retry-dormant-notif-marker-16b"
	dormantDir := filepath.Join(stateDir, "users", dormant.ID)
	seedDormantPlaintextStore(t, dormantDir, marker, "")

	// Force key loading to fail by pointing TOTP_SECRET_KEY_FILE under a regular file.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOTP_SECRET_KEY_FILE", filepath.Join(blocker, "totp-secret.key"))

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores succeeded despite push auth sweep failure")
	}
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept != "" {
		t.Fatalf("push_auth_swept_at recorded despite failure: %q", swept)
	}

	// Restore valid key config; next start must retry, seal the dormant store,
	// and record completion.
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	_, rootStore, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false)
	if err != nil {
		t.Fatalf("retry openStores: %v", err)
	}
	defer rootStore.Close()
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept == "" {
		t.Fatal("push_auth_swept_at not recorded after successful retry")
	}
	if raw := readRawAuthFromStateDB(t, dormantDir, "notifications", "endpoint", "https://push.example/dormant"); strings.Contains(raw, marker) || !strings.HasPrefix(raw, "kpps1:") {
		t.Fatalf("dormant notifications.auth not sealed after retry: %q", raw)
	}
}
