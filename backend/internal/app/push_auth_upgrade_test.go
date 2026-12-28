package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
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
		db, err = dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind, Create: false})
		if errors.Is(err, dbbackend.ErrNotFound) {
			return ""
		}
	} else {
		if _, statErr := os.Stat(filepath.Join(dir, "state.db")); errors.Is(statErr, os.ErrNotExist) {
			return ""
		}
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
		db, err = dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{Kind: state.Kind, Create: false})
		if errors.Is(err, dbbackend.ErrNotFound) {
			return ""
		}
	} else {
		if _, statErr := os.Stat(filepath.Join(dir, "state.db")); errors.Is(statErr, os.ErrNotExist) {
			return ""
		}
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

// startUntilSwept opens and closes the stores as starts do, until completion of the sweep is
// recorded. On PostgreSQL other packages' tests share the database, and a transaction of theirs
// may rightly hold up a table rewrite until a later start. Nothing else waits for them, so the
// first start must seal every row and the accounts' local files (none of fileSecrets left), and
// only a missing rewrite excuses a missing record. With SQLite one start has to do.
func startUntilSwept(t *testing.T, logger *logging.Logger, configDir, stateDir string, fileSecrets ...string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		_, rootStore, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false)
		if err != nil {
			t.Fatalf("openStores: %v", err)
		}
		_ = rootStore.Close()
		for _, secret := range fileSecrets {
			files, err := filepath.Glob(filepath.Join(stateDir, "users", "*", "state.json.migrated"))
			if err != nil || len(files) == 0 {
				t.Fatalf("no state.json.migrated to check: %v", err)
			}
			for _, file := range files {
				if raw, err := os.ReadFile(file); err != nil || bytes.Contains(raw, []byte(secret)) {
					t.Fatalf("%s not sealed by the first start: %v", file, err)
				}
			}
		}
		if readMetaFromStateDB(t, stateDir, "push_auth_swept_at") != "" {
			return
		}
		if !dbbackend.Postgres() || time.Now().After(deadline) {
			t.Fatal("push_auth_swept_at was never recorded")
		}
		requireRewriteHeldUp(t, stateDir)
	}
}

// requireRewriteHeldUp fails unless every push auth row is sealed and a table rewrite is all
// that a start left open.
func requireRewriteHeldUp(t *testing.T, stateDir string) {
	t.Helper()
	paths, err := dbbackend.StoresUnder(context.Background(), state.Kind, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	open := 0
	for _, path := range paths {
		db, err := dbbackend.Open(path, dbbackend.Options{Kind: state.Kind, Create: false})
		if err != nil {
			t.Fatal(err)
		}
		var plain, rewritten int
		err = db.QueryRow(`SELECT (SELECT COUNT(*) FROM notifications WHERE auth <> '' AND auth NOT LIKE 'kpps1:%')
			+ (SELECT COUNT(*) FROM native_devices WHERE auth <> '' AND auth NOT LIKE 'kpps1:%'),
			(SELECT COUNT(*) FROM meta WHERE key = 'push_auth_rewritten_at')`).Scan(&plain, &rewritten)
		_ = db.Close()
		if err != nil || plain != 0 {
			t.Fatalf("%s: %d rows not sealed by the first start: %v", path, plain, err)
		}
		if rewritten == 0 {
			open++
		}
	}
	if open == 0 {
		t.Fatalf("all %d stores rewritten, but push_auth_swept_at not recorded", len(paths))
	}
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
	startUntilSwept(t, logger, configDir, stateDir, jsonNotifMarker, jsonDevMarker)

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
	startUntilSwept(t, logger, configDir, stateDir)
	if raw := readRawAuthFromStateDB(t, dormantDir, "notifications", "endpoint", "https://push.example/dormant"); strings.Contains(raw, marker) || !strings.HasPrefix(raw, "kpps1:") {
		t.Fatalf("dormant notifications.auth not sealed after retry: %q", raw)
	}
}

func TestAppStartupRefusesEmptySecretDirWhenSealedPushAuthExists(t *testing.T) {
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
	u1, err := accounts.Create(context.Background(), "sealed-user", "a-long-enough-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create user 1: %v", err)
	}
	u2, err := accounts.Create(context.Background(), "plain-user", "a-long-enough-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create user 2: %v", err)
	}

	seedDormantPlaintextStore(t, filepath.Join(stateDir, "users", u1.ID), "u1-sealed-marker-16b", "")

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	// First boot seals u1 under secretDir and records push_auth_swept_at.
	startUntilSwept(t, logger, configDir, stateDir)

	// Case A: Restart with empty SECRET_DIR even though push_auth_swept_at is already set.
	emptySecrets := t.TempDir()
	t.Setenv("SECRET_DIR", emptySecrets)
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	keyPath := filepath.Join(emptySecrets, "totp-secret.key")

	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores succeeded with empty SECRET_DIR while sealed push auth exists")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("openStores minted %s during empty SECRET_DIR startup (stat err=%v)", keyPath, err)
	}

	// Case B: Mixed state (u1 sealed, u2 plaintext, sweep marker absent) must also
	// refuse startup without minting a fresh key for u2.
	t.Setenv("SECRET_DIR", secretDir)
	seedDormantPlaintextStore(t, filepath.Join(stateDir, "users", u2.ID), "u2-plain-marker-16b", "")
	var db *sql.DB
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(filepath.Join(stateDir, "state.db"), dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(filepath.Join(stateDir, "state.db"), "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM meta WHERE key = 'push_auth_swept_at'`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	emptySecrets2 := t.TempDir()
	t.Setenv("SECRET_DIR", emptySecrets2)
	keyPath2 := filepath.Join(emptySecrets2, "totp-secret.key")
	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores succeeded on mixed sealed/plaintext stores with empty SECRET_DIR")
	}
	if _, err := os.Stat(keyPath2); !os.IsNotExist(err) {
		t.Fatalf("openStores minted %s and mixed keys on empty SECRET_DIR (stat err=%v)", keyPath2, err)
	}
}

func TestAppUpgradePushAuthSweepRejectsMalformedMigrationFileAndRetriesAfterRepair(t *testing.T) {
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
	dormantDir := filepath.Join(stateDir, "users", dormant.ID)
	if err := os.MkdirAll(dormantDir, 0o700); err != nil {
		t.Fatal(err)
	}
	migratedPath := filepath.Join(dormantDir, "state.json.migrated")

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}

	// Subcase 1: Malformed top-level JSON (with key absent — preflight rejects).
	if err := os.WriteFile(migratedPath, []byte(`{"notifications":[{"endpoint":"e1","auth":"leaked"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores silently skipped malformed JSON state.json.migrated")
	}
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept != "" {
		t.Fatalf("push_auth_swept_at recorded despite malformed JSON: %q", swept)
	}

	// Provision a valid totp-secret.key so preflight passes and SealAllPushAuth
	// itself exercises sealMigratedStateFile against root state.db.
	if _, err := cryptutil.LoadOrCreateKey(filepath.Join(secretDir, "totp-secret.key")); err != nil {
		t.Fatal(err)
	}

	// Subcase 2: Valid outer JSON with malformed notifications array.
	if err := os.WriteFile(migratedPath, []byte(`{"lastCheckpoint":"5","notifications":"not-an-array"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores silently skipped malformed notifications array in state.json.migrated")
	}
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept != "" {
		t.Fatalf("push_auth_swept_at recorded despite malformed notifications array: %q", swept)
	}

	// Subcase 3: Valid array with malformed auth field type.
	if err := os.WriteFile(migratedPath, []byte(`{"notifications":[{"endpoint":"e1","auth":12345}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false); err == nil {
		_ = st.Close()
		t.Fatal("openStores silently skipped malformed auth field in state.json.migrated")
	}
	if swept := readMetaFromStateDB(t, stateDir, "push_auth_swept_at"); swept != "" {
		t.Fatalf("push_auth_swept_at recorded despite malformed auth field: %q", swept)
	}

	// Repair the file and retry: must succeed, seal plaintext, and record completion.
	const repairedSecret = "repaired-migrated-auth-secret-16b"
	repaired, err := json.MarshalIndent(map[string]any{
		"lastCheckpoint": "5",
		"notifications": []map[string]any{
			{"endpoint": "https://push.example/repaired", "auth": repairedSecret, "p256dh": "pk"},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(migratedPath, repaired, 0o600); err != nil {
		t.Fatal(err)
	}

	startUntilSwept(t, logger, configDir, stateDir, repairedSecret)
	raw, err := os.ReadFile(migratedPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(repairedSecret)) {
		t.Fatalf("repaired state.json.migrated still contains plaintext %q", repairedSecret)
	}
	if !bytes.Contains(raw, []byte("kpps1:")) {
		t.Fatalf("repaired state.json.migrated was not sealed: %s", string(raw))
	}
}

func TestAppUpgradePushAuthSweepsLocalLegacyFilesDespiteSharedMarker(t *testing.T) {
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
	u, err := accounts.Create(context.Background(), "hostlocal", "a-long-enough-user-password", users.RoleUser)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	// First host completes the sweep and writes the shared push_auth_swept_at marker.
	startUntilSwept(t, logger, configDir, stateDir)

	// Simulate a second host starting against the same shared DB marker while
	// holding its own host-local legacy state.json.migrated files.
	const (
		userSecret = "host-local-user-auth-secret-16b"
		rootSecret = "host-local-root-auth-secret-16b"
	)
	userDir := filepath.Join(stateDir, "users", u.ID)
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	userMigrated := filepath.Join(userDir, "state.json.migrated")
	userPayload, err := json.MarshalIndent(map[string]any{
		"nativeDevices": []map[string]any{
			{"deviceId": "dev-local", "platform": "android", "auth": userSecret},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userMigrated, userPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	rootMigrated := filepath.Join(stateDir, "state.json.migrated")
	rootPayload, err := json.MarshalIndent(map[string]any{
		"notifications": []map[string]any{
			{"endpoint": "https://push.example/root-local", "auth": rootSecret},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootMigrated, rootPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	_, st2, err := openStores(logger, configDir, stateDir, config.UserNotificationSettings{}, false)
	if err != nil {
		t.Fatalf("second host openStores: %v", err)
	}
	defer st2.Close()

	for _, tc := range []struct {
		path   string
		secret string
	}{
		{userMigrated, userSecret},
		{rootMigrated, rootSecret},
	} {
		raw, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(tc.secret)) {
			t.Fatalf("%s still contains plaintext %q despite local sweep", tc.path, tc.secret)
		}
		if !bytes.Contains(raw, []byte("kpps1:")) {
			t.Fatalf("%s was not sealed: %s", tc.path, string(raw))
		}
	}
}
