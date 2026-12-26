//go:build linux

package backup

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/capsule"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func seedRestoreDevice(t *testing.T, st *state.Store, userID string) string {
	t.Helper()
	if err := st.UpsertNativeDevice(state.NativeDevice{DeviceID: "old-device", UserID: userID, Platform: "android", PushToken: "old-push-token", MFAApprover: true, SecretHash: users.HashDeviceSecret("old-device-secret")}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push.example.test/old-browser", Auth: "old-auth", P256DH: "old-public-key"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCheckpoint("retained-checkpoint"); err != nil {
		t.Fatal(err)
	}
	subscriber, err := st.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatal(err)
	}
	return subscriber
}

func TestNativeRestoreRevokesDevicesAndPairingPreservesMailAndLegacy(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "opens an extracted capsule's SQLite files as live stores; restore into Postgres is TestPostgresCapsuleRoundTrips")
	ctx := context.Background()
	s, u := nativeService(t)
	assignment, _, err := sso.NewLifecycleStore(s.dirs.Config).NativeAssignment(u.NativeMailboxIssuer, u.SSOSub)
	if err != nil {
		t.Fatal(err)
	}
	account := filepath.Join(s.dirs.State, "users", u.ID)
	st, err := state.OpenNative(account, u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	oldSubscriber := seedRestoreDevice(t, st, u.ID)
	installStore, err := state.New(s.dirs.State)
	if err != nil {
		t.Fatal(err)
	}
	defer installStore.Close()
	contactBytes := []byte(`{"contacts":[{"uid":"retained-contact","fn":"Retained contact","rev":1,"createdAt":"2026-10-03T00:00:00Z","updatedAt":"2026-10-03T00:00:00Z"}],"seq":1}`)
	if err := os.WriteFile(filepath.Join(account, "contacts.json"), contactBytes, 0600); err != nil {
		t.Fatal(err)
	}
	legacy := users.User{ID: "legacy", Username: "legacy", Role: users.RoleUser, Active: true}
	// Signs in through KyIdentity and has no native mailbox.
	linked := users.User{ID: "linked", Username: "linked", Role: users.RoleUser, Active: true, SSOSub: "subject-linked", SSOIssuer: u.NativeMailboxIssuer}
	hash, err := users.HashPassword(ctx, "historical-carddav-password")
	if err != nil {
		t.Fatal(err)
	}
	davBytes, err := json.Marshal(map[string]string{"hash": hash, "createdAt": "2026-10-03T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{u.ID, legacy.ID, linked.ID} {
		dir := filepath.Join(s.dirs.Config, "users", id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "carddav-auth.json"), davBytes, 0600); err != nil {
			t.Fatal(err)
		}
	}
	legacyStore, err := state.New(filepath.Join(s.dirs.State, "users", legacy.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer legacyStore.Close()
	legacySubscriber := seedRestoreDevice(t, legacyStore, legacy.ID)
	linkedStore, err := state.New(filepath.Join(s.dirs.State, "users", linked.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer linkedStore.Close()
	linkedSubscriber := seedRestoreDevice(t, linkedStore, linked.ID)
	for id, store := range map[string]*state.Store{u.ID: st, legacy.ID: legacyStore, linked.ID: linkedStore} {
		if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone-of-" + id, UserID: id, Platform: "android", SecretHash: users.HashDeviceSecret("old-device-secret")}); err != nil {
			t.Fatal(err)
		}
	}
	userBytes, err := json.Marshal(map[string]any{"users": []users.User{u, legacy, linked}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dirs.Config, "users.json"), userBytes, 0600); err != nil {
		t.Fatal(err)
	}
	mail, err := mailbox.OpenExisting(filepath.Join(account, "mailbox"), assignment.Owner, assignment.Limits, assignment.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer mail.Close()
	raw := []byte("From: sender@outside.test\r\nTo: one@example.test\r\nSubject: retained ciphertext\r\nContent-Type: application/pgp-encrypted\r\n\r\nopaque original bytes\x00\r\n")
	receipt := mailbox.Receipt{Gateway: "maddy", Delivery: "retained-delivery", Sender: "sender@outside.test", Recipients: []mailbox.Recipient{{Address: "one@example.test", Generation: assignment.Revision}}}
	id, err := mail.Import(ctx, receipt, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	key := pinTestKey(t, s)
	result, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(result.LocalPath)
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "recovered")
	if _, _, err := capsule.Open(sealed, key, restored); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(restored, "config/users", u.ID, "carddav-auth.json")); err != nil || !bytes.Equal(b, davBytes) {
		t.Fatal("sealed fixture lacks historical CardDAV credential", err)
	}
	liveGeneration := mail.MessageReferenceGeneration()
	priorGeneration := liveGeneration
	priorEpoch := "11111111-1111-4111-8111-111111111111"
	holdPath := filepath.Join(restored, "state", sso.NativeRestoreHoldFile)
	if err := os.WriteFile(holdPath, []byte(`{"version":1,"epoch":"`+priorEpoch+`","reason":"historical hold"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Two passes prove interruption/retry convergence; neither restores trust.
	for range 2 {
		if native, err := QuarantineNativeRestore(restored); !native || err != nil {
			t.Fatal(native, err)
		}
		data, err := os.ReadFile(holdPath)
		if err != nil {
			t.Fatal(err)
		}
		var hold struct {
			Epoch string `json:"epoch"`
		}
		if err := json.Unmarshal(data, &hold); err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(hold.Epoch) || hold.Epoch == priorEpoch {
			t.Fatal("restore reused or omitted its epoch")
		}
		priorEpoch = hold.Epoch
		rotated, err := mailbox.OpenExisting(filepath.Join(restored, "state/users", u.ID, "mailbox"), assignment.Owner, assignment.Limits, assignment.Source)
		if err != nil {
			t.Fatal(err)
		}
		gotGeneration := rotated.MessageReferenceGeneration()
		if err := rotated.Close(); err != nil {
			t.Fatal(err)
		}
		if gotGeneration == "" || gotGeneration == priorGeneration {
			t.Fatal("restore did not rotate native reference generation")
		}
		priorGeneration = gotGeneration
	}
	if !errors.Is(sso.RequireNativeRestoreReleased(filepath.Join(restored, "state")), sso.ErrNativeRestoreHold) {
		t.Fatal("credential revocation released native hold")
	}
	if _, err := os.Lstat(filepath.Join(restored, "config/users", u.ID, "carddav-auth.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native restored CardDAV credential retained", err)
	}
	for _, path := range []string{
		filepath.Join(restored, "config/users", legacy.ID, "carddav-auth.json"),
		filepath.Join(s.dirs.Config, "users", u.ID, "carddav-auth.json"),
	} {
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, davBytes) {
			t.Fatal("legacy or original CardDAV credential changed", path, err)
		}
	}
	restoredAccount := filepath.Join(restored, "state/users", u.ID)
	if b, err := os.ReadFile(filepath.Join(restoredAccount, "contacts.json")); err != nil || !bytes.Equal(b, contactBytes) {
		t.Fatal("credential revocation changed contacts", err)
	}
	restoredState, err := state.OpenNative(restoredAccount, u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredState.Close()
	if _, ok, err := restoredState.GetNativeDevice("old-device"); err != nil || ok {
		t.Fatal("restored credential/MFA device still resolves")
	}
	checkpoint, err := restoredState.Checkpoint()
	if err != nil || checkpoint != "retained-checkpoint" {
		t.Fatal("restored checkpoint changed", checkpoint, err)
	}
	subs, err := restoredState.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 0 || restoredState.SubscriberID() == oldSubscriber || restoredState.SubscriberID() == "" {
		t.Fatal("restored targets/token authority or checkpoint", subs, err)
	}
	restoredLegacy, err := state.New(filepath.Join(restored, "state/users", legacy.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer restoredLegacy.Close()
	if _, ok, err := restoredLegacy.GetNativeDevice("old-device"); err != nil || !ok || restoredLegacy.SubscriberID() != legacySubscriber {
		t.Fatal("legacy restore credentials changed")
	}
	requireRestoredDevicesGone(t, restored, linked.ID, linkedSubscriber)
	// A note per removed phone, still the first after two passes; none for the phone that stays.
	install, err := state.New(filepath.Join(restored, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer install.Close()
	for _, id := range []string{u.ID, linked.ID, legacy.ID} {
		note, ok, err := install.GetRevokedNativeDevice(ctx, "phone-of-"+id, time.Now())
		if err != nil || ok != (id != legacy.ID) || ok && (note.UserID != id || !note.SignInAgain || note.SecretHash != users.HashDeviceSecret("old-device-secret")) {
			t.Fatalf("the note for %s: %+v %v %v", id, note, ok, err)
		}
	}
	restoredMail, err := mailbox.OpenExisting(filepath.Join(restoredAccount, "mailbox"), assignment.Owner, assignment.Limits, assignment.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredMail.Close()
	got, err := restoredMail.Raw(ctx, "INBOX", id)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("credential revocation changed retained mail", err)
	}
	if repeated, err := restoredMail.Import(ctx, receipt, bytes.NewReader(raw)); err != nil || repeated != id {
		t.Fatal("credential revocation changed receiving receipt", repeated, err)
	}
	gotUsers, err := os.ReadFile(filepath.Join(restored, "config/users.json"))
	if err != nil || !bytes.Equal(gotUsers, userBytes) {
		t.Fatal("account/key material document changed", err)
	}
	liveAgain, err := mailbox.OpenExisting(filepath.Join(account, "mailbox"), assignment.Owner, assignment.Limits, assignment.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer liveAgain.Close()
	if liveAgain.MessageReferenceGeneration() != liveGeneration {
		t.Fatal("restore mutated live reference generation")
	}
	if _, ok, err := st.GetNativeDevice("old-device"); err != nil || !ok || st.SubscriberID() != oldSubscriber {
		t.Fatal("backup collection revoked live credentials")
	}
}

func TestNativeRestoreDeviceRevocationSourceFenceAndAtomicFailure(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "edits staged SQLite files")
	t.Chdir(t.TempDir())
	source := "native:" + strings.Repeat("1", 64)
	st, err := state.NewNative("account", source)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	before := seedRestoreDevice(t, st, "one")
	path := filepath.Join("account", "state.db")
	if err := revokeRestoredDeviceCredentials(path, "native:"+strings.Repeat("2", 64)); !errors.Is(err, state.ErrMailSource) {
		t.Fatal("foreign source admitted", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TRIGGER fail_rotation BEFORE UPDATE ON meta WHEN NEW.key='subscriber_id' BEGIN SELECT RAISE(ABORT,'injected storage refusal'); END"); err != nil {
		t.Fatal(err)
	}
	if err := revokeRestoredDeviceCredentials(path, source); err == nil {
		t.Fatal("failed rotation reported success")
	}
	subs, err := st.ListNotificationSubscriptionsStrict()
	if _, ok, devErr := st.GetNativeDevice("old-device"); devErr != nil || !ok || st.SubscriberID() != before || err != nil || len(subs) != 1 {
		t.Fatal("failed revocation partially committed", err)
	}
	if _, err := db.Exec("DROP TRIGGER fail_rotation"); err != nil {
		t.Fatal(err)
	}
	if err := revokeRestoredDeviceCredentials(path, source); err != nil {
		t.Fatal("relative path revocation failed", err)
	}
	if _, ok, err := st.GetNativeDevice("old-device"); err != nil || ok || st.SubscriberID() == before {
		t.Fatal("successful revocation retained authority")
	}
	// A file that a new start would import goes the same way.
	writeLegacyState(t, "account")
	if err := revokeRestoredDeviceCredentials(path, source); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile("account/state.json"); err != nil || strings.Contains(string(raw), "old-") {
		t.Fatalf("the old file still has credentials: %v %s", err, raw)
	}
	missing := filepath.Join("account", "missing.db")
	if err := revokeRestoredDeviceCredentials(missing, source); err == nil {
		t.Fatal("missing account state adopted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("missing account state recreated", err)
	}
}

func requireRestoredDevicesGone(t *testing.T, restored, id, oldSubscriber string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(restored, "config/users", id, "carddav-auth.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: the restored app password stays: %v", id, err)
	}
	st, err := state.New(filepath.Join(restored, "state/users", id))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, ok, err := st.GetNativeDevice("old-device"); err != nil || ok {
		t.Errorf("%s: the restored device stays: %v", id, err)
	}
	if subs, err := st.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 0 {
		t.Errorf("%s: restored notification targets stay: %v %v", id, subs, err)
	}
	if got := st.SubscriberID(); got == "" || got == oldSubscriber {
		t.Errorf("%s: a restored pairing token still counts", id)
	}
	if checkpoint, err := st.Checkpoint(); err != nil || checkpoint != "retained-checkpoint" {
		t.Errorf("%s: the checkpoint changed: %q %v", id, checkpoint, err)
	}
}

// writeLegacyState writes what a server from before state.db kept for an account. The import
// takes keys in any case.
func writeLegacyState(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"state.json": `{"lastCheckpoint":"retained-checkpoint","processed":{"m1":"2026-10-03T00:00:00Z"},"pullSeq":9007199254740993,"subscriberId":"old-subscriber",
 "notifications":[{"endpoint":"https://push.example.test/old-browser","auth":"old-auth","p256dh":"old-public-key"}],
 "NativeDevices":[{"deviceId":"old-device","platform":"android","pushToken":"old-push-token","mfaApprover":true}]}`,
		"decisions.json": `[{"messageId":"m1","sender":"a@example.test","label":"INBOX","status":"done","atUtc":"2026-10-03T00:00:00Z"}]`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRestoreRevokesDevicesInLegacyState: an account last opened before state.db has them in
// state.json, which the first start after the restore imports.
func TestRestoreRevokesDevicesInLegacyState(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "edits staged SQLite files")
	dir := t.TempDir()
	body, err := json.Marshal(map[string]any{"users": []users.User{{ID: "never", SSOSub: "a", Role: users.RoleAdmin, Active: true}, {ID: "halfway", SSOSub: "b"}, {ID: "local"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config/users.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	// halfway: a start that stopped between creating state.db and the import.
	st, err := state.New(filepath.Join(dir, "state/users/halfway"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state/users/halfway/state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM meta WHERE key='json_migrated_at'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	for _, d := range []string{"", "users/never", "users/halfway", "users/local"} {
		writeLegacyState(t, filepath.Join(dir, "state", d))
	}
	for range 2 {
		if native, err := QuarantineNativeRestore(dir); native || err != nil {
			t.Fatal(native, err)
		}
	}
	// The install's own file, which a start copies to never, the first administrator.
	if raw, err := os.ReadFile(filepath.Join(dir, "state/state.json")); err != nil || strings.Contains(string(raw), "old-") || !strings.Contains(string(raw), "9007199254740993") {
		t.Errorf("the install's state.json: %v %s", err, raw)
	}
	for _, id := range []string{"never", "halfway"} {
		if st, err = state.New(filepath.Join(dir, "state/users", id)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetOrCreateSubscriberID(); err != nil { // as the first pairing does
			t.Fatal(err)
		}
		decisions, err := st.DecisionsStrict(10)
		if err != nil || len(decisions) != 1 || st.ProcessedSince(time.Unix(0, 0)) != 1 {
			t.Errorf("%s: the restore lost something else: %v %v", id, decisions, err)
		}
		_ = st.Close()
		requireRestoredDevicesGone(t, dir, id, "old-subscriber")
	}
	if st, err = state.New(filepath.Join(dir, "state/users/local")); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, ok, err := st.GetNativeDevice("old-device"); err != nil || !ok || st.SubscriberID() != "old-subscriber" {
		t.Error("a local account's devices changed:", ok, err)
	}
}

// TestRestoreKeepsTheInstallsDevicesForALocalHeir: the install's own state.json loses them only
// with the administrator a start would give it to.
func TestRestoreKeepsTheInstallsDevicesForALocalHeir(t *testing.T) {
	linked := users.User{ID: "linked", Username: "a", SSOSub: "subject", Role: users.RoleAdmin, Active: true, CreatedAt: "2026-02-01T00:00:00Z"}
	local := users.User{ID: "local", Username: "b", Role: users.RoleAdmin, Active: true, CreatedAt: "2026-01-01T00:00:00Z"}
	same, off, native := local, local, linked
	same.CreatedAt = linked.CreatedAt // of the same second, the first by name
	off.Active = false
	native.ID, native.CreatedAt = "native", local.CreatedAt
	native.NativeMailboxIssuer, native.NativeMailboxSource = "https://id.example.test", "source"
	for name, tc := range map[string]struct {
		accounts []users.User
		kept     bool
	}{
		"a local administrator inherits it":  {[]users.User{linked, local}, true},
		"a linked administrator inherits it": {[]users.User{off, linked}, false},
		"the first by name is linked":        {[]users.User{same, linked}, false},
		"nobody inherits it":                 {[]users.User{linked, native}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			body, err := json.Marshal(map[string]any{"users": tc.accounts})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dir, "config"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config/users.json"), body, 0600); err != nil {
				t.Fatal(err)
			}
			writeLegacyState(t, filepath.Join(dir, "state"))
			if err := fenceRestoredLinkedAccounts(dir); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "state/state.json"))
			if kept := strings.Contains(string(raw), "old-device"); err != nil || kept != tc.kept || kept != strings.Contains(string(raw), "old-subscriber") {
				t.Errorf("the devices are kept: %v, want %v: %v %s", kept, tc.kept, err, raw)
			}
		})
	}
}

// TestRestoreRevokesDevicesOfLinkedAccounts: a restore without native mail clears them too,
// and one that cannot is not published.
func TestRestoreRevokesDevicesOfLinkedAccounts(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "edits staged SQLite files")
	dir := t.TempDir()
	accounts := []users.User{{ID: "linked", Username: "linked", SSOSub: "subject"}, {ID: "local", Username: "local"},
		// After a change of identity provider: one signs in with a password, one not at all.
		{ID: "unlinked", Username: "unlinked", SSOSub: "former", SSOLinkRevokedAt: 1, PasswordHash: "hash"}, {ID: "cut-off", Username: "cut-off", SSOSub: "former-2", SSOLinkRevokedAt: 1},
		{ID: "never-opened", Username: "never-opened", SSOSub: "other"}, {ID: "older", Username: "older", SSOSub: "earlier"}}
	subscribers := map[string]string{}
	for _, id := range []string{"linked", "local", "unlinked", "cut-off", "older"} {
		st, err := state.New(filepath.Join(dir, "state/users", id))
		if err != nil {
			t.Fatal(err)
		}
		subscribers[id] = seedRestoreDevice(t, st, id)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "config/users", id), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config/users", id, "carddav-auth.json"), []byte(`{"hash":"old"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	body, err := json.Marshal(map[string]any{"users": accounts})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config/users.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	install, err := state.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := install.Close(); err != nil {
		t.Fatal(err)
	}
	// A backup from before a paired device had these columns restores all the same.
	older, err := sql.Open("sqlite", filepath.Join(dir, "state/users/older/state.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"sso_issuer", "sso_client_id", "sso_subject", "sso_sid", "sso_issued_at", "expires_at", "book_org", "hard_expires_at", "native_signin"} {
		if _, err := older.Exec(`ALTER TABLE native_devices DROP COLUMN ` + column); err != nil {
			t.Fatal(err)
		}
	}
	if err := older.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if native, err := QuarantineNativeRestore(dir); native || err != nil {
			t.Fatal(native, err)
		}
	}
	for _, id := range []string{"linked", "cut-off", "older"} {
		requireRestoredDevicesGone(t, dir, id, subscribers[id])
	}
	if install, err = state.New(filepath.Join(dir, "state")); err != nil {
		t.Fatal(err)
	}
	defer install.Close()
	if note, ok, err := install.GetRevokedNativeDevice(t.Context(), "old-device", time.Now()); err != nil || !ok || note.UserID != "linked" || !note.SignInAgain {
		t.Errorf("the note of the linked account's device: %+v %v %v", note, ok, err)
	}
	for _, id := range []string{"local", "unlinked"} {
		st, err := state.New(filepath.Join(dir, "state/users", id))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if _, ok, err := st.GetNativeDevice("old-device"); err != nil || !ok || st.SubscriberID() != subscribers[id] {
			t.Errorf("%s: a local account's devices changed: %v %v", id, ok, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "config/users", id, "carddav-auth.json")); err != nil {
			t.Errorf("%s: a local account's app password changed: %v", id, err)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, "state/users/linked/state.db"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := QuarantineNativeRestore(dir); err == nil {
		t.Error("a restore whose devices could not be removed was accepted")
	}
}
