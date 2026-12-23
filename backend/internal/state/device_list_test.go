package state

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// deviceAccounts opens an account store per ID in one directory and says who holds a phone.
func deviceAccounts(t *testing.T, ids ...string) (stores map[string]*Store, holder func(device string) string, change func(string, ...any), schema func(string) string) {
	t.Helper()
	dbbackend.RequirePostgres(t)
	usersDir := filepath.Join(t.TempDir(), "users")
	stores = map[string]*Store{}
	for _, id := range ids {
		st, err := New(filepath.Join(usersDir, id))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		stores[id] = st
	}
	holder = func(device string) string {
		t.Helper()
		user, unfinished, err := dbbackend.DeviceAccount(t.Context(), usersDir, device)
		if err != nil {
			t.Fatal(err)
		}
		if unfinished {
			return "unfinished"
		}
		return user
	}
	change = func(statement string, args ...any) {
		t.Helper()
		tx, err := dbbackend.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err = tx.Exec(statement, args...); err == nil {
			err = tx.Commit()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	schema = func(id string) string {
		name, _, err := dbbackend.SchemaName(filepath.Join(usersDir, id, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	return stores, holder, change, schema
}

// Every way a phone's row comes and goes shows in the list, and one ID has one account.
func TestDeviceListFollowsTheAccounts(t *testing.T) {
	stores, holder, _, _ := deviceAccounts(t, "a", "b")
	a, b := stores["a"], stores["b"]
	add := func(st *Store, id, token string) error {
		return st.UpsertNativeDevice(NativeDevice{DeviceID: id, Platform: "android", PushToken: token, SecretHash: "h-" + id})
	}
	expect := func(step, device, want string) {
		t.Helper()
		if got := holder(device); got != want {
			t.Fatalf("%s: %s is held by %q, want %q", step, device, got, want)
		}
	}
	for range 2 { // the second is the same phone again
		if err := add(a, "one", "t1"); err != nil {
			t.Fatal(err)
		}
	}
	expect("paired", "one", "a")
	if err := add(b, "one", "t2"); !errors.Is(err, ErrDeviceElsewhere) {
		t.Fatalf("a second account took the ID: %v", err)
	}
	if d, err := b.ListNativeDevicesStrict(); err != nil || len(d) != 0 {
		t.Fatal("the refused phone was stored", d, err)
	}
	if err := add(a, "two", "t1"); err != nil { // same push token: it stays "one"
		t.Fatal(err)
	}
	expect("merged", "one", "a")
	expect("merged away", "two", "")
	if removed, err := a.RemoveNativeDevice("one"); err != nil || !removed {
		t.Fatal(removed, err)
	}
	expect("removed", "one", "")
	if err := add(b, "one", "t2"); err != nil {
		t.Fatal("a released ID is still taken:", err)
	}
	expect("paired by the other", "one", "b")
	if removed, err := b.RemoveNativeDeviceWithSecret("one", "h-one"); err != nil || !removed {
		t.Fatal(removed, err)
	}
	expect("removed with its secret", "one", "")
	if err := add(a, "three", "t3"); err != nil {
		t.Fatal(err)
	}
	if err := dbbackend.Remove(a.baseDir); err != nil {
		t.Fatal(err)
	}
	expect("account deleted", "three", "")

	// Two accounts at once: one of them.
	c, err := New(filepath.Join(filepath.Dir(b.baseDir), "c"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range 10 {
		id := fmt.Sprint("race-", i)
		var errs [2]error
		var wg sync.WaitGroup
		for n, st := range []*Store{b, c} {
			wg.Go(func() { errs[n] = add(st, id, fmt.Sprint(id, n)) })
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs[:]...), ErrDeviceElsewhere) {
			t.Fatal(id, errs)
		}
		for _, st := range []*Store{b, c} { // below the limit per account
			if _, err := st.RemoveNativeDevice(id); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A Mail account's database is prepared under another name and moved into place. Its first
// phone is known at once, without waiting for the background fill.
func TestDeviceListKnowsAPreparedAccount(t *testing.T) {
	stores, holder, _, _ := deviceAccounts(t, "a")
	usersDir := filepath.Dir(stores["a"].baseDir)
	stage := filepath.Join(filepath.Dir(usersDir), "preparing", "account")
	st, err := New(stage)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(usersDir, "new", "state.db")
	if err := dbbackend.Stage(t.Context(), map[string]string{filepath.Join(stage, "state.db"): target}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := dbbackend.Settle(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	if got := holder("nobody"); got != "" {
		t.Fatalf("the list is %q after a new account", got)
	}
	if st, err = New(filepath.Dir(target)); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNativeDevice(NativeDevice{DeviceID: "first", Platform: "android", PushToken: "t", SecretHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if got := holder("first"); got != "new" {
		t.Fatalf("the new account's phone is held by %q", got)
	}
}

// Accounts from before the list, or from an earlier version's server beside this one, are
// listed once. Where two already hold one ID, the later pairing keeps it.
func TestDeviceListIsFilled(t *testing.T) {
	stores, holder, change, schema := deviceAccounts(t, "a", "b", "c", "none")
	for id, at := range map[string]string{"a": "2026-01-02T00:00:00Z", "b": "2026-01-03T00:00:00Z", "c": "2026-01-01T00:00:00Z"} {
		if err := stores[id].UpsertNativeDevice(NativeDevice{DeviceID: "own-" + id, Platform: "android", PushToken: "o" + id}); err != nil {
			t.Fatal(err)
		}
		change(`DROP TRIGGER native_devices_owner ON ` + schema(id) + `.native_devices`)
		if err := stores[id].UpsertNativeDevice(NativeDevice{DeviceID: "same", Platform: "android", PushToken: "s" + id, RegisteredAt: at}); err != nil {
			t.Fatal(err)
		}
		change(`DELETE FROM kypost_catalog.devices WHERE schema=?`, schema(id))
		change(`UPDATE kypost_catalog.stores SET devices_tracked=false WHERE schema=?`, schema(id))
	}
	usersDir := filepath.Dir(stores["a"].baseDir)
	if got := holder("own-a"); got != "unfinished" {
		t.Fatalf("before the fill: %q", got)
	}
	var wg sync.WaitGroup
	for range 3 { // every server that starts
		wg.Go(func() {
			if left, err := dbbackend.TrackDevices(t.Context(), usersDir, true); left != 0 || err != nil {
				t.Error(left, err)
			}
		})
	}
	wg.Wait()
	for device, want := range map[string]string{"own-a": "a", "own-b": "b", "own-c": "c", "same": "b", "never": ""} {
		if got := holder(device); got != want {
			t.Errorf("%s is held by %q, want %q", device, got, want)
		}
	}
	// The one that lost it keeps its row until its owner removes it, which must not end the other's.
	if _, err := stores["a"].RemoveNativeDevice("same"); err != nil {
		t.Fatal(err)
	}
	if got := holder("same"); got != "b" {
		t.Fatalf("removing the losing row left the ID with %q", got)
	}
	if err := stores["a"].UpsertNativeDevice(NativeDevice{DeviceID: "own-b", Platform: "android", PushToken: "x"}); !errors.Is(err, ErrDeviceElsewhere) {
		t.Fatal("not guarded after the fill:", err)
	}
}

// A move to PostgreSQL copies past the trigger, and undoing it leaves nothing behind.
func TestImportListsThePhones(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	dbbackend.FreshDatabaseForTest(t)
	file := filepath.Join(t.TempDir(), "state.db")
	if err := createSQLite(file); err != nil {
		t.Fatal(err)
	}
	src, err := dbbackend.OpenSQLiteFile(file, "")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if err := insertDevice(src, "", NativeDevice{DeviceID: "moved", Platform: "android", PushToken: "t", RegisteredAt: "2026-01-01T00:00:00Z"}, 0); err != nil {
		t.Fatal(err)
	}
	const rel = "state/users/a/state.db"
	usersDir := filepath.Join(config.StateDir(), "users")
	expect := func(step, want string) {
		t.Helper()
		if got, unfinished, err := dbbackend.DeviceAccount(t.Context(), usersDir, "moved"); err != nil || unfinished || got != want {
			t.Fatalf("%s: held by %q (unfinished %v, %v), want %q", step, got, unfinished, err, want)
		}
	}
	empty, err := dbbackend.Open(filepath.Join(usersDir, "a", "state.db"), dbbackend.Options{Kind: Kind, DDL: pgSchema, Create: true}) // the account's empty store is there already
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	tx, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := dbbackend.ImportSQLite(t.Context(), tx, rel, Kind, src); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	expect("moved", "a")
	if err := dbbackend.Undo(t.Context(), []string{rel}, map[string]map[string]int64{rel: {}}); err != nil {
		t.Fatal(err)
	}
	expect("undone", "")
}
