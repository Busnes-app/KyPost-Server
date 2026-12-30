package state

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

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
	if err := dbbackend.Remove(t.Context(), a.baseDir); err != nil {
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
	if err := dbbackend.Stage(t.Context(), map[string]string{filepath.Join(stage, "state.db"): target}, nil, func() error { return nil }); err != nil {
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
		unlist(change, schema(id))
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

// unlist puts an account back to before the list, as an earlier version leaves it.
func unlist(change func(string, ...any), schemas ...string) {
	for _, schema := range schemas {
		change(`DROP TRIGGER IF EXISTS native_devices_owner ON ` + schema + `.native_devices`)
		change(`DELETE FROM kypost_catalog.devices WHERE schema=?`, schema)
		change(`DELETE FROM kypost_catalog.devices_unlisted WHERE schema=?`, schema) // with the mark of a failed try
		change(`UPDATE kypost_catalog.stores SET path=path WHERE schema=?`, schema)
	}
}

// An account that somebody holds, its own tables and its row in the catalog, stops neither
// the others nor its hour.
func TestDeviceListPassesAHeldAccount(t *testing.T) {
	stores, holder, change, schema := deviceAccounts(t, "a", "b", "c")
	for id, st := range stores {
		if err := st.UpsertNativeDevice(NativeDevice{DeviceID: "own-" + id, Platform: "android", PushToken: id}); err != nil {
			t.Fatal(err)
		}
	}
	unlist(change, schema("a"), schema("b"), schema("c"))
	usersDir := filepath.Dir(stores["a"].baseDir)

	held, err := dbbackend.Begin(t.Context()) // it has the catalog's writer lock too
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback() }()
	if _, err := held.Exec(`SELECT 1 FROM kypost_catalog.stores WHERE schema=? FOR UPDATE`, schema("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := held.Exec(`LOCK TABLE ` + schema("a") + `.native_devices IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	// An account waits half a second for its table, which anything can hold for a moment (a
	// vacuum, say), and is tried again.
	track := func(when string, want int) {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; {
			start := time.Now()
			left, err := dbbackend.TrackDevices(t.Context(), usersDir, true)
			if took := time.Since(start); err != nil || took > 10*time.Second || left != want && start.After(end) {
				t.Fatalf("%s: %d left, %v, after %s; want %d", when, left, err, took, want)
			}
			if left == want {
				return
			}
		}
	}
	track("a held account", 1)
	for device, want := range map[string]string{"own-b": "b", "own-c": "c", "own-a": "unfinished"} {
		if got := holder(device); got != want {
			t.Errorf("%s is held by %q, want %q", device, got, want)
		}
	}
	// The hour runs while the row is still held, and nobody has to write to it at its end.
	notes, err := dbbackend.Pool(schema("b"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer notes.Close()
	res, err := notes.Exec(`UPDATE kypost_catalog.devices_unlisted SET until=until-interval '61 minutes' WHERE schema=? AND failed`, schema("a"))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatal("it was not noted that it failed")
	}
	if got := holder("own-a"); got != "" {
		t.Fatalf("an hour later: %q", got)
	}
	track("still held", 1)
	if err := held.Rollback(); err != nil {
		t.Fatal(err)
	}
	track("free again", 0)
	if got := holder("own-a"); got != "a" {
		t.Fatalf("free again: %q", got)
	}
}

// The wait for an account ends an hour after it was entered, also when nothing can be written
// to its row. An account nobody has tried yet gets a new hour from a server that starts.
func TestDeviceListWaitEndsByItself(t *testing.T) {
	stores, holder, change, schema := deviceAccounts(t, "a", "b")
	unlist(change, schema("a"), schema("b"))
	usersDir := filepath.Dir(stores["a"].baseDir)
	change(`UPDATE kypost_catalog.devices_unlisted SET until=until-interval '1 hour'+interval '3 seconds' WHERE schema=?`, schema("a"))
	held, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback() }()
	if _, err := held.Exec(`SELECT 1 FROM kypost_catalog.devices_unlisted WHERE schema=? FOR UPDATE`, schema("a")); err != nil {
		t.Fatal(err)
	}
	if got := holder("x"); got != "unfinished" {
		t.Fatalf("both accounts to list: %q", got)
	}
	start := time.Now()
	if left, err := dbbackend.TrackDevices(t.Context(), usersDir, true); left != 1 || err != nil {
		t.Fatal(left, err)
	}
	time.Sleep(time.Until(start.Add(3100 * time.Millisecond)))
	if err := dbbackend.RenewDeviceWait(t.Context(), usersDir); err != nil {
		t.Fatal(err)
	}
	if got := holder("x"); got != "" {
		t.Fatalf("the hour is over and the row held: %q", got)
	}
	if err := held.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := dbbackend.RenewDeviceWait(t.Context(), usersDir); err != nil {
		t.Fatal(err)
	}
	if got := holder("x"); got != "unfinished" {
		t.Fatalf("a server starts: %q", got)
	}
	change(`UPDATE kypost_catalog.devices_unlisted SET failed=true, until=now() WHERE schema=?`, schema("a"))
	if err := dbbackend.RenewDeviceWait(t.Context(), usersDir); err != nil {
		t.Fatal(err)
	}
	if got := holder("x"); got != "" {
		t.Fatalf("a server starts, the account failed before: %q", got)
	}
}

// listAnew takes the accounts off the list and lists them in their order. One try waits half a
// second for a lock at most, and a test server that starts on the same database can hold the
// catalog for longer: then all of it again, since the order says who keeps an ID.
func listAnew(t *testing.T, usersDir string, change func(string, ...any), schemas ...string) {
	t.Helper()
	for try := 1; ; try++ {
		unlist(change, schemas...)
		left, err := dbbackend.TrackDevices(t.Context(), usersDir, true)
		if left == 0 && err == nil {
			return
		}
		if err != nil || try == 10 {
			t.Fatal(left, err)
		}
	}
}

// Pairing the same phone again counts as the later pairing, and so does any other change of
// its row.
func TestDeviceListFollowsAChangedRow(t *testing.T) {
	stores, holder, change, schema := deviceAccounts(t, "a", "b")
	pair := func(id, device, at string) {
		t.Helper()
		if err := stores[id].UpsertNativeDevice(NativeDevice{DeviceID: device, Platform: "android", PushToken: id + device, RegisteredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	unlist(change, schema("b"))
	pair("a", "same", "2026-01-01T00:00:00Z")
	pair("b", "same", "2026-01-02T00:00:00Z")
	change(`UPDATE `+schema("a")+`.native_devices SET registered_at=? WHERE device_id='same'`, "2026-01-03T00:00:00Z")
	listAnew(t, filepath.Dir(stores["a"].baseDir), change, schema("b"))
	if got := holder("same"); got != "a" {
		t.Fatalf("paired again last, but %q holds it", got)
	}
	// The other account still has its row, but may not take the ID back.
	if err := stores["b"].UpsertNativeDevice(NativeDevice{DeviceID: "same", Platform: "android", PushToken: "bsame", RegisteredAt: "2026-01-04T00:00:00Z"}); !errors.Is(err, ErrDeviceElsewhere) {
		t.Fatalf("the account that lost the ID took it back: %v", err)
	}
	change(`UPDATE ` + schema("a") + `.native_devices SET device_id='other' WHERE device_id='same'`)
	if got, was := holder("other"), holder("same"); got != "a" || was != "" {
		t.Fatalf("a changed ID: the new one is held by %q, the old one by %q", got, was)
	}
}

// Which of two pairings is later is a question of time, not of text.
func TestDeviceListComparesInstants(t *testing.T) {
	stores, holder, change, schema := deviceAccounts(t, "a", "b") // listed in this order
	for i, c := range []struct{ a, b, want string }{
		{"2026-01-01T00:00:00Z", "2026-01-01T00:00:00.1Z", "b"},
		{"2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00Z", "a"},
		{"2026-01-01T00:00:00.25Z", "2026-01-01T00:00:00.3Z", "b"},
		{"2026-01-01T09:00:00+09:00", "2026-01-01T00:00:01Z", "b"},
		{"2026-01-01T00:00:01Z", "2026-01-01T09:00:00+09:00", "a"},
		{"2026-01-01T00:00:00Z", "2026-01-01T01:00:00+01:00", "a"}, // equal: the one that is listed
		{"", "2026-01-01T00:00:00Z", "b"},
		{"2026-01-01T00:00:00Z", "", "a"},
		{"not a time", "2026-01-01T00:00:00Z", "b"},
		{"2026-02-31T00:00:00Z", "2026-01-01T00:00:00Z", "b"},
		{"infinity", "2026-01-01T00:00:00Z", "b"},
		{"2026-01-01T00:00:00Z", "tomorrow", "a"},
		{"", "yesterday", "a"},
	} {
		device := fmt.Sprint("same-", i)
		unlist(change, schema("a"), schema("b"))
		for id, at := range map[string]string{"a": c.a, "b": c.b} {
			if err := stores[id].UpsertNativeDevice(NativeDevice{DeviceID: device, Platform: "android", PushToken: id + device}); err != nil {
				t.Fatal(err)
			}
			change(`UPDATE `+schema(id)+`.native_devices SET registered_at=? WHERE device_id=?`, at, device)
		}
		listAnew(t, filepath.Dir(stores["a"].baseDir), change, schema("a"), schema("b"))
		if got := holder(device); got != c.want {
			t.Errorf("a at %q, b at %q: %q holds it, want %q", c.a, c.b, got, c.want)
		}
		for _, st := range stores { // below the limit per account
			if _, err := st.RemoveNativeDevice(device); err != nil {
				t.Fatal(err)
			}
		}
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
