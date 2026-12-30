package dbbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// Tests run their stores on Postgres when KYPOST_TEST_DATABASE_URL is set: a store at a
// path outside the production roots gets a schema named after the absolute path
// (kt_<hash>), so two opens of one path share it, as two handles on one file share the
// file, and different tests are isolated. A later run drops the schemas of tests whose
// directory is gone.

func testHook() bool { return testing.Testing() }

// productionNames is set by FreshDatabaseForTest: the test's stores take their
// production names under STATE_DIR and CONFIG_DIR, as a server's would.
var productionNames atomic.Bool

func testNames() bool { return testHook() && !productionNames.Load() }

// OnPostgresTest reports whether this test binary runs its stores on Postgres.
func OnPostgresTest() bool { return testHook() && Postgres() }

// SkipOnPostgres skips a test about SQLite itself (its files, pragmas or catalog).
func SkipOnPostgres(t testing.TB, reason string) {
	t.Helper()
	if OnPostgresTest() {
		t.Skip("SQLite only: " + reason)
	}
}

// RequirePostgres skips a Postgres-only test when KYPOST_TEST_DATABASE_URL is unset.
func RequirePostgres(t testing.TB) {
	t.Helper()
	if !OnPostgresTest() {
		t.Skip("Postgres only: set " + EnvTestURL)
	}
}

// FreshDatabaseForTest creates an empty database on the test server (UTF8, C locale) and
// points this process at it, with production schema names, until the test ends. Tests
// using it must not run in parallel with other store tests of the same binary.
func FreshDatabaseForTest(t testing.TB) string {
	t.Helper()
	fresh := NewDatabaseForTest(t)
	UseDatabaseForTest(t, fresh)
	return fresh
}

// NewDatabaseForTest creates the database of FreshDatabaseForTest and leaves this process where
// it is: work an earlier test left behind (Owe) would create the catalog in a database that must
// still be empty when it is provisioned. UseDatabaseForTest follows.
func NewDatabaseForTest(t testing.TB) string {
	t.Helper()
	if !testing.Testing() {
		panic("dbbackend: test hook called outside a test binary")
	}
	RequirePostgres(t)
	base := current().url
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var b [6]byte
	_, _ = rand.Read(b[:])
	name := "kt_db_" + hex.EncodeToString(b[:])
	if _, err := admin.Exec(`CREATE DATABASE ` + name + ` ENCODING 'UTF8' LOCALE 'C' TEMPLATE template0`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	t.Cleanup(func() {
		sharedLayoutSeen.Store(false) // seen in this database only
		db, err := sql.Open("pgx", base)
		if err == nil {
			_, _ = db.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
			_ = db.Close()
		}
	})
	return u.String()
}

// UseDatabaseForTest points this process at a NewDatabaseForTest database, with production
// schema names, until the test ends.
func UseDatabaseForTest(t testing.TB, rawURL string) {
	t.Helper()
	SetURLForTest(t, rawURL)
	productionNames.Store(true)
	t.Cleanup(func() { productionNames.Store(false) })
}

// LockTimeoutForTest makes this process's connections wait at most lock for a lock, as the
// pool's own limit does on a larger scale.
func LockTimeoutForTest(t testing.TB, lock time.Duration) {
	t.Helper()
	RequirePostgres(t)
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("lock_timeout", lock.String())
	u.RawQuery = q.Encode()
	SetURLForTest(t, u.String())
}

// NoLimitsForTest gives the test a database of its own that works but refuses LimitSessions:
// its role can't read the settings.
func NoLimitsForTest(t testing.TB) {
	t.Helper()
	RequirePostgres(t)
	base, name := current().url, ""
	run := func(raw string, statements ...string) {
		t.Helper()
		db, err := sql.Open("pgx", raw)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for _, q := range statements {
			if _, err := db.Exec(q); err != nil {
				t.Error(q, err)
			}
		}
	}
	t.Cleanup(func() { // after the database is gone
		if name != "" {
			run(base, `DROP ROLE IF EXISTS `+name)
		}
	})
	u, err := url.Parse(FreshDatabaseForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	name = strings.TrimPrefix(u.Path, "/")
	run(u.String(), `CREATE ROLE `+name+` LOGIN PASSWORD 'test'`, `ALTER DATABASE `+name+` OWNER TO `+name, `REVOKE ALL ON pg_catalog.pg_settings FROM PUBLIC`)
	u.User = url.UserPassword(name, "test")
	SetURLForTest(t, u.String())
}

// EnvTestPgBackRest names a program that BackupForTest runs with "backup" and then "restore":
// a real pgBackRest backup and restore of the whole test server.
const EnvTestPgBackRest = "KYPOST_TEST_PGBACKREST"

// BackupForTest backs up the FreshDatabaseForTest database and returns its restore. Without
// EnvTestPgBackRest a template copy stands in: the same rows, sequences and schemas. Open
// handles stay usable, as a pool is after its server restarted.
func BackupForTest(t testing.TB) (restore func()) {
	t.Helper()
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(u.Path, "/")
	if !strings.HasPrefix(name, "kt_db_") {
		t.Fatal("BackupForTest needs FreshDatabaseForTest")
	}
	run := func(step string, statements ...string) {
		t.Helper()
		if program := os.Getenv(EnvTestPgBackRest); program != "" {
			if out, err := exec.Command(program, step).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", step, err, out)
			}
		} else {
			admin := *u
			admin.Path = "/postgres"
			db, err := sql.Open("pgx", admin.String())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			for _, q := range statements {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(q, err)
				}
			}
		}
		ResetPoolsForTest()
	}
	saved := name + "_saved"
	run("backup", `ALTER DATABASE `+name+` ALLOW_CONNECTIONS false`,
		`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='`+name+`'`,
		`CREATE DATABASE `+saved+` TEMPLATE `+name, `ALTER DATABASE `+name+` ALLOW_CONNECTIONS true`)
	t.Cleanup(func() {
		if db, err := sql.Open("pgx", current().url); err == nil {
			_, _ = db.Exec(`DROP DATABASE IF EXISTS ` + saved)
			_ = db.Close()
		}
	})
	return func() {
		t.Helper()
		run("restore", `DROP DATABASE `+name+` WITH (FORCE)`, `CREATE DATABASE `+name+` TEMPLATE `+saved)
	}
}

// ResetPoolsForTest closes this process's connections as they come free. With EnvMinConns 0
// none is opened again before the next statement.
func ResetPoolsForTest() {
	mu.Lock()
	defer mu.Unlock()
	for _, p := range pools {
		p.Reset()
	}
}

// SetURLForTest points the process at rawURL ("" for SQLite) until the test ends.
//
// A switch to a Postgres database closes the pools of every other one, both ways: a process
// has one database, and CheckConnections counts on that. A pool that stayed would open
// connections by itself (EnvMinConns), and the check would take the other database for this
// one, restored. A store opened there is of no use afterwards; open it again.
//
// A switch to SQLite closes none: no check runs there, and a store opened before it goes on.
func SetURLForTest(t testing.TB, rawURL string) {
	t.Helper()
	if !testing.Testing() {
		panic("dbbackend: test hook called outside a test binary")
	}
	swap := func(s *selection, own string) {
		mu.Lock()
		if catalog != nil {
			_ = catalog.Close()
		}
		var left []*pgxpool.Pool
		for u, p := range pools {
			if s.url != "" && u != s.url || u == own {
				left = append(left, p)
				delete(pools, u)
				keyHoldSlots.Delete(p)
			}
		}
		catalog, ready, served, selected = nil, false, false, s
		mu.Unlock()
		for _, p := range left {
			p.Close()
		}
	}
	mu.Lock()
	old := selected
	_, opened := pools[rawURL]
	mu.Unlock()
	if old == nil {
		s := load()
		old = &s
	}
	swap(&selection{url: rawURL, tenant: rawURL}, "")
	own := rawURL // the pool this test opens goes with it, also back to SQLite
	if opened || rawURL == old.url {
		own = ""
	}
	t.Cleanup(func() { swap(old, own) })
}

// ServerPoolAgesForTest gives pools opened from now on the ages a server's have; in tests they
// otherwise keep their connections.
func ServerPoolAgesForTest(t testing.TB) {
	maxConnIdleForTest.Store(int64(defaultMaxConnIdleTime))
	maxConnLifetimeForTest.Store(int64(defaultMaxConnLifetime))
	t.Cleanup(func() { maxConnIdleForTest.Store(0); maxConnLifetimeForTest.Store(0) })
}

// OneConnectionForTest gives pools opened from now on a single connection.
func OneConnectionForTest(t testing.TB) {
	poolSizeForTest.Store(1)
	t.Cleanup(func() { poolSizeForTest.Store(0) })
}

// PoolsIdleForTest reports whether every connection is back in its pool, its reset included.
func PoolsIdleForTest() bool {
	mu.Lock()
	defer mu.Unlock()
	for _, p := range pools {
		if s := p.Stat(); s.IdleConns() != s.TotalConns() {
			return false
		}
	}
	return true
}

// SetURLsForTest is SetURLForTest with the shared_v2 layout's two roles: the stores' handles
// as system and scoped transactions as tenant.
func SetURLsForTest(t testing.TB, system, tenant string) {
	t.Helper()
	SetURLForTest(t, system)
	mu.Lock()
	selected.tenant = tenant
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		p := pools[tenant]
		delete(pools, tenant)
		mu.Unlock()
		if p != nil {
			p.Close()
		}
	})
}

// BubblePoolForTest gives a synctest bubble connections of its own. Call it
// first inside synctest.Test with the bubble's t (a no-op on SQLite): it
// points the process at the same database through a new pool (its own
// application_name) and catalog handle, both created on first use inside the
// bubble and closed by the bubble's cleanup, which then restores the outer
// selection, catalog and pool untouched. A bubble must never borrow from a
// pool created outside it: when pgxpool opens a connection there, puddle's
// WaitGroup is used from inside and outside the bubble, a fatal error. Take a
// long fake-time sleep before the call: the pool's health check ticks in the
// bubble's time.
func BubblePoolForTest(t *testing.T) {
	t.Helper()
	if !testing.Testing() {
		panic("dbbackend: test hook called outside a test binary")
	}
	if !OnPostgresTest() {
		return // SQLite: no pool
	}
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	q := u.Query()
	q.Set("application_name", "kt_bubble_"+hex.EncodeToString(b[:]))
	u.RawQuery = q.Encode()
	own := u.String()
	mu.Lock()
	old, oldCatalog, oldReady := selected, catalog, ready
	selected, catalog, ready = &selection{url: own, tenant: own}, nil, false
	sweptURLs[own] = true // same database: the outer URL's sweep already ran
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		if catalog != nil {
			_ = catalog.Close()
		}
		p := pools[own]
		delete(pools, own)
		delete(sweptURLs, own)
		selected, catalog, ready = old, oldCatalog, oldReady
		mu.Unlock()
		if p != nil {
			keyHoldSlots.Delete(p)
			p.Close()
		}
	})
}

// ReloadForTest rereads the environment, for tests of the configuration itself.
func ReloadForTest(t testing.TB) {
	t.Helper()
	if !testing.Testing() {
		panic("dbbackend: test hook called outside a test binary")
	}
	mu.Lock()
	old := selected
	mu.Unlock()
	reset := func(s *selection) {
		mu.Lock()
		defer mu.Unlock()
		if catalog != nil {
			_ = catalog.Close()
		}
		catalog, ready, served, selected = nil, false, false, s
	}
	reset(nil)
	t.Cleanup(func() { reset(old) })
}

func dropStaleTestSchemas(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT schema, path FROM kypost_catalog.stores WHERE schema LIKE 'kt\_%'`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var name, path string
		if err := rows.Scan(&name, &path); err != nil {
			rows.Close()
			return err
		}
		if staleTestPath(path) {
			stale = append(stale, name)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range stale {
		if _, err := db.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+QuoteIdent(name)+` CASCADE`); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM kypost_catalog.stores WHERE schema=?`, name); err != nil {
			return err
		}
	}
	return nil
}

// staleTestPath reports whether the test that opened path is over. Table mode never makes a
// store's directory, so a missing one proves nothing: under the temporary directory the
// test's own directory there decides. Otherwise a test binary that starts drops the stores
// another package's test is using on the same server.
func staleTestPath(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	dir := filepath.Dir(path)
	if rel, err := filepath.Rel(os.TempDir(), dir); err == nil && rel != "." && filepath.IsLocal(rel) {
		first, _, _ := strings.Cut(rel, string(filepath.Separator))
		dir = filepath.Join(os.TempDir(), first)
	}
	_, err := os.Stat(dir)
	return os.IsNotExist(err)
}

// CatalogUnderForTest counts the catalog rows and the schemas whose path is under dir.
func CatalogUnderForTest(t testing.TB, dir string) (rows, schemas int) {
	t.Helper()
	cat, err := root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	prefix := abs + string(filepath.Separator)
	if err := cat.QueryRow(`SELECT (SELECT count(*) FROM kypost_catalog.stores WHERE left(path, length(?))=?),
 (SELECT count(*) FROM pg_namespace WHERE left(COALESCE(obj_description(oid, 'pg_namespace'), ''), length(?))=?)`,
		prefix, prefix, "path:"+prefix, "path:"+prefix).Scan(&rows, &schemas); err != nil {
		t.Fatal(err)
	}
	return rows, schemas
}

// RemoveFileForTest drops the one database at path: deleting the file on Postgres.
func RemoveFileForTest(path string) error {
	if !testing.Testing() {
		panic("dbbackend: test hook called outside a test binary")
	}
	ctx := context.Background()
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	schema, rel, err := SchemaName(path)
	if err != nil {
		return err
	}
	if _, err = cat.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+QuoteIdent(schema)+` CASCADE`); err != nil {
		return err
	}
	_, err = cat.ExecContext(ctx, `DELETE FROM kypost_catalog.stores WHERE path=?`, rel)
	return err
}

// IsolateForTest gives the test an empty database of its own on Postgres (see
// FreshDatabaseForTest) and does nothing on SQLite: for tests whose code refuses a
// database other tests share, such as restore.
func IsolateForTest(t testing.TB) {
	t.Helper()
	if OnPostgresTest() {
		FreshDatabaseForTest(t)
	}
}

// KindsForTest lists every registered kind, sorted by name (TestEveryStoreIsClassified).
func KindsForTest() []Kind {
	kindsMu.Lock()
	defer kindsMu.Unlock()
	return slices.SortedFunc(maps.Values(kinds), func(a, b Kind) int { return strings.Compare(a.Name, b.Name) })
}

// KnowFixedDDLForTest makes digest one that an earlier release ran on schema, until the test
// ends.
func KnowFixedDDLForTest(t testing.TB, schema, digest string) {
	was := fixedDDL
	fixedDDL = schema + " " + digest + "\n" + was
	t.Cleanup(func() { fixedDDL = was })
}

// FailBorrowForTest lets a test empty the pool for one borrow: after fail(n), the nth borrow
// gets ErrPoolWait at once. failed reports whether it did, and disarms.
func FailBorrowForTest(t testing.TB) (fail func(n int32), failed func() bool) {
	t.Helper()
	RequirePostgres(t)
	var left atomic.Int32
	t.Cleanup(pgdialect.BorrowFaultForTest(func(context.Context, bool) error {
		if left.Load() > 0 && left.Add(-1) == 0 {
			return ErrPoolWait
		}
		return nil
	}))
	return left.Store, func() bool { return left.Swap(0) <= 0 }
}

// WatchBorrowsForTest calls saw at every borrow until the test ends, with the borrow's context;
// first is one that goes before those of callers that hold nothing (First).
func WatchBorrowsForTest(t testing.TB, saw func(ctx context.Context, first bool)) {
	t.Helper()
	RequirePostgres(t)
	t.Cleanup(pgdialect.BorrowFaultForTest(func(ctx context.Context, first bool) error {
		saw(ctx, first)
		return nil
	}))
}

// EndsAtBorrowForTest is a context that is cancelled when the function frame names in a stack
// trace asks for a connection, such as an upgrade that its caller doesn't wait for.
func EndsAtBorrowForTest(t testing.TB, frame string) context.Context {
	t.Helper()
	ctx, end := context.WithCancel(t.Context())
	t.Cleanup(end)
	WatchBorrowsForTest(t, func(context.Context, bool) {
		if bytes.Contains(debug.Stack(), []byte(frame)) {
			end()
		}
	})
	return ctx
}

// FillPoolForTest borrows every free connection of the shared pool but free, until the test ends.
// The returned func gives one back.
func FillPoolForTest(t testing.TB, free int) (giveOne func()) {
	t.Helper()
	RequirePostgres(t)
	db, err := Pool("", true)
	if err != nil {
		t.Fatal(err)
	}
	var held []*sql.Conn
	giveOne = func() {
		if len(held) == 0 {
			t.Fatal("the test holds no connection")
		}
		_ = held[len(held)-1].Close()
		held = held[:len(held)-1]
	}
	t.Cleanup(func() {
		for len(held) > 0 {
			giveOne()
		}
	})
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		c, err := db.Conn(ctx)
		if err == nil {
			if _, err = c.ExecContext(ctx, `SELECT 1`); err != nil {
				_ = c.Close()
			}
		}
		cancel()
		if err != nil {
			break
		}
		held = append(held, c)
	}
	for range free {
		giveOne()
	}
	return giveOne
}
