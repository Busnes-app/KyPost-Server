package dbbackend

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgtest"
)

const orgRowsDDL = `CREATE TABLE IF NOT EXISTS org_rows (org TEXT NOT NULL, n BIGINT NOT NULL)`

// serverConns counts the server connections carrying appName.
func serverConns(t *testing.T, appName string) int {
	t.Helper()
	admin, err := sql.Open("pgx", testBaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var n int
	if err := admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE application_name=$1`, appName).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// orgStore is a store path in its own existing directory: another test binary's sweep
// (dropStaleTestSchemas) drops a test schema whose directory is gone.
func orgStore(t *testing.T, dir, org string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, org), 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, org, "state.db")
}

func testBaseURL(*testing.T) string { return os.Getenv(EnvTestURL) }

// Two orgs interleaving on one pooled connection never see or write each other's rows: every
// borrow is scoped to its store and every release resets the session. Both use the same
// statement texts, so a cached statement or plan from the other org would show here too.
func TestSharedConnectionIsolatesOrgs(t *testing.T) {
	SharedPoolForTest(t, 1, false)
	dir := t.TempDir()
	orgs := map[string]*sql.DB{}
	for _, org := range []string{"org-a", "org-b"} {
		db, err := Open(orgStore(t, dir, org), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		orgs[org] = db
	}
	ctx := context.Background()
	pids := map[string]int{}
	for org, db := range orgs {
		var pid int
		if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		pids[org] = pid
	}
	if pids["org-a"] != pids["org-b"] {
		t.Fatalf("the orgs did not share the one pooled connection: %v", pids)
	}
	const rounds = 150
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for org, db := range orgs {
		wg.Go(func() {
			errs <- interleave(ctx, db, org, rounds)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for org, db := range orgs {
		var mine, others int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE org=?), count(*) FILTER (WHERE org<>?) FROM org_rows`, org, org).Scan(&mine, &others); err != nil {
			t.Fatal(err)
		}
		if mine != 2*rounds || others != 0 {
			t.Fatalf("%s holds %d of its rows (want %d) and %d of the other org's", org, mine, 2*rounds, others)
		}
	}
}

// interleave writes and reads org's rows, outside and inside transactions, checking every
// read sees org's rows only.
func interleave(ctx context.Context, db *sql.DB, org string, rounds int) error {
	for i := range rounds {
		if _, err := db.ExecContext(ctx, `INSERT INTO org_rows (org, n) VALUES (?, ?)`, org, i); err != nil {
			return fmt.Errorf("%s insert: %w", org, err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("%s begin: %w", org, err)
		}
		var others int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM org_rows WHERE org<>?`, org).Scan(&others); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("%s tx read: %w", org, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO org_rows (org, n) VALUES (?, ?)`, org, -i); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("%s tx insert: %w", org, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("%s commit: %w", org, err)
		}
		var outside int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM org_rows WHERE org<>?`, org).Scan(&outside); err != nil {
			return fmt.Errorf("%s read: %w", org, err)
		}
		if others != 0 || outside != 0 {
			return fmt.Errorf("%s saw %d and %d of another org's rows", org, others, outside)
		}
	}
	return nil
}

// A connection nobody scoped fails closed: between borrows it has no schema, so a store's
// table is not found. A handle on a schema that does not exist is refused on every borrow,
// never answered from public.
func TestUnscopedConnectionFailsClosed(t *testing.T) {
	SharedPoolForTest(t, 1, false)
	db, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `INSERT INTO org_rows (org, n) VALUES ('a', 1)`); err != nil {
		t.Fatal(err)
	}
	raw0 := current().url
	mu.Lock()
	p := pools[raw0]
	mu.Unlock()
	raw, err := p.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var path string
	_ = raw.QueryRow(ctx, `SHOW search_path`).Scan(&path)
	_, err = raw.Exec(ctx, `SELECT count(*) FROM org_rows`)
	raw.Release()
	if err == nil || path != pgdialect.Unscoped {
		t.Fatalf("an unscoped borrow (search_path %q) read a store's table: %v", path, err)
	}
	gone, err := Pool("kt_no_such_schema", true)
	if err != nil {
		t.Fatal(err)
	}
	defer gone.Close()
	if err := gone.PingContext(ctx); !errors.Is(err, pgdialect.ErrSchemaGone) {
		t.Fatalf("a borrow for a missing schema: %v", err)
	}
}

// The pool stays at its size and warm while many orgs' stores and 1,000 idle client handles
// are open and 50 clients query at once: a handle or client holds no connection.
func TestSharedPoolBoundAndWarm(t *testing.T) {
	const size, orgs, idle, active = 4, 20, 1000, 50
	app := SharedPoolForTest(t, size, true)
	dir := t.TempDir()
	ctx := context.Background()
	paths := make([]string, orgs)
	for i := range paths {
		paths[i] = orgStore(t, dir, fmt.Sprintf("org-%d", i))
		db, err := Open(paths[i], Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
	}
	handles := make([]*sql.DB, idle)
	for i := range handles {
		db, err := Open(paths[i%orgs], Options{Kind: "test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM org_rows`).Scan(new(int)); err != nil {
			t.Fatal(err)
		}
		handles[i] = db
	}
	peak := 0
	stop := time.Now().Add(2 * time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, active)
	for i := range active {
		wg.Go(func() {
			for time.Now().Before(stop) {
				if _, err := handles[i].ExecContext(ctx, `INSERT INTO org_rows (org, n) VALUES (?, ?)`, "x", i); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	for time.Now().Before(stop) {
		peak = max(peak, serverConns(t, app))
		time.Sleep(50 * time.Millisecond)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if peak > size {
		t.Fatalf("%d server connections with %d orgs and %d idle clients; the pool is %d", peak, orgs, idle, size)
	}
	// Warm: the pool keeps its connections open while idle, rather than closing them.
	deadline := time.Now().Add(10 * time.Second)
	n := serverConns(t, app)
	for n != size && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		n = serverConns(t, app)
	}
	if n != size {
		t.Fatalf("%d server connections idle, want the warm %d", n, size)
	}
}

// SharedPoolForTest points the process at a pool of its own on the test server, of size
// connections, kept warm if warm is set, until the test ends. Its connections carry the
// returned application_name, so pg_stat_activity counts them.
func SharedPoolForTest(t testing.TB, size int, warm bool) (appName string) {
	t.Helper()
	RequirePostgres(t)
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	appName = "kt_pool_" + hex.EncodeToString(b[:])
	q := u.Query()
	q.Set("application_name", appName)
	u.RawQuery = q.Encode()
	poolSizeForTest.Store(int32(size))
	coldForTest.Store(!warm)
	t.Cleanup(func() {
		poolSizeForTest.Store(0)
		coldForTest.Store(false)
	})
	SetURLForTest(t, u.String())
	return appName
}

// Transactions cannot take every connection and then wait on each other: with a pool of 4,
// eight concurrent transactions each read a second store while holding their own, as a
// read under a fence or an admission does (its catalog lookup, the user's mailbox).
func TestTransactionsLeaveRoomForStatements(t *testing.T) {
	SharedPoolForTest(t, 4, true)
	wait := pgdialect.PoolWait
	pgdialect.PoolWait = 3 * time.Second
	t.Cleanup(func() { pgdialect.PoolWait = wait })
	dir := t.TempDir()
	var stores [2]*sql.DB
	for i := range stores {
		db, err := Open(orgStore(t, dir, fmt.Sprintf("org-%d", i)), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		stores[i] = db
	}
	ctx := context.Background()
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			tx, err := stores[0].BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback() }()
			<-start // every transaction holds its connection before any asks for a second
			time.Sleep(100 * time.Millisecond)
			errs <- stores[1].QueryRowContext(ctx, `SELECT count(*) FROM org_rows`).Scan(new(int))
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("a transaction's second borrow:", err)
		}
	}
}

// A *sql.Conn session that ran a statement before its transaction takes a slot too: two
// such sessions in transactions, then two handles' transactions, on a pool of 4, all read
// a second store. Without the sessions' slots the handles' would fill the pool.
func TestSessionTransactionsTakeASlot(t *testing.T) {
	SharedPoolForTest(t, 4, true)
	wait := pgdialect.PoolWait
	pgdialect.PoolWait = 3 * time.Second
	t.Cleanup(func() { pgdialect.PoolWait = wait })
	dir := t.TempDir()
	var stores [2]*sql.DB
	for i := range stores {
		db, err := Open(orgStore(t, dir, fmt.Sprintf("org-%d", i)), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		stores[i] = db
	}
	ctx := context.Background()
	read := func(tx *sql.Tx) error {
		defer func() { _ = tx.Rollback() }()
		time.Sleep(200 * time.Millisecond) // every transaction is open before any reads
		return stores[1].QueryRowContext(ctx, `SELECT count(*) FROM org_rows`).Scan(new(int))
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 2 {
		c, err := stores[0].Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.QueryRowContext(ctx, `SELECT 1`).Scan(new(int)); err != nil {
			t.Fatal(err)
		}
		tx, err := c.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() { errs <- read(tx); _ = c.Close() })
	}
	for range 2 {
		wg.Go(func() {
			tx, err := stores[0].BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
			if err == nil {
				err = read(tx)
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("a transaction's second borrow:", err)
		}
	}
}

// A borrow is bounded end to end: if the server stops answering after the pool hands out a
// connection, scoping it gives up within PoolWait, even for a caller with no deadline.
func TestBorrowScopingIsBounded(t *testing.T) {
	RequirePostgres(t)
	raw := current().url
	relay := pgtest.NewRelay(t, pgtest.Target(t, raw))
	p, err := pgdialect.NewPool(relay.URL(t, raw), 1, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	wait := pgdialect.PoolWait
	pgdialect.PoolWait = time.Second
	t.Cleanup(func() { pgdialect.PoolWait = wait })
	db := sql.OpenDB(pgdialect.NewConnector(p, true, ""))
	db.SetMaxIdleConns(0)
	t.Cleanup(func() { _ = db.Close() })
	// Freeze only once the connection is back in the pool, its release reset done.
	for p.Stat().IdleConns() != 1 {
		time.Sleep(5 * time.Millisecond)
	}
	relay.Freeze()
	t.Cleanup(relay.Thaw)
	done := make(chan error, 1)
	go func() { done <- db.QueryRowContext(context.Background(), `SELECT 1`).Scan(new(int)) }()
	select {
	case err := <-done:
		if !errors.Is(err, pgdialect.ErrPoolWait) {
			t.Fatal("a stalled scope:", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a borrow waited on a stalled server past PoolWait")
	}
}

// A connection Ping rejects as read-only (a former primary) leaves the pool: the next borrow
// gets a new server connection, not the rejected one back after its reset.
func TestReadOnlyServerConnectionIsDestroyed(t *testing.T) {
	SharedPoolForTest(t, 1, true)
	db, err := Open(orgStore(t, t.TempDir(), "org"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var before, after int
	if err := c.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	// What a standby reports: every transaction read-only.
	if _, err := c.ExecContext(ctx, `SELECT set_config('default_transaction_read_only', 'on', false)`); err != nil {
		t.Fatal(err)
	}
	if err := c.PingContext(ctx); !errors.Is(err, driver.ErrBadConn) {
		t.Fatal("ping on a read-only server:", err)
	}
	_ = c.Close()
	if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatal("the rejected connection was lent again")
	}
}
