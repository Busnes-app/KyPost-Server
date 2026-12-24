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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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

// settledConns polls appName's server connections until ok accepts the count
// or 5 s pass, and returns the last count: pgxpool warms its floor and reaps
// idle burst connections in the background, so a single count races it.
func settledConns(t *testing.T, appName string, ok func(int) bool) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	got := serverConns(t, appName)
	for !ok(got) && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		got = serverConns(t, appName)
	}
	return got
}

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
	p, err := pgdialect.NewPool(relay.URL(t, raw), pgdialect.PoolOptions{MaxConns: 1, MinConns: 1})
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

func TestPoolMinConnsValidation(t *testing.T) {
	t.Setenv(EnvMinConns, "")
	if got, err := PoolMinConns(16); err != nil || got != defaultWarmFloor {
		t.Fatalf("default PoolMinConns(16) = %d, %v; want %d", got, err, defaultWarmFloor)
	}
	if got, err := PoolMinConns(2); err != nil || got != 2 {
		t.Fatalf("default PoolMinConns(2) = %d, %v; want 2", got, err)
	}
	for _, tc := range []struct {
		raw  string
		size int
		want int
		err  bool
	}{
		{"0", 16, 0, false},
		{"2", 16, 2, false},
		{"16", 16, 16, false},
		{"-1", 16, 0, true},
		{"17", 16, 0, true},
		{"abc", 16, 0, true},
	} {
		t.Setenv(EnvMinConns, tc.raw)
		got, err := PoolMinConns(tc.size)
		if (err != nil) != tc.err || (!tc.err && got != tc.want) {
			t.Errorf("PoolMinConns(%d) with %s=%q: got (%d, %v), want (%d, err=%v)", tc.size, EnvMinConns, tc.raw, got, err, tc.want, tc.err)
		}
	}
}

// TestSharedPoolIdleFloorAndBurstReclamation verifies that a 16-connection pool
// pre-warms only the bounded idle floor (default 4, or KYPOST_DATABASE_MIN_CONNS),
// bursts up to MaxConns under concurrent load, and reclaims idle burst connections
// back to the warm floor after MaxConnIdleTime.
func TestSharedPoolIdleFloorAndBurstReclamation(t *testing.T) {
	t.Run("default-floor-burst-and-reclaim", func(t *testing.T) {
		t.Setenv(EnvMinConns, "")
		maxConnIdleForTest.Store(int64(600 * time.Millisecond))
		t.Cleanup(func() { maxConnIdleForTest.Store(0) })

		app := SharedPoolForTest(t, 16, true)
		db, err := Open(orgStore(t, t.TempDir(), "org-idle"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		// Startup opens only the warm floor (4), not all 16.
		if got := serverConns(t, app); got < 1 || got > defaultWarmFloor {
			t.Fatalf("idle startup server connections = %d, want in [1, %d]", got, defaultWarmFloor)
		}

		// Drive concurrent borrows to force burst expansion past the warm floor.
		ctx := context.Background()
		const burst = 10
		ready := make(chan struct{}, burst)
		release := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, burst)
		for range burst {
			wg.Go(func() {
				c, err := db.Conn(ctx)
				if err != nil {
					errs <- err
					return
				}
				defer c.Close()
				if err := c.QueryRowContext(ctx, `SELECT count(*) FROM org_rows`).Scan(new(int)); err != nil {
					errs <- err
					return
				}
				ready <- struct{}{}
				<-release
			})
		}
		for range burst {
			<-ready
		}
		peak := serverConns(t, app)
		close(release)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if peak <= defaultWarmFloor || peak > 16 {
			t.Fatalf("burst peak server connections = %d, want (%d, 16]", peak, defaultWarmFloor)
		}

		// After MaxConnIdleTime, burst connections close while the warm floor stays open.
		// Allow a 1-conn tolerance around defaultWarmFloor while pgxpool's health check
		// reaps and refills idle connections on the shortened test window.
		got := settledConns(t, app, func(n int) bool { return n <= defaultWarmFloor && n >= defaultWarmFloor-1 })
		if got > defaultWarmFloor || got < defaultWarmFloor-1 {
			t.Fatalf("post-idle server connections = %d (peak was %d), want reclaimed near warm floor %d", got, peak, defaultWarmFloor)
		}
	})

	t.Run("unreachable-startup-does-not-stall", func(t *testing.T) {
		start := time.Now()
		p, err := pgdialect.NewPool("postgres://127.0.0.1:1/kypost?sslmode=disable&connect_timeout=1", pgdialect.PoolOptions{MaxConns: 4, MinConns: 4})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("NewPool returned unexpected config error: %v", err)
		}
		p.Close()
		if elapsed > time.Second {
			t.Fatalf("NewPool against unreachable server stalled %v, want prompt return", elapsed)
		}
	})

	t.Run("configured-min-conns", func(t *testing.T) {
		t.Setenv(EnvMinConns, "2")
		// Open may borrow while the floor is still warming, so the pool can
		// briefly hold a third connection; a short idle time reaps it. With
		// the default floor (4) the settled count is 3-4, never 2.
		maxConnIdleForTest.Store(int64(600 * time.Millisecond))
		t.Cleanup(func() { maxConnIdleForTest.Store(0) })
		app := SharedPoolForTest(t, 16, true)
		db, err := Open(orgStore(t, t.TempDir(), "org-min2"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		// Past the reap window the floor has finished warming, so a count of
		// 2 is the settled floor rather than a warm-up in progress.
		time.Sleep(1500 * time.Millisecond)
		if got := settledConns(t, app, func(n int) bool { return n == 2 }); got != 2 {
			t.Fatalf("server connections with %s=2: %d, want 2", EnvMinConns, got)
		}
	})
}

// TestSharedPoolFirstStepRampBurstLatency drives a sudden 100-user step burst
// (300 requests across 100 concurrent callers) against an idle pool with
// MinConns=4 vs MinConns=16 (MaxConns=16), verifying zero errors, bounded
// server connection count, and logging p50/p95/p99 latency for both settings.
func TestSharedPoolFirstStepRampBurstLatency(t *testing.T) {
	runStep := func(minConns int) (p50, p95, p99 time.Duration, peak int) {
		t.Setenv(EnvMinConns, strconv.Itoa(minConns))
		app := SharedPoolForTest(t, 16, true)
		db, err := Open(orgStore(t, t.TempDir(), fmt.Sprintf("org-ramp-%d", minConns)), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		const callers, perCaller = 100, 3
		lat := make([]time.Duration, callers*perCaller)
		errs := make(chan error, callers*perCaller)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() {
				<-start
				for j := range perCaller {
					t0 := time.Now()
					err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM org_rows`).Scan(new(int))
					lat[i*perCaller+j] = time.Since(t0)
					if err != nil {
						errs <- err
					}
				}
			})
		}
		close(start)
		wg.Wait()
		peak = serverConns(t, app)
		close(errs)
		for err := range errs {
			t.Fatalf("minConns=%d burst query failed: %v", minConns, err)
		}
		slices.Sort(lat)
		n := len(lat)
		return lat[n/2], lat[(n*95)/100], lat[(n*99)/100], peak
	}

	p50Min4, p95Min4, p99Min4, peakMin4 := runStep(4)
	p50Min16, p95Min16, p99Min16, peakMin16 := runStep(16)
	t.Logf("100-caller first-step burst (MaxConns=16, 300 queries): MinConns=4 (peak=%d p50=%v p95=%v p99=%v) vs MinConns=16 (peak=%d p50=%v p95=%v p99=%v)",
		peakMin4, p50Min4, p95Min4, p99Min4, peakMin16, p50Min16, p95Min16, p99Min16)
	if peakMin4 < 4 || peakMin4 > 16 {
		t.Fatalf("MinConns=4 burst peak = %d, want [4, 16]", peakMin4)
	}
}

func TestPoolLifetimeAndSchemaCapValidation(t *testing.T) {
	t.Setenv(EnvMaxConnLifetime, "")
	if got, err := PoolMaxConnLifetime(); err != nil || got != defaultMaxConnLifetime {
		t.Fatalf("default PoolMaxConnLifetime() = %v, %v; want %v", got, err, defaultMaxConnLifetime)
	}
	for _, tc := range []struct {
		raw  string
		want time.Duration
		err  bool
	}{
		{"10s", 10 * time.Second, false},
		{"3m", 3 * time.Minute, false},
		{"24h", 24 * time.Hour, false},
		{"0s", 0, true},
		{"5s", 0, true},
		{"-1m", 0, true},
		{"25h", 0, true},
		{"notaduration", 0, true},
	} {
		t.Setenv(EnvMaxConnLifetime, tc.raw)
		got, err := PoolMaxConnLifetime()
		if (err != nil) != tc.err || (!tc.err && got != tc.want) {
			t.Errorf("PoolMaxConnLifetime() with %s=%q: got (%v, %v), want (%v, err=%v)", EnvMaxConnLifetime, tc.raw, got, err, tc.want, tc.err)
		}
	}

	t.Setenv(EnvMaxSchemasPerConn, "")
	if got, err := PoolMaxSchemasPerConn(); err != nil || got != defaultMaxSchemasPerConn {
		t.Fatalf("default PoolMaxSchemasPerConn() = %d, %v; want %d", got, err, defaultMaxSchemasPerConn)
	}
	for _, tc := range []struct {
		raw  string
		want int
		err  bool
	}{
		{"0", 0, false},
		{"32", 32, false},
		{"64", 64, false},
		{"10000", 10000, false},
		{"-1", 0, true},
		{"10001", 0, true},
		{"abc", 0, true},
	} {
		t.Setenv(EnvMaxSchemasPerConn, tc.raw)
		got, err := PoolMaxSchemasPerConn()
		if (err != nil) != tc.err || (!tc.err && got != tc.want) {
			t.Errorf("PoolMaxSchemasPerConn() with %s=%q: got (%d, %v), want (%d, err=%v)", EnvMaxSchemasPerConn, tc.raw, got, err, tc.want, tc.err)
		}
	}
}

// TestSharedPoolMaxConnLifetimeRecyclesWarmConns verifies that even warm-floor
// connections (MinConns) recycle to fresh PostgreSQL backends once MaxConnLifetime
// elapses, rather than staying open indefinitely.
func TestSharedPoolMaxConnLifetimeRecyclesWarmConns(t *testing.T) {
	maxConnLifetimeForTest.Store(int64(400 * time.Millisecond))
	t.Cleanup(func() { maxConnLifetimeForTest.Store(0) })

	SharedPoolForTest(t, 1, true)
	db, err := Open(orgStore(t, t.TempDir(), "org-life"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ctx := context.Background()
	var initialPID int
	if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&initialPID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	var afterPID int
	for time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&afterPID); err != nil {
			t.Fatal(err)
		}
		if afterPID != initialPID {
			return
		}
	}
	t.Fatalf("warm connection did not recycle after MaxConnLifetime: initialPID=%d afterPID=%d", initialPID, afterPID)
}

// TestSharedPoolMaxSchemasPerConnRecyclesBackends verifies that dbbackend's shared
// pool retires and replaces PostgreSQL backends once a connection has scoped to
// MaxSchemasPerConn distinct stores.
func TestSharedPoolMaxSchemasPerConnRecyclesBackends(t *testing.T) {
	maxSchemasPerConnForTest.Store(3)
	t.Cleanup(func() { maxSchemasPerConnForTest.Store(0) })

	SharedPoolForTest(t, 1, true)
	dir := t.TempDir()
	ctx := context.Background()
	stores := make([]*sql.DB, 5)
	for i := range stores {
		db, err := Open(orgStore(t, dir, fmt.Sprintf("org-cap-%d", i)), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		stores[i] = db
	}

	pids := map[int]struct{}{}
	for _, db := range stores {
		var pid int
		if err := db.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		pids[pid] = struct{}{}
	}
	if len(pids) < 2 {
		t.Fatalf("expected backend retirement across %d distinct stores with cap=3, saw only %d PID(s): %v", len(stores), len(pids), pids)
	}
}

// CheckConnections takes the process for one with a single database. A test that moves on to
// another one leaves no pool behind that could still open connections, now or by itself later.
func TestALeftDatabaseOpensNoConnection(t *testing.T) {
	RequirePostgres(t)
	pool := func() *pgxpool.Pool {
		t.Helper()
		if _, err := root(t.Context()); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return pools[selected.url]
	}
	left := []*pgxpool.Pool{pool()}
	t.Run("switched", func(t *testing.T) {
		FreshDatabaseForTest(t)
		left = append(left, pool())
		u, err := url.Parse(FreshDatabaseForTest(t))
		if err != nil {
			t.Fatal(err)
		}
		var other atomic.Pointer[string]
		CheckConnections(func(ctx context.Context, c *pgx.Conn) error {
			var name string
			err := c.QueryRow(ctx, `SELECT current_database()`, pgx.QueryExecModeExec).Scan(&name)
			if err == nil && name != strings.TrimPrefix(u.Path, "/") {
				other.Store(&name)
			}
			return err
		})
		defer CheckConnections(nil)
		for _, p := range left {
			if c, err := p.Acquire(t.Context()); err == nil {
				c.Release()
			}
		}
		if name := other.Load(); name != nil {
			t.Errorf("the process is at %s, and the check was asked about %s", u.Path, *name)
		}
	})
	if db, err := root(t.Context()); err != nil || db.PingContext(t.Context()) != nil {
		t.Error("the first database does not work after the switch back:", err)
	}
}

// A store opened before a visit to SQLite works during and after it. A visit on the way to
// another database keeps nothing of the first one.
func TestASwitchToSQLiteKeepsThePool(t *testing.T) {
	RequirePostgres(t)
	FreshDatabaseForTest(t)
	store, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mu.Lock()
	first := pools[selected.url]
	mu.Unlock()
	t.Run("sqlite", func(t *testing.T) {
		SetURLForTest(t, "")
		if err := store.PingContext(t.Context()); err != nil {
			t.Error("during the switch:", err)
		}
	})
	if err := store.PingContext(t.Context()); err != nil {
		t.Error("after the switch back:", err)
	}
	t.Run("another", func(t *testing.T) {
		u, err := url.Parse(current().url)
		if err != nil {
			t.Fatal(err)
		}
		u.Path = "/another"
		SetURLForTest(t, "")
		if err := first.Ping(t.Context()); err != nil {
			t.Error("the visit to SQLite closed the pool:", err)
		}
		SetURLForTest(t, u.String())
		if err := first.Ping(t.Context()); err == nil {
			t.Error("the first database's pool is still open")
		}
	})
}

// A test that starts on SQLite and visits PostgreSQL leaves no pool behind, but one that was
// there before the visit stays.
func TestAVisitToPostgresClosesItsPool(t *testing.T) {
	RequirePostgres(t)
	FreshDatabaseForTest(t)
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", "kt_visit")
	u.RawQuery = q.Encode()
	SetURLForTest(t, "")
	visit := func(t *testing.T) *pgxpool.Pool {
		SetURLForTest(t, u.String())
		store, err := Open(filepath.Join(t.TempDir(), "state.db"), Options{Kind: "test", DDL: orgRowsDDL, Create: true})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		mu.Lock()
		defer mu.Unlock()
		return pools[u.String()]
	}
	var pool *pgxpool.Pool
	t.Run("first", func(t *testing.T) {
		pool = visit(t)
		t.Run("sqlite", func(t *testing.T) { SetURLForTest(t, "") })
		t.Run("again", func(t *testing.T) {
			SetURLForTest(t, "")
			if again := visit(t); again != pool {
				t.Error("the second visit opened another pool")
			}
		})
		if err := pool.Ping(t.Context()); err != nil {
			t.Error("closed while its test still runs:", err)
		}
	})
	if err := pool.Ping(t.Context()); err == nil {
		t.Error("the pool is still open after its test")
	}
}
