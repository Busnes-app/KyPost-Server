package dbbackend

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Behind a real PgBouncer (scripts/test-pgbackrest-restore.sh starts one) the timeouts sent at
// connect are gone. A server's connections hold them all the same, a shorter one of the role
// stays, and a statement that runs into the limit is ended.
func TestSessionLimitsThroughPgBouncer(t *testing.T) {
	if os.Getenv("KYPOST_TEST_PGBOUNCER") == "" {
		t.Skip("set KYPOST_TEST_PGBOUNCER when KYPOST_TEST_DATABASE_URL goes through PgBouncer")
	}
	RequirePostgres(t)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01")
	t.Setenv("KY_CELLS", "us-east-2")
	ctx := context.Background()
	url := FreshDatabaseForTest(t)
	db, err := root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	show := func() (got string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT current_setting('statement_timeout') || ' ' || current_setting('lock_timeout') || ' ' ||
			current_setting('idle_in_transaction_session_timeout') || set_config('statement_timeout', '0', false) || set_config('lock_timeout', '0', false)`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got[:len(got)-2] // the two set_config results; they force a full reset
	}
	if got := show(); got != "0 0 0" {
		t.Fatalf("without LimitSessions: %s; does this PgBouncer drop the startup parameters?", got)
	}
	if err := LimitSessions(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pgdialect.LimitSessions.Store(false) })
	for range 20 { // first uses and resets of several connections
		if got := show(); got != "1min 5s 30s" {
			t.Fatalf("limits %s, want 1min 5s 30s", got)
		}
	}
	start := time.Now()
	var pg *pgconn.PgError
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(90)`); !errors.As(err, &pg) || pg.Code != "57014" {
		t.Fatalf("a statement of 90 s: %v", err)
	}
	if d := time.Since(start); d < 55*time.Second || d > 75*time.Second {
		t.Errorf("ended after %s, want a minute", d)
	}

	// The role's own limits, as the shared_v2 layout sets them.
	c, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, `ALTER ROLE CURRENT_USER SET statement_timeout = '30s'`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = c.Exec(ctx, `ALTER ROLE CURRENT_USER RESET statement_timeout`) }()
	if _, err := c.Exec(ctx, `ALTER ROLE CURRENT_USER SET idle_in_transaction_session_timeout = '15s'`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = c.Exec(ctx, `ALTER ROLE CURRENT_USER RESET idle_in_transaction_session_timeout`) }()
	mu.Lock()
	for _, p := range pools {
		p.Reset()
	}
	mu.Unlock()
	time.Sleep(2 * time.Second) // PgBouncer's server_lifetime in the script is 1 s: only new processes have the role's settings
	if err := LimitSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if got := show(); got != "30s 5s 15s" {
		t.Fatalf("with the role's shorter limits: %s, want 30s 5s 15s", got)
	}
}

// When every connection is refused for its limits, the server ends at start and says why, and a
// server that is running already gets the same answer for each use at once.
func TestServerWithRefusedLimitsEndsAndSaysWhy(t *testing.T) {
	RequirePostgres(t)
	ctx := context.Background()
	raw := FreshDatabaseForTest(t)
	sep := "?"
	if strings.Contains(raw, "?") {
		sep = "&"
	}
	// A limit PostgreSQL doesn't take, left out at connect as behind PgBouncer.
	p, err := pgdialect.NewPool(raw+sep+"statement_timeout=9999h", pgdialect.PoolOptions{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.Config()
	p.Close()
	delete(cfg.ConnConfig.RuntimeParams, "statement_timeout")
	if p, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	pools[raw] = p // FreshDatabaseForTest's clean-up closes it
	mu.Unlock()
	if err := p.Ping(ctx); err != nil {
		t.Fatal("before the limits are asked for:", err)
	}
	t.Cleanup(func() { pgdialect.LimitSessions.Store(false) })
	start := time.Now()
	err = LimitSessions(ctx)
	if !errors.Is(err, pgdialect.ErrLimits) || !strings.Contains(err.Error(), "check the settings of the database role") {
		t.Fatalf("a server whose connections are all refused: %v", err)
	}
	t.Log(err)
	for range 5 {
		if err := p.Ping(ctx); !errors.Is(err, pgdialect.ErrLimits) {
			t.Fatalf("a use after that: %v", err)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("six refusals took %s", d)
	}
}

// PgBouncer hands a server process from one client to the next, and what a client asked for at
// connect may reach only the first of them. Every one starts with the same settings, whatever
// the one before it left: the timeouts, the empty search_path, the name, reads and writes.
func TestEveryClientOfAServerProcessStartsAlike(t *testing.T) {
	if os.Getenv("KYPOST_TEST_PGBOUNCER") == "" {
		t.Skip("set KYPOST_TEST_PGBOUNCER when KYPOST_TEST_DATABASE_URL goes through PgBouncer")
	}
	RequirePostgres(t)
	pgdialect.LimitSessions.Store(true)
	t.Cleanup(func() { pgdialect.LimitSessions.Store(false) })
	ctx := context.Background()
	plainURL := FreshDatabaseForTest(t)
	last, again := 0, 0
	for i := range 12 {
		// The server process may have been opened by somebody who asked for other things only.
		plain, err := pgx.Connect(ctx, plainURL+"&application_name=fence-restored-database-other")
		if err != nil {
			t.Fatal(err)
		}
		if err := plain.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&last); err != nil {
			t.Fatal(err)
		}
		_ = plain.Close(ctx)
		url, name := plainURL+"&statement_timeout=60s", "" // a server's pool has no name
		if i%2 == 1 {
			name = "kypost-alike"
			url += "&application_name=" + name
		}
		p, err := pgdialect.NewPool(url, pgdialect.PoolOptions{MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		var c *pgxpool.Conn
		for _, when := range []string{"at first use", "after a release"} {
			if c != nil {
				c.Release() // with a full reset
			}
			if c, err = p.Acquire(ctx); err != nil {
				t.Fatal(err)
			}
			var pid int
			var got string
			if err := c.QueryRow(ctx, `SELECT pg_backend_pid(), concat_ws(' ', current_setting('statement_timeout'), current_setting('lock_timeout'),
				current_setting('idle_in_transaction_session_timeout'), current_setting('search_path'), current_setting('application_name'),
				current_setting('default_transaction_read_only'), current_setting('default_transaction_isolation'))`).Scan(&pid, &got); err != nil {
				t.Fatal(err)
			}
			if want := `1min 5s 30s "" ` + name + ` off read committed`; got != want {
				t.Errorf("client %d on process %d (before: %d), %s: %s, want %s", i, pid, last, when, got, want)
			}
			if pid == last && when == "after a release" {
				again++
			}
			if _, err := c.Exec(ctx, `SET statement_timeout = 0; SET lock_timeout = 0; SET search_path = pg_temp; SET default_transaction_read_only = on; SET default_transaction_isolation = 'serializable'`); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.Hijack().Close(ctx) // no reset of ours
		p.Close()
	}
	if again < 2 {
		t.Fatalf("only %d of 12 clients got the process of the one before: this proves nothing", again)
	}
}
