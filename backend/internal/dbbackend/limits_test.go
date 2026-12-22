package dbbackend

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	LimitSessions()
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
	LimitSessions()             // closes the connections: new ones get the role's settings
	time.Sleep(2 * time.Second) // PgBouncer's server_lifetime in the script is 1 s
	if got := show(); got != "30s 5s 15s" {
		t.Fatalf("with the role's shorter limits: %s, want 30s 5s 15s", got)
	}
}
