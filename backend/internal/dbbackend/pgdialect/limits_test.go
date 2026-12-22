package pgdialect

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A server's connections hold the URL's timeouts although PgBouncer drops them at connect
// (here: startup leaves them out), from the first use on, after every reset and after a
// reconnect. A shorter one that is there already stays. dbbackend's
// TestSessionLimitsThroughPgBouncer has the real PgBouncer.
func TestSessionLimitsWithoutStartupParameters(t *testing.T) {
	raw := os.Getenv("KYPOST_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("KYPOST_TEST_DATABASE_URL not set")
	}
	LimitSessions.Store(true)
	t.Cleanup(func() { LimitSessions.Store(false) })
	ctx := context.Background()
	open := func(statement string, startup map[string]string) *sql.DB {
		t.Helper()
		sep := "?"
		if strings.Contains(raw, "?") {
			sep = "&"
		}
		p, err := NewPool(raw+sep+"statement_timeout="+statement, PoolOptions{MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		cfg := p.Config()
		p.Close()
		for _, name := range []string{"statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout"} {
			delete(cfg.ConnConfig.RuntimeParams, name)
		}
		for name, v := range startup {
			cfg.ConnConfig.RuntimeParams[name] = v
		}
		if p, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		db := sql.OpenDB(NewConnector(p, false, ""))
		db.SetMaxIdleConns(0)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	limits := func(db *sql.DB) (got string, pid int) {
		t.Helper()
		// set_config makes the release a full reset, RESET ALL included.
		if err := db.QueryRowContext(ctx, `SELECT current_setting('statement_timeout') || ' ' || current_setting('lock_timeout') || ' ' ||
			current_setting('idle_in_transaction_session_timeout'), pg_backend_pid(), set_config('statement_timeout', '0', false)`).Scan(&got, &pid, new(string)); err != nil {
			t.Fatal(err)
		}
		return got, pid
	}
	for _, c := range []struct {
		startup map[string]string
		want    string
	}{
		{nil, "1min 5s 30s"},
		{map[string]string{"statement_timeout": "30s", "idle_in_transaction_session_timeout": "15s"}, "30s 5s 15s"},
		{map[string]string{"statement_timeout": "5min", "lock_timeout": "1s"}, "1min 1s 30s"},
	} {
		db := open("60s", c.startup)
		var pid int
		for _, when := range []string{"at first use", "after a reset"} {
			var got string
			if got, pid = limits(db); got != c.want {
				t.Fatalf("started with %v, %s: %s, want %s", c.startup, when, got, c.want)
			}
		}
		_, _ = db.ExecContext(ctx, `SELECT pg_terminate_backend(pg_backend_pid())`)
		if got, again := limits(db); got != c.want || again == pid {
			t.Fatalf("started with %v, after a reconnect (%d, %d): %s, want %s", c.startup, pid, again, got, c.want)
		}
	}
	var pg *pgconn.PgError
	db := open("200ms", nil)
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(20)`); !errors.As(err, &pg) || pg.Code != "57014" {
		t.Fatalf("a statement over the limit: %v", err)
	}
	// 9,999 hours are more milliseconds than PostgreSQL takes.
	if err := open("9999h", nil).PingContext(ctx); err == nil || !strings.Contains(err.Error(), "timeouts") {
		t.Fatalf("a connection whose limit could not be set was used: %v", err)
	}
}
