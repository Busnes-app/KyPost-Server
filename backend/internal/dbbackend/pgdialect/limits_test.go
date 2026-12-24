package pgdialect

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
	bounded := &deadlines{}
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
			if name != "later" {
				cfg.ConnConfig.RuntimeParams[name] = v
			}
		}
		cfg.ConnConfig.Tracer = bounded
		connect := cfg.AfterConnect
		cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			if _, err := c.Exec(ctx, startup["later"]); err != nil {
				return err
			}
			return connect(ctx, c)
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
		// Set on a server session that started without them, as a pooler can: RESET ALL drops them.
		{map[string]string{"later": "SET statement_timeout = '60s'; SET lock_timeout = '1s'"}, "1min 1s 30s"},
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
	if bounded.with == 0 || bounded.without != 0 {
		t.Fatalf("the step that sets the limits has a deadline %d times and none %d times", bounded.with, bounded.without)
	}
	// Whoever started the server session, a pool without a name stays without one.
	db := open("60s", map[string]string{"application_name": "fence-restored-database-other"})
	limits(db)
	var name string
	if err := db.QueryRowContext(ctx, `SELECT current_setting('application_name')`).Scan(&name); err != nil || name != "" {
		t.Fatalf("after a reset the session is called %q (%v)", name, err)
	}
	// A connection that was being opened while the limits were switched on, and one that was
	// open before, are not lent any more.
	LimitSessions.Store(false)
	p, err := NewPool(raw, PoolOptions{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.Config()
	p.Close()
	delete(cfg.ConnConfig.RuntimeParams, "lock_timeout")
	checked, goOn := make(chan struct{}, 1), make(chan struct{})
	connect := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		err := connect(ctx, c)
		select {
		case checked <- struct{}{}: // the first one stops here, after it has looked at the switch
			<-goOn
		default:
		}
		return err
	}
	if p, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	lent := make(chan string, 1)
	go func() {
		var got string
		if err := p.QueryRow(ctx, `SELECT current_setting('lock_timeout')`).Scan(&got); err != nil {
			got = err.Error()
		}
		lent <- got
	}()
	for p.Stat().ConstructingConns() == 0 || len(checked) == 0 {
		time.Sleep(time.Millisecond)
	}
	LimitSessions.Store(true)
	close(goOn)
	if got := <-lent; got != "5s" {
		t.Fatalf("opened during the switch and lent with lock_timeout %s", got)
	}
	var pg *pgconn.PgError
	db = open("200ms", nil)
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(20)`); !errors.As(err, &pg) || pg.Code != "57014" {
		t.Fatalf("a statement over the limit: %v", err)
	}
	// 9,999 hours are more milliseconds than PostgreSQL takes.
	if err := open("9999h", nil).PingContext(ctx); !errors.Is(err, ErrLimits) {
		t.Fatalf("a connection whose limit could not be set was used: %v", err)
	}
}

// deadlines counts the statements that set the limits, by whether they have a deadline.
type deadlines struct{ with, without int }

func (d *deadlines) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "pg_settings") {
		if _, ok := ctx.Deadline(); ok {
			d.with++
		} else {
			d.without++
		}
	}
	return ctx
}

func (*deadlines) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
