package pgdialect

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestIsCleanReadQuery(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT 1": true,
		"  \n /* comment */ SELECT id, subject FROM messages WHERE folder = $1":                     true,
		"-- lead\nSELECT value FROM meta WHERE key = 'mail_source'":                                 true,
		"SELECT i.issuer, (SELECT count(*) FROM reference_generation) FROM identity i WHERE i.id=1": true,
		"SELECT pg_advisory_lock(1)":                               false,
		"SELECT pg_advisory_lock_shared(1)":                        false,
		"SELECT pg_try_advisory_lock(4, hashtext('k'))":            false,
		"SELECT pg_try_advisory_lock_shared(1)":                    false,
		"SELECT set_config('search_path', 'public', false)":        false,
		"SELECT 1 INTO TEMP t":                                     false,
		"SELECT 1; SET work_mem = '8MB'":                           false,
		"WITH x AS (UPDATE t SET a=1 RETURNING *) SELECT * FROM x": false,
		"SHOW search_path":                                         false,
		"EXPLAIN ANALYZE DELETE FROM t":                            false,
		"INSERT INTO t VALUES (1)":                                 false,
		"UPDATE t SET a = 1":                                       false,
		"DELETE FROM t":                                            false,
		"CREATE TEMP TABLE x (id int)":                             false,
		"LISTEN foo":                                               false,
		"":                                                         false,
	} {
		if got := isCleanReadQuery(q); got != want {
			t.Errorf("isCleanReadQuery(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestCleanReadCallsOnlyKnownFunctions(t *testing.T) {
	for q, want := range map[string]bool{
		"SELECT id FROM t WHERE a IN ($1,$2) AND (b = $3 OR EXISTS (SELECT 1 FROM u))": true,
		"SELECT COALESCE(max(id), 0), Count (*) FROM t":                                true,
		"SELECT 'evil(1)', \"odd(name\" FROM t -- evil(1)":                             true,
		"SELECT evil(1)":                       false,
		"SELECT EVIL (1)":                      false,
		"SELECT evil -- a comment\n (1)":       false,
		"SELECT evil/* a comment */(1)":        false,
		"SELECT public.evil(1)":                false,
		"SELECT public . lower(a) FROM t":      false,
		"SELECT public.\"lower\"(a) FROM t":    false,
		"SELECT \"lower\"(a) FROM t":           false,
		"SELECT évil(1)":                       false,
		"SELECT E'\\'' || evil(1) || E'\\''":   false,
		"SELECT 1 /* open":                     false,
		"SELECT nextval('s')":                  false,
		"SELECT pg_notify('a', 'b')":           false,
		"SELECT set_config('a.b', 'c', false)": false,
		"DELETE FROM t":                        false,
	} {
		if got := CleanRead(q); got != want {
			t.Errorf("CleanRead(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestAfterReleaseLightVsFullReset(t *testing.T) {
	rawURL := os.Getenv("KYPOST_TEST_DATABASE_URL")
	if rawURL == "" {
		t.Skip("KYPOST_TEST_DATABASE_URL not set")
	}
	p, err := NewPool(rawURL, PoolOptions{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	roDB := sql.OpenDB(NewConnector(p, true, ""))
	roDB.SetMaxIdleConns(0)
	defer roDB.Close()

	rwDB := sql.OpenDB(NewConnector(p, false, ""))
	rwDB.SetMaxIdleConns(0)
	defer rwDB.Close()

	ctx := context.Background()
	waitIdle := func() {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for p.Stat().IdleConns() != 1 {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for AfterRelease (idle=%d)", p.Stat().IdleConns())
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	// Clean standalone read on both read-only and read-write connectors uses lightResetSQL.
	for name, db := range map[string]*sql.DB{"ro": roDB, "rw": rwDB} {
		beforeLight, beforeFull := lightResetCount.Load(), fullResetCount.Load()
		var n int
		if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s clean read: n=%d err=%v", name, n, err)
		}
		waitIdle()
		if gotLight, gotFull := lightResetCount.Load()-beforeLight, fullResetCount.Load()-beforeFull; gotLight != 1 || gotFull != 0 {
			t.Fatalf("%s clean read: light=%d full=%d, want 1 and 0", name, gotLight, gotFull)
		}
		// Verify session returned unscoped and read-write.
		raw, err := p.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var sp, ro string
		err1 := raw.QueryRow(ctx, "SHOW search_path").Scan(&sp)
		err2 := raw.QueryRow(ctx, "SHOW default_transaction_read_only").Scan(&ro)
		raw.Release()
		waitIdle()
		if err1 != nil || err2 != nil || sp != Unscoped || ro != "off" {
			t.Fatalf("%s after light reset: search_path=%q ro=%q errs=(%v,%v)", name, sp, ro, err1, err2)
		}
	}

	// Non-clean paths MUST fall back to full resetSQL.
	assertFull := func(name string, fn func()) {
		t.Helper()
		beforeLight, beforeFull := lightResetCount.Load(), fullResetCount.Load()
		fn()
		waitIdle()
		if gotLight, gotFull := lightResetCount.Load()-beforeLight, fullResetCount.Load()-beforeFull; gotLight != 0 || gotFull < 1 {
			t.Fatalf("%s: light=%d full=%d, want 0 and >=1", name, gotLight, gotFull)
		}
	}

	assertFull("exec", func() {
		if _, err := rwDB.ExecContext(ctx, "SELECT 1"); err != nil {
			t.Fatal(err)
		}
	})
	assertFull("explicit-tx", func() {
		tx, err := roDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT 1").Scan(&n); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	assertFull("pg_try_advisory_lock-in-select", func() {
		var won bool
		if err := rwDB.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(99912345)").Scan(&won); err != nil || !won {
			t.Fatalf("pg_try_advisory_lock: won=%v err=%v", won, err)
		}
		waitIdle()
		raw, err := p.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var held int
		err = raw.QueryRow(ctx, "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=99912345").Scan(&held)
		raw.Release()
		if err != nil || held != 0 {
			t.Fatalf("full reset did not release pg_try_advisory_lock: held=%d err=%v", held, err)
		}
	})
	assertFull("set_config-in-select", func() {
		var v string
		if err := rwDB.QueryRowContext(ctx, "SELECT set_config('application_name', 'dirty-test', false)").Scan(&v); err != nil {
			t.Fatal(err)
		}
		waitIdle()
		raw, err := p.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var app string
		err = raw.QueryRow(ctx, "SHOW application_name").Scan(&app)
		raw.Release()
		if err != nil || app == "dirty-test" {
			t.Fatalf("full reset did not clear set_config: app=%q err=%v", app, err)
		}
	})
	assertFull("query-error", func() {
		var n int
		if err := roDB.QueryRowContext(ctx, "SELECT 1/0").Scan(&n); err == nil {
			t.Fatal("expected division by zero")
		}
	})
}

func TestAfterReleaseRetiresAtMaxSchemasPerConn(t *testing.T) {
	rawURL := os.Getenv("KYPOST_TEST_DATABASE_URL")
	if rawURL == "" {
		t.Skip("KYPOST_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := NewPool(rawURL, PoolOptions{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	prefix := fmt.Sprintf("kt_retire_%d_", time.Now().UnixNano())
	schemas := []string{prefix + "a", prefix + "b", prefix + "c", prefix + "d"}
	for _, s := range schemas {
		if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA IF NOT EXISTS "%s"`, s)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.Exec(context.Background(), fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, s))
		})
	}

	p, err := NewPool(rawURL, PoolOptions{MaxConns: 1, MinConns: 1, MaxSchemasPerConn: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	pidFor := func(schema string, readOnly bool) int {
		t.Helper()
		db := sql.OpenDB(NewConnector(p, readOnly, schema))
		db.SetMaxIdleConns(0)
		defer db.Close()
		var pid int
		if err := db.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatalf("schema %s: %v", schema, err)
		}
		return pid
	}

	beforeRetires := schemaRetireCount.Load()
	pid1 := pidFor(schemas[0], true)
	pid2 := pidFor(schemas[1], true)
	// Repeating already-seen schemas does not count toward the distinct cap.
	pid1Again := pidFor(schemas[0], true)
	if pid2 != pid1 || pid1Again != pid1 {
		t.Fatalf("connection retired early: pid1=%d pid2=%d pid1Again=%d", pid1, pid2, pid1Again)
	}
	if got := schemaRetireCount.Load() - beforeRetires; got != 0 {
		t.Fatalf("schemaRetireCount incremented before cap: %d", got)
	}

	// Touching the 3rd distinct schema hits MaxSchemasPerConn=3 and retires on release.
	pid3 := pidFor(schemas[2], true)
	if pid3 != pid1 {
		t.Fatalf("expected 3rd borrow to use existing conn before retiring: pid1=%d pid3=%d", pid1, pid3)
	}
	// Wait briefly for AfterRelease to finish closing the retired connection.
	deadline := time.Now().Add(2 * time.Second)
	for schemaRetireCount.Load()-beforeRetires < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := schemaRetireCount.Load() - beforeRetires; got != 1 {
		t.Fatalf("expected 1 schema retirement, got %d", got)
	}
	pid4 := pidFor(schemas[3], true)
	if pid4 == pid1 {
		t.Fatalf("expected fresh backend PID after schema-cap retirement, still got %d", pid4)
	}

	// Verify NoteConnSchema counts raw WithCleanReadOnlyPGX schema touches too,
	// and a dirty borrow hitting the cap still releases advisory locks before closing.
	// pid4 already touched schemas[3] (1 of 3). Add 2 more via NoteConnSchema + dirty lock.
	var pidRaw int
	err = WithCleanReadOnlyPGX(ctx, p, func(ctx context.Context, c *pgx.Conn) (bool, error) {
		NoteConnSchema(c, schemas[0])
		if err := c.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pidRaw); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pidRaw != pid4 {
		t.Fatalf("expected WithCleanReadOnlyPGX to reuse pid4=%d, got %d", pid4, pidRaw)
	}

	// 3rd distinct schema on pid4 is a dirty borrow holding an advisory lock.
	rwDB := sql.OpenDB(NewConnector(p, false, schemas[1]))
	rwDB.SetMaxIdleConns(0)
	defer rwDB.Close()
	var won bool
	if err := rwDB.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(88877766)").Scan(&won); err != nil || !won {
		t.Fatalf("advisory lock on retiring dirty borrow: won=%v err=%v", won, err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for schemaRetireCount.Load()-beforeRetires < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := schemaRetireCount.Load() - beforeRetires; got != 2 {
		t.Fatalf("expected 2nd schema retirement after NoteConnSchema + dirty borrow, got %d", got)
	}
	var held int
	if err := admin.QueryRow(ctx, "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=88877766").Scan(&held); err != nil || held != 0 {
		t.Fatalf("advisory lock leaked on retiring dirty borrow: held=%d err=%v", held, err)
	}
	pid5 := pidFor(schemas[2], true)
	if pid5 == pid4 {
		t.Fatalf("expected fresh backend PID after 2nd retirement, still got %d", pid5)
	}
}
