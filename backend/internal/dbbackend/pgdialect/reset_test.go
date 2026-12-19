package pgdialect

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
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
