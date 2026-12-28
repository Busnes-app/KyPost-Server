package pgdialect

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// oneTripPool is a pool of one connection and two stores with a table of the same name in it.
func oneTripPool(t *testing.T) (one *sql.DB, open func(schema string, readOnly bool) *sql.DB, trips func(want int64, what string, fn func())) {
	t.Helper()
	rawURL := os.Getenv("KYPOST_TEST_DATABASE_URL")
	if rawURL == "" {
		t.Skip("KYPOST_TEST_DATABASE_URL not set")
	}
	p, err := NewPool(rawURL, PoolOptions{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	open = func(schema string, readOnly bool) *sql.DB {
		db := sql.OpenDB(NewConnector(p, readOnly, schema))
		db.SetMaxIdleConns(0)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	one = open("", false)
	for _, s := range []string{"onetrip_a", "onetrip_b"} {
		if _, err := one.Exec(`DROP SCHEMA IF EXISTS ` + s + ` CASCADE; CREATE SCHEMA ` + s + `; CREATE TABLE ` + s + `.t(v TEXT); INSERT INTO ` + s + `.t VALUES('` + s + `')`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = one.Exec(`DROP SCHEMA IF EXISTS ` + s + ` CASCADE`) })
	}
	trips = func(want int64, what string, fn func()) {
		t.Helper()
		before := oneTripCount.Load()
		fn()
		if got := oneTripCount.Load() - before; got != want {
			t.Fatalf("%s: %d reads in one trip, want %d", what, got, want)
		}
		for deadline := time.Now().Add(2 * time.Second); p.Stat().IdleConns() != p.Stat().TotalConns(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the connection did not come back", what)
			}
		}
		raw, err := p.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Release()
		var path, ro, tx string
		if err := raw.QueryRow(t.Context(), `SELECT current_setting('search_path'), current_setting('default_transaction_read_only'), current_setting('transaction_read_only')`).Scan(&path, &ro, &tx); err != nil || path != Unscoped || ro != "off" || tx != "off" {
			t.Fatalf("%s left search_path %q, read-only %s/%s: %v", what, path, ro, tx, err)
		}
	}
	return one, open, trips
}

// A read a connection has seen before takes its scope along; two stores that take turns on one
// connection each read their own table, and nothing of either stays on it.
func TestOneTripKeepsToItsStore(t *testing.T) {
	_, open, trips := oneTripPool(t)
	a, b := open("onetrip_a", false), open("onetrip_b", true)
	read := func(db *sql.DB, want string) func() {
		return func() {
			t.Helper()
			var got string
			if err := db.QueryRow(`SELECT v FROM t WHERE v<>?`, "x").Scan(&got); err != nil || got != want {
				t.Fatalf("read %q, want %q: %v", got, want, err)
			}
		}
	}
	trips(0, "first read", read(a, "onetrip_a"))
	for range 3 {
		trips(1, "store a", read(a, "onetrip_a"))
		trips(1, "store b", read(b, "onetrip_b"))
	}

	// The read-only store's reads stay read-only, whatever a function in them does.
	if _, err := a.Exec(`CREATE FUNCTION onetrip_b.put() RETURNS bigint LANGUAGE sql AS 'INSERT INTO onetrip_b.t VALUES(''put''); SELECT 1::bigint'`); err != nil {
		t.Fatal(err)
	}
	rows := func(want int) {
		t.Helper()
		var n int
		if err := b.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil || n != want {
			t.Fatalf("%d rows, want %d: %v", n, want, err)
		}
	}
	var n int
	if err := b.QueryRow(`SELECT onetrip_b.put()`).Scan(&n); err == nil || !strings.Contains(err.Error(), "read-only transaction") {
		t.Fatalf("a read-only store wrote: %v", err)
	}
	// The connection holds the statement prepared now, and in one trip it writes just as little.
	if err := a.QueryRow(`SELECT onetrip_b.put()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	rows(2)
	if err := b.QueryRow(`SELECT onetrip_b.put()`).Scan(&n); err == nil || !strings.Contains(err.Error(), "read-only transaction") {
		t.Fatalf("a read-only store wrote in one trip: %v", err)
	}
	rows(2)

	// A store whose schema is gone reads nothing, not even a table of that name in public.
	if _, err := a.Exec(`DROP SCHEMA onetrip_b CASCADE`); err != nil {
		t.Fatal(err)
	}
	trips(0, "a store that is gone", func() {
		var got string
		if err := b.QueryRow(`SELECT v FROM t WHERE v<>?`, "x").Scan(&got); !errors.Is(err, ErrSchemaGone) {
			t.Fatalf("read %q from a schema that is gone: %v", got, err)
		}
	})
	trips(0, "the other store on a new connection", read(a, "onetrip_a"))
}

// Both ways hand over the same Go values.
func TestOneTripValues(t *testing.T) {
	_, open, trips := oneTripPool(t)
	db := open("onetrip_a", false)
	const all = `SELECT true, '\x00ff'::bytea, 7::smallint, 7::int, 7::bigint, 1.5::real, 2.5::float8, 'text', 'v'::varchar(3), 'c'::char(3), 'n'::name,
		'2026-12-28 09:00:00.123456+02'::timestamptz, '2026-12-28 09:00:00'::timestamp, '2026-12-28'::date, NULL::text, NULL::bytea, NULL::bigint, ''::bytea, ''::text`
	read := func(query string) (names []string, out [][]any) {
		t.Helper()
		rows, err := db.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		names, err = rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			row, to := make([]any, len(names)), make([]any, len(names))
			for i := range row {
				to[i] = &row[i]
			}
			if err := rows.Scan(to...); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return names, out
	}
	for name, q := range map[string]string{"every type": all, "many rows": `SELECT i, 'row ' || i::text FROM generate_series(1,2000) i`, "no row": `SELECT v FROM t WHERE false`} {
		var names, names2 []string
		var long, short [][]any
		trips(0, name, func() { names, long = read(q) })
		trips(1, name, func() { names2, short = read(q) })
		if !reflect.DeepEqual(names, names2) || !reflect.DeepEqual(long, short) {
			t.Errorf("%s: %v %v, in one trip %v %v", name, names, long, names2, short)
		}
	}
	for _, q := range []string{`SELECT 1.25::numeric`, `SELECT '{"a":1}'::jsonb`, `SELECT gen_random_uuid() IS NOT NULL, '00000000-0000-0000-0000-000000000001'::uuid`} {
		_, long := read(q)
		trips(0, "a type only pgx's driver converts", func() {
			if _, again := read(q); !reflect.DeepEqual(long, again) {
				t.Errorf("%s: %v, then %v", q, long, again)
			}
		})
	}
}

// An error, a cancelled read, rows left unread and a statement the server forgot leave a
// connection the next store can use.
func TestOneTripFailures(t *testing.T) {
	one, open, trips := oneTripPool(t)
	db := open("onetrip_a", false)
	const divide = `SELECT 10/length(v), v FROM t WHERE length(v)>=?`
	for want := range int64(2) {
		trips(want, "a good read", func() {
			var n int
			var v string
			if err := db.QueryRow(divide, 1).Scan(&n, &v); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := db.Exec(`INSERT INTO t VALUES('')`); err != nil {
		t.Fatal(err)
	}
	trips(1, "a read that fails after its first row", func() {
		rows, err := db.Query(divide, 0)
		for err == nil && rows.Next() {
		}
		if err == nil {
			err = rows.Err()
			_ = rows.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "division by zero") {
			t.Fatalf("no error: %v", err)
		}
	})

	const many = `SELECT i, repeat('x', 1000) FROM generate_series(1,5000) i`
	stop := func() {
		rows, err := db.Query(many)
		if err != nil || !rows.Next() {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
	trips(0, "rows left unread", stop)
	trips(1, "rows left unread", stop)

	const slow = `SELECT 1 FROM pg_sleep(?)`
	var n int
	for want := range int64(2) {
		trips(want, "a short sleep", func() {
			if err := db.QueryRow(slow, 0).Scan(&n); err != nil {
				t.Fatal(err)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := db.QueryRowContext(ctx, slow, 5).Scan(&n); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a cancelled read: %v", err)
	}
	if err := db.QueryRow(slow, 0).Scan(&n); err != nil {
		t.Fatalf("after a cancelled read: %v", err)
	}

	if _, err := one.Exec(`DEALLOCATE ALL`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(slow, 0).Scan(&n); err != nil {
		t.Logf("a statement the server forgot: %v", err)
	}
	if err := db.QueryRow(slow, 0).Scan(&n); err != nil {
		t.Fatalf("after a statement the server forgot: %v", err)
	}
}

// A read may call anything: what a function leaves on the session, also one the schema puts in the
// place of a known one, is gone before the next store borrows the connection.
func TestOneTripResetsWhatAFunctionLeaves(t *testing.T) {
	one, open, trips := oneTripPool(t)
	for _, name := range []string{"lower", "leaves"} {
		if _, err := one.Exec(`CREATE FUNCTION onetrip_a.` + name + `(v text) RETURNS text LANGUAGE sql AS
 'SELECT pg_catalog.set_config(''default_transaction_read_only'', ''on'', false), pg_catalog.set_config(''search_path'', ''onetrip_b'', false); SELECT ''left''::text'`); err != nil {
			t.Fatal(err)
		}
	}
	db := open("onetrip_a", false)
	for _, read := range []string{`SELECT lower(v) FROM t`, `SELECT $$--$$ || leaves(v) FROM t`} {
		for want := range int64(2) {
			trips(want, read, func() {
				var v string
				if err := db.QueryRow(read).Scan(&v); err != nil || !strings.HasSuffix(v, "left") {
					t.Fatal(v, err)
				}
			})
		}
	}
}

// A session keeps its connection: what follows a one-trip read on it is scoped as ever.
func TestOneTripThenTheSameSession(t *testing.T) {
	_, open, trips := oneTripPool(t)
	db := open("onetrip_a", false)
	const read = `SELECT v FROM t ORDER BY v`
	var v string
	if err := db.QueryRow(read).Scan(&v); err != nil {
		t.Fatal(err)
	}
	trips(2, "a session", func() {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for range 2 {
			if err := c.QueryRowContext(t.Context(), read).Scan(&v); err != nil || v != "onetrip_a" {
				t.Fatal(v, err)
			}
		}
		if _, err := c.ExecContext(t.Context(), `INSERT INTO t VALUES('second')`); err != nil {
			t.Fatal(err)
		}
		tx, err := c.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`DELETE FROM t WHERE v='second'`); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := c.QueryRowContext(t.Context(), read).Scan(&v); err != nil || v != "onetrip_a" {
			t.Fatal(v, err)
		}
	})
}

// The check stops the read, not only its answer: a function that writes elsewhere does not run for
// a store whose schema is gone.
func TestOneTripRunsNothingWithoutItsScope(t *testing.T) {
	one, open, trips := oneTripPool(t)
	if _, err := one.Exec(`CREATE FUNCTION onetrip_a.put() RETURNS bigint LANGUAGE sql AS 'INSERT INTO onetrip_a.t VALUES(''put''); SELECT 1::bigint'`); err != nil {
		t.Fatal(err)
	}
	b := open("onetrip_b", false)
	const read = `SELECT onetrip_a.put()`
	var n int
	for want := range int64(2) {
		trips(want, "with its schema", func() {
			if err := b.QueryRow(read).Scan(&n); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := one.Exec(`DROP SCHEMA onetrip_b CASCADE`); err != nil {
		t.Fatal(err)
	}
	trips(0, "without its schema", func() {
		if err := b.QueryRow(read).Scan(&n); !errors.Is(err, ErrSchemaGone) {
			t.Fatalf("read %d from a schema that is gone: %v", n, err)
		}
	})
	if err := one.QueryRow(`SELECT count(*) FROM onetrip_a.t WHERE v='put'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the function ran %d times, want 2: %v", n, err)
	}
}

// A session lock and a time limit a function leaves are gone too, both ways, also when the read
// fails after them.
func TestOneTripLeavesNoLockOrTimeLimit(t *testing.T) {
	one, open, trips := oneTripPool(t)
	if _, err := one.Exec(`CREATE FUNCTION onetrip_a.keeps(v text) RETURNS text LANGUAGE sql AS
 'SELECT pg_catalog.pg_advisory_lock(99912346); SELECT pg_catalog.set_config(''statement_timeout'', ''777ms'', false); SELECT v'`); err != nil {
		t.Fatal(err)
	}
	db := open("onetrip_a", false)
	left := func(what string) { // inside trips, whose own borrow resets the connection
		t.Helper()
		var locks int
		var limit string
		if err := one.QueryRow(`SELECT (SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype='advisory' AND objid=99912346), pg_catalog.current_setting('statement_timeout')`).Scan(&locks, &limit); err != nil || locks != 0 || limit == "777ms" {
			t.Fatalf("%s left %d locks and a limit of %s: %v", what, locks, limit, err)
		}
	}
	const read = `SELECT 10/length(keeps(v)) FROM t WHERE v<>?`
	var n int
	for want := range int64(2) {
		trips(want, "a read", func() {
			if err := db.QueryRow(read, "x").Scan(&n); err != nil {
				t.Fatal(err)
			}
			left("a read")
		})
	}
	if _, err := one.Exec(`TRUNCATE onetrip_a.t; INSERT INTO onetrip_a.t VALUES('')`); err != nil {
		t.Fatal(err)
	}
	trips(0, "a read that fails", func() {
		if err := db.QueryRow(read, "x").Scan(&n); err == nil || !strings.Contains(err.Error(), "division by zero") {
			t.Fatalf("no error: %v", err)
		}
		left("a read that fails")
	})
}
