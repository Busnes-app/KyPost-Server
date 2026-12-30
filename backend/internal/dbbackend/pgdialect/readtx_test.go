package pgdialect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var snapshot = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}

func begin(t *testing.T, db interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(ReadsOnly(t.Context()), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func want(t *testing.T, tx *sql.Tx, query, want string, args ...any) {
	t.Helper()
	var got string
	if err := tx.QueryRow(query, args...).Scan(&got); err != nil || got != want {
		t.Fatalf("%s: %q, want %q: %v", query, got, want, err)
	}
}

const (
	readV    = `SELECT v FROM t WHERE v<>?`
	settings = `SELECT current_setting('search_path') || '|' || current_setting('transaction_isolation') || '|' || current_setting('transaction_read_only')`
)

// Two stores that take turns on one connection each read their own table in a snapshot that can't
// write, however the transaction starts and ends, and nothing of either stays on the connection.
func TestReadsOnlyKeepsToItsStore(t *testing.T) {
	_, open, trips := oneTripPool(t)
	for i := range 8 {
		for _, schema := range []string{"onetrip_a", "onetrip_b"} {
			db, first := open(schema, schema == "onetrip_b"), int64(1)
			if i == 0 && schema == "onetrip_a" {
				first = 0 // the connection does not hold the statement prepared yet
			}
			trips(first, schema, func() {
				tx := begin(t, db)
				want(t, tx, readV, schema, "x")
				want(t, tx, readV, schema, "y")
				want(t, tx, settings, SearchPath(schema)+"|repeatable read|on")
				if i%2 == 0 {
					if err := tx.Commit(); err != nil {
						t.Fatal(err)
					}
				} else if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	db := open("onetrip_a", false)
	trips(0, "no statement", func() {
		if err := begin(t, db).Commit(); err != nil {
			t.Fatal(err)
		}
		if err := begin(t, db).Rollback(); err != nil {
			t.Fatal(err)
		}
	})
	trips(0, "Exec first", func() {
		tx := begin(t, db)
		if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
			t.Fatal(err)
		}
		want(t, tx, readV, "onetrip_a", "x")
		want(t, tx, settings, SearchPath("onetrip_a")+"|repeatable read|on")
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	trips(0, "several statements first", func() {
		tx := begin(t, db)
		rows, err := tx.Query(`SELECT v FROM t; SELECT v || '2' FROM t`)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for more := true; more; more = rows.NextResultSet() {
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					t.Fatal(err)
				}
				got = append(got, v)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close(), tx.Commit()); err != nil || fmt.Sprint(got) != "[onetrip_a onetrip_a2]" {
			t.Fatal(got, err)
		}
	})
	for _, first := range []string{`INSERT INTO t VALUES('no')`, `INSERT INTO t VALUES('no') RETURNING v`} {
		trips(0, first, func() {
			tx := begin(t, db)
			var v string
			err := tx.QueryRow(first).Scan(&v)
			if err == nil || !strings.Contains(err.Error(), "read-only transaction") {
				t.Fatalf("wrote: %v", err)
			}
			_ = tx.Rollback()
		})
	}
	trips(1, "nothing was written", func() {
		var n int
		for range 2 {
			if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
	})
}

// The scope ends with the transaction by itself, before any reset.
func TestReadsOnlyScopeIsTheTransactions(t *testing.T) {
	_, _, _ = oneTripPool(t) // the store
	pc, err := pgx.Connect(t.Context(), os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close(context.Background())
	path := func() (path string) {
		t.Helper()
		if err := pc.QueryRow(t.Context(), `SELECT current_setting('search_path')`).Scan(&path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	before := path()
	c := &conn{c: &connector{schema: "onetrip_a"}, owed: readBegins[sql.LevelRepeatableRead]}
	var b pgx.Batch
	c.queueBegin(&b)
	if err := pc.SendBatch(t.Context(), &b).Close(); err != nil {
		t.Fatal(err)
	}
	if got := path(); got != SearchPath("onetrip_a") {
		t.Fatalf("the transaction has search_path %q", got)
	}
	if _, err := pc.Exec(t.Context(), "COMMIT"); err != nil {
		t.Fatal(err)
	}
	if got := path(); got != before {
		t.Errorf("COMMIT left search_path %q, before it was %q", got, before)
	}
}

// What follows the first statement sees its snapshot, and not what others commit meanwhile.
func TestReadsOnlySnapshot(t *testing.T) {
	_, open, _ := oneTripPool(t)
	other, err := sql.Open("pgx", os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	db := open("onetrip_a", false)
	const count = `SELECT count(*)::text FROM t`
	for i := range 3 {
		tx := begin(t, db)
		want(t, tx, count, fmt.Sprint(i+1))
		if _, err := other.Exec(`INSERT INTO onetrip_a.t VALUES('more')`); err != nil {
			t.Fatal(err)
		}
		want(t, tx, count, fmt.Sprint(i+1))
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

// An error anywhere in the transaction ends it and leaves a connection the next store can use.
func TestReadsOnlyFailures(t *testing.T) {
	one, open, trips := oneTripPool(t)
	a, b := open("onetrip_a", false), open("onetrip_b", false)
	const divide = `SELECT (1/(length(v)-?))::text FROM t`
	good := func() {
		t.Helper()
		tx := begin(t, b)
		want(t, tx, readV, "onetrip_b", "x")
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	good()
	for range 3 {
		trips(0, "a statement that works", func() { // the failure below made pgx forget it
			tx := begin(t, a)
			want(t, tx, divide, "1", 8)
			_ = tx.Rollback()
		})
		trips(0, "a first statement that fails", func() { // in BEGIN's trip; only answered reads count
			tx := begin(t, a)
			var v string
			if err := tx.QueryRow(divide, 9).Scan(&v); err == nil || !strings.Contains(err.Error(), "division by zero") {
				t.Fatalf("no error: %v", err)
			}
			if err := tx.QueryRow(readV, "x").Scan(&v); err == nil {
				t.Fatalf("a failed transaction read %q", v)
			}
			if err := tx.Commit(); err == nil {
				t.Fatal("a failed transaction committed")
			}
		})
		good()
	}
	trips(0, "a cancelled statement", func() {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		tx, err := a.BeginTx(ReadsOnly(ctx), snapshot)
		if err != nil {
			t.Fatal(err)
		}
		var v string
		if err := tx.QueryRowContext(ctx, `SELECT v FROM t, pg_sleep(5)`).Scan(&v); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("not cancelled: %v", err)
		}
		_ = tx.Rollback()
	})
	good()
	if _, err := one.Exec(`DROP SCHEMA onetrip_b CASCADE`); err != nil {
		t.Fatal(err)
	}
	for _, first := range []string{readV, `SELECT v FROM t WHERE v<>? LIMIT 1`} { // prepared or not
		trips(0, "a store that is gone", func() {
			tx := begin(t, b)
			var v string
			if err := tx.QueryRow(first, "x").Scan(&v); !errors.Is(err, ErrSchemaGone) {
				t.Fatalf("read %q from a schema that is gone: %v", v, err)
			}
			if err := tx.QueryRow(`SELECT 'outside'`).Scan(&v); err == nil {
				t.Fatalf("a statement ran outside the transaction: %q", v)
			}
			_ = tx.Rollback()
		})
	}
}

// A function in a read may leave settings and locks on the session: the reset behind COMMIT or
// ROLLBACK takes them off before the next store has the connection.
func TestReadsOnlyResets(t *testing.T) {
	one, open, trips := oneTripPool(t)
	if _, err := one.Exec(`CREATE FUNCTION onetrip_a.leaves(v text) RETURNS text LANGUAGE sql AS
 'SELECT pg_catalog.set_config(''search_path'', ''onetrip_b'', false), pg_catalog.pg_advisory_lock(4711); SELECT ''left''::text'`); err != nil {
		t.Fatal(err)
	}
	db := open("onetrip_a", false)
	for i := range 4 {
		trips(int64(min(i, 1)), "a function that leaves something", func() {
			tx := begin(t, db)
			want(t, tx, `SELECT leaves(v) FROM t`, "left")
			end := tx.Commit
			if i%2 == 1 {
				end = tx.Rollback
			}
			if err := end(); err != nil {
				t.Fatal(err)
			}
		})
		var held int
		if err := one.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=4711`).Scan(&held); err != nil || held != 0 {
			t.Fatalf("%d locks left: %v", held, err)
		}
	}
}

// A session that holds something keeps it: its transaction goes the long way, without a reset.
func TestReadsOnlyOnASession(t *testing.T) {
	_, open, trips := oneTripPool(t)
	db := open("onetrip_a", false)
	trips(0, "a session with a lock", func() {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.ExecContext(t.Context(), `SELECT pg_advisory_lock(4712)`); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			tx := begin(t, c)
			want(t, tx, readV, "onetrip_a", "x")
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		var held int
		if err := c.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=4712 AND pid=pg_backend_pid()`).Scan(&held); err != nil || held != 1 {
			t.Fatalf("the session holds %d locks, want its one: %v", held, err)
		}
	})
	trips(1, "a session with nothing on it", func() {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for range 2 {
			tx := begin(t, c)
			want(t, tx, readV, "onetrip_a", "x")
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.ExecContext(t.Context(), `INSERT INTO t VALUES('after')`); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ExecContext(t.Context(), `DELETE FROM t WHERE v='after'`); err != nil {
			t.Fatal(err)
		}
	})
}

// Two server processes take turns on one server connection. KYPOST_TEST_TXPOOLER is the host:port of
// a PgBouncer in transaction mode with one server connection a database.
func TestReadsOnlyTwoClientsTakeTurns(t *testing.T) {
	_, _, _ = oneTripPool(t) // the two stores
	pooler := os.Getenv("KYPOST_TEST_TXPOOLER")
	u, err := url.Parse(os.Getenv("KYPOST_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	if pooler != "" {
		u.Host = pooler
	}
	schemas := []string{"onetrip_a", "onetrip_b"}
	clients := map[string]*sql.DB{}
	for _, schema := range schemas {
		p, err := NewPool(u.String(), PoolOptions{MaxConns: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		clients[schema] = sql.OpenDB(NewConnector(p, false, schema))
		clients[schema].SetMaxIdleConns(0) // as the stores have it
		defer clients[schema].Close()
	}
	pids := map[string]bool{}
	const divide = `SELECT (1/(length(v)-?))::text FROM t` // 9 fails
	prepared := false
	before := oneTripCount.Load()
	for i := range 12 {
		for _, schema := range schemas {
			tx := begin(t, clients[schema])
			defer func() { _ = tx.Rollback() }() // or a failure below waits for it forever
			if i%3 == 2 {                        // an error in the first trip or behind it
				// Only a prepared read shares the first trip: prepare it, and see that it does.
				for range 2 {
					shared := oneTripCount.Load()
					want(t, tx, divide, "1", 8)
					if err := tx.Commit(); err != nil {
						t.Fatal(err)
					}
					prepared = oneTripCount.Load() > shared
					tx = begin(t, clients[schema])
				}
				if !prepared {
					t.Fatal("the read is not prepared for the first trip")
				}
				if i%2 == 0 {
					want(t, tx, readV, schema, "x")
				}
				var v string
				if err := tx.QueryRow(divide, 9).Scan(&v); err == nil || !strings.Contains(err.Error(), "division by zero") {
					t.Fatalf("no error: %v", err)
				}
				_ = tx.Rollback()
				continue
			}
			want(t, tx, readV, schema, "x")
			want(t, tx, settings, SearchPath(schema)+"|repeatable read|on")
			var pid string
			if err := tx.QueryRow(`SELECT pg_backend_pid()::text`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			pids[pid] = true
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := oneTripCount.Load() - before; n == 0 {
		t.Error("no transaction began in its first statement's trip")
	}
	if pooler != "" && len(pids) != 1 {
		t.Errorf("%d server connections, want one that both take turns on", len(pids))
	}
}
