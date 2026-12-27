package dbbackend

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

func markRows(t *testing.T) (n int) {
	t.Helper()
	if err := catalog.QueryRow(`SELECT count(*) FROM kypost_catalog.commit_marks`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Every way a store writes under Settled: a transaction, a statement, and a statement that
// returns rows. A commit that was carried out is no error; one that was lost is, even when
// another write takes its place under the same ID.
func TestSettledCommits(t *testing.T) {
	FreshDatabaseForTest(t)
	interrupt, interrupted := InterruptCommitForTest(t)
	db, err := Open(filepath.Join(t.TempDir(), "marks.db"), Options{Kind: "", DDL: `CREATE TABLE t (id BIGINT PRIMARY KEY, v TEXT NOT NULL)`, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	insert := `INSERT INTO t(id,v) VALUES(?,?)`
	id := 0
	for name, write := range map[string]func(ctx context.Context, v string) error{
		"transaction": func(ctx context.Context, v string) error {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.Exec(insert, id, v); err != nil {
				return err
			}
			return tx.Commit()
		},
		"statement": func(ctx context.Context, v string) error { _, err := db.ExecContext(ctx, insert, id, v); return err },
		"rows": func(ctx context.Context, v string) error {
			var got int
			return db.QueryRowContext(ctx, insert+` RETURNING id`, id, v).Scan(&got)
		},
	} {
		for _, c := range []struct {
			landed, settled bool
			stored          string
		}{{true, true, "mine"}, {false, true, "other"}, {true, false, "mine"}} {
			id++
			marks := markRows(t)
			interrupt(c.landed, func() {
				if !c.landed {
					if _, err := db.Exec(insert, id, "other"); err != nil {
						t.Error(err)
					}
				}
			})
			ctx := t.Context()
			if c.settled {
				ctx = pgdialect.Settled(ctx)
			}
			err := write(ctx, "mine")
			if !interrupted() {
				t.Fatal("no commit was interrupted")
			}
			if want := c.landed && c.settled; (err == nil) != want {
				t.Errorf("%s, landed %v, settled %v: %v", name, c.landed, c.settled, err)
			}
			var v string
			if err := db.QueryRow(`SELECT v FROM t WHERE id=?`, id).Scan(&v); err != nil || v != c.stored {
				t.Errorf("%s: %q %v, want %q", name, v, err, c.stored)
			}
			want := marks
			if c.landed && c.settled {
				want++ // the question leaves none
			}
			if got := markRows(t); got != want {
				t.Errorf("%s, landed %v, settled %v: %d marks, want %d", name, c.landed, c.settled, got, want)
			}
		}
		// An error of the statement is no matter of the commit.
		if err := write(pgdialect.Settled(t.Context()), "again"); err == nil {
			t.Errorf("%s: a taken ID was reported as stored", name)
		}
	}
}

// The question waits for a commit that is still running, and its answer is final.
func TestSettleWaitsForARunningCommit(t *testing.T) {
	RequirePostgres(t)
	if _, err := root(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool, err := sharedPool()
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("no answer")
	for _, commit := range []bool{true, false} {
		mark := pgdialect.NewMark()
		tx, err := pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), pgdialect.MarkSQL(mark)); err != nil {
			t.Fatal(err)
		}
		answer := make(chan error, 1)
		go func() { answer <- pgdialect.Settle(pool, lost, mark) }()
		select {
		case err := <-answer:
			t.Fatalf("answered %v while the commit was running", err)
		case <-time.After(300 * time.Millisecond):
		}
		if commit {
			err = tx.Commit(t.Context())
		} else {
			err = tx.Rollback(t.Context())
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := <-answer; commit && err != nil || !commit && !errors.Is(err, lost) {
			t.Errorf("commit %v: %v", commit, err)
		}
	}
}

// Marks outlive a failover, and a server that can't take the question gives no answer: a standby
// not promoted yet refuses the insert as read-only, as a trigger does here. It is asked again.
func TestSettleAsksAgainWhenRefused(t *testing.T) {
	FreshDatabaseForTest(t)
	if _, err := root(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool, err := sharedPool()
	if err != nil {
		t.Fatal(err)
	}
	var kind string
	if err := catalog.QueryRow(`SELECT relpersistence::text FROM pg_class WHERE oid='kypost_catalog.commit_marks'::regclass`).Scan(&kind); err != nil || kind != "p" {
		t.Fatalf("the table is %q (%v), want a logged one", kind, err)
	}
	stored := pgdialect.NewMark()
	if _, err := catalog.Exec(pgdialect.MarkSQL(stored)); err != nil {
		t.Fatal(err)
	}
	lost := errors.New("no answer")
	for _, c := range []struct {
		mark string
		want error
	}{{stored, nil}, {pgdialect.NewMark(), lost}} {
		if _, err := catalog.Exec(`CREATE FUNCTION kypost_catalog.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'read-only' USING ERRCODE = '25006'; END $$;
 CREATE TRIGGER refuse BEFORE INSERT ON kypost_catalog.commit_marks FOR EACH ROW EXECUTE FUNCTION kypost_catalog.refuse()`); err != nil {
			t.Fatal(err)
		}
		answer := make(chan error, 1)
		go func() { answer <- pgdialect.Settle(pool, lost, c.mark) }()
		select {
		case err := <-answer:
			t.Fatalf("a refusal was taken for an answer: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		if _, err := catalog.Exec(`DROP FUNCTION kypost_catalog.refuse() CASCADE`); err != nil {
			t.Fatal(err)
		}
		if err := <-answer; err != c.want {
			t.Errorf("%v, want %v", err, c.want)
		}
	}
	// What asking again can't change ends it at once, and the outcome stays unknown.
	if _, err := catalog.Exec(`DROP TABLE kypost_catalog.commit_marks`); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := pgdialect.Settle(pool, lost, stored); !errors.Is(err, lost) || time.Since(began) > 5*time.Second {
		t.Errorf("without the table: %v after %v", err, time.Since(began))
	}
}

// A transaction can run longer than marks are kept. It leaves a new one before it commits, so
// the sweep can't take it for old between the commit and the question.
func TestLongTransactionLeavesAFreshMark(t *testing.T) {
	FreshDatabaseForTest(t)
	interrupt, interrupted := InterruptCommitForTest(t)
	defer pgdialect.MarkFreshForTest(0)()
	db, err := Open(filepath.Join(t.TempDir(), "long.db"), Options{DDL: `CREATE TABLE t (id BIGINT PRIMARY KEY)`, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.BeginTx(pgdialect.Settled(t.Context()), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE kypost_catalog.commit_marks SET created = created - interval '26 hours'`); err != nil {
		t.Fatal(err)
	}
	interrupt(true, func() {
		if err := PruneCommitMarks(t.Context()); err != nil {
			t.Error(err)
		}
	})
	if err := tx.Commit(); err != nil || !interrupted() {
		t.Errorf("stored, and reported as %v", err)
	}
	if n := markRows(t); n != 1 {
		t.Errorf("%d marks, want the fresh one", n)
	}
}

// A replica starts while others write: its start must not wait for a transaction that has left its
// mark, nor hold one up.
func TestStartTakesNoLockOnTheMarks(t *testing.T) {
	FreshDatabaseForTest(t)
	if _, err := root(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool, err := sharedPool()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := writer.Exec(t.Context(), pgdialect.MarkSQL(pgdialect.NewMark())); err != nil {
		t.Fatal(err)
	}
	start, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = start.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := start.Exec(t.Context(), `SET LOCAL lock_timeout = '2s'; `+catalogDDL); err != nil {
		t.Fatalf("the start waited for a writer: %v", err)
	}
	if _, err := writer.Exec(t.Context(), `SET LOCAL lock_timeout = '2s'; `+pgdialect.MarkSQL(pgdialect.NewMark())); err != nil {
		t.Fatalf("a writer waited for the start: %v", err)
	}
}

// An earlier build made the table with the start of the transaction as the mark's time, and it
// keeps that default. A mark still gets the time it was left at.
func TestMarkOfALongTransactionInAnOldTable(t *testing.T) {
	FreshDatabaseForTest(t)
	if _, err := root(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Exec(`DROP TABLE kypost_catalog.commit_marks;
CREATE TABLE kypost_catalog.commit_marks (id UUID PRIMARY KEY, created TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE (created, id));
` + pgdialect.MarkDDL); err != nil {
		t.Fatal(err)
	}
	pool, err := sharedPool()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	var late bool
	if _, err := tx.Exec(t.Context(), `SELECT pg_sleep(0.05)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), pgdialect.MarkSQL(pgdialect.NewMark())); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(t.Context(), `SELECT created >= now() + interval '50 milliseconds' FROM kypost_catalog.commit_marks`).Scan(&late); err != nil || !late {
		t.Errorf("the mark has the time the transaction began (%v)", err)
	}
}

// Only marks nobody asks for any more are deleted.
func TestPruneCommitMarks(t *testing.T) {
	FreshDatabaseForTest(t)
	if _, err := root(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Exec(`INSERT INTO kypost_catalog.commit_marks(id,created) SELECT gen_random_uuid(), now() - CASE WHEN g<=5001 THEN interval '1501 minutes' ELSE interval '1499 minutes' END FROM generate_series(1,5003) g`); err != nil {
		t.Fatal(err)
	}
	if err := PruneCommitMarks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := markRows(t); n != 2 {
		t.Errorf("%d marks left, want 2", n)
	}
}
