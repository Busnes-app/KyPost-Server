package sharedv2_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

var mbxA = dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA", EntityID: "mbxA"}

// A Lock: true scoped mutation writes; a ReadOnly one is refused (25006).
// (The pool's ValidateConnect refuses read-only sessions outright;
// TestBeginScopedIsExplicitlyReadWrite covers the BEGIN text itself.)
func TestScopedTxWritesAndReadOnlyRefuses(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	insert := func(name string) func(context.Context, pgx.Tx) error {
		return func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ('orgA', 'mbxA', $1)`, name)
			return err
		}
	}
	if err := dbbackend.ScopedTx(ctx, mbxA, dbbackend.TxOptions{Lock: true}, insert("Archive")); err != nil {
		t.Fatalf("scoped write: %v", err)
	}
	if err := dbbackend.ScopedTx(ctx, mbxA, dbbackend.TxOptions{ReadOnly: true}, insert("Other")); sqlState(err) != "25006" {
		t.Fatalf("ReadOnly scoped write: %v, want 25006", err)
	}
	if n := count(t, e.super, `SELECT count(*) FROM kypost_mail.folders WHERE mailbox_id = 'mbxA'`); n != 2 {
		t.Fatalf("mbxA has %d folders, want INBOX and Archive", n)
	}
}

// The capability is signed once a connection is held: time spent waiting
// for the pool does not shorten its 55 s life.
func TestScopedTxSignsAfterThePoolWait(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	t.Setenv(dbbackend.EnvPoolSize, "4") // the minimum: 2 transaction slots
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	const hold = 3 * time.Second
	var started, done sync.WaitGroup
	for range 2 { // take both transaction slots
		started.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			_ = dbbackend.ScopedTx(ctx, mbxA, dbbackend.TxOptions{ReadOnly: true}, func(context.Context, pgx.Tx) error {
				started.Done()
				time.Sleep(hold)
				return nil
			})
		}()
	}
	started.Wait()
	t0 := time.Now()
	var left float64
	err := dbbackend.ScopedTx(ctx, mbxA, dbbackend.TxOptions{ReadOnly: true}, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('kypost.cap_exp')::float8
			- EXTRACT(epoch FROM pg_catalog.clock_timestamp())::float8`).Scan(&left)
	})
	done.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(t0); waited < hold-time.Second {
		t.Fatalf("the scoped transaction did not wait for the pool (%v); the test proves nothing", waited)
	}
	if left < float64(dbbackend.CapabilityTTL/time.Second)-1.5 {
		t.Fatalf("capability had %.1fs left after the pool wait, want about %v: it was signed before the wait", left, dbbackend.CapabilityTTL)
	}
}
