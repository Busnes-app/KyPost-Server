package dbbackend

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

func TestScopedAndGlobalWritersExcludeEachOther(t *testing.T) {
	RequirePostgres(t)
	db, err := Open(orgStore(t, t.TempDir(), "locks"), Options{Create: true, Kind: "test", DDL: orgRowsDDL})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	scoped := pgdialect.ScopedWrite(ctx, pgdialect.SendOrg.Key("scoped", t.Name()))
	for _, pair := range [][2]context.Context{{ctx, scoped}, {scoped, ctx}, {ctx, ctx}} {
		tx, err := db.BeginTx(pair[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(pair[1], 300*time.Millisecond)
		_, blocked := db.ExecContext(wait, `INSERT INTO org_rows VALUES ('ok',1)`)
		cancel()
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(blocked, context.DeadlineExceeded) {
			t.Fatalf("writer crossed exclusive gate: %v", blocked)
		}
		if _, err := db.ExecContext(pair[1], `INSERT INTO org_rows VALUES ('ok',1)`); err != nil {
			t.Fatalf("writer did not resume after gate release: %v", err)
		}
	}
}

func TestScopedWritersOrderRandomOrgSets(t *testing.T) {
	RequirePostgres(t)
	db, err := Open(orgStore(t, t.TempDir(), "locks"), Options{Create: true, Kind: "test", DDL: orgRowsDDL})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	keys := make([]pgdialect.WriteKey, 9)
	for i := range keys {
		keys[i] = pgdialect.SendOrg.Key(t.Name(), fmt.Sprint(i))
		if _, err := db.ExecContext(ctx, `INSERT INTO org_rows VALUES (?,0)`, fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	const workers, transactions = 8, 40
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(19, uint64(worker+1)))
			for range transactions {
				a, b := rng.IntN(len(keys)), rng.IntN(len(keys))
				if err := func() error {
					tx, err := db.BeginTx(pgdialect.ScopedWrite(ctx, keys[a], keys[b], keys[a]), nil)
					if err != nil {
						return err
					}
					defer tx.Rollback()
					_, err = tx.ExecContext(ctx, `UPDATE org_rows SET n=n+1 WHERE org=?`, fmt.Sprint(a))
					if err == nil {
						_, err = tx.ExecContext(ctx, `UPDATE org_rows SET n=n+1 WHERE org=?`, fmt.Sprint(b))
					}
					if err != nil {
						return err
					}
					return tx.Commit()
				}(); err != nil {
					t.Errorf("worker %d: %v", worker, err)
					return
				}
			}
		})
	}
	wg.Wait()
	var total int
	if err := db.QueryRowContext(ctx, `SELECT sum(n)::bigint FROM org_rows`).Scan(&total); err != nil || total != 2*workers*transactions {
		t.Fatalf("committed updates=%d, err=%v", total, err)
	}
}
