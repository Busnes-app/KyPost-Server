//go:build linux

package sso

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/jackc/pgx/v5"
)

type renewalAnswer struct {
	proof NativeDomain
	err   error
	took  time.Duration
}

// fenceKeys are the domain fence's keys, one for each store of this database.
const fenceKeys = `(SELECT ('x' || left(encode(sha256(convert_to(schema || ':' || $1, 'UTF8')), 'hex'), 16))::bit(64)::bigint AS key
 FROM kypost_catalog.stores) f`

// heldRenewal starts a renewal that holds the fence and finds no connection beside it. giveOne
// frees one, other is a server with a pool of its own, key is the fence's. With queue, other
// holds the fence until queue has returned, and the renewal waits for it.
func heldRenewal(t *testing.T, s *NativeDomainStore, url, domain string, queue func()) (done chan renewalAnswer, giveOne func(), other *pgx.Conn, key int64) {
	t.Helper()
	other, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close(context.Background()) })
	if queue != nil {
		if _, err := other.Exec(t.Context(), `SELECT pg_advisory_lock_shared(key) FROM `+fenceKeys, vol.FenceNativeDomains); err != nil {
			t.Fatal(err)
		}
	}
	giveOne = dbbackend.FillPoolForTest(t, 1)
	done = make(chan renewalAnswer, 1)
	go func() {
		start := time.Now()
		proof, err := s.VerifyDomain(t.Context(), domain)
		done <- renewalAnswer{proof, err, time.Since(start)}
	}()
	renewal := func(granted bool) func() bool {
		return func() bool {
			return other.QueryRow(t.Context(), `SELECT f.key FROM pg_locks l JOIN `+fenceKeys+` ON f.key = (l.classid::bigint << 32) | l.objid::bigint
 WHERE l.locktype = 'advisory' AND l.objsubid = 1 AND l.mode = 'ExclusiveLock' AND l.granted = $2
 AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())`, vol.FenceNativeDomains, granted).Scan(&key) == nil
		}
	}
	if queue != nil {
		until(t, "the renewal's wait for the fence", renewal(false))
		queue()
		if _, err := other.Exec(t.Context(), `SELECT pg_advisory_unlock_all()`); err != nil {
			t.Fatal(err)
		}
	}
	until(t, "the renewal's fence", renewal(true))
	return done, giveOne, other, key
}

// A renewal that gets no connection beside its fence gives the fence back soon: every send of
// the cell waits behind it. While the saved proof has enough left, the caller goes on with it.
func TestRenewalWithoutAConnectionFreesTheFence(t *testing.T) {
	for name, left := range map[string]time.Duration{"early": 2 * time.Minute, "needed": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			a := tableAllocator(t)
			saved := leaveProof(t, a.domains, left)
			done, _, other, key := heldRenewal(t, a.domains, a.database, saved.Domain, nil)
			start := time.Now()
			if _, err := other.Exec(t.Context(), `SELECT pg_advisory_lock_shared($1)`, key); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > nativeRenewalHold+3*time.Second { // a ping of the fence's session, and a slow machine
				t.Error("another sender waited for the fence", took)
			}
			got := <-done
			if left >= nativeProofMargin && (got.err != nil || got.proof != saved) {
				t.Error("a valid proof was refused", got.proof, got.err)
			}
			if left < nativeProofMargin && !Temporary(got.err) {
				t.Error("the failure is not a temporary one", got.err)
			}
		})
	}
}

// Every connection that comes free goes to the renewal that holds the fence first, not to
// callers that hold nothing, though these asked before it.
func TestRenewalsConnectionComesFirst(t *testing.T) {
	a := tableAllocator(t)
	saved := leaveProof(t, a.domains, 2*time.Minute)
	db, err := dbbackend.Pool("", true)
	if err != nil {
		t.Fatal(err)
	}
	quit, stop := context.WithCancel(t.Context())
	var others sync.WaitGroup
	defer others.Wait()
	defer stop()
	done, giveOne, _, _ := heldRenewal(t, a.domains, a.database, saved.Domain, func() {
		const callers = 100 // one round of them takes longer than a renewal may hold the fence
		before := db.Stats().InUse
		for range callers {
			others.Go(func() { crowd(quit, db) })
		}
		until(t, "the other callers' queue", func() bool { return db.Stats().InUse >= before+callers })
	})
	giveOne()
	if got := <-done; got.err != nil || got.proof.proofLeft() < nativeProofReuse {
		t.Error("the renewal gave up", got.took, got.err)
	}
}

func crowd(ctx context.Context, db *sql.DB) {
	for ctx.Err() == nil {
		_, _ = db.ExecContext(ctx, `SELECT pg_sleep(0.05)`)
	}
}
