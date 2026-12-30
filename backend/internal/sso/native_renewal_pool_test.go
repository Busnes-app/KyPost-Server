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

// heldRenewal starts a renewal that holds the fence and finds no connection beside it. giveOne
// frees one, other is a server with a pool of its own, key is the fence's.
func heldRenewal(t *testing.T, s *NativeDomainStore, url, domain string) (done chan renewalAnswer, giveOne func(), other *pgx.Conn, key int64) {
	t.Helper()
	other, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close(context.Background()) })
	giveOne = dbbackend.FillPoolForTest(t, 1)
	done = make(chan renewalAnswer, 1)
	go func() {
		start := time.Now()
		proof, err := s.VerifyDomain(t.Context(), domain)
		done <- renewalAnswer{proof, err, time.Since(start)}
	}()
	until(t, "the renewal's fence", func() bool {
		return other.QueryRow(t.Context(), `SELECT f.key FROM pg_locks l JOIN (SELECT ('x' || left(encode(sha256(convert_to(schema || ':' || $1, 'UTF8')), 'hex'), 16))::bit(64)::bigint AS key
 FROM kypost_catalog.stores) f ON f.key = (l.classid::bigint << 32) | l.objid::bigint WHERE l.locktype = 'advisory' AND l.objsubid = 1
 AND l.mode = 'ExclusiveLock' AND l.granted AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())`, vol.FenceNativeDomains).Scan(&key) == nil
	})
	return done, giveOne, other, key
}

// A renewal that gets no connection beside its fence gives the fence back soon: every send of
// the cell waits behind it. While the saved proof has enough left, the caller goes on with it.
func TestRenewalWithoutAConnectionFreesTheFence(t *testing.T) {
	for name, left := range map[string]time.Duration{"early": 2 * time.Minute, "needed": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			a := tableAllocator(t)
			saved := leaveProof(t, a.domains, left)
			done, _, other, key := heldRenewal(t, a.domains, a.database, saved.Domain)
			start := time.Now()
			if _, err := other.Exec(t.Context(), `SELECT pg_advisory_lock_shared($1)`, key); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > nativeRenewalHold+time.Second { // with one ping of the fence's session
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
// callers that hold nothing.
func TestRenewalsConnectionComesFirst(t *testing.T) {
	a := tableAllocator(t)
	saved := leaveProof(t, a.domains, 2*time.Minute)
	db, err := dbbackend.Pool("", true)
	if err != nil {
		t.Fatal(err)
	}
	done, giveOne, _, _ := heldRenewal(t, a.domains, a.database, saved.Domain)
	quit, stop := context.WithCancel(t.Context())
	var others sync.WaitGroup
	defer others.Wait()
	defer stop()
	for range 100 { // one round of them takes longer than a renewal may hold the fence
		others.Go(func() { crowd(quit, db) })
	}
	time.Sleep(100 * time.Millisecond) // they queue; one that comes later only makes it easier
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
