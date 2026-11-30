package state

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

func TestAtomicAuthWritesDoNotNeedSchemaWriter(t *testing.T) {
	dbbackend.RequirePostgres(t)
	s := newScheduledStore(t)
	ctx := t.Context()
	if err := s.PutChallenge(ctx, "one", "user", []byte("original"), time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	unblocked, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for i := range 2 {
		if _, _, ok, err := s.TakeAttempt(unblocked, "limited", 1, time.Hour); err != nil || ok != (i == 0) {
			t.Fatalf("attempt %d admitted=%v err=%v", i, ok, err)
		}
		if ok, err := s.TakeChallenge(unblocked, "one", []byte("original")); err != nil || ok != (i == 0) {
			t.Fatalf("consume %d won=%v err=%v", i, ok, err)
		}
	}
}

func TestSessionMintScopesButSSOEndFences(t *testing.T) {
	dbbackend.RequirePostgres(t)
	s := newScheduledStore(t)
	ctx := t.Context()
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SessionUser.Key("user-a")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	fence := SessionFence{CheckSSO: true}
	expires := time.Now().Add(time.Hour).UnixMilli()
	unblocked, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.PutSession(unblocked, "session-b", "user-b", "sub-b", "data", expires, fence); err != nil {
		t.Fatalf("another user's mint did not commit: %v", err)
	}
	blocked, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if err := s.EndSSOSessions(blocked); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("global SSO revocation bypassed an in-flight mint: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := s.EndSSOSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Session(ctx, "session-b"); err != nil || ok {
		t.Fatalf("revoked session survived: ok=%v err=%v", ok, err)
	}
	if err := s.PutSession(ctx, "stale", "user-a", "sub-a", "data", expires, fence); !errors.Is(err, ErrSessionFenced) {
		t.Fatalf("old SSO epoch could still mint: %v", err)
	}
}

// Each worker represents one active org. Expiring its previous charge between
// operations keeps the window cardinality identical for both policies.
func BenchmarkPostgresSendWriter(b *testing.B) {
	dbbackend.RequirePostgres(b)
	for _, name := range []string{"global", "scoped"} {
		b.Run(name, func(b *testing.B) {
			s, err := New(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			ctx := b.Context()
			var next atomic.Int64
			b.SetParallelism(2)
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				user := strconv.FormatInt(next.Add(1), 10)
				org := OrgSendLimit{Members: []string{user}, MessagesPerHour: 10, RecipientsPerDay: 10}
				if name == "scoped" {
					org.OrgID = user
				}
				var seq int64
				for pb.Next() {
					seq++
					id := user + ":" + strconv.FormatInt(seq, 10)
					if _, err := s.AdmitOrgSend(ctx, id, user, 1, 10, 10, org, seq*sendDay); err != nil {
						b.Error(err)
						return
					}
				}
			})
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "admissions/s")
		})
	}
}
