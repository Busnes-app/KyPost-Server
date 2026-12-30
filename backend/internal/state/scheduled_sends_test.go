package state

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func newScheduledStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addScheduled(t *testing.T, s *Store, id, user string, sendAt int64) {
	t.Helper()
	if err := s.AddScheduledSend(context.Background(), ScheduledSend{ID: id, UserID: user, Mailbox: user, SendAt: sendAt, CreatedAt: 1, Sealed: []byte("job"), Summary: []byte("sum")}, 50, 1<<30); err != nil {
		t.Fatal(err)
	}
}

// Two stores on one file stand in for two processes; only one claim may win.
func TestScheduledClaimIsExclusive(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	addScheduled(t, a, "row", "u1", 100)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(store *Store) {
			defer wg.Done()
			if _, ok, err := store.ClaimScheduledSend(context.Background(), 100, "", 0, 1<<30); err != nil {
				t.Error(err)
			} else if ok {
				wins.Add(1)
			}
		}([]*Store{a, b}[i%2])
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d claims won, want 1", wins.Load())
	}
}

func TestScheduledClaimWaitsForSendTimeAndRetry(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	addScheduled(t, s, "row", "u1", 100)
	if _, ok, _ := s.ClaimScheduledSend(ctx, 99, "", 0, 1<<30); ok {
		t.Fatal("claimed before send time")
	}
	row, ok, err := s.ClaimScheduledSend(ctx, 100, "", 0, 1<<30)
	if err != nil || !ok || row.Size != 3 {
		t.Fatal(row, ok, err)
	}
	if moved, _ := s.DelayScheduledSend(ctx, "row", ScheduledSending, ScheduledWaiting, "", 300*time.Second, time.Unix(100, 0)); !moved {
		t.Fatal("retry not recorded")
	}
	if _, ok, _ := s.ClaimScheduledSend(ctx, 399, "", 0, 1<<30); ok {
		t.Fatal("claimed before the retry time")
	}
	if _, ok, _ := s.ClaimScheduledSend(ctx, 400, "", 0, 1<<30); !ok {
		t.Fatal("retry not claimed")
	}
	if moved, _ := s.DelayScheduledSend(ctx, "row", ScheduledWaiting, "returning", "late", 0, time.Time{}); moved {
		t.Fatal("moved from a status the row is not in")
	}
	if moved, _ := s.DelayScheduledSend(ctx, "row", ScheduledSending, "sent", "", 0, time.Time{}); !moved {
		t.Fatal("not finished")
	}
	got, _, _ := s.GetScheduledSend(ctx, "row")
	if got.Status != "sent" || got.Size != 0 {
		t.Fatalf("final row kept its job: %+v", got)
	}
}

func TestScheduledInterruptedSendsBecomeUncertain(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	addScheduled(t, s, "sending", "u1", 100)
	addScheduled(t, s, "waiting", "u1", 900)
	if _, ok, _ := s.ClaimScheduledSend(ctx, 100, "", 0, 1<<30); !ok {
		t.Fatal("no claim")
	}
	if err := s.InterruptScheduledSends(ctx, nil); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.GetScheduledSend(ctx, "sending")
	if got.Status != "uncertain" || got.Size != 0 {
		t.Fatalf("interrupted send: %+v", got)
	}
	if _, ok, _ := s.ClaimScheduledSend(ctx, 1000, "", 0, 1<<30); !ok {
		t.Fatal("waiting row lost")
	}
	if _, ok, _ := s.ClaimScheduledSend(ctx, 1000, "", 0, 1<<30); ok {
		t.Fatal("uncertain row claimed again")
	}
}

func TestScheduledPendingCapIsPerUser(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for i := range 2 {
		if err := s.AddScheduledSend(ctx, ScheduledSend{ID: strconv.Itoa(i), UserID: "u1", Mailbox: "u1", SendAt: 100, Summary: []byte{}}, 2, 1<<30); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddScheduledSend(ctx, ScheduledSend{ID: "x", UserID: "u1", Mailbox: "u1", SendAt: 100, Summary: []byte{}}, 2, 1<<30); !errors.Is(err, ErrScheduledFull) {
		t.Fatal("cap not enforced", err)
	}
	if err := s.AddScheduledSend(ctx, ScheduledSend{ID: "y", UserID: "u2", Mailbox: "u2", SendAt: 100, Summary: []byte{}}, 2, 1<<30); err != nil {
		t.Fatal("another user's cap shared", err)
	}
	if moved, _ := s.DelayScheduledSend(ctx, "0", ScheduledWaiting, "returned", "", 0, time.Time{}); !moved {
		t.Fatal("not moved")
	}
	if err := s.AddScheduledSend(ctx, ScheduledSend{ID: "x", UserID: "u1", Mailbox: "u1", SendAt: 100, Summary: []byte{}}, 2, 1<<30); err != nil {
		t.Fatal("a final row still counted", err)
	}
}

func TestFenceRestoredScheduledSends(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "restore fences run on the SQLite files of restore staging")
	if err := FenceRestoredScheduledSends(t.TempDir()); err != nil {
		t.Fatal("a capsule without state.db refused", err)
	}
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	addScheduled(t, s, "waiting", "u1", 900)
	addScheduled(t, s, "sending", "u1", 100)
	if _, ok, _ := s.ClaimScheduledSend(ctx, 100, "", 0, 1<<30); !ok {
		t.Fatal("no claim")
	}
	_ = s.Close()
	if err := FenceRestoredScheduledSends(dir); err != nil {
		t.Fatal(err)
	}
	s, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	waiting, _, _ := s.GetScheduledSend(ctx, "waiting")
	sending, _, _ := s.GetScheduledSend(ctx, "sending")
	if waiting.Status != ScheduledReturning || waiting.Reason != ScheduledRestored || waiting.Size != 3 || sending.Status != "uncertain" {
		t.Fatalf("restored rows: %+v %+v", waiting, sending)
	}
	if returns, _ := s.ScheduledReturns(ctx, 0, 0, 1<<30); len(returns) != 1 {
		t.Fatal("restored row not due for its draft", returns)
	}
}

// One user's slow relay must hold one worker at most: while a user has a row
// sending, the claim skips their other rows. Fresh rows go before retries.
func TestClaimScheduledSendIsFairAcrossUsers(t *testing.T) {
	s := newScheduledStore(t)
	ctx := context.Background()
	for _, r := range []struct{ id, user string }{{"a1", "a"}, {"a2", "a"}, {"b1", "b"}} {
		if err := s.AddScheduledSend(ctx, ScheduledSend{ID: r.id, UserID: r.user, Mailbox: r.user, SendAt: 100, Sealed: []byte("j"), Summary: []byte{}}, 50, 1<<30); err != nil {
			t.Fatal(err)
		}
	}
	// a2 failed once and waits to retry; a1 is fresh.
	if _, err := s.db.ExecContext(ctx, `UPDATE scheduled_sends SET next_attempt=50 WHERE id='a2'`); err != nil {
		t.Fatal(err)
	}
	first, ok, err := s.ClaimScheduledSend(ctx, 200, "", 0, 1<<30)
	if err != nil || !ok || first.ID == "a2" {
		t.Fatalf("first claim = %+v, %v, %v; a retry must not go before fresh rows", first, ok, err)
	}
	second, ok, err := s.ClaimScheduledSend(ctx, 200, "", 0, 1<<30)
	if err != nil || !ok || second.UserID == first.UserID {
		t.Fatalf("second claim = %+v, %v, %v; want the other user while %s is sending", second, ok, err, first.UserID)
	}
	if third, ok, _ := s.ClaimScheduledSend(ctx, 200, "", 0, 1<<30); ok {
		t.Fatalf("third claim = %+v; both users already have a row sending", third)
	}
}

// The byte budget is enforced in the same insert as the count.
func TestAddScheduledSendEnforcesByteBudget(t *testing.T) {
	s := newScheduledStore(t)
	ctx := context.Background()
	add := func(id, user string, n int) error {
		return s.AddScheduledSend(ctx, ScheduledSend{ID: id, UserID: user, Mailbox: user, SendAt: 100, Sealed: make([]byte, n), Summary: []byte{}}, 50, 100)
	}
	if err := add("1", "u", 60); err != nil {
		t.Fatal(err)
	}
	if err := add("2", "u", 41); !errors.Is(err, ErrScheduledFull) {
		t.Fatalf("over budget: %v, want ErrScheduledFull", err)
	}
	if err := add("3", "u", 40); err != nil {
		t.Fatalf("exactly at budget: %v", err)
	}
	if err := add("4", "other", 100); err != nil {
		t.Fatalf("another user's budget is separate: %v", err)
	}
}

// AC13: a replica restarting never marks another live replica's in-flight send uncertain;
// once that replica is gone, the next sweep does. A drafting row of a dead claimant returns.
func TestInterruptionSparesLiveClaimants(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, b := twoReplicas(t)
	ctx := context.Background()
	release, err := a.RegisterInstance(ctx, Instance{ID: "api-a", BootID: "boot", VolumeID: "v", Role: "api"})
	if err != nil {
		t.Fatal(err)
	}
	addScheduled(t, a, "row-a", "u1", 100)
	if _, ok, _ := a.ClaimScheduledSend(ctx, 100, "api-a", 0, 1<<30); !ok {
		t.Fatal("no claim")
	}
	addScheduled(t, a, "row-draft", "u2", 100)
	if moved, _ := a.DelayScheduledSend(ctx, "row-draft", ScheduledWaiting, ScheduledReturning, "cancelled", 0, time.Time{}); !moved {
		t.Fatal("no return")
	}
	if claimed, _ := a.ClaimScheduledReturn(ctx, "row-draft", "api-a"); !claimed {
		t.Fatal("no draft claim")
	}
	// B restarts and its sweeper runs: A is live, so nothing of A's changes.
	if err := b.InterruptScheduledSends(ctx, b.InstanceLive); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := b.GetScheduledSend(ctx, "row-a"); got.Status != ScheduledSending {
		t.Fatalf("a live replica's send became %s", got.Status)
	}
	if got, _, _ := b.GetScheduledSend(ctx, "row-draft"); got.Status != ScheduledDrafting {
		t.Fatalf("a live replica's draft save became %s", got.Status)
	}
	// A dies (its lock released): the next sweep interrupts both.
	release()
	if err := b.InterruptScheduledSends(ctx, b.InstanceLive); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := b.GetScheduledSend(ctx, "row-a"); got.Status != "uncertain" {
		t.Fatalf("a dead replica's send is %s, want uncertain", got.Status)
	}
	if got, _, _ := b.GetScheduledSend(ctx, "row-draft"); got.Status != ScheduledReturning {
		t.Fatalf("a dead replica's draft save is %s, want returning", got.Status)
	}
}

// AC13: two sweepers racing one returning row: one claims it, so one draft is saved.
func TestReturnToDraftsIsClaimedOnce(t *testing.T) {
	a, b := twoReplicas(t)
	ctx := context.Background()
	for round := range 10 {
		id := "ret-" + strconv.Itoa(round)
		addScheduled(t, a, id, "u-"+id, 100)
		if moved, _ := a.DelayScheduledSend(ctx, id, ScheduledWaiting, ScheduledReturning, "cancelled", 0, time.Time{}); !moved {
			t.Fatal("no return")
		}
		var wins atomic.Int32
		var wg sync.WaitGroup
		for _, s := range []*Store{a, b} {
			wg.Go(func() {
				if ok, err := s.ClaimScheduledReturn(ctx, id, "x"); ok && err == nil {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("round %d: %d sweepers claimed one row", round, wins.Load())
		}
	}
}
