package state

import (
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A scheduled message that is stored is reported so, also when its commit brought no answer:
// scheduled again, it would go out twice.
func TestScheduledWithoutAnAnswer(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	arm(1)
	if err := s.AddScheduledSend(t.Context(), ScheduledSend{ID: "one", UserID: "u", Mailbox: "u", SendAt: 100, CreatedAt: 1, Sealed: []byte("job"), Summary: []byte("sum")}, 50, 1<<30); err != nil {
		t.Errorf("stored, and reported as %v", err)
	}
	if cut() != 1 {
		t.Fatalf("%d commits lost their answer, want 1", cut())
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM scheduled_sends`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d stored (%v), want 1", n, err)
	}
}

// A scheduled message is only called stored when this very one is: not when its ID is taken,
// and not when its commit never happened and another got the ID.
func TestScheduledUnderATakenID(t *testing.T) {
	interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	add := func(id, job string) error {
		return s.AddScheduledSend(t.Context(), ScheduledSend{ID: id, UserID: "u", Mailbox: "u", SendAt: 100, CreatedAt: 1, Sealed: []byte(job), Summary: []byte("sum")}, 50, 1<<30)
	}
	if err := add("one", "first"); err != nil {
		t.Fatal(err)
	}
	if err := add("one", "second"); err == nil {
		t.Error("the ID is taken, and it was reported as stored")
	}
	interrupt(false, func() {
		if err := add("two", "other"); err != nil {
			t.Error(err)
		}
	})
	if err, ran := add("two", "lost"), interrupted(); err == nil || !ran {
		t.Errorf("reported as stored (%v), and another is", ran)
	}
}

// A sweeper can take a scheduled message between its commit and the question what became of it.
func TestScheduledAndClaimedMeanwhile(t *testing.T) {
	interrupt, interrupted := dbbackend.InterruptCommitForTest(t)
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	interrupt(true, func() {
		if row, ok, err := s.ClaimScheduledSend(t.Context(), 200, "worker"); err != nil || !ok || row.ID != "one" {
			t.Error(row, ok, err)
		}
	})
	err = s.AddScheduledSend(t.Context(), ScheduledSend{ID: "one", UserID: "u", Mailbox: "u", SendAt: 100, CreatedAt: 1, Sealed: []byte("job"), Summary: []byte("sum")}, 50, 1<<30)
	if ran := interrupted(); err != nil || !ran {
		t.Errorf("stored, claimed, and reported as %v (%v)", err, ran)
	}
}

// A claimed scheduled message, and one on its way back to Drafts, are the claimant's also when
// the claim brought no answer. Left "sending" or "drafting" they would wait until it ends.
func TestScheduledClaimsWithoutAnAnswer(t *testing.T) {
	arm, cut := dbbackend.CutCommitForTest(t)
	s := newScheduledStore(t)
	addScheduled(t, s, "one", "u", 100)
	arm(1)
	row, ok, err := s.ClaimScheduledSend(t.Context(), 200, "me")
	if err != nil || !ok || row.ID != "one" || string(row.Sealed) != "job" {
		t.Fatalf("claimed, and answered %+v %v %v", row, ok, err)
	}
	if ok, err := s.DelayScheduledSend(t.Context(), "one", ScheduledSending, ScheduledReturning, "late", 0, time.Unix(200, 0)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	arm(1)
	if ok, err := s.ClaimScheduledReturn(t.Context(), "one", "me"); err != nil || !ok {
		t.Fatalf("claimed, and answered %v %v", ok, err)
	}
	if cut() != 2 {
		t.Fatalf("%d commits lost their answer, want 2", cut())
	}
	if ok, err := s.ClaimScheduledReturn(t.Context(), "one", "other"); err != nil || ok {
		t.Fatal("claimed twice", ok, err)
	}
	if _, ok, err := s.ClaimScheduledSend(t.Context(), 200, "other"); err != nil || ok {
		t.Fatal("claimed twice", ok, err)
	}
}
