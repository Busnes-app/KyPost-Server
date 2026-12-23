package state

import (
	"testing"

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
