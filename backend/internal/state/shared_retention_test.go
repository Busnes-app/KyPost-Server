package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The administrators' audit keeps 24 hours, in as many batches as it takes and with two
// servers at it; the runtime role itself still can't delete a row.
func TestSharedBackupAuditExpires(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	at := func(age time.Duration) string { return time.Now().Add(-age).UTC().Format(time.RFC3339) }
	insert := `INSERT INTO kypost_state.backup_audit (at, action, actor, target, outcome, details) SELECT $1, $2, 'admin', '', 'ok', '{}' FROM generate_series(1, $3)`
	for _, r := range []struct {
		at, action string
		n          int
	}{
		{at(24*time.Hour + time.Minute), "old", 2500},
		{"not a time", "undated", 1},
		{at(24*time.Hour - time.Minute), "young", 2},
		{at(0), "new", 1},
	} {
		if _, err := e.Super.Exec(ctx, insert, r.at, r.action, r.n); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	must(t, err)
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `DELETE FROM kypost_state.backup_audit`); err == nil {
		t.Fatal("the runtime role deleted audit rows itself")
	}

	done := make(chan error, 2)
	for range 2 {
		go func() { _, _, err := state.ExpireSharedBackupAudit(ctx); done <- err }()
	}
	must(t, <-done)
	must(t, <-done)
	if n := e.Int(t, `SELECT count(*) FROM kypost_state.backup_audit WHERE action IN ('old', 'undated')`); n != 0 {
		t.Errorf("%d expired audit rows left", n)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_state.backup_audit`); n != 3 {
		t.Errorf("%d audit rows left, want the three inside 24 hours", n)
	}
}

// A message can be tried again for longer than its decision is kept. Its failure stays
// reported until the message is done, so nobody hears of it twice.
func TestSharedFailureStaysReportedAfterItsDecision(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgB", "userB")
	reported := func(s *state.Store, id string, want bool) {
		t.Helper()
		got, err := s.FailureReported(id)
		must(t, err)
		if got != want {
			t.Fatalf("FailureReported(%s) = %v, want %v", id, got, want)
		}
	}
	for _, s := range []*state.Store{a, b} {
		_, err := s.RecordDeferral("m1")
		must(t, err)
		reported(s, "m1", false)
	}
	old := time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
	must(t, a.AddDecision(state.Decision{MessageID: "m1", Status: "failed", AtUTC: old}))
	reported(a, "m1", true)
	if n, _, err := state.ExpireSharedDecisions(ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("expired %d decisions, %v; want 1", n, err)
	}
	_, err := a.RecordDeferral("m1")
	must(t, err)
	reported(a, "m1", true)
	reported(b, "m1", false)
	must(t, a.MarkProcessed("m1"))
	must(t, a.ClearDeferral("m1"))
	reported(a, "m1", false)
}
