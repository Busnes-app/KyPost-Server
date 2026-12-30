package state_test

import (
	"context"
	"fmt"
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

// The release before the column writes only the decision. Whatever removes that decision first
// marks the deferral, in the same transaction: the sweep of a week, that of the decisions
// without a usable time, and the dropping of a whole week.
func TestSharedFailureIsMarkedBeforeItsDecisionGoes(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgB", "userB")
	now := time.Now()
	if _, _, err := state.ExpireSharedDecisions(ctx, now); err != nil { // the weeks from now on
		t.Fatal(err)
	}
	gone := (now.Unix()-86400)/week - 2
	partition := fmt.Sprint("decisions_w", gone)
	if _, err := e.Super.Exec(ctx, fmt.Sprintf(`SET ROLE kypost_owner; CREATE TABLE kypost_user_state.%s
 PARTITION OF kypost_user_state.decisions FOR VALUES FROM (%d) TO (%d); RESET ROLE`, partition, gone*week, (gone+1)*week)); err != nil {
		t.Fatal(err)
	}
	day := now.Add(-25 * time.Hour)
	for _, d := range []struct {
		id, status string
		at         time.Time
	}{{"swept", "failed", day}, {"undated", "failed", time.Time{}}, {"dropped", "failed", time.Unix(gone*week+5, 0)}, {"sorted", "applied", day}, {"young", "failed", now}, {"quiet", "", day}} {
		for _, s := range []*state.Store{a, b} {
			_, err := s.RecordDeferral(d.id)
			must(t, err)
		}
		if d.status == "" {
			continue
		}
		at := "not a time"
		if !d.at.IsZero() {
			at = d.at.UTC().Format(time.RFC3339)
		}
		must(t, a.AddDecision(state.Decision{MessageID: d.id, Status: d.status, AtUTC: at}))
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.deferrals SET reported = FALSE`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.decisions SET inserted_at = $1 WHERE message_id = 'undated'`, day.Unix()); err != nil {
		t.Fatal(err)
	}
	marked := func() string {
		t.Helper()
		var got string
		must(t, e.Super.QueryRow(ctx, `SELECT COALESCE(string_agg(scope_id || ' ' || message_id, ',' ORDER BY scope_id, message_id), '') FROM kypost_user_state.deferrals WHERE reported`).Scan(&got))
		return got
	}

	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	must(t, err)
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `SELECT kypost_user_state.sys_keep_reported(1)`); err == nil {
		t.Error("the runtime role marked failures itself")
	}
	// A server that stops in between leaves the decision and no mark.
	tx, err := conn.Begin(ctx)
	must(t, err)
	var weeks, rows int64
	must(t, tx.QueryRow(ctx, `SELECT dropped FROM kypost_user_state.sys_rotate_decision_partitions()`).Scan(&weeks))
	must(t, tx.QueryRow(ctx, `SELECT kypost_user_state.sys_expire_decisions($1, 1000)`, now.Unix()).Scan(&rows))
	must(t, tx.Rollback(ctx))
	if weeks != 1 || rows != 3 {
		t.Fatalf("the sweep dropped %d weeks and %d decisions, want 1 and 3", weeks, rows)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions`); n != 5 || marked() != "" {
		t.Fatalf("after a stop: %d decisions, marked %q; want 5 and none", n, marked())
	}

	if _, _, err := state.ExpireSharedDecisions(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(*) FROM pg_class WHERE relname = $1`, partition); n != 0 {
		t.Error("the old week was not dropped")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions`); n != 1 {
		t.Errorf("%d decisions left, want the young one", n)
	}
	if got := marked(); got != "userA dropped,userA swept,userA undated" {
		t.Errorf("marked: %q", got)
	}
	for id, want := range map[string]bool{"swept": true, "undated": true, "dropped": true, "young": true, "sorted": false, "quiet": false} {
		if got, err := a.FailureReported(id); err != nil || got != want {
			t.Errorf("FailureReported(%s) = %v, %v; want %v", id, got, err, want)
		}
		if got, err := b.FailureReported(id); err != nil || got {
			t.Errorf("the other organization's %s = %v, %v", id, got, err)
		}
	}
}
