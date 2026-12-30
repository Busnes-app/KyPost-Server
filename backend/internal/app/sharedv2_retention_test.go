package app

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The elected sweeper's first pass after a start deletes every kind of expired record; one
// table that can't be swept is reported and doesn't keep the others.
func TestCleanCoordinationExpiresSharedRecords(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	now := time.Now()
	for q, at := range map[string]any{
		`INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at) VALUES ('orgA', 'u1', 'user', 'active', $1)`:        0,
		`INSERT INTO kypost_state.backup_audit (at, action, actor, target, outcome, details) VALUES ($1, 'a', 'b', 'c', 'ok', '{}')`:                 now.Add(-25 * time.Hour).UTC().Format(time.RFC3339),
		`INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) VALUES ('orgA', 'u1', 'o', 'add', 'b', $1)`:   now.Add(-25 * time.Hour).Unix(),
		`INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed) VALUES ('u1', 'x@example.test', 'confirm', 1, $1)`: now.Add(-31 * 24 * time.Hour).Unix(),
	} {
		if _, err := e.Super.Exec(t.Context(), q, at); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := e.Super.Exec(t.Context(), `INSERT INTO kypost_user_state.decisions (org_id, scope_id, id, at_unix) VALUES ('orgA', 'u1', 1, $1)`, now.Add(-25*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(t.Context(), `REVOKE EXECUTE ON FUNCTION kypost_user_state.sys_expire_decisions(BIGINT, INTEGER) FROM kypost`); err != nil {
		t.Fatal(err)
	}
	st, err := state.New(config.StateDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pass := func() (reports int) {
		ctx, cancel := context.WithCancel(t.Context())
		reported, done := make(chan error, 8), make(chan struct{})
		go func() { cleanCoordination(ctx, st, func(err error) { reported <- err }); close(done) }()
		left := `SELECT (SELECT count(*) FROM kypost_state.backup_audit) + (SELECT count(*) FROM kypost_ingress.org_block_audit)
 + (SELECT count(*) FROM kypost_ingress.forward_audit)`
		for end := time.Now().Add(20 * time.Second); e.Int(t, left) != 0 && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond)
		}
		if n := e.Int(t, left); n != 0 {
			t.Errorf("%d expired audit records left", n)
		}
		select {
		case err := <-reported:
			t.Log(err)
			reports++
		case <-time.After(time.Second):
		}
		cancel()
		<-done
		return reports
	}
	if n := pass(); n != 1 {
		t.Errorf("%d reports, want the one for the decisions", n)
	}
	if _, err := e.Super.Exec(t.Context(), `GRANT EXECUTE ON FUNCTION kypost_user_state.sys_expire_decisions(BIGINT, INTEGER) TO kypost`); err != nil {
		t.Fatal(err)
	}
	if n := pass(); n != 0 || e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions`) != 0 {
		t.Errorf("%d reports and %d decisions left after the second pass", n, e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions`))
	}
}
