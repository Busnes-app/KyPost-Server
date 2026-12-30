package app

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The elected sweeper deletes every kind of expired record. A table that can't be swept is
// reported, and neither it nor one with a backlog keeps the others; a backlog goes on at once.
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
	// More decisions than one pass deletes.
	if _, err := e.Super.Exec(t.Context(), `INSERT INTO kypost_user_state.decisions (org_id, scope_id, id, at_unix) SELECT 'orgA', 'u1', i, $1 FROM generate_series(1, 20500) AS i`, now.Add(-25*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	const blocks = `EXECUTE ON FUNCTION kypost_ingress.sys_expire_org_block_audit(INTEGER)`
	if _, err := e.Super.Exec(t.Context(), `REVOKE `+blocks+` FROM kypost`); err != nil {
		t.Fatal(err)
	}
	const (
		decisions = `SELECT count(*) FROM kypost_user_state.decisions`
		blockRows = `SELECT count(*) FROM kypost_ingress.org_block_audit`
		others    = `SELECT (SELECT count(*) FROM kypost_state.backup_audit) + (SELECT count(*) FROM kypost_ingress.forward_audit)`
	)
	more, err := expireSharedRecords(t.Context())
	if d, b, o := e.Int(t, decisions), e.Int(t, blockRows), e.Int(t, others); !more || err == nil || d != 500 || b != 1 || o != 0 {
		t.Fatalf("one pass: more %v, err %v; %d decisions, %d block and %d other records left; want more, the refused sweep's error, 500, 1 and 0", more, err, d, b, o)
	}

	if _, err := e.Super.Exec(t.Context(), `GRANT `+blocks+` TO kypost; INSERT INTO kypost_user_state.decisions (org_id, scope_id, id, at_unix)
 SELECT 'orgA', 'u1', i, 1 FROM generate_series(30001, 50000) AS i`); err != nil {
		t.Fatal(err)
	}
	st, err := state.New(config.StateDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithCancel(t.Context())
	reported, done := make(chan error, 8), make(chan struct{})
	go func() { cleanCoordination(ctx, st, func(err error) { reported <- err }); close(done) }()
	// Only a pass right after the first one can finish the backlog in this time.
	for end := time.Now().Add(30 * time.Second); e.Int(t, decisions)+e.Int(t, blockRows) != 0 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if d, b := e.Int(t, decisions), e.Int(t, blockRows); d != 0 || b != 0 {
		t.Errorf("%d decisions and %d block records left", d, b)
	}
	cancel()
	<-done
	select {
	case err := <-reported:
		t.Error("reported:", err)
	default:
	}
}
