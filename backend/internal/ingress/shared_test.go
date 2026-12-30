package ingress_test

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
)

// The sender blocks' audit keeps 24 hours and forwarding's 30 days, for every org.
func TestIngressAuditsExpireShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now().Unix()
	const day, month = 86400, 30 * 86400
	for _, org := range []string{"orgA", "orgB"} {
		for id, at := range map[string]int64{"old": now - day - 60, "young": now - day + 60, "new": now} {
			if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) VALUES ($1, 'u', $2, 'add', 'b', $3)`, org, org+id, at); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed) SELECT $1, 'x@example.test', 'old', 1, $2::bigint FROM generate_series(1, 1200)
 UNION ALL VALUES ($1, 'x@example.test', 'young', 1, $3::bigint), ($1, 'x@example.test', 'new', 1, $4::bigint)`, "u"+org, now-month-60, now-month+60, now); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 4)
	for range 2 { // two servers at once
		go func() { _, _, err := ingress.ExpireOrgBlockAuditShared(ctx); done <- err }()
		go func() { _, _, err := ingress.ExpireForwardAuditShared(ctx); done <- err }()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_ingress.org_block_audit`); n != 4 || e.Int(t, `SELECT count(*) FROM kypost_ingress.org_block_audit WHERE operation_id LIKE '%old'`) != 0 {
		t.Errorf("%d sender block records left, want the four inside 24 hours", n)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_audit`); n != 4 || e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_audit WHERE action = 'old'`) != 0 {
		t.Errorf("%d forwarding records left, want the four inside 30 days", n)
	}
}

// The shared ingress prunes remove exactly what the legacy prunes do, across
// every org, from a runtime connection holding no capability, and take no
// argument that could widen them.
func TestIngressPrunesShared(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now().Unix()
	day := now / 86400
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO kypost_ingress.mail_block_days (org, account, day, count) VALUES
 ('orgA', 'u1', $1, 1), ('orgB', 'u2', $1, 1), ('orgA', 'u1', $2, 1), ('orgB', 'u2', $3, 1)`, []any{day - 30, day - 29, day}},
		{`INSERT INTO kypost_ingress.org_block_requests (org, account, session_hash, id, created, expires, action, kind, value, block_id) VALUES
 ('orgA', 'u1', 'h', 'r1', 0, $1, 'add', 'address', 'x@example.test', 'b'), ('orgB', 'u2', 'h', 'r2', 0, $2, 'add', 'address', 'x@example.test', 'b')`, []any{now - 1, now + 3600}},
		{`INSERT INTO kypost_ingress.deliveries (gateway, id, sender, created, state) VALUES ('g', 'live', 's', 0, 'pending'), ('g', 'done', 's', 0, 'imported')`, nil},
		{`INSERT INTO kypost_ingress.forward_jobs (gateway, delivery, mailbox, destination, cell, org, owner, revision, expires, payload) VALUES
 ('g', 'live', 'm1', 'keep@example.test', 'c', 'orgA', 'u1', 1, $1, '\x00'),
 ('g', 'live', 'm2', 'expired@example.test', 'c', 'orgB', 'u2', 1, $2, '\x00'),
 ('g', 'done', 'm1', 'settled@example.test', 'c', 'orgA', 'u1', 1, $1, '\x00'),
 ('g', 'live', 'm1', 'stuck@example.test', 'c', 'orgA', 'u1', 1, $1, '\x00')`, []any{now + 3600, now - 1}},
		{`INSERT INTO kypost_ingress.forward_attempts (gateway, delivery, mailbox, destination, cell, owner, revision, return_tag, began, outcome, attempt) VALUES
 ('g', 'live', 'm1', 'stuck@example.test', 'c', 'u1', 1, 't1', $1, 'begun', 1),
 ('g', 'live', 'm1', 'keep@example.test', 'c', 'u1', 1, 't2', $2, 'begun', 1),
 ('g', 'old', 'm1', 'x@example.test', 'c', 'u1', 1, 't3', $3, 'accepted', 1)`, []any{now - 41, now, now - 2592001}},
		{`INSERT INTO kypost_ingress.forward_receipts (gateway, delivery, owner, arrived, scan) VALUES ('g', 'old', 'u1', $1, 0), ('g', 'new', 'u1', $2, 0)`, []any{now - 2592001, now}},
	} {
		if _, err := e.Super.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}

	if n, err := ingress.PruneMailBlocksShared(ctx); err != nil || n != 3 {
		t.Fatalf("mail blocks pruned %d, %v; want 3 (two old days, one expired request)", n, err)
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_ingress.mail_block_days`); got != 2 {
		t.Errorf("%d block days left, want the two within 30 days", got)
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_ingress.org_block_requests WHERE id = 'r2'`); got != 1 || e.Int(t, `SELECT count(*) FROM kypost_ingress.org_block_requests`) != 1 {
		t.Error("the live block request must stay and only it")
	}

	if n, err := ingress.PruneForwardJobsShared(ctx); err != nil || n != 3 {
		t.Fatalf("forward jobs pruned %d, %v; want 3 (expired, settled delivery, stuck attempt)", n, err)
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_jobs WHERE destination = 'keep@example.test'`); got != 1 || e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_jobs`) != 1 {
		t.Error("only the live job may stay")
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_attempts WHERE return_tag = 't1' AND outcome = 'uncertain'`); got != 1 {
		t.Error("a stale begun attempt must become uncertain")
	}
	if got := e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_attempts WHERE return_tag = 't2' AND outcome = 'begun'`); got != 1 {
		t.Error("a fresh begun attempt must stay begun")
	}
	if e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_attempts WHERE return_tag = 't3'`) != 0 || e.Int(t, `SELECT count(*) FROM kypost_ingress.forward_receipts`) != 1 {
		t.Error("attempts and receipts older than 30 days must go, newer ones stay")
	}

	// Only the runtime and receiving workloads may run them, and neither takes
	// an argument.
	for _, role := range []string{"kypost", "kypost_receiving"} {
		if e.Int(t, `SELECT count(*) FROM pg_catalog.pg_proc AS p JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
 WHERE n.nspname = 'kypost_ingress' AND p.proname LIKE 'sys_prune_%' AND p.pronargs = 0 AND pg_catalog.has_function_privilege($1, p.oid, 'EXECUTE')`, role) != 2 {
			t.Errorf("%s cannot execute both argument-free prunes", role)
		}
	}
	if e.Int(t, `SELECT count(*) FROM pg_catalog.pg_proc AS p JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
 WHERE n.nspname = 'kypost_ingress' AND p.proname LIKE 'sys_prune_%' AND pg_catalog.has_function_privilege('kypost_purge', p.oid, 'EXECUTE')`) != 0 {
		t.Error("the purge workload must not run the ingress prunes")
	}
}
