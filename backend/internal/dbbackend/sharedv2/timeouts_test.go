package sharedv2_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The runtime role's PG18 bounds are 15 s idle-in-transaction < 30 s statement
// < 60 s transaction. The behaviour is proven on a throwaway role scaled to
// 1 s < 2 s < 4 s: each limit fires on its own, before the outer one.
func TestRoleTimeoutsOrderingInPG18(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	k := e.connect(t, "kypost")
	if _, err := k.Exec(ctx, `SET log_parameter_max_length = -1`); err == nil {
		t.Error("kypost may have its values logged")
	}
	for name, want := range map[string]string{
		"idle_in_transaction_session_timeout": "15s", "statement_timeout": "30s", "transaction_timeout": "1min", // 60 s, as PostgreSQL displays it
		"log_parameter_max_length": "0", // no address or proof in a slow statement's log line
	} {
		var got string
		if err := k.QueryRow(ctx, `SELECT pg_catalog.current_setting($1)`, name).Scan(&got); err != nil || got != want {
			t.Errorf("kypost %s = %q, %v; want %s", name, got, err, want)
		}
	}

	var b [4]byte
	_, _ = rand.Read(b[:])
	role := "kt_timeouts_" + hex.EncodeToString(b[:])
	var db string
	if err := e.super.QueryRow(ctx, `SELECT current_database()`).Scan(&db); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`CREATE ROLE ` + role + ` LOGIN`,
		`ALTER ROLE ` + role + ` SET idle_in_transaction_session_timeout = '1s'`,
		`ALTER ROLE ` + role + ` SET statement_timeout = '2s'`,
		`ALTER ROLE ` + role + ` SET transaction_timeout = '4s'`,
		`GRANT CONNECT ON DATABASE ` + db + ` TO ` + role,
	} {
		if _, err := e.super.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = e.super.Exec(context.Background(), `REVOKE CONNECT ON DATABASE `+db+` FROM `+role)
		_, _ = e.super.Exec(context.Background(), `DROP ROLE `+role)
	})

	// Each limit must fire within [limit - early, limit + late] of the
	// client's clock: a server timer can fire a few milliseconds before the
	// client's measured interval, and a loaded CI runner adds delay after it.
	// The windows still never overlap, so the ordering 1 s < 2 s < 4 s holds.
	const early, late = 100 * time.Millisecond, 900 * time.Millisecond
	within := func(took, limit time.Duration) bool { return took >= limit-early && took <= limit+late }

	// Statement: a 3 s statement dies at 2 s, the session survives.
	c := e.connect(t, role)
	start := time.Now()
	if _, err := c.Exec(ctx, `SELECT pg_catalog.pg_sleep(3)`); sqlState(err) != "57014" || !within(time.Since(start), 2*time.Second) {
		t.Errorf("statement_timeout: %v after %v, want 57014 at about 2s", err, time.Since(start))
	}
	if _, err := c.Exec(ctx, `SELECT 1`); err != nil {
		t.Errorf("session after a statement timeout: %v", err)
	}

	// Idle in transaction: 1.5 s idle ends the session.
	fatal := func(c *pgx.Conn, err error, code string) bool {
		return sqlState(err) == code || (err != nil && c.IsClosed()) ||
			(err != nil && strings.Contains(err.Error(), "timeout")) // FATAL may arrive as a closed socket
	}
	// Idle in transaction: 0.7 s idle is allowed, then 1.5 s idle ends the
	// session.
	c = e.connect(t, role)
	if _, err := c.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second - 3*early)
	if _, err := c.Exec(ctx, `SELECT 1`); err != nil {
		t.Errorf("idle_in_transaction_session_timeout fired before 1s: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := c.Exec(ctx, `SELECT 1`); !fatal(c, err, "25P03") {
		t.Errorf("idle_in_transaction_session_timeout: %v, want 25P03", err)
	}

	// Transaction: back-to-back 0.8 s statements (under both inner limits)
	// still end at 4 s. The clock starts before BEGIN, as the server's does.
	c = e.connect(t, role)
	start = time.Now()
	if _, err := c.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	var err error
	for time.Since(start) < 8*time.Second {
		if _, err = c.Exec(ctx, `SELECT pg_catalog.pg_sleep(0.8)`); err != nil {
			break
		}
	}
	if took := time.Since(start); !fatal(c, err, "25P04") || !within(took, 4*time.Second) {
		t.Errorf("transaction_timeout: %v after %v, want 25P04 at about 4s", err, took)
	}
}

// B2: the RLS-wrapped hot read prunes to one of the 16 partitions under both
// custom and generic plans, and an index serves it.
func TestSharedTablePreparedPlanPruningAndIndexUse(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.connect(t, "kypost")
	tx := e.capTx(t, c, "mailbox", "orgA", "mbxA", soon(), "")
	const q = `SELECT id FROM kypost_mail.messages
		WHERE org_id = $1 AND mailbox_id = $2 AND folder = 'INBOX' AND body_state > 0 ORDER BY id DESC LIMIT 50`
	if _, err := tx.Exec(ctx, `PREPARE hot(TEXT, TEXT) AS `+strings.ReplaceAll(q, "\n", " ")); err != nil {
		t.Fatal(err)
	}
	plan := func(mode string) string {
		if _, err := tx.Exec(ctx, `SET LOCAL plan_cache_mode = `+mode); err != nil {
			t.Fatal(err)
		}
		var js []map[string]any
		if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, FORMAT JSON) EXECUTE hot('orgA', 'mbxA')`).Scan(&js); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(js)
		return string(b)
	}
	if p := plan("force_custom_plan"); strings.Count(p, `"Relation Name":"messages_p`) != 1 {
		t.Errorf("custom plan scans %d partitions, want 1:\n%s", strings.Count(p, `"Relation Name":"messages_p`), p)
	}
	if p := plan("force_generic_plan"); !strings.Contains(p, `"Subplans Removed":15`) {
		t.Errorf("generic plan does not prune 15 of 16 partitions at run time:\n%s", p)
	}
	for range 10 { // auto mode switches to the generic plan after 5 runs
		if _, err := tx.Exec(ctx, `EXECUTE hot('orgA', 'mbxA')`); err != nil {
			t.Fatal(err)
		}
	}
	if p := plan("auto"); !strings.Contains(p, `"Subplans Removed":15`) && strings.Count(p, `"Relation Name":"messages_p`) != 1 {
		t.Errorf("auto plan after 10 runs is unpruned:\n%s", p)
	}
	// Tiny test tables favour seq scans; with them off, the RLS predicate
	// must still leave an index usable.
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	if p := plan("force_generic_plan"); !strings.Contains(p, `"Index Name":"messages_p`) {
		t.Errorf("no index serves the hot read:\n%s", p)
	}
}
