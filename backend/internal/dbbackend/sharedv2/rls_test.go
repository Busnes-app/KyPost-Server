package sharedv2_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
)

const msgs = `SELECT count(*) FROM kypost_mail.messages`

// wantDenied runs sql in a savepoint and requires SQLSTATE code.
func wantDenied(t *testing.T, tx pgx.Tx, code, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sp.Exec(ctx, sql, args...)
	_ = sp.Rollback(ctx)
	if got := sqlState(err); got != code {
		t.Errorf("%s: err %v (SQLSTATE %q), want SQLSTATE %s", sql, err, got, code)
	}
}

func TestSharedTableRLSRejectsCrossTenantAndGUCForgery(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.connect(t, "kypost")
	exp := soon()

	// No capability, or any forged/stale/mismatched one, sees nothing.
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, tx, msgs); n != 0 {
		t.Errorf("no capability: %d rows", n)
	}
	_ = tx.Rollback(ctx)
	for name, cap := range map[string][5]string{
		// kind, org, entity, exp, sig ("" = valid for these fields)
		"GUC forgery: B's ids, A's signature": {"mailbox", "orgB", "mbxB", "", mac(e.secret, 1, "mailbox", "orgA", "mbxA", exp)},
		"org swapped under a valid entity":    {"mailbox", "orgB", "mbxA", "", mac(e.secret, 1, "mailbox", "orgA", "mbxA", exp)},
		"zero signature":                      {"mailbox", "orgA", "mbxA", "", "1." + strings.Repeat("0", 64)},
		"unknown key id":                      {"mailbox", "orgA", "mbxA", "", "9" + mac(e.secret, 1, "mailbox", "orgA", "mbxA", exp)[1:]},
		"wrong kind (scope cap on mail)":      {"scope", "orgA", "mbxA", "", ""},
		"org cap on mail":                     {"org", "orgA", "orgA", "", ""},
		"expired":                             {"mailbox", "orgA", "mbxA", "past", ""},
		"expiry beyond the 60 s ceiling":      {"mailbox", "orgA", "mbxA", "far", ""},
		"malformed signature":                 {"mailbox", "orgA", "mbxA", "", "1.xyz"},
	} {
		x := exp
		switch cap[3] {
		case "past":
			x = time.Now().Add(-time.Second).Unix()
		case "far":
			x = time.Now().Add(5 * time.Minute).Unix()
		}
		sig := cap[4]
		if sig == "" {
			sig = mac(e.secret, 1, cap[0], cap[1], cap[2], x)
		}
		tx := e.capTx(t, c, cap[0], cap[1], cap[2], x, sig)
		if n := count(t, tx, msgs); n != 0 {
			t.Errorf("%s: read %d rows", name, n)
		}
		_ = tx.Rollback(ctx)
	}

	tx = e.capTx(t, c, "mailbox", "orgA", "mbxA", exp, "")
	if n := count(t, tx, `SELECT count(*) FROM kypost_mail.messages WHERE subject = 'subject subjectA'`); n != 2 {
		t.Fatalf("A's capability read %d of A's messages, want 2", n)
	}
	if n := count(t, tx, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxB'`); n != 0 {
		t.Errorf("A's capability read %d of B's messages", n)
	}
	// Rewriting the GUCs mid-query cannot widen the verified scope: the
	// verifier runs once per statement and the MAC no longer matches.
	if n := count(t, tx, `SELECT count(*) FROM kypost_mail.messages
		WHERE pg_catalog.set_config('kypost.entity_id', 'mbxB', true) IS NOT NULL`); n != 2 {
		t.Errorf("mid-query set_config: %d rows, want A's 2", n)
	}
	if n := count(t, tx, msgs); n != 0 {
		t.Errorf("after rewriting entity_id to B: %d rows visible", n)
	}
	_ = tx.Rollback(ctx)

	tx = e.capTx(t, c, "mailbox", "orgA", "mbxA", exp, "")
	// Writes into B, or rebinding A's rows to B, are refused.
	wantDenied(t, tx, "42501", `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ('orgB', 'mbxB', 'X')`)
	wantDenied(t, tx, "42501", `UPDATE kypost_mail.messages SET org_id = 'orgB' WHERE mailbox_id = 'mbxA'`)
	wantDenied(t, tx, "42501", `UPDATE kypost_mail.folders SET mailbox_id = 'mbxB' WHERE mailbox_id = 'mbxA'`)
	// Parents, partitions, keys and the verifier internals are out of reach.
	wantDenied(t, tx, "42501", `DELETE FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`)
	wantDenied(t, tx, "42501", `SELECT count(*) FROM kypost_mail.messages_p00`)
	wantDenied(t, tx, "42501", `SELECT count(*) FROM kypost_rls.scope_keys`)
	wantDenied(t, tx, "42501", `SELECT * FROM kypost_rls.capability(ARRAY['mailbox'])`)
	wantDenied(t, tx, "42501", `SELECT kypost_rls.ed_le('\x00')`)
	wantDenied(t, tx, "42501", `SELECT kypost_mail.sys_purge_mailbox('orgA', 'mbxA')`)
	wantDenied(t, tx, "42501", `SET ROLE kypost_sysfn`)
	if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = true WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Errorf("A updating its own messages: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The capability is transaction-local: the same session, reused, holds none.
	tx, err = c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, tx, msgs); n != 0 {
		t.Errorf("a reused session read %d rows after its scoped transaction ended", n)
	}
	_ = tx.Rollback(ctx)

	// User state: a scope capability reads only its own scope.
	tx = e.capTx(t, c, "scope", "orgA", "userA", exp, "")
	if n := count(t, tx, `SELECT count(*) FROM kypost_user_state.processed`); n != 1 {
		t.Errorf("A's scope capability read %d processed rows, want 1", n)
	}
	wantDenied(t, tx, "42501", `INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at) VALUES ('orgB', 'userB', 'x', 1)`)
	wantDenied(t, tx, "42501", `DELETE FROM kypost_user_state.scopes`)
	_ = tx.Rollback(ctx)
}

// The Go side: ScopedTx's signature verifies in SQL, the runtime role passes
// the shared-v2 check probe, and the pool's reuse carries nothing over.
func TestScopedTxAgreesWithTheVerifier(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	n := 0
	err := dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA", EntityID: "mbxA"},
		dbbackend.TxOptions{Lock: true}, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, msgs).Scan(&n)
		})
	if err != nil || n != 2 {
		t.Fatalf("ScopedTx(A): %d rows, %v; want 2", n, err)
	}
	err = dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgB", EntityID: "userB"},
		dbbackend.TxOptions{ReadOnly: true}, func(ctx context.Context, tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM kypost_state.sessions`).Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				t.Errorf("ScopedTx(state B) read %d sessions, want 1", n)
			}
			return tx.QueryRow(ctx, msgs).Scan(&n)
		})
	if err != nil || n != 0 {
		t.Fatalf("a scope capability read %d messages, %v", n, err)
	}
	// An ID carrying a quote travels escaped inside the one-message BEGIN.
	err = dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeOrg, OrgID: "o'); RESET ROLE; --", EntityID: "o'); RESET ROLE; --"},
		dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			var org *string
			if err := tx.QueryRow(ctx, `SELECT v.org_id FROM kypost_rls.verified_org_cap() AS v`).Scan(&org); err != nil {
				return err
			}
			if org == nil || *org != "o'); RESET ROLE; --" {
				t.Errorf("quoted org verified as %v", org)
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := sharedv2.Check(ctx, &out); err != nil || !strings.Contains(out.String(), "passed") {
		t.Fatalf("shared-v2 check as kypost: %v %q", err, out.String())
	}
	// The same check run as a superuser must fail: it proves containment.
	dbbackend.SetURLForTest(t, e.url)
	if err := sharedv2.Check(ctx, &out); err == nil || !strings.Contains(err.Error(), "not contained") {
		t.Fatalf("shared-v2 check as superuser: %v", err)
	}
}

func TestCapabilityRefusedWhenTransactionHeldPastExpiry(t *testing.T) {
	e := setup(t)
	c := e.connect(t, "kypost")
	tx := e.capTx(t, c, "mailbox", "orgA", "mbxA", time.Now().Add(2*time.Second).Unix(), "")
	if n := count(t, tx, msgs); n != 2 {
		t.Fatalf("before expiry: %d rows, want 2", n)
	}
	time.Sleep(3 * time.Second)
	if n := count(t, tx, msgs); n != 0 {
		t.Fatalf("a statement after expiry in the same transaction read %d rows", n)
	}
}

// A statement that starts before expiry is judged at its start
// (statement_timestamp) and may finish after it; statement_timeout bounds
// that in-flight window (30 s on the runtime role).
func TestCapabilityInFlightStatementBoundedByStatementTimeout(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.connect(t, "kypost")
	var timeout string
	if err := c.QueryRow(ctx, `SHOW statement_timeout`).Scan(&timeout); err != nil || timeout != "30s" {
		t.Fatalf("runtime statement_timeout = %q, %v; want 30s", timeout, err)
	}
	// The expiry is in whole seconds, so this leaves between one and two.
	tx := e.capTx(t, c, "mailbox", "orgA", "mbxA", time.Now().Add(2*time.Second).Unix(), "")
	if n := count(t, tx, `SELECT count(*) FROM kypost_mail.messages, pg_catalog.pg_sleep(3)`); n != 2 {
		t.Fatalf("a statement started inside the window read %d rows, want 2", n)
	}
	if n := count(t, tx, msgs); n != 0 {
		t.Fatalf("the next statement, after expiry, read %d rows", n)
	}
	_ = tx.Rollback(ctx)
	tx = e.capTx(t, c, "mailbox", "orgA", "mbxA", soon(), "")
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '1s'`); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT count(*) FROM kypost_mail.messages, pg_catalog.pg_sleep(3)`)
	if sqlState(err) != "57014" {
		t.Fatalf("an in-flight statement past statement_timeout: %v, want 57014", err)
	}
}

// Runtime reads of fixed tables are bound to the capability too; raw ingress
// belongs to kypost_receiving alone.
func TestRuntimeDeniedOtherTenantIngressAndFixedTables(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := e.connect(t, "kypost")

	tx := e.capTx(t, c, "org", "orgA", "orgA", soon(), "")
	wantDenied(t, tx, "42501", `SELECT count(*) FROM kypost_ingress.deliveries`)
	for sql, want := range map[string]int{
		`SELECT count(*) FROM kypost_ingress.mail_blocks`:                          1,
		`SELECT count(*) FROM kypost_ingress.mail_blocks WHERE org = 'orgB'`:       0,
		`SELECT count(*) FROM kypost_tenancy.user_orgs`:                            1,
		`SELECT count(*) FROM kypost_native_authority.mailboxes`:                   1,
		`SELECT count(*) FROM kypost_native_authority.mailboxes WHERE id = 'mbxB'`: 0,
		`SELECT count(*) FROM kypost_state.sessions`:                               0, // a user-scoped table
	} {
		if n := count(t, tx, sql); n != want {
			t.Errorf("org cap A: %s = %d, want %d", sql, n, want)
		}
	}
	wantDenied(t, tx, "42501", `INSERT INTO kypost_ingress.mail_blocks (org, account, id, kind, value) VALUES ('orgB', 'userB', 'x', 'address', 'y@example.org')`)
	wantDenied(t, tx, "42501", `INSERT INTO kypost_tenancy.org_purges (org_id, subject, step, started_at) VALUES ('orgA', 's', 0, 0)`)
	wantDenied(t, tx, "42501", `INSERT INTO kypost_native_authority.mailboxes (id, issuer, subject, kind, state, state_root, message_bytes, payload_bytes, records)
		VALUES ('m', 'iss', 'subjectA', 'extra', 'active', '', 1, 1, 1)`)
	_ = tx.Rollback(ctx)

	tx = e.capTx(t, c, "scope", "orgA", "userA", soon(), "")
	for sql, want := range map[string]int{
		`SELECT count(*) FROM kypost_volumes.documents`:     1,
		`SELECT count(*) FROM kypost_state.sessions`:        1,
		`SELECT count(*) FROM kypost_state.scheduled_sends`: 1,
	} {
		if n := count(t, tx, sql); n != want {
			t.Errorf("scope cap A: %s = %d, want %d", sql, n, want)
		}
	}
	wantDenied(t, tx, "42501", `UPDATE kypost_state.sessions SET user_id = 'userB'`)
	_ = tx.Rollback(ctx)

	// kypost_receiving: raw ingress, but no tenant mail and no capability bypass.
	r := e.connect(t, "kypost_receiving")
	rtx, err := r.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rtx.Rollback(ctx) }()
	if n := count(t, rtx, `SELECT count(*) FROM kypost_ingress.deliveries`); n != 2 {
		t.Errorf("receiving read %d ingress deliveries, want 2", n)
	}
	wantDenied(t, rtx, "42501", `SELECT count(*) FROM kypost_mail.messages`)
	wantDenied(t, rtx, "42501", `SELECT count(*) FROM kypost_state.sessions`)
	wantDenied(t, rtx, "42501", `SELECT kypost_mail.sys_unsettled_mailboxes(0, '', '', 10)`)
}

// Within one org, an account's scope capability writes only its own rows of
// the per-account fixed tables, and no runtime capability deletes an org
// binding: bindings are write-once.
func TestRuntimeCannotWriteSiblingAccountRows(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.super.Exec(ctx, `
		INSERT INTO kypost_ingress.mail_blocks (org, account, id, kind, value) VALUES ('orgA', 'userA2', 'b', 'address', 'z@example.org');
		INSERT INTO kypost_ingress.mail_block_days (org, account, day, count) VALUES ('orgA', 'userA2', 1, 1);
		INSERT INTO kypost_ingress.forward_jobs (gateway, delivery, mailbox, destination, cell, org, owner, revision, expires, payload)
		VALUES ('gw', 'mbxA', 'mbxA', 'dest', 'c', 'orgA', 'userA2', 1, 1, '\x00');
		INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('userA2', 'orgA');
		INSERT INTO kypost_tenancy.subject_orgs (issuer, subject, org_id) VALUES ('iss', 'subjectA2', 'orgA')`); err != nil {
		t.Fatal(err)
	}
	c := e.connect(t, "kypost")
	tx := e.capTx(t, c, "scope", "orgA", "userA", soon(), "")
	for _, sql := range []string{
		`DELETE FROM kypost_ingress.mail_blocks WHERE account = 'userA2'`,
		`UPDATE kypost_ingress.mail_blocks SET value = 'evil@example.org' WHERE account = 'userA2'`,
		`DELETE FROM kypost_ingress.mail_block_days WHERE account = 'userA2'`,
		`UPDATE kypost_ingress.forward_jobs SET destination = 'evil' WHERE owner = 'userA2'`,
		`DELETE FROM kypost_ingress.forward_jobs WHERE owner = 'userA2'`,
	} {
		if tag, err := tx.Exec(ctx, sql); err != nil || tag.RowsAffected() != 0 {
			t.Errorf("%s: %v rows, err %v; want 0 rows", sql, tag.RowsAffected(), err)
		}
	}
	wantDenied(t, tx, "42501", `INSERT INTO kypost_ingress.mail_blocks (org, account, id, kind, value) VALUES ('orgA', 'userA2', 'b2', 'domain', 'example.org')`)
	wantDenied(t, tx, "42501", `DELETE FROM kypost_tenancy.subject_orgs WHERE subject = 'subjectA2'`)
	wantDenied(t, tx, "42501", `DELETE FROM kypost_tenancy.user_orgs WHERE user_id = 'userA2'`)
	// The account's own rows stay writable.
	if tag, err := tx.Exec(ctx, `DELETE FROM kypost_ingress.mail_blocks WHERE account = 'userA'`); err != nil || tag.RowsAffected() != 1 {
		t.Errorf("deleting the account's own block: %v rows, err %v", tag.RowsAffected(), err)
	}
	_ = tx.Rollback(ctx)

	// An org capability still reads every account's blocks, but writes none.
	tx = e.capTx(t, c, "org", "orgA", "orgA", soon(), "")
	if n := count(t, tx, `SELECT count(*) FROM kypost_ingress.mail_blocks`); n != 2 {
		t.Errorf("org cap reads %d blocks, want 2", n)
	}
	if tag, err := tx.Exec(ctx, `DELETE FROM kypost_ingress.mail_blocks`); err != nil || tag.RowsAffected() != 0 {
		t.Errorf("org cap deleted %d blocks, err %v", tag.RowsAffected(), err)
	}
	_ = tx.Rollback(ctx)
	if n := count(t, e.super, `SELECT count(*) FROM kypost_ingress.forward_jobs WHERE owner = 'userA2' AND destination = 'dest'`); n != 1 {
		t.Error("the sibling's forward job changed")
	}
}

// A record of who did what can be added under the account's own capability, and only a sweep
// takes it away: no more than 1,000 rows a call, whatever limit is asked for.
func TestRuntimeAddsRecordsAndOnlySweepsDelete(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	c := e.connect(t, "kypost")
	tx := e.capTx(t, c, "scope", "orgA", "userA", soon(), "")
	for table, add := range map[string]string{
		"kypost_user_state.decisions":    `INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id) VALUES ('orgA', 'userA', 2, 2)`,
		"kypost_ingress.org_block_audit": `INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) VALUES ('orgA', 'userA', 'o', 'add', 'b', 1)`,
		"kypost_ingress.forward_audit":   `INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed) VALUES ('userA', 'x@example.test', 'confirm', 1, 1)`,
	} {
		if _, err := tx.Exec(ctx, add); err != nil {
			t.Errorf("%s: %v", add, err)
		}
		if count(t, tx, `SELECT count(*) FROM `+table) == 0 {
			t.Errorf("the account can't read its rows of %s", table)
		}
		wantDenied(t, tx, "42501", `DELETE FROM `+table)
	}
	wantDenied(t, tx, "42501", `UPDATE kypost_ingress.org_block_audit SET at = 0`)
	wantDenied(t, tx, "42501", `UPDATE kypost_ingress.forward_audit SET changed = 0`)
	// The time of a decision says when it expires; only its subject is ever blanked.
	wantDenied(t, tx, "42501", `UPDATE kypost_user_state.decisions SET at_unix = 1`)
	wantDenied(t, tx, "42501", `UPDATE kypost_user_state.decisions SET inserted_at = 1`)
	if tag, err := tx.Exec(ctx, `UPDATE kypost_user_state.decisions SET subject = ''`); err != nil || tag.RowsAffected() == 0 {
		t.Errorf("blanking a subject: %v, %v", tag, err)
	}
	_ = tx.Rollback(ctx)
	for _, role := range []string{"kypost_system", "kypost_receiving"} {
		rtx, err := e.connect(t, role).Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for table, at := range map[string]string{"kypost_ingress.org_block_audit": "at", "kypost_ingress.forward_audit": "changed"} {
			wantDenied(t, rtx, "42501", `DELETE FROM `+table)
			wantDenied(t, rtx, "42501", `UPDATE `+table+` SET `+at+` = 0`)
		}
		_ = rtx.Rollback(ctx)
	}

	for _, q := range []string{
		`DELETE FROM kypost_user_state.decisions`,
		`INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id) SELECT 'orgA', 'userA', 1, i FROM generate_series(1, 700) AS i`,
		`INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id, inserted_at) SELECT 'orgA', 'userA', 0, i, 1 FROM generate_series(701, 1200) AS i`,
		`INSERT INTO kypost_state.backup_audit (at, action, actor, target, outcome, details) SELECT '2020-01-01T00:00:00Z', 'a', 'b', 'c', 'ok', '{}' FROM generate_series(1, 1200)`,
		`INSERT INTO kypost_ingress.org_block_audit (org, account, operation_id, action, block_id, at) SELECT 'orgA', 'userA', i::text, 'add', 'b', 1 FROM generate_series(1, 1200) AS i`,
		`INSERT INTO kypost_ingress.forward_audit (owner, destination, action, revision, changed) SELECT 'userA', 'x@example.test', 'confirm', 1, 1 FROM generate_series(1, 1200)`,
	} {
		if _, err := e.super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, sweep := range []string{
		`kypost_user_state.sys_expire_decisions(9223372036854775807, %s)`, `kypost_state.sys_expire_backup_audit(%s)`,
		`kypost_ingress.sys_expire_org_block_audit(%s)`, `kypost_ingress.sys_expire_forward_audit(%s)`,
	} {
		for _, step := range []struct {
			limit string
			want  int
		}{{"-1", 0}, {"NULL", 0}, {"2147483647", 1000}, {"2147483647", 200}, {"2147483647", 0}} {
			if n := count(t, c, `SELECT `+fmt.Sprintf(sweep, step.limit)); n != step.want {
				t.Errorf(sweep+" deleted %d rows, want %d", step.limit, n, step.want)
			}
		}
	}
}

// Rescope allows only mailbox capability -> user-state scope of the same org
// and ID; every other target, and a tampered or non-mailbox capability, is
// refused before anything is signed.
func TestRescopeAllowsOnlyMailboxToItsOwnScope(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	dbbackend.SetURLForTest(t, e.roleURL("kypost"))
	mailbox := dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA", EntityID: "mbxA"}
	refused := func(name string, from dbbackend.Scope, tamper string, to dbbackend.Scope) {
		t.Helper()
		err := dbbackend.ScopedTx(ctx, from, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			if tamper != "" {
				if _, err := tx.Exec(ctx, tamper); err != nil {
					return err
				}
			}
			return dbbackend.Rescope(ctx, tx, to)
		})
		if !errors.Is(err, dbbackend.ErrRescope) {
			t.Errorf("%s: %v, want ErrRescope", name, err)
		}
	}
	refused("cross-org", mailbox, "", dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgB", EntityID: "mbxA"})
	refused("other entity", mailbox, "", dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "mbxB"})
	refused("mailbox kind", mailbox, "", dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: "orgA", EntityID: "mbxB"})
	refused("org kind", mailbox, "", dbbackend.Scope{Kind: dbbackend.ScopeOrg, OrgID: "orgA", EntityID: "orgA"})
	refused("from a scope capability", dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "mbxA"}, "",
		dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "mbxA"})
	refused("tampered org", mailbox, `SELECT pg_catalog.set_config('kypost.org_id', 'orgB', true)`,
		dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgB", EntityID: "mbxA"})
	refused("tampered entity", mailbox, `SELECT pg_catalog.set_config('kypost.entity_id', 'mbxB', true)`,
		dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "mbxB"})

	// The allowed transition: afterwards the scope capability holds and the
	// mailbox one no longer does.
	var org, scope *string
	var messages int
	err := dbbackend.ScopedTx(ctx, mailbox, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
		if err := dbbackend.Rescope(ctx, tx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "mbxA"}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT v.org_id, v.scope_id FROM kypost_rls.verified_scope_cap() AS v`).Scan(&org, &scope); err != nil {
			return err
		}
		return tx.QueryRow(ctx, msgs).Scan(&messages)
	})
	if err != nil || org == nil || scope == nil || *org != "orgA" || *scope != "mbxA" || messages != 0 {
		t.Fatalf("after Rescope: scope capability %v/%v, %d messages visible, %v", org, scope, messages, err)
	}
}
