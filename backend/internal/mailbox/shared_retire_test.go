package mailbox_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// expired and kept are an hour past BodyRetention and an hour before its end, so the number
// in sys_retire_mailbox_rows and the Go constant can't part.
var (
	expired = fmt.Sprintf(`extract(epoch FROM now())::bigint - %d`, int64((mailbox.BodyRetention+time.Hour)/time.Second))
	kept    = fmt.Sprintf(`extract(epoch FROM now())::bigint - %d`, int64((mailbox.BodyRetention-time.Hour)/time.Second))
)

// seedJobs gives mbx five outbox jobs, j1 the only finished one past
// retention: j2 is still queued, j3 is recent, j4 has accounting work left
// and j5 still reserves its Sent copy.
func seedJobs(t *testing.T, e *sharedv2test.Env, mbx string) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved, created_at) VALUES
 ($1, $2, 'j1', '\x0102', 5, 0, ` + expired + `), ($1, $2, 'j2', '\x01', 0, 0, ` + expired + `),
 ($1, $2, 'j3', '\x01', 0, 0, ` + kept + `), ($1, $2, 'j4', '\x01', 0, 0, ` + expired + `), ($1, $2, 'j5', '\x01', 3, 1, ` + expired + `)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES
 ($1, $2, 'j1', 1, 'accepted'), ($1, $2, 'j1', 2, 'failed'), ($1, $2, 'j2', 1, 'accepted'), ($1, $2, 'j2', 2, 'queued'),
 ($1, $2, 'j3', 1, 'accepted'), ($1, $2, 'j4', 1, 'accepted'), ($1, $2, 'j5', 1, 'accepted')`,
		`INSERT INTO kypost_mail.outbox_independent (org_id, mailbox_id, job) VALUES ($1, $2, 'j1')`,
		`INSERT INTO kypost_mail.outbox_feedback (org_id, mailbox_id, job, sequence, id) VALUES ($1, $2, 'j4', 1, 'f')`,
	} {
		if _, err := e.Super.Exec(context.Background(), q, org, mbx); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func retire(ctx context.Context, mbx string) (messages, jobs int64, err error) {
	err = dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: mbx}, dbbackend.TxOptions{},
		func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT messages, jobs FROM kypost_mail.sys_retire_mailbox_rows(100)`).Scan(&messages, &jobs)
		})
	return messages, jobs, err
}

// Cutover prerequisite (spec §7.1 PR 5): an expunged message's row, with
// every remaining personal field, and a finished outbox job are removed once
// BodyRetention has passed; nothing else is, in this or another mailbox.
func TestRetireExpungedRemovesRowsAndPersonalFields(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	var ids []int64
	for _, d := range []string{"d1", "d2", "d3"} {
		ids = append(ids, importMsg(t, a, d, "subject "+d, "body "+d))
	}
	old, recent, live := ids[0], ids[1], ids[2]
	bOld := importMsg(t, b, "d1", "other", "body")
	for _, x := range []struct {
		s  *mailbox.Store
		id int64
	}{{a, old}, {a, recent}, {b, bOld}} {
		if err := x.s.Delete(ctx, "INBOX", x.id); err != nil {
			t.Fatal(err)
		}
	}
	// The expunge itself leaves only the digest on the tombstone.
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE body_state = 0 AND (sender <> ''
 OR subject <> '' OR sent_to <> '' OR cc <> '' OR bcc <> '' OR at_utc <> '' OR labels <> '[]' OR thread_own IS NOT NULL
 OR thread_refs IS NOT NULL OR expunged_at = 0)`); n != 0 {
		t.Fatalf("%d expunged rows keep a personal field or lack expunged_at", n)
	}
	for _, q := range []string{
		`UPDATE kypost_mail.messages SET expunged_at = ` + expired + ` WHERE org_id = $1 AND id = $2 AND mailbox_id IN ('mbxA', 'mbxB')`,
		`INSERT INTO kypost_mail.imported (org_id, mailbox_id, message_id) VALUES ($1, 'mbxA', $2)`,
		`INSERT INTO kypost_mail.import_verdicts (org_id, mailbox_id, message_id, label, detail) VALUES ($1, 'mbxA', $2, 'l', 'd')`,
		`INSERT INTO kypost_mail.message_junk_links (org_id, mailbox_id, message_id, intent_id, generation, canceled) VALUES ($1, 'mbxA', $2, 'i', 1, 0)`,
		`INSERT INTO kypost_mail.message_junk_fences (org_id, mailbox_id, message_id, actor, nonce, cancel_fence_generation) VALUES ($1, 'mbxA', $2, 'a', 'n', 1)`,
		`INSERT INTO kypost_mail.incoming_replacements (org_id, mailbox_id, source_id, marker, source_hash, ciphertext_hash, replacement_id)
 VALUES ($1, 'mbxA', $2, 'mk', 'sh', 'ch', ` + "(SELECT max(id) FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = 'mbxA'))",
	} {
		if _, err := e.Super.Exec(ctx, q, org, old); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET expunged_at = `+expired+` WHERE org_id = $1 AND mailbox_id = 'mbxB'`, org); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET expunged_at = `+kept+` WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = $2`, org, recent); err != nil {
		t.Fatal(err)
	}
	// Written while the message was being deleted, so its delete did not see it.
	decide(t, e, "mbxA", old)
	notify(t, e, "mbxB", "mbxA", old, kept) // mbxB's owner reads mbxA too
	// A phone's queue ends by age as well.
	notify(t, e, "mbxA", "mbxA", live, expired)
	notify(t, e, "mbxA", "mbxA", live, kept)
	seedJobs(t, e, "mbxA")
	seedJobs(t, e, "mbxB")
	// A finished job's Sent copy that is expunged but still named stays too.
	sent := importMsg(t, a, "d4", "sent", "body")
	if err := a.Delete(ctx, "INBOX", sent); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET expunged_at = `+expired+` WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = $2;
`, org, sent); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.outbox SET sent_id = $2 WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = 'j2'`, org, sent); err != nil {
		t.Fatal(err)
	}
	beforeB := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxB')
 + (SELECT count(*) FROM kypost_mail.outbox WHERE mailbox_id = 'mbxB') + (SELECT count(*) FROM kypost_mail.outbox_deliveries WHERE mailbox_id = 'mbxB')`)

	messages, jobs, err := retire(ctx, "mbxA")
	if err != nil || messages != 1 || jobs != 1 {
		t.Fatalf("retire = %d messages, %d jobs, %v; want 1, 1", messages, jobs, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = ANY ($2)`,
		org, []int64{recent, live, sent}); n != 3 {
		t.Fatalf("%d of the recent, live and still-named messages kept, want 3", n)
	}
	// Nothing that names the retired message remains but its bare delivery
	// key and its change events, and neither holds a content-derived or
	// personal value. covered is every column that names a message; the
	// columns found from foreign keys to messages and by name must all be in
	// it, so a relationship added later fails here until it is covered.
	covered := []string{
		// Foreign keys to messages.
		"bodies.message_id", "imported.message_id", "import_verdicts.message_id", "incoming_replacements.replacement_id",
		"incoming_replacements.source_id", "message_bodies.message_id", "outbox.sent_id", "shared_reads.message_id",
		// No foreign key: changes is partitioned, a receipt outlives its
		// message (reduced to the delivery key), the junk rows key the intent.
		"changes.message_id", "message_junk_fences.message_id", "message_junk_links.message_id", "receipts.message_id",
		"messages.id",
	}
	rows, err := e.Super.Query(ctx, `SELECT k.relname || '.' || a.attname FROM pg_catalog.pg_constraint AS c
 JOIN pg_catalog.pg_class AS k ON k.oid = c.conrelid
 CROSS JOIN LATERAL unnest(c.conkey, c.confkey) AS f(con, ref)
 JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.conrelid AND a.attnum = f.con
 JOIN pg_catalog.pg_attribute AS r ON r.attrelid = c.confrelid AND r.attnum = f.ref
 WHERE c.contype = 'f' AND c.conparentid = 0 AND c.confrelid = 'kypost_mail.messages'::regclass AND r.attname = 'id'
 UNION
 SELECT c.table_name || '.' || c.column_name FROM information_schema.columns AS c
 JOIN pg_catalog.pg_class AS k ON k.relname = c.table_name AND k.relnamespace = 'kypost_mail'::regnamespace AND NOT k.relispartition
 WHERE c.table_schema = 'kypost_mail' AND c.column_name IN ('message_id', 'source_id', 'replacement_id', 'sent_id')`)
	if err != nil {
		t.Fatal(err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(found) < 8 {
		t.Fatalf("message references = %v, %v", found, err)
	}
	for _, ref := range found {
		if !slices.Contains(covered, ref) {
			t.Errorf("%s names a message but retirement and this test do not cover it", ref)
		}
	}
	for _, ref := range covered {
		table, column, _ := strings.Cut(ref, ".")
		n := e.Int(t, `SELECT count(*) FROM kypost_mail.`+table+` WHERE org_id = $1 AND mailbox_id = 'mbxA' AND `+column+` = $2`, org, old)
		if table == "changes" {
			if n == 0 {
				t.Error("the retired message's change events are gone")
			}
			if n := e.Int(t, `SELECT count(*) FROM kypost_mail.changes WHERE org_id = $1 AND mailbox_id = 'mbxA' AND message_id = $2 AND folder <> ''`,
				org, old); n != 0 {
				t.Errorf("%d change events of the retired message keep a folder name", n)
			}
		} else if n != 0 {
			t.Errorf("%s still names the retired message in %d rows", ref, n)
		}
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.incoming_replacements WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org); n != 0 {
		t.Error("incoming_replacements keeps the retired source")
	}
	// The receipt is the bare delivery key; a deleted one's within the time keeps its digest.
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.receipts WHERE org_id = $1 AND mailbox_id = 'mbxA' AND gateway = 'gw' AND delivery = 'd1'
 AND envelope = '' AND digest = '' AND message_id = 0`, org); n != 1 {
		t.Fatal("the retired message's receipt is not reduced to its delivery key")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.receipts WHERE org_id = $1 AND mailbox_id = 'mbxA' AND message_id = $2
 AND envelope = '' AND digest <> ''`, org, recent); n != 1 {
		t.Fatal("the recent message's receipt keeps its envelope or lost its digest")
	}
	if n := named(t, e, "mbxA", old); n != 0 {
		t.Errorf("%d decisions still name who or what the retired message was", n)
	}
	if a, b := queued(t, e, "mbxA"), queued(t, e, "mbxB"); a != "x" || b != "-" {
		t.Errorf("phone notifications left: %q and %q, want the recent one and a blank one", a, b)
	}
	if got := strings.Join(jobsOf(t, e, "mbxA"), ","); got != "j2,j3,j4,j5" {
		t.Errorf("jobs left = %s, want j2,j3,j4,j5", got)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.outbox_deliveries WHERE mailbox_id = 'mbxA' AND job = 'j1'`); n != 0 {
		t.Error("the retired job's deliveries remain")
	}
	if n := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxB')
 + (SELECT count(*) FROM kypost_mail.outbox WHERE mailbox_id = 'mbxB') + (SELECT count(*) FROM kypost_mail.outbox_deliveries WHERE mailbox_id = 'mbxB')`); n != beforeB {
		t.Errorf("retiring mbxA changed mbxB: %d rows, was %d", n, beforeB)
	}
	usageMatches(t, e, "mbxA")
	usageMatches(t, e, "mbxB")

	// A late gateway retry of the retired delivery is answered as delivered
	// (ID 0) and not stored again, whatever its bytes.
	for _, body := range []string{"body d1", "other bytes"} {
		got, err := a.Import(ctx, receipt("d1"), strings.NewReader(string(msg("subject d1", body))))
		if err != nil || got != 0 {
			t.Fatalf("replay of a retired delivery = %d, %v; want 0, nil", got, err)
		}
	}
	if ok, err := a.HasReceipt(ctx, "gw", "d1"); err != nil || !ok {
		t.Fatalf("HasReceipt of a retired delivery = %v, %v", ok, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org); n != 3 {
		t.Fatalf("the replay stored a message: %d rows", n)
	}

	// The store's entry point retires mbxB through its own capability.
	if m, j, err := b.RetireExpunged(ctx); err != nil || m != 1 || j != 1 {
		t.Fatalf("RetireExpunged(mbxB) = %d, %d, %v", m, j, err)
	}
	usageMatches(t, e, "mbxB")
}

// decide writes one sorting decision about message id of mbx.
func decide(t *testing.T, e *sharedv2test.Env, mbx string, id int64) {
	t.Helper()
	if _, err := e.Super.Exec(context.Background(), `INSERT INTO kypost_user_state.decisions
 (org_id, scope_id, at_unix, id, message_id, sender, sent_to, subject, label, status, detail, at_utc)
 SELECT $1, $2, extract(epoch FROM now())::bigint, (SELECT count(*) FROM kypost_user_state.decisions), $3::bigint::text,
 'a@example.org', 'b@example.org', 'hello', 'Bills', 'applied', 'message from a@example.org', '2026-06-01T10:00:00Z'`, org, mbx, id); err != nil {
		t.Fatal(err)
	}
}

// notify queues one phone notification about message id of mbx for scope, as the store does.
func notify(t *testing.T, e *sharedv2test.Env, scope, mbx string, id int64, created string) {
	t.Helper()
	if _, err := e.Super.Exec(context.Background(), `INSERT INTO kypost_user_state.pull_notifications
 (org_id, scope_id, seq, title, body, data, created_at, message_ref)
 SELECT $1, $2, (SELECT count(*) + 1 FROM kypost_user_state.pull_notifications WHERE scope_id = $2), 'a@example.org', 'hello', '{"sender":"a@example.org"}',
 to_char(to_timestamp(`+created+`) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 'n1:' || ref_gen_token || ':' || $4::bigint
 FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $3`, org, scope, mbx, id); err != nil {
		t.Fatal(err)
	}
}

// queued is scope's queue in order: "x" an entry that names somebody, "-" a blank one.
func queued(t *testing.T, e *sharedv2test.Env, scope string) (q string) {
	t.Helper()
	if err := e.Super.QueryRow(context.Background(), `SELECT COALESCE(string_agg(CASE WHEN title || body || data = '' THEN '-' ELSE 'x' END, '' ORDER BY seq), '')
 FROM kypost_user_state.pull_notifications WHERE scope_id = $1`, scope).Scan(&q); err != nil {
		t.Fatal(err)
	}
	return q
}

// named counts mbx's decisions about message id that still say who or what it was.
func named(t *testing.T, e *sharedv2test.Env, mbx string, id int64) int64 {
	t.Helper()
	return e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE org_id = $1 AND scope_id = $2 AND message_id = $3::bigint::text
 AND sender || sent_to || subject || detail <> ''`, org, mbx, id)
}

// A message deleted for good takes its sender, recipients and subject out of the sorting
// history, the delivery receipt and every reader's waiting phone notifications at once, also when it was encrypted on arrival. Sorting
// and duplicate protection go on without them.
func TestSharedDeleteForgetsWhoAndWhat(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	live, plain, source := importMsg(t, a, "d1", "s1", "b1"), importMsg(t, a, "d2", "s2", "b2"), importMsg(t, a, "d3", "s3", "b3")
	other := importMsg(t, b, "d1", "s1", "b1")
	c := client(t, a)
	in, err := c.PrepareIncoming(ctx, int(source), false)
	if err != nil {
		t.Fatal(err)
	}
	marker := strings.Repeat("ab", 32)
	replaced, err := c.ReplaceIncoming(ctx, in, marker, []byte("X-KyPost-Incoming: "+marker+"\r\n"+pgpMessage))
	if err != nil {
		t.Fatal(err)
	}
	sealed := int64(replaced)
	for _, id := range []int64{live, plain, source, sealed} {
		decide(t, e, "mbxA", id)
	}
	decide(t, e, "mbxB", other)
	decide(t, e, "mbxB", plain) // the same number in another mailbox
	for _, id := range []int64{live, plain, source, sealed} {
		notify(t, e, "mbxA", "mbxA", id, kept)
		notify(t, e, "mbxB", "mbxA", id, kept) // who reads mbxA too
	}
	notify(t, e, "mbxB", "mbxB", plain, kept)
	if err := a.Move(ctx, "INBOX", plain, "Trash"); err != nil {
		t.Fatal(err)
	}
	// The function believes the mailbox, not its caller, about what was deleted.
	asRuntime(t, "mbxA", `SELECT kypost_mail.sys_forget_messages($1)`, []int64{live, plain})
	if named(t, e, "mbxA", plain) != 1 || queued(t, e, "mbxA") != "xxxx" {
		t.Fatal("a move to the trash changed the history")
	}
	for folder, id := range map[string]int64{"Trash": plain, "INBOX": sealed} {
		if err := a.Delete(ctx, folder, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []int64{plain, source, sealed} {
		if n := named(t, e, "mbxA", id); n != 0 {
			t.Errorf("message %d: %d decisions still name it", id, n)
		}
		if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE scope_id = 'mbxA' AND message_id = $1::bigint::text
 AND label = 'Bills' AND status = 'applied' AND at_unix > 0 AND at_utc <> ''`, id); n != 1 {
			t.Errorf("message %d: the decision itself is gone", id)
		}
	}
	if named(t, e, "mbxA", live) != 1 || named(t, e, "mbxB", other) != 1 || named(t, e, "mbxB", plain) != 1 {
		t.Error("a decision about another message was blanked")
	}
	if a, b := queued(t, e, "mbxA"), queued(t, e, "mbxB"); a != "x---" || b != "x---x" {
		t.Errorf("phone notifications %q and %q, want only the deleted ones blank, each at its place", a, b)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.receipts WHERE mailbox_id = 'mbxA' AND envelope <> ''`); n != 1 {
		t.Errorf("%d receipts keep an envelope, want the live message's", n)
	}
	for delivery, id := range map[string]int64{"d2": plain, "d3": source} {
		n := delivery[1:]
		if got, err := a.Import(ctx, receipt(delivery), strings.NewReader(string(msg("s"+n, "b"+n)))); err != nil || got != id {
			t.Errorf("%s delivered again = %d, %v; want %d", delivery, got, err, id)
		}
		if _, err := a.Import(ctx, receipt(delivery), strings.NewReader(string(msg("s"+n, "changed")))); !errors.Is(err, mailbox.ErrConflict) {
			t.Errorf("%s with other bytes: %v", delivery, err)
		}
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND body_state > 0`); n != 1 {
		t.Errorf("%d messages, want the live one", n)
	}
}

func jobsOf(t *testing.T, e *sharedv2test.Env, mbx string) []string {
	t.Helper()
	rows, err := e.Super.Query(context.Background(), `SELECT id FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 ORDER BY id`, org, mbx)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// The runtime role reaches only its capability's mailbox through the
// function, and still cannot delete these rows itself.
func TestRetireExpungedNeedsMailboxCapability(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	sharedStore(t, "mbxA")
	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `SELECT * FROM kypost_mail.sys_retire_mailbox_rows(10)`); err == nil || !strings.Contains(err.Error(), "42501") {
		t.Fatalf("retire without a capability: %v", err)
	}
	if _, err := conn.Exec(ctx, `SELECT kypost_mail.sys_forget_messages('{1}')`); err == nil || !strings.Contains(err.Error(), "42501") {
		t.Fatalf("forget without a capability: %v", err)
	}
	err = dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: "mbxA"}, dbbackend.TxOptions{},
		func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT * FROM kypost_mail.sys_retire_mailbox_rows(10)`)
			return err
		})
	if err == nil || !strings.Contains(err.Error(), "42501") {
		t.Fatalf("retire under a user-state capability: %v", err)
	}
	for _, table := range []string{"messages", "outbox", "outbox_deliveries"} {
		err := dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: "mbxA"}, dbbackend.TxOptions{},
			func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `DELETE FROM kypost_mail.`+table+` WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org)
				return err
			})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("runtime DELETE on %s: %v", table, err)
		}
	}
}
