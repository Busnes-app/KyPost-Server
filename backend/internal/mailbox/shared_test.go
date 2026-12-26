package mailbox_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

const org = "orgA"

func owner(mbx string) mailbox.Owner {
	return mailbox.Owner{Issuer: "https://id.example", Subject: "sub-" + mbx, Mailbox: mbx}
}

var limits = mailbox.NativeLimits(1 << 30)

// sharedStore prepares and opens org's mailbox mbx as the runtime role.
func sharedStore(t *testing.T, mbx string) *mailbox.Store {
	t.Helper()
	ctx := context.Background()
	// Multi-tenant mode stores received mail only through a seal; this one
	// leaves the bytes as received (the owner has no key).
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	if _, err := mailbox.PrepareShared(ctx, org, owner(mbx), limits, true); err != nil {
		t.Fatalf("PrepareShared(%s): %v", mbx, err)
	}
	s, err := mailbox.OpenShared(ctx, org, owner(mbx), limits)
	if err != nil {
		t.Fatalf("OpenShared(%s): %v", mbx, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func msg(subject, body string) []byte {
	return []byte("From: a@example.org\r\nTo: b@example.org\r\nSubject: " + subject + "\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\n" + body + "\r\n")
}

func receipt(delivery string) mailbox.Receipt {
	return mailbox.Receipt{Gateway: "gw", Delivery: delivery, Sender: "a@example.org",
		Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}}
}

func importMsg(t *testing.T, s *mailbox.Store, delivery, subject, body string) int64 {
	t.Helper()
	id, err := s.Import(context.Background(), receipt(delivery), bytes.NewReader(msg(subject, body)))
	if err != nil {
		t.Fatalf("Import %s: %v", delivery, err)
	}
	return id
}

func dirty(t *testing.T, e *sharedv2test.Env, mbx string) int64 {
	t.Helper()
	return e.Int(t, `SELECT COALESCE((SELECT dirty_seq FROM kypost_mail.mailbox_dirty WHERE org_id = $1 AND mailbox_id = $2), 0)`, org, mbx)
}

// asRuntime runs sql in a scoped transaction on mbx, as the store would.
func asRuntime(t *testing.T, mbx, sql string, args ...any) {
	t.Helper()
	err := dbbackend.ScopedTx(context.Background(), dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: mbx}, dbbackend.TxOptions{},
		func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		})
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// usageMatches recomputes mbx's counters from its rows, as the legacy usage
// initialization does, and compares them with the trigger-kept parent row.
func usageMatches(t *testing.T, e *sharedv2test.Env, mbx string) {
	t.Helper()
	var records, bytes, wantRecords, wantBytes int64
	err := e.Super.QueryRow(context.Background(), `SELECT m.records, m.payload_bytes,
 (SELECT count(*) FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2)
 + (SELECT count(*) + COALESCE(sum(sent_reserved), 0) FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2)
 + (SELECT count(*) FROM kypost_mail.outbox_deliveries WHERE org_id = $1 AND mailbox_id = $2),
 (SELECT COALESCE(sum(octet_length(raw)), 0) FROM kypost_mail.message_bodies WHERE org_id = $1 AND mailbox_id = $2)
 + (SELECT COALESCE(sum(size), 0) FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2)
 + (SELECT COALESCE(sum(octet_length(ciphertext) + sent_bytes), 0) FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2)
 FROM kypost_mail.mailboxes AS m WHERE m.org_id = $1 AND m.mailbox_id = $2`, org, mbx).Scan(&records, &bytes, &wantRecords, &wantBytes)
	if err != nil {
		t.Fatal(err)
	}
	if records != wantRecords || bytes != wantBytes {
		t.Errorf("usage of %s = %d records / %d bytes, rows say %d / %d", mbx, records, bytes, wantRecords, wantBytes)
	}
}

// The store's operations on the shared layout, end to end as the runtime role.
func TestSharedStoreRoundTrip(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")

	// PrepareAccount is three INSERTs: parent row, six folders, one scope; a
	// retry is a no-op and a different owner is refused.
	if n := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes) * 100 + (SELECT count(*) FROM kypost_mail.folders) * 10
 + (SELECT count(*) FROM kypost_user_state.scopes WHERE scope_kind = 'user' AND status = 'active')`); n != 161 {
		t.Fatalf("prepared rows = %d, want 1 mailbox / 6 folders / 1 scope", n)
	}
	if _, err := mailbox.PrepareShared(ctx, org, owner("mbxA"), limits, true); err != nil {
		t.Fatalf("retrying preparation: %v", err)
	}
	other := owner("mbxA")
	other.Subject = "someone-else"
	if _, err := mailbox.PrepareShared(ctx, org, other, limits, true); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("preparing over another owner: %v", err)
	}
	if _, err := mailbox.OpenShared(ctx, org, other, limits); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("opening as another owner: %v", err)
	}

	a := importMsg(t, s, "d1", "hello", "first body")
	b := importMsg(t, s, "d2", "second", "second body")
	if again := importMsg(t, s, "d1", "hello", "first body"); again != a {
		t.Fatalf("exact replay returned %d, want %d", again, a)
	}
	if _, err := s.Import(ctx, receipt("d1"), bytes.NewReader(msg("hello", "changed"))); !errors.Is(err, mailbox.ErrConflict) {
		t.Fatalf("conflicting replay: %v", err)
	}
	if a != 1 || b != 2 {
		t.Fatalf("IDs %d, %d; want 1, 2 from the parent row's counter", a, b)
	}
	draft, err := s.Append(ctx, "Drafts", bytes.NewReader(msg("draft", "draft body")), true)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 2 || list[0].ID != b || list[1].Subject != "hello" || list[0].Size != int64(len(msg("second", "second body"))) {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if page, err := s.List(ctx, "INBOX", b, 10); err != nil || len(page) != 1 || page[0].ID != a {
		t.Fatalf("List before %d = %+v, %v", b, page, err)
	}
	raw, err := s.Raw(ctx, "INBOX", a)
	if err != nil || !bytes.Equal(raw, msg("hello", "first body")) {
		t.Fatalf("Raw = %q, %v", raw, err)
	}
	if to, err := s.DeliveredTo(ctx, a); err != nil || len(to) != 1 || to[0] != "b@example.org" {
		t.Fatalf("DeliveredTo = %v, %v", to, err)
	}
	if ok, err := s.HasReceipt(ctx, "gw", "d2"); err != nil || !ok {
		t.Fatalf("HasReceipt = %v, %v", ok, err)
	}

	if err := s.Update(ctx, "INBOX", a, true, true, []string{"Work"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, "INBOX", b, false, false, []string{"work", "Home"}); err != nil {
		t.Fatal(err)
	}
	if labels, err := s.LabelsForTest(ctx); err != nil || strings.Join(labels, ",") != "Home,Work" {
		t.Fatalf("labels = %v, %v (case-insensitive catalog)", labels, err)
	}
	if err := s.CreateFolder(ctx, "Projects"); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, "INBOX", a, "Projects"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameFolder(ctx, "Projects", "Work"); err != nil {
		t.Fatal(err)
	}
	if raw, err := s.Raw(ctx, "Work", a); err != nil || len(raw) == 0 {
		t.Fatalf("Raw after rename = %v", err)
	}
	before := e.Int(t, `SELECT payload_bytes FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`)
	if err := s.Delete(ctx, "INBOX", b); err != nil {
		t.Fatal(err)
	}
	// An expunge keeps the row (runtime DELETE on messages is revoked) and
	// the record budget, drops the body and its bytes.
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND body_state = 0 AND subject = ''`, b); n != 1 {
		t.Fatal("the expunged message is not a tombstone row")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.message_bodies WHERE mailbox_id = 'mbxA' AND message_id = $1`, b); n != 0 {
		t.Fatal("the expunged body remains")
	}
	if after := e.Int(t, `SELECT payload_bytes FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); after != before-int64(len(msg("second", "second body"))) {
		t.Fatalf("payload %d -> %d after expunge", before, after)
	}
	if _, err := s.Raw(ctx, "INBOX", b); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("Raw of an expunged message: %v", err)
	}
	if err := s.DeleteFolder(ctx, "Work"); err == nil {
		t.Fatal("deleted a folder holding mail")
	}
	if err := s.Move(ctx, "Work", a, "INBOX"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFolder(ctx, "Work"); err != nil {
		t.Fatal(err)
	}
	folders, err := s.Folders(ctx)
	if err != nil || strings.Join(folders, ",") != "Archive,Drafts,INBOX,Junk,Sent,Trash" {
		t.Fatalf("Folders = %v, %v", folders, err)
	}

	changes, high, err := s.Changes(ctx, 0, 1000)
	if err != nil || int64(len(changes)) != high || changes[0].Revision != 1 {
		t.Fatalf("Changes = %d events, high %d, %v", len(changes), high, err)
	}
	if _, _, err := s.Changes(ctx, high+1, 10); !errors.Is(err, mailbox.ErrCursor) {
		t.Fatalf("future cursor: %v", err)
	}
	if page, h, err := s.Changes(ctx, high-2, 1); err != nil || len(page) != 1 || page[0].Revision != high-1 || h != high {
		t.Fatalf("bounded page = %+v, %d, %v", page, h, err)
	}
	if n := e.Int(t, `SELECT next_message_id FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); n != draft+1 {
		t.Fatalf("next_message_id = %d after %d messages", n, draft)
	}
	usageMatches(t, e, "mbxA")

	// Another mailbox of the same org sees none of it.
	sb := sharedStore(t, "mbxB")
	if _, err := sb.Raw(ctx, "INBOX", a); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("mbxB read mbxA's message: %v", err)
	}
	if l, err := sb.List(ctx, "INBOX", 0, 10); err != nil || len(l) != 0 {
		t.Fatalf("mbxB lists %d messages, %v", len(l), err)
	}
}

// A shared store's legacy handle fails every call, so a path that reached it
// would fail closed rather than touch another database.
func TestSharedStoreLegacyHandleFailsClosed(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	if err := s.LegacyHandleForTest(); err == nil || !strings.Contains(err.Error(), "shared_v2") {
		t.Fatalf("legacy handle on the shared layout: %v", err)
	}
}

func TestDirtyWakesOnMessageInsert(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	if dirty(t, e, "mbxA") != 0 {
		t.Fatal("a new mailbox is already dirty")
	}
	importMsg(t, s, "d1", "hi", "body")
	first := dirty(t, e, "mbxA")
	if first == 0 {
		t.Fatal("receive did not wake the poller")
	}
	if _, err := s.Append(context.Background(), "Drafts", bytes.NewReader(msg("d", "b")), true); err != nil {
		t.Fatal(err)
	}
	if dirty(t, e, "mbxA") <= first {
		t.Fatal("append did not advance dirty_seq")
	}
}

func TestDirtyWakesOnMessageExpunge(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	seq := dirty(t, e, "mbxA")
	if err := s.Delete(context.Background(), "INBOX", id); err != nil {
		t.Fatal(err)
	}
	if dirty(t, e, "mbxA") <= seq {
		t.Fatal("expunge (body_state -> 0) did not wake the poller")
	}
}

func TestDirtyWakesOnStructuralMessageUpdate(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	steps := []struct {
		name string
		do   func() error
	}{
		{"folder move", func() error { return s.Move(ctx, "INBOX", id, "Archive") }},
		{"labels", func() error { return s.Update(ctx, "Archive", id, false, false, []string{"Work"}) }},
		{"draft", func() error {
			asRuntime(t, "mbxA", `UPDATE kypost_mail.messages SET draft = TRUE WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = $2`, org, id)
			return nil
		}},
	}
	for _, step := range steps {
		seq := dirty(t, e, "mbxA")
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if dirty(t, e, "mbxA") <= seq {
			t.Errorf("%s did not wake the poller", step.name)
		}
	}
}

// Label edits race deliveries on one mailbox. Both fire mailbox_dirty and
// bump the parent row, in opposite orders; the write lock serializes them, so
// neither side ever fails (40P01 or otherwise).
func TestSharedLabelEditsRaceAppends(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "seed", "hi", "body")
	const rounds = 200
	errs := make(chan error, 3*rounds)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range rounds {
			if _, err := s.Import(ctx, receipt(fmt.Sprintf("race-%d", i)), bytes.NewReader(msg("race", fmt.Sprint(i)))); err != nil {
				errs <- fmt.Errorf("append %d: %w", i, err)
			}
		}
	})
	wg.Go(func() {
		for i := range rounds {
			label := fmt.Sprintf("L%d", i%4)
			if err := s.Update(ctx, "INBOX", id, i%2 == 0, false, []string{label}); err != nil {
				errs <- fmt.Errorf("update %d: %w", i, err)
			}
			if err := s.EditLabelForTest(ctx, id, "X"+label, i%2 == 0); err != nil {
				errs <- fmt.Errorf("label edit %d: %w", i, err)
			}
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestDirtyWakesOnImportVerdict(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	for _, q := range []string{
		`INSERT INTO kypost_mail.import_verdicts (org_id, mailbox_id, message_id, label, detail) VALUES ($1, 'mbxA', $2, 'l', 'd')`,
		`UPDATE kypost_mail.import_verdicts SET label = 'm' WHERE org_id = $1 AND mailbox_id = 'mbxA' AND message_id = $2`,
		`DELETE FROM kypost_mail.import_verdicts WHERE org_id = $1 AND mailbox_id = 'mbxA' AND message_id = $2`,
	} {
		seq := dirty(t, e, "mbxA")
		asRuntime(t, "mbxA", q, org, id)
		if dirty(t, e, "mbxA") <= seq {
			t.Errorf("%s did not wake the poller", strings.Fields(q)[0])
		}
	}
}

// hotUpdates reads rel's update and HOT-update totals across its partitions.
func hotUpdates(t *testing.T, e *sharedv2test.Env, rel string) (upd, hot int64) {
	t.Helper()
	_, _ = e.Super.Exec(context.Background(), `SELECT pg_stat_clear_snapshot()`)
	err := e.Super.QueryRow(context.Background(), `SELECT COALESCE(sum(n_tup_upd), 0), COALESCE(sum(n_tup_hot_upd), 0)
 FROM pg_stat_user_tables WHERE schemaname = 'kypost_mail' AND (relname = $1 OR relname LIKE $1 || '\_p%')`, rel).Scan(&upd, &hot)
	if err != nil {
		t.Fatal(err)
	}
	return upd, hot
}

// waitHot polls until rel shows want updates beyond baseUpd: backends flush
// their statistics only when idle.
func waitHot(t *testing.T, e *sharedv2test.Env, rel string, baseUpd, want int64) (upd, hot int64) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		upd, hot = hotUpdates(t, e, rel)
		if upd-baseUpd >= want || time.Now().After(deadline) {
			return upd, hot
		}
	}
}

// Spec §3.1 #6 / §3.2: seen and starred flips never wake the poller and are
// pure HOT updates (no index write, no body copy).
func TestSeenStarredSkipsMailboxDirtyAndStaysHOT(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	seq := dirty(t, e, "mbxA")
	baseUpd, baseHot := waitHot(t, e, "messages", 0, 0)
	for i, seen := range []bool{true, false, true} {
		if err := s.SetSeenForTest(ctx, "INBOX", id, seen); err != nil {
			t.Fatal(err)
		}
		if err := s.Update(ctx, "INBOX", id, seen, i%2 == 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := dirty(t, e, "mbxA"); got != seq {
		t.Fatalf("seen/starred flips moved dirty_seq %d -> %d", seq, got)
	}
	upd, hot := waitHot(t, e, "messages", baseUpd, 6)
	if upd-baseUpd != 6 || hot-baseHot != 6 {
		t.Fatalf("seen/starred flips: %d updates, %d HOT; want 6 and 6", upd-baseUpd, hot-baseHot)
	}
}

// The parent row's counters (records, payload_bytes, next_message_id,
// next_change_rev) are unindexed, so every update of mailboxes is HOT.
func TestMailboxCountersStayHOT(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	baseUpd, baseHot := waitHot(t, e, "mailboxes", 0, 0)
	for i := range 5 {
		importMsg(t, s, fmt.Sprint("d", i), "hi", "body")
	}
	upd, hot := waitHot(t, e, "mailboxes", baseUpd, 15)
	if upd-baseUpd < 15 || hot-baseHot != upd-baseUpd {
		t.Fatalf("mailboxes: %d updates, %d HOT", upd-baseUpd, hot-baseHot)
	}
	usageMatches(t, e, "mbxA")
}

func TestSharedReadsSkipsMailboxDirty(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	seq := dirty(t, e, "mbxA")
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, 'mbxA', 'u2', $2)`, org, id)
	asRuntime(t, "mbxA", `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = 'mbxA' AND message_id = $2`, org, id)
	if dirty(t, e, "mbxA") != seq {
		t.Fatal("shared_reads woke the poller")
	}
}

// The outbox worker finds due work through sys_pending_outbox_mailboxes, not
// mailbox_dirty, so queuing mail wakes nothing.
func TestOutboxDiscoveryIndependentOfMailboxDirty(t *testing.T) {
	e := sharedv2test.Setup(t)
	sharedStore(t, "mbxA")
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxA', 'j1', '\x00', 0, 1)`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, 'mbxA', 'j1', 0, 'queued')`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_feedback (org_id, mailbox_id, job, sequence, id) VALUES ($1, 'mbxA', 'j1', 0, 'f')`, org)
	if dirty(t, e, "mbxA") != 0 {
		t.Fatal("outbox writes woke the poller")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.sys_pending_outbox_mailboxes(extract(epoch FROM now())::bigint, '', '', 10) WHERE mailbox_id = 'mbxA' AND has_due`); n != 1 {
		t.Fatal("sys_pending_outbox_mailboxes does not find the queued job")
	}
	usageMatches(t, e, "mbxA")
}

// The body sweeper finds due tombstones through sys_due_body_tombstones.
func TestBodySweepSkipsMailboxDirty(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	seq := dirty(t, e, "mbxA")
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.bodies (org_id, mailbox_id, message_id, object, size, sha256) VALUES ($1, 'mbxA', $2, 'o1', 7, '\x00')`, org, id)
	asRuntime(t, "mbxA", `UPDATE kypost_mail.bodies SET size = 9 WHERE org_id = $1 AND mailbox_id = 'mbxA' AND object = 'o1'`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxA', 'o0', 1)`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.body_orphans (org_id, mailbox_id, object, seen_at) VALUES ($1, 'mbxA', 'o2', 1)`, org)
	asRuntime(t, "mbxA", `DELETE FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = 'mbxA' AND object = 'o1'`, org)
	if dirty(t, e, "mbxA") != seq {
		t.Fatal("body bookkeeping woke the poller")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.sys_due_body_tombstones(2, '', '', 10) WHERE mailbox_id = 'mbxA'`); n != 1 {
		t.Fatal("sys_due_body_tombstones does not find the due tombstone")
	}
	usageMatches(t, e, "mbxA")
}

func TestThreadBackfillSkipsMailboxDirty(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	seq := dirty(t, e, "mbxA")
	asRuntime(t, "mbxA", `UPDATE kypost_mail.messages SET thread_key_ver = 1, thread_own = '\x01', thread_refs = ARRAY['\x02'::bytea]
 WHERE org_id = $1 AND mailbox_id = 'mbxA' AND id = $2`, org, id)
	if dirty(t, e, "mbxA") != seq {
		t.Fatal("thread-token backfill woke the poller")
	}
}

const pgpMessage = "From: a@example.org\r\nTo: b@example.org\r\nSubject: secret\r\n" +
	"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n" +
	"--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n" +
	"--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA needle\r\n-----END PGP MESSAGE-----\r\n--b--\r\n"

// Spec §3.1 #5: OpenPGP mail is marked at append and never fetched for a
// search; "all" matches its sender, recipients and subject. The other bodies
// of a page come back in batches of at most SearchBatchBytes.
func TestSharedSearchSkipsPGPBodies(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	plain := importMsg(t, s, "d1", "one", "needle here")
	pgp, err := s.Import(ctx, receipt("d2"), strings.NewReader(strings.Replace(pgpMessage, "\r\nSubject:", "\r\nCc: carol@example.org\r\nSubject:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	importMsg(t, s, "d3", "three", "nothing")
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND is_pgp`); n != 1 {
		t.Fatalf("%d messages marked PGP, want 1", n)
	}
	list, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(list) != 3 || !list[1].PGP || list[0].PGP {
		t.Fatalf("List PGP flags = %+v, %v", list, err)
	}
	fetches, stop := mailbox.WatchSearchFetchesForTest()
	defer stop()
	hits, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 10, 0)
	if err != nil || len(hits) != 1 || hits[0].UID != int(plain) {
		t.Fatalf("body search = %+v, %v", hits, err)
	}
	if len(*fetches) != 1 || len((*fetches)[0]) != 2 || slices.Contains((*fetches)[0], pgp) {
		t.Fatalf("body search fetched %v: want the two plain bodies in one batch", *fetches)
	}
	for query, want := range map[string]int{"CAROL@example.org": 1, "secret": 1, "a@example.org": 3, "multipart/encrypted": 0} {
		*fetches = nil
		hits, err = c.SearchMessages(ctx, "INBOX", "all", query, 10, 0)
		if err != nil || len(hits) != want || want == 1 && hits[0].UID != int(pgp) {
			t.Fatalf("all search for %q = %+v, %v", query, hits, err)
		}
		for _, ids := range *fetches {
			if slices.Contains(ids, pgp) {
				t.Fatalf("all search for %q fetched the OpenPGP message: %v", query, *fetches)
			}
		}
	}
}

// A search page holds at most SearchBatchBytes of bodies at once (or one
// larger message), however large the page.
func TestSharedSearchFetchIsBounded(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat(strings.Repeat("x", 76)+"\r\n", 3<<20/78)
	sizes := map[int64]int64{}
	for i := range 5 {
		id := importMsg(t, s, fmt.Sprintf("d%d", i), "big", body)
		sizes[id] = int64(len(msg("big", body)))
	}
	fetches, stop := mailbox.WatchSearchFetchesForTest()
	defer stop()
	if _, err := c.SearchMessages(ctx, "INBOX", "body", "absent", 10, 0); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, ids := range *fetches {
		var held int64
		for _, id := range ids {
			held += sizes[id]
		}
		if len(ids) > 1 && held > mailbox.SearchBatchBytes {
			t.Errorf("one fetch held %d bytes (%d messages)", held, len(ids))
		}
		total += len(ids)
	}
	if total != 5 || len(*fetches) < 3 {
		t.Fatalf("fetches = %v, want all 5 bodies in batches of at most two", *fetches)
	}
}

// Bodies read together keep their own errors: a search is refused for an unreadable one
// only once it gets there.
func TestSharedSearchBodyKeepsItsOwnError(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	_, bucket := mailbox.FakeObjectBucketForTest(t)
	mailbox.SetObjectThreshold(1024)
	t.Cleanup(func() { mailbox.SetObjectThreshold(0) })
	s := sharedStore(t, "mbxA")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64 // oldest first
	for i := range 3 {
		ids = append(ids, importMsg(t, s, fmt.Sprintf("d%d", i), "hi", "needle "+strings.Repeat("filler ", 300)))
	}
	key, err := s.BodyKeyForTest(ctx, ids[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bucket.Delete(ctx, key, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 1, 0); err != nil || len(got) != 1 || int64(got[0].UID) != ids[2] {
		t.Errorf("search for one: %v: %v", got, err)
	}
	if got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 2, 0); err == nil {
		t.Errorf("search past the unreadable body: %d matches and no error", len(got))
	}
}

// The List query reads one partition's messages_folder_live in index order:
// no sort, no body table, no subquery (spec §3.1 #3). Seq scans are off
// because a one-row test table would otherwise never use the index.
func TestSharedListPlanReadsNoBodies(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	importMsg(t, s, "d1", "hi", "body")
	if _, err := e.Super.Exec(ctx, `SET enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	var plan []map[string]any
	err := e.Super.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+mailbox.SharedListLiveSQL+` ORDER BY id DESC LIMIT 50`,
		org, "mbxA", "INBOX").Scan(&plan)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(plan)
	// A partition's copy of messages_folder_live is named after its columns.
	if !strings.Contains(string(text), `_org_id_mailbox_id_folder_id_idx"`) || strings.Count(string(text), `"Relation Name"`) != 1 {
		t.Errorf("List plan is not one partition's messages_folder_live: %s", text)
	}
	for _, refuse := range []string{"message_bodies", "SubPlan", `"Sort"`, "Seq Scan"} {
		if strings.Contains(string(text), refuse) {
			t.Errorf("List plan has %s: %s", refuse, text)
		}
	}
}

// The authorized purge path erases a store-written mailbox through the
// shared triggers (kypost_sysfn's trigger-side grants).
func TestSharedPurgeErasesStoreRows(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	id := importMsg(t, s, "d1", "hi", "body")
	if err := s.Update(ctx, "INBOX", id, true, false, []string{"Work"}); err != nil {
		t.Fatal(err)
	}
	order, _ := json.Marshal(map[string]any{"v": "kypost-purge-order/1", "cell": "testcell", "org_id": org, "subject": "",
		"members": []map[string]string{{"kind": "mailbox", "issuer": "", "id": "mbxA"}, {"kind": "user", "issuer": "", "id": "mbxA"}},
		"nonce":   "nonce-0123456789abcdef", "issued_at": time.Now().Unix()})
	p, err := pgx.Connect(ctx, e.RoleURL("kypost_purge"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`SELECT kypost_tenancy.sys_authorize_purge($1, $2, $3)`, []any{order, int16(1), ed25519.Sign(e.Purge, order)}},
		{`SELECT kypost_mail.sys_purge_mailbox($1, $2)`, []any{org, "mbxA"}},
		{`SELECT kypost_user_state.sys_purge_scope($1, $2)`, []any{org, "mbxA"}},
	} {
		if _, err := p.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	if n := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes) + (SELECT count(*) FROM kypost_mail.messages)
 + (SELECT count(*) FROM kypost_mail.mailbox_dirty) + (SELECT count(*) FROM kypost_user_state.scopes)`); n != 0 {
		t.Fatalf("%d rows survive the purge", n)
	}
	if _, err := mailbox.PrepareShared(ctx, org, owner("mbxA"), limits, true); err == nil {
		t.Fatal("re-prepared a purged mailbox")
	}
}

// A directory-sync preparation waits at most PrepareFenceWait for a mailbox
// whose lock another transaction holds, then fails as a fence wait that
// marks the request busy (withPoolBusy answers 503 with Retry-After),
// and succeeds once the lock is free.
func TestPrepareSharedFenceWaitIsBounded(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	holding, release, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		held <- dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: "mbxF"},
			dbbackend.TxOptions{Lock: true}, func(context.Context, pgx.Tx) error {
				close(holding)
				<-release
				return nil
			})
	}()
	<-holding
	start := time.Now()
	reqCtx, busy := dbbackend.TrackBusy(ctx)
	_, err := mailbox.PrepareShared(reqCtx, org, owner("mbxF"), limits, true)
	waited := time.Since(start)
	close(release)
	if herr := <-held; herr != nil {
		t.Fatal(herr)
	}
	if !errors.Is(err, state.ErrFenceWait) || !busy() {
		t.Fatalf("preparing a held mailbox: %v (busy %t), want ErrFenceWait and a 503", err, busy())
	}
	if waited < mailbox.PrepareFenceWait-100*time.Millisecond || waited > mailbox.PrepareFenceWait+2*time.Second {
		t.Fatalf("waited %v for the held mailbox, want about %v", waited, mailbox.PrepareFenceWait)
	}
	if _, err := mailbox.PrepareShared(ctx, org, owner("mbxF"), limits, true); err != nil {
		t.Fatalf("preparing once the lock is free: %v", err)
	}
}

// The mark that a mail was searched for its calendar part is stored on shared_v2 too, sorted at
// arrival or not, and stays out of the labels to choose from.
func TestSharedCalendarLooked(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	mbx := "mbxCalendarLooked"
	s := sharedStore(t, mbx)
	verdict := mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}, Hosted: true}
	for delivery, c := range map[string]struct {
		ctx    context.Context
		looked bool
		want   string
	}{
		"plain":  {ctx, true, imapadapter.CalendarKeyword},
		"none":   {ctx, false, ""},
		"sorted": {mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner(mbx): verdict}), true, imapadapter.CalendarKeyword + ",Primary"},
	} {
		id, err := s.Import(c.ctx, mailbox.Receipt{Gateway: mailbox.LocalDeliveryGateway, Delivery: delivery, Sender: "a@example.org", CopyDigest: strings.Repeat("a", 64),
			Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}, CalendarLooked: c.looked}, bytes.NewReader(msg(delivery, "body")))
		if err != nil {
			t.Fatal(err)
		}
		list, err := s.List(ctx, "INBOX", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		at := slices.IndexFunc(list, func(m mailbox.Message) bool { return m.ID == id })
		if at < 0 || strings.Join(list[at].Labels, ",") != c.want {
			t.Fatalf("%s: %+v", delivery, list)
		}
	}
	if labels, err := s.LabelsForTest(ctx); err != nil || strings.Join(labels, ",") != "Primary" {
		t.Fatal(labels, err)
	}
}

// On shared_v2 PostgreSQL, a failing label/verdict write inside a local-delivery
// Import must roll back only its savepoint (clearing PostgreSQL's 25P02 aborted
// subtransaction state) and commit the message unlabelled in INBOX.
func TestSharedLocalImportFailingVerdictWriteStillStoresUnlabelled(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	mbx := "mbxVerdictFail"
	s := sharedStore(t, mbx)
	client, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(mailbox.SetApplyVerdictHookForTest(func(_ context.Context, exec func(string) error) error {
		return exec("INSERT INTO kypost_mail.nonexistent_verdict_fail_table VALUES (1)")
	}))

	verdict := mailbox.Verdict{
		Folder: "Archive",
		Seen:   true,
		Label:  "Primary",
		Labels: []string{"Primary"},
		Detail: "sorted at import",
		Hosted: true,
	}
	id, err := s.Import(
		mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner(mbx): verdict}),
		mailbox.Receipt{
			Gateway:    mailbox.LocalDeliveryGateway,
			Delivery:   "shared-fail-verdict:0",
			Sender:     "a@example.org",
			Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}},
		},
		bytes.NewReader(msg("verdict-fail", "body")),
	)
	if err != nil {
		t.Fatalf("shared local Import failed on verdict write error: %v", err)
	}

	inbox, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 || inbox[0].ID != id {
		t.Fatalf("shared INBOX = %+v, err=%v; want message %d in INBOX", inbox, err, id)
	}
	if inbox[0].Seen || len(inbox[0].Labels) != 0 {
		t.Fatalf("partial verdict leaked on shared_v2: seen=%v labels=%v", inbox[0].Seen, inbox[0].Labels)
	}
	if _, hasVerdict, err := client.ImportVerdict(ctx, id); err != nil || hasVerdict {
		t.Fatalf("unexpected shared import verdict after rollback: has=%v err=%v", hasVerdict, err)
	}
	if hasReceipt, err := s.HasReceipt(ctx, mailbox.LocalDeliveryGateway, "shared-fail-verdict:0"); err != nil || !hasReceipt {
		t.Fatalf("shared local receipt missing: has=%v err=%v", hasReceipt, err)
	}
}
