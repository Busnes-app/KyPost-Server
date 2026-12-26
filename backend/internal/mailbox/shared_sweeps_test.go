package mailbox_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// The sweep discovery calls return exactly the mailboxes with work, from a
// connection that holds no capability, and nothing about the rest.
func TestSharedSweepDiscovery(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, quiet := sharedStore(t, "mbxA"), sharedStore(t, "mbxQ")
	importMsg(t, a, "d1", "hi", "body")
	_ = quiet

	usage, err := mailbox.OrgUsageShared(ctx, []string{org, "orgNone"})
	if err != nil {
		t.Fatal(err)
	}
	want := e.Int(t, `SELECT sum(payload_bytes) FROM kypost_mail.mailboxes WHERE org_id = $1`, org)
	if u, ok := usage[org]; !ok || u.Bytes != want || u.Records != 1 || len(usage) != 1 {
		t.Fatalf("org usage %+v, want %d bytes and 1 record for %s only", usage, want, org)
	}

	// Outbox: a queued delivery is due; the quiet mailbox is absent.
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxA', 'j1', '\x00', 0, 0)`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, 'mbxA', 'j1', 0, 'queued')`, org)
	pending, err := mailbox.PendingOutboxShared(ctx, time.Now(), mailbox.MailboxRef{}, 10)
	if err != nil || len(pending) != 1 || pending[0].Mailbox != "mbxA" || !pending[0].Due {
		t.Fatalf("pending outbox %+v, %v", pending, err)
	}
	// An accepted delivery still owing its Sent copy is due; a mailbox only
	// in flight is not. Pages are a keyset on (org, mailbox).
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxQ', 'j2', '\x00', 1, 1)`, org)
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, 'mbxQ', 'j2', 0, 'accepted')`, org)
	asRuntime(t, "mbxA", `UPDATE kypost_mail.outbox_deliveries SET state = 'submitting' WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org)
	pending, err = mailbox.PendingOutboxShared(ctx, time.Now(), mailbox.MailboxRef{}, 1)
	if err != nil || len(pending) != 1 || pending[0].Mailbox != "mbxA" || pending[0].Due || !pending[0].Active {
		t.Fatalf("pending outbox, first page of 1: %+v, %v; want mbxA in flight", pending, err)
	}
	pending, err = mailbox.PendingOutboxShared(ctx, time.Now(), pending[0].MailboxRef, 1)
	if err != nil || len(pending) != 1 || pending[0].Mailbox != "mbxQ" || !pending[0].Due {
		t.Fatalf("pending outbox, page after mbxA: %+v, %v; want mbxQ due", pending, err)
	}
	if pending, err = mailbox.PendingOutboxShared(ctx, time.Now(), pending[0].MailboxRef, 1); err != nil || len(pending) != 0 {
		t.Fatalf("pending outbox after the last: %+v, %v", pending, err)
	}
	// A later delivery due by time is sendable only like the legacy query
	// says: while its job's sequence 0 is unaccepted and the job is not
	// independent it is not due; accepting sequence 0, or marking the job
	// independent, makes it due.
	mbxADue := func() bool {
		t.Helper()
		pending, err := mailbox.PendingOutboxShared(ctx, time.Now(), mailbox.MailboxRef{}, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pending {
			if p.Mailbox == "mbxA" {
				return p.Due
			}
		}
		return false
	}
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxA', 'j3', '\x00', 0, 0)`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state, next_attempt) VALUES ($1, 'mbxA', 'j3', 0, 'queued', $2), ($1, 'mbxA', 'j3', 1, 'retryable', 0)`, org, time.Now().Add(time.Hour).Unix())
	if mbxADue() {
		t.Fatal("a later delivery behind an unaccepted sequence 0 is reported due")
	}
	asRuntime(t, "mbxA", `UPDATE kypost_mail.outbox_deliveries SET state = 'submitting' WHERE org_id = $1 AND mailbox_id = 'mbxA' AND job = 'j3' AND sequence = 0`, org)
	if mbxADue() {
		t.Fatal("a later delivery behind a submitting sequence 0 is reported due")
	}
	asRuntime(t, "mbxA", `UPDATE kypost_mail.outbox_deliveries SET state = 'accepted' WHERE org_id = $1 AND mailbox_id = 'mbxA' AND job = 'j3' AND sequence = 0`, org)
	if !mbxADue() {
		t.Fatal("a later delivery after an accepted sequence 0 is not reported due")
	}
	asRuntime(t, "mbxA", `UPDATE kypost_mail.outbox_deliveries SET state = 'queued' WHERE org_id = $1 AND mailbox_id = 'mbxA' AND job = 'j3' AND sequence = 0`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_independent (org_id, mailbox_id, job) VALUES ($1, 'mbxA', 'j3')`, org)
	if !mbxADue() {
		t.Fatal("a later delivery of an independent job is not reported due")
	}

	// Tombstones: only those past body retention, one entry per mailbox.
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxA', 'old1', 1), ($1, 'mbxA', 'old2', 2)`, org)
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxQ', 'fresh', $2)`, org, time.Now().Unix())
	due, err := mailbox.DueBodyTombstonesShared(ctx, time.Now(), mailbox.MailboxRef{}, 10)
	if err != nil || len(due) != 1 || due[0] != (mailbox.MailboxRef{Org: org, Mailbox: "mbxA"}) {
		t.Fatalf("due tombstones %+v, %v", due, err)
	}
	if due, err := mailbox.DueBodyTombstonesShared(ctx, time.Now(), due[0], 10); err != nil || len(due) != 0 {
		t.Fatalf("due tombstones after the last: %+v, %v", due, err)
	}
}

// The install-wide list of mailboxes with a message that no attempt will end says for every
// state what the mailbox itself says, and pages on (org, mailbox).
func TestSharedUnfinishedDiscovery(t *testing.T) {
	sharedv2test.Setup(t)
	ctx, now := context.Background(), time.Now()
	old, fresh := now.Add(-48*time.Hour).Unix(), now.Unix()
	var want []mailbox.MailboxRef
	stores := map[string]*mailbox.Store{}
	for _, c := range []struct {
		id, state      string
		next, reserved int64
		unfinished     bool
	}{
		{"m-accepted-reserved", "accepted", 0, 1, false},
		{"m-failed", "failed", 0, 0, false},
		{"m-failed-owed", "failed", 2, 0, true},
		{"m-failed-reserved", "failed", 0, 1, true},
		{"m-quarantined", "quarantined", fresh, 0, true},
		{"m-queued", "queued", old, 1, false},
		{"m-submitting-fresh", "submitting", fresh, 0, false},
		{"m-submitting-old", "submitting", old, 0, true},
		{"m-uncertain-fresh", "uncertain", fresh, 1, false},
		{"m-uncertain-old", "uncertain", old, 0, true},
	} {
		stores[c.id] = sharedStore(t, c.id)
		asRuntime(t, c.id, `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, $2, 'j', '\x00', $3, $3)`, org, c.id, c.reserved)
		asRuntime(t, c.id, `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state, next_attempt) VALUES ($1, $2, 'j', 0, $3, $4)`, org, c.id, c.state, c.next)
		if c.unfinished {
			want = append(want, mailbox.MailboxRef{Org: org, Mailbox: c.id})
		}
	}
	var got []mailbox.MailboxRef
	for after := (mailbox.MailboxRef{}); ; after = got[len(got)-1] {
		page, err := mailbox.UnfinishedOutboxShared(ctx, now, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got = append(got, page...); len(page) < 2 {
			break
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("unfinished: %v, want %v", got, want)
	}
	for id, s := range stores {
		ids, err := s.UnfinishedOutbound(ctx, now)
		if err != nil || (len(ids) == 1) != slices.Contains(want, mailbox.MailboxRef{Org: org, Mailbox: id}) {
			t.Errorf("%s itself: %v %v", id, ids, err)
		}
	}
	// A claim whose time wasn't noted is found, so that the visit notes it.
	asRuntime(t, "m-uncertain-fresh", `UPDATE kypost_mail.outbox_deliveries SET next_attempt = 0 WHERE org_id = $1 AND mailbox_id = 'm-uncertain-fresh'`, org)
	last := mailbox.MailboxRef{Org: org, Mailbox: "m-submitting-old"}
	if page, err := mailbox.UnfinishedOutboxShared(ctx, now, last, 1); err != nil || len(page) != 1 || page[0].Mailbox != "m-uncertain-fresh" {
		t.Errorf("a claim without its time: %v %v", page, err)
	}
}
