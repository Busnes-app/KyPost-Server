package mailbox_test

import (
	"context"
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

	// Dirty: everything after a mark, in order; nothing after the last seq.
	seq := dirty(t, e, "mbxA")
	got, err := mailbox.DirtyMailboxesShared(ctx, 0, 100)
	if err != nil || len(got) == 0 || got[len(got)-1] != (mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: org, Mailbox: "mbxA"}, Seq: seq}) {
		t.Fatalf("dirty since 0: %+v, %v", got, err)
	}
	if got, err := mailbox.DirtyMailboxesShared(ctx, seq, 100); err != nil || len(got) != 0 {
		t.Fatalf("dirty after the last seq: %+v, %v", got, err)
	}

	// Outbox: a queued delivery is due; the quiet mailbox is absent.
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxA', 'j1', '\x00', 0, 0)`, org)
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, 'mbxA', 'j1', 1, 'queued')`, org)
	pending, err := mailbox.PendingOutboxShared(ctx, time.Now(), 10)
	if err != nil || len(pending) != 1 || pending[0].Mailbox != "mbxA" || !pending[0].Due {
		t.Fatalf("pending outbox %+v, %v", pending, err)
	}
	// An accepted delivery still owing its Sent copy is due; a mailbox only
	// in flight is not, and sorts after it, so a limit of 1 keeps the due one.
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, 'mbxQ', 'j2', '\x00', 1, 1)`, org)
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, 'mbxQ', 'j2', 0, 'accepted')`, org)
	asRuntime(t, "mbxA", `UPDATE kypost_mail.outbox_deliveries SET state = 'submitting' WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org)
	pending, err = mailbox.PendingOutboxShared(ctx, time.Now(), 1)
	if err != nil || len(pending) != 1 || pending[0].Mailbox != "mbxQ" || !pending[0].Due {
		t.Fatalf("pending outbox, limit 1: %+v, %v; want mbxQ due", pending, err)
	}
	pending, err = mailbox.PendingOutboxShared(ctx, time.Now(), 10)
	if err != nil || len(pending) != 2 || pending[1].Mailbox != "mbxA" || pending[1].Due || !pending[1].Active {
		t.Fatalf("pending outbox %+v, %v; want mbxA in flight after mbxQ", pending, err)
	}

	// Tombstones: only those past body retention, one entry per mailbox.
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxA', 'old1', 1), ($1, 'mbxA', 'old2', 2)`, org)
	asRuntime(t, "mbxQ", `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxQ', 'fresh', $2)`, org, time.Now().Unix())
	due, err := mailbox.DueBodyTombstonesShared(ctx, time.Now(), 10)
	if err != nil || len(due) != 1 || due[0] != (mailbox.MailboxRef{Org: org, Mailbox: "mbxA"}) {
		t.Fatalf("due tombstones %+v, %v", due, err)
	}
}
