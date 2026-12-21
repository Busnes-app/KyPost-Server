package app

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// A shared outbox pass drains exactly the mailboxes with due work (a queued
// delivery, or an accepted one still owing its Sent copy or feedback), and
// never one whose outbox is empty or only in flight.
func TestOutboxPassSharedDrainsOnlyDueMailboxes(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	limits := mailbox.NativeLimits(1 << 30)
	for _, id := range []string{"due", "feedback", "idle", "inflight", "sent"} {
		if err := mailbox.PrepareShared(ctx, "orgA", mailbox.Owner{Issuer: "https://id.example", Subject: "s-" + id, Mailbox: id}, limits, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', 'due', 'j1', '\x00', 0, 0)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', 'due', 'j1', 0, 'queued')`,
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', 'sent', 'j2', '\x00', 1, 1)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', 'sent', 'j2', 0, 'accepted')`,
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', 'feedback', 'j3', '\x00', 0, 0)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', 'feedback', 'j3', 0, 'accepted')`,
		`INSERT INTO kypost_mail.outbox_feedback (org_id, mailbox_id, job, sequence, id) VALUES ('orgA', 'feedback', 'j3', 0, 'fb1')`,
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', 'inflight', 'j4', '\x00', 0, 0)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', 'inflight', 'j4', 0, 'submitting')`,
	} {
		if _, err := e.Super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var mu sync.Mutex
	var drained []string
	err := outboxPassShared(ctx, time.Now(), func(_ context.Context, id string) {
		mu.Lock()
		drained = append(drained, id)
		mu.Unlock()
	})
	slices.Sort(drained)
	if err != nil || !slices.Equal(drained, []string{"due", "feedback", "sent"}) {
		t.Fatalf("drained %v, %v; want the due, Sent-filing and feedback mailboxes only", drained, err)
	}
}
