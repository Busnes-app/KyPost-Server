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
		if _, err := mailbox.PrepareShared(ctx, "orgA", mailbox.Owner{Issuer: "https://id.example", Subject: "s-" + id, Mailbox: id}, limits, true); err != nil {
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
	var after mailbox.MailboxRef
	err := outboxPassShared(ctx, time.Now(), &after, func(_ context.Context, id string) {
		mu.Lock()
		drained = append(drained, id)
		mu.Unlock()
	})
	slices.Sort(drained)
	if err != nil || !slices.Equal(drained, []string{"due", "feedback", "sent"}) || after != (mailbox.MailboxRef{}) {
		t.Fatalf("drained %v, %v, cursor %+v; want the due, Sent-filing and feedback mailboxes only and the cursor back at the start", drained, err, after)
	}
}

// The hourly pass visits the mailboxes with a stopped message, page after page, and no other.
func TestFinishOutboxSharedVisitsOnlyUnfinished(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	for id, state := range map[string]string{"a": "quarantined", "b": "queued", "c": "quarantined", "d": "accepted", "e": "quarantined"} {
		if _, err := mailbox.PrepareShared(ctx, "orgA", mailbox.Owner{Issuer: "https://id.example", Subject: "s-" + id, Mailbox: id}, mailbox.NativeLimits(1<<30), true); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', $1, 'j', '\x00', 0, 0)`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', $1, 'j', 0, $2)`, id, state); err != nil {
			t.Fatal(err)
		}
	}
	page := outboxSharedPage
	t.Cleanup(func() { outboxSharedPage = page })
	outboxSharedPage = 2
	var visited []string
	if err := finishOutboxShared(ctx, time.Now(), func(id string) { visited = append(visited, id) }); err != nil || !slices.Equal(visited, []string{"a", "c", "e"}) {
		t.Errorf("visited %v, %v", visited, err)
	}
}

// Mailboxes that stay due (held by their org's sending policy, so draining
// changes nothing) never hide later ones, in another org: discovery pages on
// (org, mailbox), a pass stopped by its page budget carries its cursor to
// the next, and the cursor wraps after the last page.
func TestOutboxPassSharedPagesPastHeldMailboxes(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	limits := mailbox.NativeLimits(1 << 30)
	for _, m := range []mailbox.MailboxRef{{Org: "orgA", Mailbox: "h1"}, {Org: "orgA", Mailbox: "h2"}, {Org: "orgA", Mailbox: "h3"}, {Org: "orgB", Mailbox: "b1"}} {
		if _, err := mailbox.PrepareShared(ctx, m.Org, mailbox.Owner{Issuer: "https://id.example", Subject: "s-" + m.Mailbox, Mailbox: m.Mailbox}, limits, true); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ($1, $2, 'j', '\x00', 0, 0)`, m.Org, m.Mailbox); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ($1, $2, 'j', 0, 'queued')`, m.Org, m.Mailbox); err != nil {
			t.Fatal(err)
		}
	}
	page, pages := outboxSharedPage, outboxSharedPages
	t.Cleanup(func() { outboxSharedPage, outboxSharedPages = page, pages })
	var after mailbox.MailboxRef
	pass := func() []string {
		t.Helper()
		var mu sync.Mutex
		var drained []string
		if err := outboxPassShared(ctx, time.Now(), &after, func(_ context.Context, id string) {
			mu.Lock()
			drained = append(drained, id)
			mu.Unlock()
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(drained)
		return drained
	}

	// One page of two per pass: the held first page, then the rest.
	outboxSharedPage, outboxSharedPages = 2, 1
	if got := pass(); !slices.Equal(got, []string{"h1", "h2"}) || after != (mailbox.MailboxRef{Org: "orgA", Mailbox: "h2"}) {
		t.Fatalf("pass 1 drained %v, cursor %+v", got, after)
	}
	if got := pass(); !slices.Equal(got, []string{"b1", "h3"}) {
		t.Fatalf("pass 2 drained %v; want the later org's mailbox on the next pass", got)
	}
	if got := pass(); len(got) != 0 || after != (mailbox.MailboxRef{}) {
		t.Fatalf("pass 3 drained %v, cursor %+v; want the empty last page to wrap", got, after)
	}
	if got := pass(); !slices.Equal(got, []string{"h1", "h2"}) {
		t.Fatalf("pass 4 drained %v; want the wrap back to the first page", got)
	}

	// With budget for every page, one pass reaches every mailbox.
	after = mailbox.MailboxRef{}
	outboxSharedPages = 3
	if got := pass(); !slices.Equal(got, []string{"b1", "h1", "h2", "h3"}) || after != (mailbox.MailboxRef{}) {
		t.Fatalf("one pass drained %v, cursor %+v; want every mailbox", got, after)
	}
}
