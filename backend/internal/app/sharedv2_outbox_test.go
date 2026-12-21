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

// A shared outbox pass drains exactly the mailboxes with a due delivery, and
// never one whose outbox is empty.
func TestOutboxPassSharedDrainsOnlyDueMailboxes(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	limits := mailbox.NativeLimits(1 << 30)
	for _, id := range []string{"due", "idle"} {
		if err := mailbox.PrepareShared(ctx, "orgA", mailbox.Owner{Issuer: "https://id.example", Subject: "s-" + id, Mailbox: id}, limits, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) VALUES ('orgA', 'due', 'j1', '\x00', 0, 0)`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) VALUES ('orgA', 'due', 'j1', 1, 'queued')`,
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
	if err != nil || !slices.Equal(drained, []string{"due"}) {
		t.Fatalf("drained %v, %v; want the due mailbox only", drained, err)
	}
}
