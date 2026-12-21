package mailbox_test

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

func ciphertext(t *testing.T, e *sharedv2test.Env, mbx, id string) []byte {
	t.Helper()
	var b []byte
	if err := e.Super.QueryRow(context.Background(), `SELECT ciphertext FROM kypost_mail.outbox WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
		org, mbx, id).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The native outbox on the shared layout: sealed queueing and exact replay,
// one durable claim, outcome, Sent filing and compaction, with the counters
// matching a recount throughout.
func TestSharedOutboxLifecycle(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	master, id, gen := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxGeneration
	job := mailbox.OutboxTestJob()
	for range 2 {
		if err := s.QueueOutbound(ctx, master, id, job); err != nil {
			t.Fatal(err)
		}
	}
	sealed := ciphertext(t, e, "mbxA", id)
	for _, secret := range []string{job.From, "hidden@outside.test", "PRIVATE-SIGNED-ONLY-WIRE", "opaque encrypted Sent"} {
		if bytes.Contains(sealed, []byte(secret)) {
			t.Fatal("queued plaintext escaped encryption")
		}
	}
	changed := mailbox.OutboxTestJob()
	changed.Deliveries[0].Raw = append(changed.Deliveries[0].Raw, "changed"...)
	if err := s.QueueOutbound(ctx, master, id, changed); !errors.Is(err, mailbox.ErrConflict) {
		t.Fatalf("changed intent: %v", err)
	}
	if _, _, _, err := s.ReadOutbound(ctx, bytes.Repeat([]byte{8}, 32), id); err == nil {
		t.Fatal("wrong key accepted")
	}
	usageMatches(t, e, "mbxA")
	if from, err := s.QueuedOutboundFrom(ctx, master); err != nil || !slices.Equal(from, []string{job.From}) {
		t.Fatalf("QueuedOutboundFrom = %v, %v", from, err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || !slices.Equal(pending, []string{id}) {
		t.Fatalf("PendingOutbound = %v, %v", pending, err)
	}
	delivery, claim, err := s.ClaimOutbound(ctx, master, id, 0, gen)
	if err != nil || !bytes.Equal(delivery.Raw, job.Deliveries[0].Raw) {
		t.Fatalf("claim: %v", err)
	}
	if _, _, err := s.ClaimOutbound(ctx, master, id, 0, gen); err == nil {
		t.Fatal("reclaimed a submission")
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("submitting job scheduled: %v, %v", pending, err)
	}
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, mailmsg.ErrSMTPAcceptedThenFailed); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
		t.Fatalf("accepted Sent obligation not scheduled: %v, %v", pending, err)
	}
	if !bytes.Equal(ciphertext(t, e, "mbxA", id), sealed) {
		t.Fatal("compacted before Sent was filed")
	}
	sent, err := s.FileOutboundSent(ctx, master, id)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := s.FileOutboundSent(ctx, master, id); err != nil || again != sent {
		t.Fatalf("Sent retry = %d, %v; want %d", again, err, sent)
	}
	if receipt := ciphertext(t, e, "mbxA", id); len(receipt) >= len(sealed) {
		t.Fatal("finished job not compacted")
	}
	got, statuses, gotSent, err := s.ReadOutbound(ctx, master, id)
	if err != nil || got.From != job.From || got.Deliveries[0].Raw != nil || gotSent != sent || statuses[0].State != "accepted" {
		t.Fatalf("compacted read %+v %+v %d %v", got, statuses, gotSent, err)
	}
	list, err := s.List(ctx, "Sent", 0, 10)
	if err != nil || len(list) != 1 || list[0].ID != sent || !list[0].Seen {
		t.Fatalf("Sent copy listed as %+v, %v", list, err)
	}
	usageMatches(t, e, "mbxA")
	// The Sent copy may go; the receipt still answers, and exact replay of
	// the compacted intent succeeds while a different one is refused.
	if err := s.Delete(ctx, "Sent", sent); err != nil {
		t.Fatal(err)
	}
	if again, err := s.FileOutboundSent(ctx, master, id); err != nil || again != sent {
		t.Fatalf("Sent retry after deletion = %d, %v", again, err)
	}
	if err := s.QueueOutbound(ctx, master, id, job); err != nil {
		t.Fatal(err)
	}
	if err := s.QueueOutbound(ctx, master, id, changed); !errors.Is(err, mailbox.ErrConflict) {
		t.Fatalf("compacted job adopted a different intent: %v", err)
	}
	if s.QuarantineOutbound(ctx, id, 0) == nil {
		t.Fatal("compacted delivery quarantined")
	}
	usageMatches(t, e, "mbxA")
}

// A 4xx retries after its backoff on the database clock; quarantine holds
// unclaimed intent; expiry fails what never went and compacts the job.
func TestSharedOutboxRetryQuarantineAndExpiry(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	master, id, gen := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxGeneration
	job := mailbox.OutboxTestJob()
	job.Sent = nil
	job.ExpiresAt = time.Now().Add(time.Hour).Unix()
	if err := s.QueueOutbound(ctx, master, id, job); err != nil {
		t.Fatal(err)
	}
	_, claim, err := s.ClaimOutbound(ctx, master, id, 0, gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, &textproto.Error{Code: 451, Msg: "later"}); err != nil {
		t.Fatal(err)
	}
	_, statuses, _, err := s.ReadOutbound(ctx, master, id)
	if err != nil || statuses[0].State != "retryable" || statuses[0].NextAttempt <= time.Now().Unix() {
		t.Fatalf("after a 4xx: %+v, %v", statuses, err)
	}
	if _, _, err := s.ClaimOutbound(ctx, master, id, 0, gen); err == nil {
		t.Fatal("claimed before the backoff ended")
	}
	if err := s.QuarantineOutbound(ctx, id, 0); err != nil {
		t.Fatal(err)
	}
	if done, err := s.ExpireOutbound(ctx, master, id, time.Now()); err == nil || done {
		t.Fatalf("expired early: %v, %v", done, err)
	}
	if done, err := s.ExpireOutbound(ctx, master, id, time.Unix(job.ExpiresAt, 0)); err != nil || !done {
		t.Fatalf("expiry = %v, %v", done, err)
	}
	_, statuses, _, err = s.ReadOutbound(ctx, master, id)
	if err != nil || statuses[0].State != "failed" {
		t.Fatalf("after expiry: %+v, %v", statuses, err)
	}
	if done, err := s.ExpireOutbound(ctx, master, "1f1de1d1-7362-461f-99c5-af09dca468d5", time.Now()); err != nil || !done {
		t.Fatalf("expiring a missing job = %v, %v", done, err)
	}
	usageMatches(t, e, "mbxA")
}

// Accounting work keeps an accepted job whole and scheduled until it is
// acknowledged; then the job compacts.
func TestSharedOutboxFeedback(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	master, id, gen := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxGeneration
	job := mailbox.IndependentJob()
	job.Deliveries, job.Sent = job.Deliveries[:1], nil
	if err := s.QueueOutbound(ctx, master, id, job); err != nil {
		t.Fatal(err)
	}
	whole := ciphertext(t, e, "mbxA", id)
	_, claim, err := s.ClaimOutbound(ctx, master, id, 0, gen)
	if err != nil {
		t.Fatal(err)
	}
	feedback := strings.Repeat("a", 48)
	if err := s.CompleteTrackedOutbound(ctx, master, id, 0, claim, nil, feedback); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
		t.Fatalf("accounting work not scheduled: %v, %v", pending, err)
	}
	if f, err := s.PendingOutboundFeedback(ctx, id); err != nil || len(f) != 1 || f[0].ID != feedback {
		t.Fatalf("PendingOutboundFeedback = %+v, %v", f, err)
	}
	if !bytes.Equal(ciphertext(t, e, "mbxA", id), whole) {
		t.Fatal("compacted with accounting work left")
	}
	if err := s.AcknowledgeOutboundFeedback(ctx, master, id, 0, feedback); err != nil {
		t.Fatal(err)
	}
	if f, err := s.PendingOutboundFeedback(ctx, id); err != nil || len(f) != 0 {
		t.Fatalf("feedback left: %+v, %v", f, err)
	}
	if bytes.Equal(ciphertext(t, e, "mbxA", id), whole) {
		t.Fatal("acknowledged job not compacted")
	}
	usageMatches(t, e, "mbxA")
}
