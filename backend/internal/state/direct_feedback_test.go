package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectFeedbackFrozenAttributionAndLifecycle(t *testing.T) {
	ctx, now := context.Background(), time.Now().Unix()
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	a := DirectDelivery{ID: strings.Repeat("a", 48), UserID: "a", OrgID: "org-a", Mailbox: "mb-a", Job: "job-a", Recipient: "recipient@example.net"}
	b := DirectDelivery{ID: strings.Repeat("b", 48), UserID: "b", OrgID: "org-b", Mailbox: "mb-b", Job: "job-b", Recipient: "other@example.net"}
	for _, d := range []DirectDelivery{a, b} {
		if err := s.RecordDirectAttempt(ctx, d, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, mutate := range []func(*DirectDelivery){
		func(d *DirectDelivery) { d.UserID = b.UserID },
		func(d *DirectDelivery) { d.OrgID = b.OrgID },
		func(d *DirectDelivery) { d.Mailbox = b.Mailbox },
		func(d *DirectDelivery) { d.Job = b.Job },
		func(d *DirectDelivery) { d.Sequence++ },
		func(d *DirectDelivery) { d.Recipient = b.Recipient },
	} {
		changed := a
		mutate(&changed)
		if err := s.RecordDirectAttempt(ctx, changed, now); !errors.Is(err, ErrDirectFeedback) {
			t.Fatalf("changed attribution admitted: %+v, %v", changed, err)
		}
	}
	raw, err := SnapshotDB(ctx, filepath.Join(dir, "state.db"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(copyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	copyDB, err := sql.Open("sqlite", copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	if d, err := directDelivery(ctx, copyDB, a.ID); err != nil || d.UserID != a.UserID || d.OrgID != a.OrgID || d.Job != a.Job || d.Recipient != a.Recipient {
		t.Fatal("snapshot lost direct attribution", d, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := s.ApplyDirectFeedback(ctx, a.ID, b.Recipient, SESHard, now); err != nil || d.UserID != "" {
		t.Fatal("report redirected its recipient", d, err)
	}
	if d, err := s.ApplyDirectFeedback(ctx, a.ID, "", SESComplaint, now); err != nil || d.UserID != a.UserID || d.OrgID != a.OrgID || d.Recipient != a.Recipient {
		t.Fatal("redacted ARF lost immutable attribution", d, err)
	}
	if err := s.RemoveSuppression(ctx, a.UserID, a.Recipient, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyDirectFeedback(ctx, a.ID, "", SESComplaint, now); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{a.UserID, b.UserID} {
		if entries, err := s.Suppressions(ctx, user, now); err != nil || len(entries) != 0 {
			t.Fatal("replay or mismatched recipient suppressed an account", user, entries, err)
		}
	}
	if err := s.PurgeUsers(ctx, []string{a.UserID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DirectDelivery(ctx, a.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("purge retained recipient attribution", err)
	}
	if _, err := s.DirectDelivery(ctx, b.ID); err != nil {
		t.Fatal("purge crossed an org", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE ses_messages SET at=? WHERE message_id=?`, now-sesWindow-1, "direct:"+b.ID); err != nil {
		t.Fatal(err)
	}
	s.sesSwept.Store(0)
	if err := s.SweepSES(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DirectDelivery(ctx, b.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("retention retained recipient attribution", err)
	}
}

func TestDirectFeedbackAcceptanceAndBreakers(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now().Unix()
	for i := range 50 {
		d := DirectDelivery{ID: fmt.Sprintf("%048x", i), UserID: "sender", OrgID: "org", Mailbox: "mailbox", Job: "job", Sequence: i, Recipient: fmt.Sprintf("r%d@example.net", i)}
		if err := s.RecordDirectAttempt(ctx, d, now); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if _, err := s.ApplyDirectFeedback(ctx, d.ID, d.Recipient, SESHard, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT sum(recipients) FROM ses_messages`).Scan(&count); err != nil || count != 2 {
		t.Fatal("unaccepted attempts inflated the denominator", count, err)
	}
	for i := range 50 {
		for range 2 {
			if err := s.AcceptDirectDelivery(ctx, fmt.Sprintf("%048x", i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT sum(recipients) FROM ses_messages`).Scan(&count); err != nil || count != 50 {
		t.Fatal("acceptance counted twice", count, err)
	}
	if err := s.SendRefusal(ctx, "sender", "org", []string{"new@example.net"}, now); !errors.Is(err, ErrSendPaused) {
		t.Fatal("direct bounces did not trip the existing breaker", err)
	}
	if err := s.LiftSendPause(ctx, "sender", "staff", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyDirectFeedback(ctx, fmt.Sprintf("%048x", 2), "r2@example.net", SESHard, now); err != nil {
		t.Fatal(err)
	}
	if paused, _, err := s.evaluateScope(ctx, accountScope("sender"), now); paused || err != nil {
		t.Fatal("late pre-lift feedback restarted account rates", paused, err)
	}
}

func TestRelayCellFeedbackCountsRecipientOnce(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now().Unix()

	// 98 ordinary accepted sends + 1 hard bounce leaves the account one bounce away
	// from pausing at 99 recipients (2*100 > 2*99), whereas double-counting the
	// 99th delivery as 2 recipients (100 total) would miss the threshold.
	if err := s.RecordSESMessage(ctx, "baseline-98", "sender", "org-a", 98, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSESEvent(ctx, "baseline-98:hard:b0@example.net", "sender", "baseline-98", SESHard, "b0@example.net", now); err != nil {
		t.Fatal(err)
	}

	d := DirectDelivery{ID: strings.Repeat("c", 48), UserID: "sender", OrgID: "org-a", Mailbox: "mb-a", Job: "job-c", Sequence: 0, Recipient: "peer@other-cell.test"}
	if err := s.RecordDirectAttempt(ctx, d, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRelayDirectMessage(ctx, "ses-relay-c", d.ID, now); err != nil {
		t.Fatal(err)
	}
	// Idempotent repeat and conflicting re-binding guard.
	if err := s.RecordRelayDirectMessage(ctx, "ses-relay-c", d.ID, now); err != nil {
		t.Fatal("idempotent RecordRelayDirectMessage failed:", err)
	}
	other := DirectDelivery{ID: strings.Repeat("d", 48), UserID: "sender", OrgID: "org-a", Mailbox: "mb-a", Job: "job-d", Sequence: 0, Recipient: "other@other-cell.test"}
	if err := s.RecordDirectAttempt(ctx, other, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRelayDirectMessage(ctx, "ses-relay-c", other.ID, now); !errors.Is(err, ErrDirectFeedback) {
		t.Fatalf("conflicting relay alias admitted: %v", err)
	}
	if u, o, err := s.SESMessageAccount(ctx, "ses-relay-c"); err != nil || u != "sender" || o != "org-a" {
		t.Fatalf("SESMessageAccount(alias) = (%q, %q, %v)", u, o, err)
	}

	// Authenticated direct feedback must not increment the recipient denominator again.
	if got, err := s.ApplyDirectFeedback(ctx, d.ID, d.Recipient, SESHard, now); err != nil || got.UserID != "sender" {
		t.Fatalf("ApplyDirectFeedback = (%+v, %v)", got, err)
	}
	// Duplicate relay-side hard bounce on the same single-recipient delivery deduplicates.
	if added, err := s.RecordSESEvent(ctx, "ses-relay-c:hard:peer@other-cell.test", "sender", "ses-relay-c", SESHard, d.Recipient, now); err != nil || added {
		t.Fatalf("duplicate relay event after direct feedback: added=%v err=%v", added, err)
	}
	var totalRecipients, canonicalEvents int
	if err := s.db.QueryRowContext(ctx, `SELECT sum(recipients) FROM ses_messages WHERE user_id='sender'`).Scan(&totalRecipients); err != nil || totalRecipients != 99 {
		t.Fatalf("recipient denominator = %d, err = %v; want 99 (counted once)", totalRecipients, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM ses_events WHERE message_id=?`, "direct:"+d.ID).Scan(&canonicalEvents); err != nil || canonicalEvents != 1 {
		t.Fatalf("canonical event count = %d, err = %v; want 1", canonicalEvents, err)
	}
	if err := s.SendRefusal(ctx, "sender", "org-a", []string{"fresh@example.net"}, now); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("boundary pause missed (expected ErrSendPaused at 2/99): %v", err)
	}

	// LiftSendPause excludes the canonical row from restarted rates for both direct and relay feedback.
	if err := s.LiftSendPause(ctx, "sender", "staff", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSESEvent(ctx, "ses-relay-c:complaint:peer@other-cell.test", "sender", "ses-relay-c", SESComplaint, d.Recipient, now); err != nil {
		t.Fatal(err)
	}
	if paused, _, err := s.evaluateScope(ctx, accountScope("sender"), now); paused || err != nil {
		t.Fatalf("late pre-lift relay feedback restarted account rates: paused=%v err=%v", paused, err)
	}

	// Pre-mapping HoldSESEvent drains onto the canonical row when RecordRelayDirectMessage commits.
	if held, err := s.HoldSESEvent(ctx, "ses-relay-d:hard:other@other-cell.test", "ses-relay-d", SESHard, other.Recipient, now); err != nil || !held {
		t.Fatalf("HoldSESEvent before bind: held=%v err=%v", held, err)
	}
	if err := s.RecordRelayDirectMessage(ctx, "ses-relay-d", other.ID, now); err != nil {
		t.Fatal(err)
	}
	var heldEvents int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM ses_events WHERE message_id=? AND kind=?`, "direct:"+other.ID, SESHard).Scan(&heldEvents); err != nil || heldEvents != 1 {
		t.Fatalf("drained held event missing on canonical row: %d %v", heldEvents, err)
	}

	// Purge cascades ses_message_aliases cleanly.
	if err := s.PurgeUsers(ctx, []string{"sender"}); err != nil {
		t.Fatal(err)
	}
	var aliases int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM ses_message_aliases`).Scan(&aliases); err != nil || aliases != 0 {
		t.Fatalf("purge retained ses_message_aliases rows: %d %v", aliases, err)
	}
}
