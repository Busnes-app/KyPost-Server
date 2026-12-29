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
	// Only a claim that is no longer held is ErrOutbound; what can be repeated is not.
	rename := func(from, to string) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, `ALTER TABLE kypost_mail.`+from+` RENAME TO `+to); err != nil {
			t.Fatal(err)
		}
	}
	rename("outbox_deliveries", "away")
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, nil); err == nil || errors.Is(err, mailbox.ErrOutbound) {
		t.Fatalf("unreadable claim: %v", err)
	}
	rename("away", "outbox_deliveries")
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, mailmsg.ErrSMTPAcceptedThenFailed); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, nil); !errors.Is(err, mailbox.ErrOutbound) {
		t.Fatalf("completed twice: %v", err)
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
	} else {
		mailbox.NothingLeftOf(t, s, id, receipt)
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
	if _, done, err := s.ExpireOutbound(ctx, master, id, time.Now()); err == nil || done {
		t.Fatalf("expired early: %v, %v", done, err)
	}
	if _, done, err := s.ExpireOutbound(ctx, master, id, time.Unix(job.ExpiresAt, 0)); err != nil || !done {
		t.Fatalf("expiry = %v, %v", done, err)
	}
	_, statuses, _, err = s.ReadOutbound(ctx, master, id)
	if err != nil || statuses[0].State != "failed" {
		t.Fatalf("after expiry: %+v, %v", statuses, err)
	}
	if _, done, err := s.ExpireOutbound(ctx, master, "1f1de1d1-7362-461f-99c5-af09dca468d5", time.Now()); err != nil || !done {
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

// On the shared layout too, a Sent copy that cannot be sealed ends after a week:
// the outbox keeps no copy or reservation, the Inbox has the notice, and the
// counters still match a recount.
func TestSharedUnsealableCopyEnds(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	t.Cleanup(mailbox.InstallSeal(func(ctx context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		if mailbox.IsOwnCopy(ctx) {
			return nil, nil, nil, mailbox.ErrOwnCopyUnsealable
		}
		return raw, nil, func() {}, nil
	}))
	s := sharedStore(t, "mbxA") // its own pass-through seal is not installed over this one
	master, id, gen := mailbox.OutboxMaster, mailbox.OutboxTestID, mailbox.OutboxGeneration
	job := mailbox.OutboxTestJob()
	job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Secret plans\r\n\r\nThe plan is on.\r\n")
	if err := s.QueueOutbound(ctx, master, id, job); err != nil {
		t.Fatal(err)
	}
	_, claim, err := s.ClaimOutbound(ctx, master, id, 0, gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteOutbound(ctx, master, id, 0, claim, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.outbox SET created_at = created_at - 8 * 86400 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, org, "mbxA", id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FileOutboundSent(ctx, master, id); !errors.Is(err, mailbox.ErrOwnCopyNotKept) {
		t.Fatalf("after a week: %v", err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("still retried: %v, %v", pending, err)
	}
	inbox, err := s.List(ctx, "INBOX", 0, 10)
	if err != nil || len(inbox) != 1 {
		t.Fatalf("Inbox = %+v, %v; want the notice", inbox, err)
	}
	notice, err := s.Raw(ctx, "INBOX", inbox[0].ID)
	if err != nil || !bytes.Contains(notice, []byte("visible@outside.test")) || bytes.Contains(notice, []byte("Secret plans")) {
		t.Fatalf("notice %q, %v", notice, err)
	}
	usageMatches(t, e, "mbxA")
}

// The own-copy checks of owncopy_layouts_test.go on the shared layout. Each seal
// has to be in place before sharedStore installs its pass-through one.
func TestSharedOwnCopyLayouts(t *testing.T) {
	setup := func(t *testing.T) (*sharedv2test.Env, *mailbox.Store) {
		e := sharedv2test.Setup(t)
		if _, err := mailbox.PrepareShared(context.Background(), org, owner("mbxA"), limits, true); err != nil {
			t.Fatal(err)
		}
		s, err := mailbox.OpenShared(context.Background(), org, owner("mbxA"), limits)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return e, s
	}
	stored := func(t *testing.T, e *sharedv2test.Env) (n int64) {
		if err := e.Super.QueryRow(context.Background(), `SELECT payload_bytes FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`, org, "mbxA").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("notice waits for room", func(t *testing.T) {
		e, s := setup(t)
		mailbox.CheckNoticeWaitsForRoom(t, s, func(days int) {
			if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_mail.outbox SET created_at = created_at - $3 WHERE org_id = $1 AND mailbox_id = $2`, org, "mbxA", days*86400); err != nil {
				t.Fatal(err)
			}
		})
		usageMatches(t, e, "mbxA")
	})
	t.Run("filing marks the pool dirty", func(t *testing.T) {
		e, s := setup(t)
		mailbox.CheckFilingMarksPoolDirty(t, s, func() int64 { return stored(t, e) })
		usageMatches(t, e, "mbxA")
	})
	t.Run("key held until committed", func(t *testing.T) {
		_, s := setup(t)
		reader, err := mailbox.OpenShared(context.Background(), org, owner("mbxA"), limits)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		mailbox.CheckKeyHeldUntilCommitted(t, s, func(folder string) int {
			messages, err := reader.List(context.Background(), folder, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			return len(messages)
		})
	})
	t.Run("stored copies", func(t *testing.T) {
		keys := mailbox.FakeObjectBodiesForTest(t)
		e, s := setup(t)
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := e.Super.Exec(context.Background(), sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		// Received mail needs a seal in multi mode; this one leaves the bytes as received.
		t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
			return raw, nil, func() {}, nil
		}))
		mailbox.CheckStoredCopies(t, s, func() int { return len(keys("mbxA")) },
			func(days int) {
				exec(`UPDATE kypost_mail.body_tombstones SET at = at - $1 WHERE mailbox_id = 'mbxA'`, days*86400)
			},
			func(id int64) {
				exec(`INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, 'mbxA', 'm1', $2)`, org, id)
			}, func() int64 { return stored(t, e) })
		usageMatches(t, e, "mbxA")
	})
	t.Run("objects outside transactions", func(t *testing.T) {
		mailbox.CheckObjectsOutsideTransactions(t, func() (*mailbox.Store, func() int, func(int64)) {
			e, s := setup(t)
			return s, func() int {
					return int(e.Int(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'`))
				}, func(id int64) {
					if _, err := e.Super.Exec(context.Background(), `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, 'mbxA', 'm1', $2)`, org, id); err != nil {
						t.Fatal(err)
					}
				}
		})
	})
	t.Run("members get no grant", func(t *testing.T) {
		_, s := setup(t)
		mailbox.CheckOwnCopiesGrantMembersNothing(t, s)
	})
}

func TestSharedReturnedMail(t *testing.T) {
	mailbox.CheckReturnedMail(t, func(t *testing.T) (*mailbox.Store, *mailbox.Store, func()) {
		// This layout keeps nothing without a seal. A seal the test has installed stays.
		t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
			return raw, nil, func() {}, nil
		}))
		e := sharedv2test.Setup(t)
		if _, err := mailbox.PrepareShared(context.Background(), org, owner("mbxA"), limits, true); err != nil {
			t.Fatal(err)
		}
		open := func() *mailbox.Store {
			s, err := mailbox.OpenShared(context.Background(), org, owner("mbxA"), limits)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		}
		return open(), open(), func() { t.Helper(); usageMatches(t, e, "mbxA") }
	})
}
