package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// from records a message to n recipients that user of org sent from domain.
func from(t *testing.T, s *Store, id, user, org, domain string, n int, at int64) {
	t.Helper()
	if err := s.RecordDomainMessage(context.Background(), id, user, org, domain, n, at); err != nil {
		t.Fatal(err)
	}
}

// The breaker of a customer's domain counts what everybody sent from it, pauses that domain
// alone wherever it goes, and starts again after a lift.
func TestDomainBreaker(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	at := func(d int64) time.Time { return time.Unix(sesNow+d, 0) }
	refusal := func(domain string, d int64) error { return s.DomainRefusal(ctx, domain, at(d)) }

	// Below the minimum: 49 recipients, whatever bounced.
	from(t, s, "a1", "u1", "org-a", "b1", 25, sesNow)
	bounces(t, s, "u1", "a1", SESHard, 1, sesNow)
	from(t, s, "a2", "u2", "org-a", "b1", 24, sesNow)
	bounces(t, s, "u2", "a2", SESHard, 1, sesNow+1)
	// The same people's mail from the platform's address and from another domain isn't the domain's.
	if err := s.RecordSESMessage(ctx, "platform", "u1", "org-a", 100, sesNow); err != nil {
		t.Fatal(err)
	}
	from(t, s, "a3", "u1", "org-a", "b2", 100, sesNow)
	if err := refusal("b1", 2); err != nil {
		t.Fatal("below the minimum:", err)
	}
	// The 50th recipient makes it 2 in 50, over two accounts of which neither reached it.
	from(t, s, "a4", "u2", "org-a", "b1", 1, sesNow+3)
	if err := refusal("b1", 4); !errors.Is(err, ErrSendPaused) {
		t.Fatal("not paused:", err)
	}
	if err := refusal("b2", 4); err != nil {
		t.Error("another domain of the organisation:", err)
	}
	for _, u := range []string{"u1", "u2"} {
		if err := s.SendRefusal(ctx, u, "org-a", nil, sesNow+4); err != nil {
			t.Errorf("%s, from another address: %v", u, err)
		}
	}
	list, err := s.SendPauses(ctx)
	if err != nil || len(list) != 1 || list[0].Scope != "domain" || list[0].OrgID != "" || list[0].Domain != "b1" || list[0].UserID != "" {
		t.Fatalf("pauses: %+v %v", list, err)
	}
	// Neither another organisation that sends from it nor the end of the one that had it lifts it.
	from(t, s, "n1", "u9", "org-b", "b1", 1, sesNow+5)
	from(t, s, "n2", "u9", "org-b", "b9", 100, sesNow+5)
	if err := refusal("b1", 5); !errors.Is(err, ErrSendPaused) {
		t.Error("another organisation ended the pause:", err)
	}
	if err := refusal("b9", 5); err != nil {
		t.Error("another organisation's domain:", err)
	}

	if err := s.LiftSendPause(ctx, DomainPauseKey("b1"), "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	from(t, s, "a5", "u1", "org-a", "b1", 100, sesNow+11)
	bounces(t, s, "u1", "a5", SESHard, 2, sesNow+11)
	if err := refusal("b1", 12); err != nil {
		t.Error("the lift kept the old bounces:", err)
	}
	// The lift is the domain's alone: other domains' counts and the organisation's go on.
	var others int
	if err := s.db.QueryRow(`SELECT count(*) FROM domain_messages WHERE domain IN ('b2','b9') AND counted=1`).Scan(&others); err != nil || others != 2 {
		t.Errorf("%d messages of other domains count, want 2 (%v)", others, err)
	}
	if scope, _, err := s.evaluateSES(ctx, "nobody", "org-a", false, sesNow+13); err != nil || scope != "" {
		t.Fatal(scope, err)
	}
	var counted int
	if err := s.db.QueryRow(`SELECT count(*) FROM ses_messages WHERE org_id='org-a' AND counted=1`).Scan(&counted); err != nil || counted != 6 {
		t.Errorf("%d of the organisation's messages count, want 6 (%v)", counted, err)
	}
}

// Feedback pauses the domain at once, and names it first, so that staff are told of it.
func TestDomainBreakerAtFeedback(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	from(t, s, "m", "u", "org-a", "b1", 100, sesNow)
	bounces(t, s, "u", "m", SESComplaint, 1, sesNow)
	if scope, _, err := s.EvaluateSESPause(ctx, "u", "org-a", sesNow+1); err != nil || scope != "" {
		t.Fatalf("one complainant: %q %v", scope, err)
	}
	bounces(t, s, "u", "m", SESComplaint, 2, sesNow+2)
	if scope, reason, err := s.EvaluateSESPause(ctx, "u", "org-a", sesNow+3); err != nil || scope != DomainPauseKey("b1") || reason == "" {
		t.Fatalf("two complainants: %q %q %v", scope, reason, err)
	}
}

// Relayed mail counts for its domain or isn't recorded at all: a retry then does both.
func TestDomainMessageIsRecordedWhole(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	for _, q := range []string{`ALTER TABLE domain_messages RENAME TO away`, `ALTER TABLE away RENAME TO domain_messages`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
		err := s.RecordDomainMessage(ctx, "m", "u", "org-a", "b1", 1, sesNow)
		user, _, found := s.SESMessageAccount(ctx, "m")
		var domain string
		_ = s.db.QueryRow(`SELECT domain FROM domain_messages WHERE message_id='m'`).Scan(&domain)
		if err != nil && (user != "" || domain != "") || err == nil && (found != nil || user != "u" || domain != "b1") {
			t.Fatalf("%s: %v, recorded for %q and %q", q, err, user, domain)
		}
		if failed := strings.HasSuffix(q, "away"); failed != (err != nil) {
			t.Fatal(q, err)
		}
	}
}

// A retry keeps the domain a message was sent from, and the rows go with their messages.
func TestDomainMessages(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	from(t, s, "m", "u", "org-a", "b1", 1, sesNow)
	from(t, s, "kept", "v", "org-b", "b3", 1, sesNow)
	if err := s.BindDomainMessage(ctx, "m", "b2"); err != nil {
		t.Fatal(err)
	}
	var domain string
	if err := s.db.QueryRow(`SELECT domain FROM domain_messages WHERE message_id='m'`).Scan(&domain); err != nil || domain != "b1" {
		t.Errorf("domain %q %v", domain, err)
	}
	if err := s.BindDomainMessage(ctx, "never recorded", "b1"); err == nil {
		t.Error("bound a message that is not recorded")
	}
	rows := func(want int) {
		t.Helper()
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM domain_messages`).Scan(&n); err != nil || n != want {
			t.Errorf("%d rows, want %d (%v)", n, want, err)
		}
	}
	if err := s.PurgeUsers(ctx, []string{"u"}); err != nil {
		t.Fatal(err)
	}
	rows(1)
	if err := s.SweepSES(ctx, sesNow+400*24*3600); err != nil {
		t.Fatal(err)
	}
	rows(0)
}

// The erasure of an organisation takes its counts, but doesn't open a domain that was paused.
func TestDomainBreakerOutlivesOrganisation(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	from(t, s, "m", "u", "org-a", "b1", 100, sesNow)
	bounces(t, s, "u", "m", SESHard, 3, sesNow)
	refusal := func(d int64) error { return s.DomainRefusal(ctx, "b1", time.Unix(sesNow+d, 0)) }
	if err := refusal(0); !errors.Is(err, ErrSendPaused) {
		t.Fatal("not paused:", err)
	}
	ids := []string{"u", OrgPauseKey("org-a")}
	if err := s.PurgeUsers(ctx, ids); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, ids); err != nil || n != 0 {
		t.Errorf("%d rows left (%v)", n, err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM domain_messages`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d counts left (%v)", n, err)
	}
	if err := refusal(1); !errors.Is(err, ErrSendPaused) {
		t.Error("the end of the organisation ended the pause:", err)
	}
	if err := s.LiftSendPause(ctx, DomainPauseKey("b1"), "staff", sesNow+2); err != nil {
		t.Fatal(err)
	}
	if err := refusal(3); err != nil {
		t.Error("after the lift:", err)
	}
}

// A direct attempt under way at a lift counts for every breaker once it is accepted, also when
// that takes until a later try. What was accepted or reported before the lift doesn't count again.
func TestLiftKeepsAttemptsUnderWay(t *testing.T) {
	for name, c := range map[string]struct{ key, count string }{
		"domain":  {DomainPauseKey("b1"), `SELECT count(*) FROM domain_messages WHERE counted=1`},
		"account": {"u", `SELECT count(*) FROM ses_messages WHERE counted=1`},
		"org":     {OrgPauseKey("org-a"), `SELECT count(*) FROM ses_messages WHERE org_counted=1`},
		"cell":    {CellPauseKey, `SELECT count(*) FROM ses_messages WHERE cell_counted=1`},
	} {
		t.Run(name, func(t *testing.T) {
			s, ctx := newScheduledStore(t), context.Background()
			now := time.Now().Unix()
			try := func(i int) DirectDelivery {
				t.Helper()
				d := DirectDelivery{ID: fmt.Sprintf("%048x", i), UserID: "u", OrgID: "org-a", Mailbox: "mailbox", Job: "job", Sequence: i, Recipient: fmt.Sprintf("r%d@example.net", i)}
				if err := errors.Join(s.RecordDirectAttempt(ctx, d, now), s.BindDomainMessage(ctx, DirectMessageID(d.ID), "b1")); err != nil {
					t.Fatal(err)
				}
				return d
			}
			waits, accepted, reported := try(1), try(2), try(3)
			if err := s.AcceptDirectDelivery(ctx, accepted.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ApplyDirectFeedback(ctx, reported.ID, reported.Recipient, SESHard, now); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pauseSES(ctx, c.key, 0, now, "test"); err != nil {
				t.Fatal(err)
			}
			if err := s.LiftSendPause(ctx, c.key, "staff", now); err != nil {
				t.Fatal(err)
			}
			try(1) // the next try of the same delivery
			if err := s.AcceptDirectDelivery(ctx, waits.ID); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := s.db.QueryRow(c.count).Scan(&n); err != nil || n != 1 {
				t.Errorf("%d messages count after the lift, want the one that left after it (%v)", n, err)
			}
		})
	}
}
