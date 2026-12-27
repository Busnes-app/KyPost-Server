package state

import (
	"context"
	"errors"
	"testing"
	"time"
)

// from records a message to n recipients that user of org sent from the domain bound as binding.
func from(t *testing.T, s *Store, id, user, org, binding string, n int, at int64) {
	t.Helper()
	if err := s.RecordSESMessage(context.Background(), id, user, org, n, at); err != nil {
		t.Fatal(err)
	}
	if err := s.BindDomainMessage(context.Background(), id, binding); err != nil {
		t.Fatal(err)
	}
}

// The breaker of a customer's domain counts what everybody sent from it, pauses that domain
// alone, and starts again after a lift and for the domain's next owner.
func TestDomainBreaker(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	at := func(d int64) time.Time { return time.Unix(sesNow+d, 0) }
	refusal := func(org, binding string, d int64) error { return s.DomainRefusal(ctx, org, binding, nil, at(d)) }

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
	if err := refusal("org-a", "b1", 2); err != nil {
		t.Fatal("below the minimum:", err)
	}
	// The 50th recipient makes it 2 in 50, over two accounts of which neither reached it.
	from(t, s, "a4", "u2", "org-a", "b1", 1, sesNow+3)
	if err := refusal("org-a", "b1", 4); !errors.Is(err, ErrSendPaused) {
		t.Fatal("not paused:", err)
	}
	if err := refusal("org-a", "b2", 4); err != nil {
		t.Error("another domain of the organisation:", err)
	}
	for _, u := range []string{"u1", "u2"} {
		if err := s.SendRefusal(ctx, u, "org-a", nil, sesNow+4); err != nil {
			t.Errorf("%s, from another address: %v", u, err)
		}
	}
	list, err := s.SendPauses(ctx)
	if err != nil || len(list) != 1 || list[0].Scope != "domain" || list[0].OrgID != "org-a" || list[0].DomainID != "b1" || list[0].UserID != "" {
		t.Fatalf("pauses: %+v %v", list, err)
	}
	// Whoever has the domain next has a binding of their own.
	from(t, s, "n1", "u9", "org-b", "b9", 100, sesNow+5)
	if err := refusal("org-b", "b9", 5); err != nil {
		t.Error("the next owner:", err)
	}
	// A pause that is still open goes with the domain, whichever organisation has it.
	before := []string{DomainPauseKey("org-a", "b0"), DomainPauseKey("org-a", "b1")}
	if err := s.DomainRefusal(ctx, "org-b", "b9", before, at(5)); !errors.Is(err, ErrSendPaused) {
		t.Error("a new binding ended the pause:", err)
	}

	if err := s.LiftSendPause(ctx, DomainPauseKey("org-a", "b1"), "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	if err := s.DomainRefusal(ctx, "org-b", "b9", before, at(10)); err != nil {
		t.Error("the lift didn't reach the new binding:", err)
	}
	from(t, s, "a5", "u1", "org-a", "b1", 100, sesNow+11)
	bounces(t, s, "u1", "a5", SESHard, 2, sesNow+11)
	if err := refusal("org-a", "b1", 12); err != nil {
		t.Error("the lift kept the old bounces:", err)
	}
	// The lift is the domain's alone: other domains' counts and the organisation's go on.
	var others int
	if err := s.db.QueryRow(`SELECT count(*) FROM domain_messages WHERE binding IN ('b2','b9') AND counted=1`).Scan(&others); err != nil || others != 2 {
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
	if scope, reason, err := s.EvaluateSESPause(ctx, "u", "org-a", sesNow+3); err != nil || scope != DomainPauseKey("org-a", "b1") || reason == "" {
		t.Fatalf("two complainants: %q %q %v", scope, reason, err)
	}
}

// A retry keeps the binding a message was sent under, and the rows go with their messages.
func TestDomainMessages(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	from(t, s, "m", "u", "org-a", "b1", 1, sesNow)
	from(t, s, "kept", "v", "org-b", "b3", 1, sesNow)
	if err := s.BindDomainMessage(ctx, "m", "b2"); err != nil {
		t.Fatal(err)
	}
	var binding string
	if err := s.db.QueryRow(`SELECT binding FROM domain_messages WHERE message_id='m'`).Scan(&binding); err != nil || binding != "b1" {
		t.Errorf("binding %q %v", binding, err)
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

// The erasure of an organisation finds the breakers of its domains, and no other's.
func TestPurgeCoversDomainBreakers(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	for _, x := range [][3]string{{"m1", "org-a", "b1"}, {"m2", "org-a", "b2"}, {"m3", "org-b", "b3"}} {
		from(t, s, x[0], "u-"+x[0], x[1], x[2], 50, sesNow)
		bounces(t, s, "u-"+x[0], x[0], SESHard, 2, sesNow)
		if err := s.DomainRefusal(ctx, x[1], x[2], nil, time.Unix(sesNow, 0)); !errors.Is(err, ErrSendPaused) {
			t.Fatal(x, err)
		}
	}
	keys := []string{OrgPauseKey("org-a")}
	if n, err := s.UserRows(ctx, keys); err != nil || n != 2 {
		t.Errorf("%d rows before, want 2 (%v)", n, err)
	}
	if err := s.PurgeUsers(ctx, keys); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, keys); err != nil || n != 0 {
		t.Errorf("%d rows left (%v)", n, err)
	}
	if list, err := s.SendPauses(ctx); err != nil || len(list) != 1 || list[0].OrgID != "org-b" {
		t.Errorf("pauses left: %+v %v", list, err)
	}
	if got := domainPausesOf(OrgPauseKey("%")); got != "" {
		t.Errorf("a wildcard as an organisation: %q", got)
	}
}
