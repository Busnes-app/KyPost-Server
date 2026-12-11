package state

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

const sesNow = int64(10_000_000)

// SESPauseDue is the account rule: at least 50 recipients, and hard bounces
// above 2%, or complaints above 0.1% from at least two distinct recipients.
func SESPauseDue(recipients, hard, complaints, complainants int) bool {
	return sesAccountRule.due(recipients, hard, complaints, complainants)
}

func TestSESPauseDue(t *testing.T) {
	for _, c := range []struct {
		recipients, hard, complaints, complainants int
		want                                       bool
	}{
		{49, 49, 49, 49, false}, // under the minimum volume nothing applies
		{50, 1, 0, 0, false},    // 2% exactly is not above 2%
		{50, 2, 0, 0, true},     // 4%
		{100, 2, 0, 0, false},   // 2%
		{100, 3, 0, 0, true},    // 3%
		{1000, 1, 0, 0, false},  // 0.1%
		{1000, 0, 2, 2, true},   // 0.2%
		{1000, 0, 1, 1, false},  // 0.1% exactly
		{999, 0, 2, 2, true},    // above 0.1%
		// Owner D4: one complainant never pauses, however few the recipients.
		{50, 0, 1, 1, false},
		{50, 0, 3, 1, false}, // one recipient complaining three times
		{50, 0, 2, 2, true},
		{10_000, 0, 10, 10, false},
		{10_000, 0, 11, 11, true},
	} {
		if got := SESPauseDue(c.recipients, c.hard, c.complaints, c.complainants); got != c.want {
			t.Errorf("SESPauseDue(%d, %d, %d, %d) = %v, want %v", c.recipients, c.hard, c.complaints, c.complainants, got, c.want)
		}
	}
}

func TestSESMessageMapping(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "ses-1", "u", "", 3, sesNow); err != nil {
		t.Fatal(err)
	}
	if got, _, err := s.SESMessageAccount(ctx, "ses-1"); err != nil || got != "u" {
		t.Fatalf("mapped: %q %v", got, err)
	}
	if got, _, err := s.SESMessageAccount(ctx, "other-cell"); err != nil || got != "" {
		t.Fatalf("unmapped: %q %v", got, err)
	}
	// Retention: a later record sweeps rows older than 30 days.
	if err := s.RecordSESMessage(ctx, "ses-2", "u", "", 1, sesNow+sesWindow); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.SESMessageAccount(ctx, "ses-1"); got != "" {
		t.Fatal("30-day-old mapping kept")
	}
}

func TestSESSuppressionRefusesSend(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if added, err := s.RecordSESEvent(ctx, "n1:0", "u", "", SESHard, "Bob@Example.org", sesNow); err != nil || !added {
		t.Fatal(added, err)
	}
	if added, _ := s.RecordSESEvent(ctx, "n1:0", "u", "", SESHard, "bob@example.org", sesNow); added {
		t.Fatal("replayed event counted twice")
	}
	if _, err := s.RecordSESEvent(ctx, "n2:0", "u", "", SESSoft, "soft@example.org", sesNow); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	err := s.SendRefusal(ctx, "u", "", []string{"carol@example.org", " BOB@example.org", "bob@example.org"}, sesNow)
	if !errors.As(err, &sup) || len(sup.Addresses) != 1 || sup.Addresses[0] != "bob@example.org" {
		t.Fatalf("suppressed send: %v", err)
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"soft@example.org"}, sesNow); err != nil {
		t.Fatalf("a soft bounce suppressed: %v", err)
	}
	if err := s.SendRefusal(ctx, "v", "", []string{"bob@example.org"}, sesNow); err != nil {
		t.Fatalf("another account's list applied: %v", err)
	}
	// A bounce entry lapses after 365 days.
	if err := s.SendRefusal(ctx, "u", "", []string{"bob@example.org"}, sesNow+sesBounceRetention); err != nil {
		t.Fatalf("expired bounce still refused: %v", err)
	}
}

func TestSESSuppressionRemoval(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_, _ = s.RecordSESEvent(ctx, "n1:0", "u", "", SESHard, "bounced@example.org", sesNow)
	_, _ = s.RecordSESEvent(ctx, "n2:0", "u", "", SESHard, "angry@example.org", sesNow)
	_, _ = s.RecordSESEvent(ctx, "n3:0", "u", "", SESComplaint, "angry@example.org", sesNow)
	_, _ = s.RecordSESEvent(ctx, "n4:0", "u", "", SESHard, "angry@example.org", sesNow) // never downgrades
	list, err := s.Suppressions(ctx, "u", sesNow)
	if err != nil || len(list) != 2 || list[0].Reason != "complaint" || list[1].Reason != "bounce" {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := s.RemoveSuppression(ctx, "u", "angry@example.org", false); !errors.Is(err, ErrComplaintSuppression) {
		t.Fatalf("user removed a complaint: %v", err)
	}
	if err := s.RemoveSuppression(ctx, "u", "BOUNCED@example.org", false); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveSuppression(ctx, "u", "bounced@example.org", false); !errors.Is(err, ErrSuppressionNotFound) {
		t.Fatalf("second removal: %v", err)
	}
	if err := s.RemoveSuppression(ctx, "u", "angry@example.org", true); err != nil {
		t.Fatalf("staff removal: %v", err)
	}
	// A replay of the old bounce cannot bring the entry back.
	_, _ = s.RecordSESEvent(ctx, "n1:0", "u", "", SESHard, "bounced@example.org", sesNow+1)
	if list, _ := s.Suppressions(ctx, "u", sesNow); len(list) != 0 {
		t.Fatalf("replay restored: %+v", list)
	}
}

// bounces records n events of kind for user's message sent as messageID.
func bounces(t *testing.T, s *Store, user, messageID, kind string, n int, at int64) {
	t.Helper()
	for i := range n {
		if _, err := s.RecordSESEvent(context.Background(), messageID+kind+strconv.FormatInt(at, 10)+":"+strconv.Itoa(i), user, messageID, kind, "r"+strconv.Itoa(i)+"@example.org", at); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSESPauseAndLift(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "m1", "u", "", 100, sesNow); err != nil {
		t.Fatal(err)
	}
	bounces(t, s, "u", "m1", SESSoft, 10, sesNow) // soft bounces never count
	bounces(t, s, "u", "m1", SESListed, 5, sesNow+1)
	bounces(t, s, "u", "m1", SESHard, 2, sesNow+2)
	if paused, _, err := s.EvaluateSESPause(ctx, "u", "", sesNow+2); err != nil || paused != "" {
		t.Fatalf("2%% paused: %v %v", paused, err)
	}
	bounces(t, s, "u", "m1", SESHard, 1, sesNow+3)
	paused, reason, err := s.EvaluateSESPause(ctx, "u", "", sesNow+3)
	if err != nil || paused != "u" || reason != "3 hard bounces and 0 complaints from 0 complainants, in 100 recipients" {
		t.Fatalf("3%%: %v %q %v", paused, reason, err)
	}
	if again, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow+3); again != "" {
		t.Fatal("an already paused account paused again")
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"new@example.org"}, sesNow+3); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("paused account sent: %v", err)
	}
	if list, _ := s.SendPauses(ctx); len(list) != 1 || list[0].UserID != "u" {
		t.Fatalf("pauses: %+v", list)
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+4); err != nil {
		t.Fatal(err)
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+4); !errors.Is(err, ErrNotPaused) {
		t.Fatalf("second lift: %v", err)
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"new@example.org"}, sesNow+4); err != nil {
		t.Fatalf("lifted account refused: %v", err)
	}
	// Rates restart at the lift: the old bounces and sends no longer count.
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow+5); paused != "" {
		t.Fatal("re-paused on pre-lift bounces")
	}
	if err := s.RecordSESMessage(ctx, "m2", "u", "", 50, sesNow+5); err != nil {
		t.Fatal(err)
	}
	bounces(t, s, "u", "m2", SESComplaint, 2, sesNow+6)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow+6); paused == "" {
		t.Fatal("two complaints over 0.1% after the lift did not pause")
	}
}

func TestSESPurgeCoversFeedbackTables(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m1", "u", "", 100, sesNow)
	bounces(t, s, "u", "m1", SESHard, 3, sesNow)
	if _, _, err := s.EvaluateSESPause(ctx, "u", "", sesNow); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, []string{"u"}); err != nil || n != 8 { // 1 message, 3 events, 3 suppressions, 1 pause
		t.Fatalf("rows before purge: %d %v", n, err)
	}
	if err := s.PurgeUsers(ctx, []string{"u"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, []string{"u"}); err != nil || n != 0 {
		t.Fatalf("rows left after purge: %d %v", n, err)
	}
}

// Feedback below the minimum volume pauses once accepted sends cross it, at
// the next send, with no further notification (and so also when the
// evaluation after a notification was lost).
func TestSESPauseAppliesWhenVolumeCrossesMinimum(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m1", "u", "", 10, sesNow)
	bounces(t, s, "u", "m1", SESComplaint, 2, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow); paused != "" {
		t.Fatal("paused below the minimum volume")
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"x@example.org"}, sesNow+1); err != nil {
		t.Fatalf("refused below the minimum: %v", err)
	}
	_ = s.RecordSESMessage(ctx, "m2", "u", "", 40, sesNow+2)
	if err := s.SendRefusal(ctx, "u", "", []string{"x@example.org"}, sesNow+3); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("2 complaints in 50 recipients not paused at the next send: %v", err)
	}
}

// A notification that beats its mapping is held, then applied when the
// message ID is recorded; a same-cell event with no mapping expires.
func TestSESHeldFeedbackAppliesOnMapping(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if held, err := s.HoldSESEvent(ctx, "n1:0", "early", SESHard, "Gone@example.org", sesNow); err != nil || !held {
		t.Fatalf("hold: %v, %v", held, err)
	}
	if held, err := s.HoldSESEvent(ctx, "n2:0", "other-cell", SESHard, "x@example.org", sesNow); err != nil || !held {
		t.Fatalf("hold: %v, %v", held, err)
	}
	if err := s.RecordSESMessage(ctx, "early", "u", "", 1, sesNow+5); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", "", []string{"gone@example.org"}, sesNow+6); !errors.As(err, &sup) {
		t.Fatalf("held bounce not applied: %v", err)
	}
	// Past the hold, a late mapping finds nothing.
	if err := s.RecordSESMessage(ctx, "other-cell", "v", "", 1, sesNow+sesPendingHold+1); err != nil {
		t.Fatal(err)
	}
	if err := s.SendRefusal(ctx, "v", "", []string{"x@example.org"}, sesNow+sesPendingHold+2); err != nil {
		t.Fatalf("expired hold applied: %v", err)
	}
}

// The race the hold must survive: the notification missed the mapping, then
// RecordSESMessage mapped and drained before the event was held. Holding then
// finds the mapping and applies the event itself.
func TestSESHoldAfterMappingStillApplies(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "raced", "u", "", 1, sesNow); err != nil {
		t.Fatal(err)
	}
	if held, err := s.HoldSESEvent(ctx, "n1:0", "raced", SESComplaint, "late@example.org", sesNow+1); err != nil || held {
		t.Fatalf("hold: %v, %v", held, err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", "", []string{"late@example.org"}, sesNow+2); !errors.As(err, &sup) {
		t.Fatalf("event held after its mapping was not applied: %v", err)
	}
}

// A failed drain must not leave a committed mapping with stranded feedback.
func TestSESMappingAndPendingRollbackTogether(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "warm-sweep", "u", "", 1, sesNow); err != nil {
		t.Fatal(err)
	}
	if held, err := s.HoldSESEvent(ctx, "n:0", "waiting", SESHard, "a@example.org", sesNow); err != nil || !held {
		t.Fatalf("hold: %v, %v", held, err)
	}
	// Force an apply failure after inserting the mapping in this isolated store.
	if _, err := s.db.ExecContext(ctx, `DROP TABLE ses_suppressions`); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSESMessage(ctx, "waiting", "u", "", 1, sesNow+1); err == nil {
		t.Fatal("drain unexpectedly succeeded")
	}
	if u, _, err := s.SESMessageAccount(ctx, "waiting"); err != nil || u != "" {
		t.Fatalf("mapping committed despite failed drain: %q, %v", u, err)
	}
	var held, applied int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM ses_pending), (SELECT count(*) FROM ses_events)`).Scan(&held, &applied); err != nil || held != 1 || applied != 0 {
		t.Fatalf("partial drain: held=%d applied=%d err=%v", held, applied, err)
	}
}

// The mapping writer has drained pending feedback but has not committed yet.
// A concurrent notification must wait, not read the old snapshot and be held.
func TestSESPostgresHoldWaitsForMappingWriter(t *testing.T) {
	dbbackend.RequirePostgres(t)
	s, ctx := newScheduledStore(t), t.Context()
	other, err := New(s.baseDir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := s.db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.SESMessage.Key("m")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO ses_messages(message_id,user_id,org_id,at,recipients) VALUES(?,?,?,?,?)`, "m", "u", "", sesNow, 1); err != nil {
		t.Fatal(err)
	}
	if err := drainSESPending(ctx, tx, "m", "m", "u", sesNow); err != nil {
		t.Fatal(err)
	}

	unrelated, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	if held, err := other.HoldSESEvent(unrelated, "other-event", "other-message", SESHard, "b@example.org", sesNow); err != nil || !held {
		t.Fatalf("unrelated feedback queued behind mapping: held=%v err=%v", held, err)
	}
	waiting, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	held, err := other.HoldSESEvent(waiting, "e", "m", SESHard, "a@example.org", sesNow)
	cancel()
	if held || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hold ran before mapping committed: held=%v err=%v", held, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if held, err := other.HoldSESEvent(ctx, "e", "m", SESHard, "a@example.org", sesNow); held || err != nil {
		t.Fatalf("retry must apply: held=%v err=%v", held, err)
	}
	if got, err := s.Suppressions(ctx, "u", sesNow); err != nil || len(got) != 1 {
		t.Fatalf("mapped suppression: %v, %v", got, err)
	}
}

// An evaluation that read the rates before a staff lift cannot re-pause the
// account after it: its write is conditional on the lifted_at it counted from.
func TestSESLiftWinsOverStaleEvaluation(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m", "u", "", 100, sesNow)
	bounces(t, s, "u", "m", SESHard, 3, sesNow)
	if paused, _, err := s.EvaluateSESPause(ctx, "u", "", sesNow); err != nil || paused == "" {
		t.Fatal(paused, err)
	}
	// A second evaluation read lifted_at=0 and the 3% totals, then staff lift.
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+1); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.pauseSES(ctx, "u", 0, sesNow+2, "stale"); err != nil || paused {
		t.Fatalf("stale evaluation re-paused after the lift: %v %v", paused, err)
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"new@example.org"}, sesNow+3); err != nil {
		t.Fatalf("lifted account refused: %v", err)
	}
}

// A late complaint about mail sent before a lift still suppresses, but stays
// out of the rates restarted by the lift: events count by their message's send time.
func TestSESLateFeedbackForPreLiftMailNotCounted(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "old", "u", "", 100, sesNow)
	bounces(t, s, "u", "old", SESHard, 3, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow); paused == "" {
		t.Fatal("not paused")
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordSESMessage(ctx, "new", "u", "", 50, sesNow+20)
	if _, err := s.RecordSESEvent(ctx, "late:0", "u", "old", SESComplaint, "late@example.org", sesNow+30); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", "", []string{"late@example.org"}, sesNow+31); !errors.As(err, &sup) {
		t.Fatalf("late complaint not suppressed: %v", err)
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"fine@example.org"}, sesNow+31); err != nil {
		t.Fatalf("late feedback on pre-lift mail re-paused the account: %v", err)
	}
}

// A message sent in the same second as a lift belongs to the restarted rates.
func TestSESSendInTheLiftSecondCounts(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "old", "u", "", 100, sesNow)
	bounces(t, s, "u", "old", SESHard, 3, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", "", sesNow); paused == "" {
		t.Fatal("not paused")
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordSESMessage(ctx, "same-second", "u", "", 50, sesNow+10)
	bounces(t, s, "u", "same-second", SESComplaint, 2, sesNow+11)
	if err := s.SendRefusal(ctx, "u", "", []string{"x@example.org"}, sesNow+12); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("a complaint on mail sent in the lift's second did not count: %v", err)
	}
}

// Owner D4: one recipient's complaints, however many and however small the
// account, never pause it; a second complainant does.
func TestSESOneComplainantNeverPauses(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m1", "u", "", 50, sesNow)
	_ = s.RecordSESMessage(ctx, "m2", "u", "", 50, sesNow)
	for i, m := range []string{"m1", "m2"} { // the same person, twice, any case
		if _, err := s.RecordSESEvent(ctx, m+":c", "u", m, SESComplaint, []string{"Angry@example.org", "angry@example.org"}[i], sesNow); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SendRefusal(ctx, "u", "", []string{"x@example.org"}, sesNow+1); err != nil {
		t.Fatalf("one complainant paused the account: %v", err)
	}
	_, _ = s.RecordSESEvent(ctx, "m1:c2", "u", "m1", SESComplaint, "other@example.org", sesNow+2)
	if err := s.SendRefusal(ctx, "u", "", []string{"x@example.org"}, sesNow+3); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("two complainants did not pause: %v", err)
	}
}

// Owner D4: an org breaker trips on the org's total even when every member
// stays under the account minimum (20 members, 49 recipients each), pauses
// every member, spares other orgs, and its lift leaves account rates alone.
func TestSESOrgBreaker(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	for i := range 20 {
		u, m := "u"+strconv.Itoa(i), "m"+strconv.Itoa(i)
		_ = s.RecordSESMessage(ctx, m, u, "org-a", 49, sesNow)
		bounces(t, s, u, m, SESHard, 2, sesNow) // 4% each, but below 50 recipients
		if paused, _, _ := s.evaluateSES(ctx, u, "", false, sesNow); paused != "" {
			t.Fatalf("account %s paused below the minimum", u)
		}
	}
	_ = s.RecordSESMessage(ctx, "b", "v", "org-b", 49, sesNow)
	scope, _, err := s.EvaluateSESPause(ctx, "u0", "org-a", sesNow+1)
	if err != nil || scope != OrgPauseKey("org-a") {
		t.Fatalf("org breaker: %q %v", scope, err)
	}
	if err := s.SendRefusal(ctx, "u7", "org-a", []string{"x@example.org"}, sesNow+2); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("org member sent: %v", err)
	}
	if err := s.SendRefusal(ctx, "v", "org-b", []string{"x@example.org"}, sesNow+2); err != nil {
		t.Fatalf("another org refused: %v", err)
	}
	if list, _ := s.SendPauses(ctx); len(list) != 1 || list[0].Scope != "org" || list[0].OrgID != "org-a" {
		t.Fatalf("pauses: %+v", list)
	}
	if err := s.LiftSendPause(ctx, OrgPauseKey("org-a"), "staff", sesNow+3); err != nil {
		t.Fatal(err)
	}
	if err := s.SendRefusal(ctx, "u7", "org-a", []string{"x@example.org"}, sesNow+4); err != nil {
		t.Fatalf("lifted org refused: %v", err)
	}
	// One more send takes u7 past 50 recipients: its own 2 bounces still count.
	_ = s.RecordSESMessage(ctx, "m7b", "u7", "org-a", 1, sesNow+5)
	if err := s.SendRefusal(ctx, "u7", "org-a", []string{"x@example.org"}, sesNow+6); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("an org lift reset the account's rates: %v", err)
	}
}

// Owner D4: the cell (platform) breaker trips on the cell's total across
// orgs, refuses every account, and is read at most once a minute at send.
func TestSESCellBreaker(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	for i := range 25 { // 25 orgs, 40 recipients and 2 hard bounces each: 5% of 1,000
		u, m, o := "u"+strconv.Itoa(i), "m"+strconv.Itoa(i), "org-"+strconv.Itoa(i)
		_ = s.RecordSESMessage(ctx, m, u, o, 40, sesNow)
		bounces(t, s, u, m, SESHard, 2, sesNow)
		if i == 0 {
			if err := s.SendRefusal(ctx, u, o, nil, sesNow); err != nil {
				t.Fatalf("below the cell minimum: %v", err)
			}
		}
	}
	if err := s.SendRefusal(ctx, "u3", "org-3", nil, sesNow+30); err != nil {
		t.Fatalf("cell re-read within the minute: %v", err)
	}
	if err := s.SendRefusal(ctx, "new", "org-new", nil, sesNow+60); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("cell breaker did not stop a fresh account: %v", err)
	}
	if list, _ := s.SendPauses(ctx); len(list) != 1 || list[0].Scope != "cell" {
		t.Fatalf("pauses: %+v", list)
	}
	if err := s.LiftSendPause(ctx, CellPauseKey, "staff", sesNow+61); err != nil {
		t.Fatal(err)
	}
	if scope, _, err := s.EvaluateSESPause(ctx, "new", "org-new", sesNow+62); err != nil || scope != "" {
		t.Fatalf("after the cell lift: %q %v", scope, err)
	}
}

// An org purge passes the org's breaker key with its users: nothing is left.
func TestSESPurgeCoversOrgBreaker(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m", "u", "org-a", 100, sesNow)
	bounces(t, s, "u", "m", SESHard, 3, sesNow)
	if scope, _, _ := s.evaluateSES(ctx, "other", "org-a", false, sesNow); scope != OrgPauseKey("org-a") {
		t.Fatalf("org not paused: %q", scope)
	}
	keys := []string{"u", OrgPauseKey("org-a")}
	if err := s.PurgeUsers(ctx, keys); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, keys); err != nil || n != 0 {
		t.Fatalf("rows left: %d %v", n, err)
	}
}

// Retention holds for an account that never gets feedback again: any later
// recorded send, by anyone, sweeps its expired events and bounce entries.
func TestSESRetentionSweepsQuietAccounts(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m", "quiet", "", 1, sesNow)
	bounces(t, s, "quiet", "m", SESHard, 1, sesNow)
	_, _ = s.RecordSESEvent(ctx, "c", "quiet", "m", SESComplaint, "angry@example.org", sesNow)
	_ = s.RecordSESMessage(ctx, "later", "busy", "", 1, sesNow+sesBounceRetention)
	var events, entries int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM ses_events WHERE user_id='quiet'), (SELECT count(*) FROM ses_suppressions WHERE user_id='quiet')`).Scan(&events, &entries); err != nil {
		t.Fatal(err)
	}
	if events != 0 || entries != 1 { // the complaint entry stays until staff remove it
		t.Fatalf("quiet account kept %d events and %d entries", events, entries)
	}
}

// The periodic pass deletes a held event that never gets its mapping, even
// if there is no further feedback or send activity.
func TestSESRetentionSweepsPending(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if held, err := s.HoldSESEvent(ctx, "n:0", "never-mapped", SESHard, "held@example.org", sesNow); err != nil || !held {
		t.Fatalf("hold: %v, %v", held, err)
	}
	if err := s.SweepSES(ctx, sesNow+sesPendingHold); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM ses_pending`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d held rows past their hour (%v)", n, err)
	}
}
