package state

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

const sesNow = int64(10_000_000)

func TestSESPauseDue(t *testing.T) {
	for _, c := range []struct {
		recipients, hard, complaints int
		want                         bool
	}{
		{49, 49, 49, false}, // under the minimum volume nothing applies
		{50, 1, 0, false},   // 2% exactly is not above 2%
		{50, 2, 0, true},    // 4%
		{100, 2, 0, false},  // 2%
		{100, 3, 0, true},   // 3%
		{1000, 1, 0, false}, // 0.1%
		{1000, 0, 1, false}, // 0.1% exactly
		{999, 0, 1, true},   // above 0.1%
		{50, 0, 1, true},
		{10_000, 0, 10, false},
		{10_000, 0, 11, true},
	} {
		if got := SESPauseDue(c.recipients, c.hard, c.complaints); got != c.want {
			t.Errorf("SESPauseDue(%d, %d, %d) = %v, want %v", c.recipients, c.hard, c.complaints, got, c.want)
		}
	}
}

func TestSESMessageMapping(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "ses-1", "u", 3, sesNow); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SESMessageAccount(ctx, "ses-1"); err != nil || got != "u" {
		t.Fatalf("mapped: %q %v", got, err)
	}
	if got, err := s.SESMessageAccount(ctx, "other-cell"); err != nil || got != "" {
		t.Fatalf("unmapped: %q %v", got, err)
	}
	// Retention: a later record sweeps rows older than 30 days.
	if err := s.RecordSESMessage(ctx, "ses-2", "u", 1, sesNow+sesWindow); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SESMessageAccount(ctx, "ses-1"); got != "" {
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
	err := s.SendRefusal(ctx, "u", []string{"carol@example.org", " BOB@example.org", "bob@example.org"}, sesNow)
	if !errors.As(err, &sup) || len(sup.Addresses) != 1 || sup.Addresses[0] != "bob@example.org" {
		t.Fatalf("suppressed send: %v", err)
	}
	if err := s.SendRefusal(ctx, "u", []string{"soft@example.org"}, sesNow); err != nil {
		t.Fatalf("a soft bounce suppressed: %v", err)
	}
	if err := s.SendRefusal(ctx, "v", []string{"bob@example.org"}, sesNow); err != nil {
		t.Fatalf("another account's list applied: %v", err)
	}
	// A bounce entry lapses after 365 days.
	if err := s.SendRefusal(ctx, "u", []string{"bob@example.org"}, sesNow+sesBounceRetention); err != nil {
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
	if err := s.RecordSESMessage(ctx, "m1", "u", 100, sesNow); err != nil {
		t.Fatal(err)
	}
	bounces(t, s, "u", "m1", SESSoft, 10, sesNow) // soft bounces never count
	bounces(t, s, "u", "m1", SESListed, 5, sesNow+1)
	bounces(t, s, "u", "m1", SESHard, 2, sesNow+2)
	if paused, _, err := s.EvaluateSESPause(ctx, "u", sesNow+2); err != nil || paused {
		t.Fatalf("2%% paused: %v %v", paused, err)
	}
	bounces(t, s, "u", "m1", SESHard, 1, sesNow+3)
	paused, reason, err := s.EvaluateSESPause(ctx, "u", sesNow+3)
	if err != nil || !paused || reason != "3 hard bounces and 0 complaints in 100 recipients" {
		t.Fatalf("3%%: %v %q %v", paused, reason, err)
	}
	if again, _, _ := s.EvaluateSESPause(ctx, "u", sesNow+3); again {
		t.Fatal("an already paused account paused again")
	}
	if err := s.SendRefusal(ctx, "u", []string{"new@example.org"}, sesNow+3); !errors.Is(err, ErrSendPaused) {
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
	if err := s.SendRefusal(ctx, "u", []string{"new@example.org"}, sesNow+4); err != nil {
		t.Fatalf("lifted account refused: %v", err)
	}
	// Rates restart at the lift: the old bounces and sends no longer count.
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", sesNow+5); paused {
		t.Fatal("re-paused on pre-lift bounces")
	}
	if err := s.RecordSESMessage(ctx, "m2", "u", 50, sesNow+5); err != nil {
		t.Fatal(err)
	}
	bounces(t, s, "u", "m2", SESComplaint, 1, sesNow+6)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", sesNow+6); !paused {
		t.Fatal("a complaint over 0.1% after the lift did not pause")
	}
}

func TestSESPurgeCoversFeedbackTables(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m1", "u", 100, sesNow)
	bounces(t, s, "u", "m1", SESHard, 3, sesNow)
	if _, _, err := s.EvaluateSESPause(ctx, "u", sesNow); err != nil {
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
	_ = s.RecordSESMessage(ctx, "m1", "u", 10, sesNow)
	bounces(t, s, "u", "m1", SESComplaint, 1, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", sesNow); paused {
		t.Fatal("paused below the minimum volume")
	}
	if err := s.SendRefusal(ctx, "u", []string{"x@example.org"}, sesNow+1); err != nil {
		t.Fatalf("refused below the minimum: %v", err)
	}
	_ = s.RecordSESMessage(ctx, "m2", "u", 40, sesNow+2)
	if err := s.SendRefusal(ctx, "u", []string{"x@example.org"}, sesNow+3); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("1 complaint in 50 recipients not paused at the next send: %v", err)
	}
}

// A notification that beats its mapping is held, then applied when the
// message ID is recorded; one for another cell's message expires.
func TestSESHeldFeedbackAppliesOnMapping(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.HoldSESEvent(ctx, "n1:0", "early", SESHard, "Gone@example.org", sesNow); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldSESEvent(ctx, "n2:0", "other-cell", SESHard, "x@example.org", sesNow); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordSESMessage(ctx, "early", "u", 1, sesNow+5); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", []string{"gone@example.org"}, sesNow+6); !errors.As(err, &sup) {
		t.Fatalf("held bounce not applied: %v", err)
	}
	// Past the hold, a late mapping finds nothing.
	if err := s.RecordSESMessage(ctx, "other-cell", "v", 1, sesNow+sesPendingHold+1); err != nil {
		t.Fatal(err)
	}
	if err := s.SendRefusal(ctx, "v", []string{"x@example.org"}, sesNow+sesPendingHold+2); err != nil {
		t.Fatalf("expired hold applied: %v", err)
	}
}

// The race the hold must survive: the notification missed the mapping, then
// RecordSESMessage mapped and drained before the event was held. Holding then
// finds the mapping and applies the event itself.
func TestSESHoldAfterMappingStillApplies(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.RecordSESMessage(ctx, "raced", "u", 1, sesNow); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldSESEvent(ctx, "n1:0", "raced", SESComplaint, "late@example.org", sesNow+1); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", []string{"late@example.org"}, sesNow+2); !errors.As(err, &sup) {
		t.Fatalf("event held after its mapping was not applied: %v", err)
	}
}

// A drain removes only the rows it applied: an event held for the same message
// after a drain read the list survives for the next drain.
func TestSESDrainKeepsRowsItDidNotApply(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	if err := s.HoldSESEvent(ctx, "n1:0", "m", SESHard, "a@example.org", sesNow); err != nil {
		t.Fatal(err)
	}
	read, err := s.heldSESEvents(ctx, "m", sesNow)
	if err != nil || len(read) != 1 {
		t.Fatal(read, err)
	}
	// n2:0 lands between the drain's read and its deletes.
	if err := s.HoldSESEvent(ctx, "n2:0", "m", SESComplaint, "b@example.org", sesNow); err != nil {
		t.Fatal(err)
	}
	if err := s.applyHeldSESEvents(ctx, "u", "m", sesNow, read); err != nil {
		t.Fatal(err)
	}
	if left, err := s.heldSESEvents(ctx, "m", sesNow); err != nil || len(left) != 1 || left[0].id != "n2:0" {
		t.Fatalf("held rows after the drain: %+v %v", left, err)
	}
}

// An evaluation that read the rates before a staff lift cannot re-pause the
// account after it: its write is conditional on the lifted_at it counted from.
func TestSESLiftWinsOverStaleEvaluation(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "m", "u", 100, sesNow)
	bounces(t, s, "u", "m", SESHard, 3, sesNow)
	if paused, _, err := s.EvaluateSESPause(ctx, "u", sesNow); err != nil || !paused {
		t.Fatal(paused, err)
	}
	// A second evaluation read lifted_at=0 and the 3% totals, then staff lift.
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+1); err != nil {
		t.Fatal(err)
	}
	if paused, err := s.pauseSES(ctx, "u", 0, sesNow+2, "stale"); err != nil || paused {
		t.Fatalf("stale evaluation re-paused after the lift: %v %v", paused, err)
	}
	if err := s.SendRefusal(ctx, "u", []string{"new@example.org"}, sesNow+3); err != nil {
		t.Fatalf("lifted account refused: %v", err)
	}
}

// A late complaint about mail sent before a lift still suppresses, but stays
// out of the rates restarted by the lift: events count by their message's send time.
func TestSESLateFeedbackForPreLiftMailNotCounted(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "old", "u", 100, sesNow)
	bounces(t, s, "u", "old", SESHard, 3, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", sesNow); !paused {
		t.Fatal("not paused")
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordSESMessage(ctx, "new", "u", 50, sesNow+20)
	if _, err := s.RecordSESEvent(ctx, "late:0", "u", "old", SESComplaint, "late@example.org", sesNow+30); err != nil {
		t.Fatal(err)
	}
	var sup *SuppressedError
	if err := s.SendRefusal(ctx, "u", []string{"late@example.org"}, sesNow+31); !errors.As(err, &sup) {
		t.Fatalf("late complaint not suppressed: %v", err)
	}
	if err := s.SendRefusal(ctx, "u", []string{"fine@example.org"}, sesNow+31); err != nil {
		t.Fatalf("late feedback on pre-lift mail re-paused the account: %v", err)
	}
}

// A message sent in the same second as a lift belongs to the restarted rates.
func TestSESSendInTheLiftSecondCounts(t *testing.T) {
	s, ctx := newScheduledStore(t), context.Background()
	_ = s.RecordSESMessage(ctx, "old", "u", 100, sesNow)
	bounces(t, s, "u", "old", SESHard, 3, sesNow)
	if paused, _, _ := s.EvaluateSESPause(ctx, "u", sesNow); !paused {
		t.Fatal("not paused")
	}
	if err := s.LiftSendPause(ctx, "u", "staff", sesNow+10); err != nil {
		t.Fatal(err)
	}
	_ = s.RecordSESMessage(ctx, "same-second", "u", 50, sesNow+10)
	bounces(t, s, "u", "same-second", SESComplaint, 1, sesNow+11)
	if err := s.SendRefusal(ctx, "u", []string{"x@example.org"}, sesNow+12); !errors.Is(err, ErrSendPaused) {
		t.Fatalf("a complaint on mail sent in the lift's second did not count: %v", err)
	}
}
