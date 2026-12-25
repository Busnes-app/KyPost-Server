package state

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A message ID is claimed once; a released claim can be taken again; the org purge deletes
// a user's rows and counts them first.
func TestSealedSendRows(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: 100}
	if ok, err := s.ClaimSealedSend(ctx, r); !ok || err != nil {
		t.Fatal("first claim", ok, err)
	}
	if ok, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: "m1", UserID: "u1", Job: "j2", ExpiresAt: 100}); ok || err != nil {
		t.Fatal("second claim", ok, err)
	}
	if err := s.ReleaseSealedSend(ctx, "m1", "j2"); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 100, 10); err != nil || len(rows) != 1 || rows[0].SealedSend != r {
		t.Fatal("another attempt released the claim", rows, err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 99, 10); err != nil || len(rows) != 0 {
		t.Fatal("listed before expiry", rows, err)
	}
	if n, err := s.UserRows(ctx, []string{"u1"}); err != nil || n != 1 {
		t.Fatal("purge count", n, err)
	}
	if err := s.PurgeUsers(ctx, []string{"u1"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.UserRows(ctx, []string{"u1"}); err != nil || n != 0 {
		t.Fatal("purge left rows", n, err)
	}
}

// A version 2 message ID is claimed once. A claim without a stored message is taken over after two
// minutes with its own job ID; from the mark on, and after the end, it is a duplicate for 30 days.
func TestCalendarSendRows(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	at := time.Unix(1_800_000_000, 0)
	row := func(id, job string) CalendarSend {
		return CalendarSend{SealedSend: SealedSend{MessageID: id, UserID: "u1", Mailbox: "u1", Job: job, ExpiresAt: at.Add(time.Hour).Unix()}, Event: "e1"}
	}
	claim := func(r *CalendarSend, now time.Time, want SealedClaim, job string) {
		t.Helper()
		if got, err := s.ClaimCalendarSend(ctx, r, now); err != nil || got != want || r.Job != job {
			t.Fatalf("claim %v with job %s, %v; want %v with %s", got, r.Job, err, want, job)
		}
	}
	first, again := row("m1", "j1"), row("m1", "j2")
	claim(&first, at, SealedFree, "j1")
	claim(&again, at.Add(119*time.Second), SealedRuns, "j2")
	claim(&again, at.Add(2*time.Minute), SealedFree, "j1")
	third := row("m1", "j3")
	claim(&third, at.Add(3*time.Minute), SealedRuns, "j3") // the takeover counts anew

	// Only an earlier claim about the same event is older; one that may be stored any moment is waited for.
	newer, other := row("m2", "j4"), row("m3", "j5")
	other.Event = "e2"
	later := at.Add(150 * time.Second)
	claim(&newer, later, SealedFree, "j4")
	claim(&other, later, SealedFree, "j5")
	older := func(r CalendarSend, now time.Time, wantWait bool, want ...string) {
		t.Helper()
		rows, wait, err := s.OlderCalendarSends(ctx, r, now)
		var jobs []string
		for _, o := range rows {
			jobs = append(jobs, o.Job)
		}
		if err != nil || wait != wantWait || !slices.Equal(jobs, want) {
			t.Fatalf("older: %v, wait %v, %v; want %v, %v", jobs, wait, err, want, wantWait)
		}
	}
	older(newer, later, true, "j1")
	older(again, later, false)
	older(other, later, false)
	older(newer, at.Add(time.Hour), false, "j1") // left without a mark: its job may be there
	// Never another person's, whatever its tag says.
	theirs := row("m4", "j6")
	theirs.UserID, theirs.Mailbox = "u2", "u2"
	claim(&theirs, later, SealedFree, "j6")
	older(theirs, at.Add(time.Hour), false)
	older(newer, at.Add(time.Hour), false, "j1")

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.MarkCalendarQueued(ctx, "m1", "j1"))
	claim(&third, at.Add(time.Hour), SealedStored, "j3")
	older(newer, later, false, "j1")
	// One that is being sent is waited for, but not for ever.
	must(s.NoteCalendarBusy(ctx, []CalendarSend{first}, later))
	must(s.NoteCalendarBusy(ctx, []CalendarSend{first}, later.Add(10*time.Minute)))
	older(newer, later.Add(14*time.Minute), false, "j1")
	older(newer, later.Add(15*time.Minute), false)

	must(s.NoteSealedSendEnd(ctx, "j1", "superseded"))
	must(s.EndCalendarSend(ctx, "m1", "failed", "superseded", at))
	must(s.EndCalendarSend(ctx, "m1", "handed_over", "", at)) // the first end stands
	must(s.NoteSealedSendEnd(ctx, "j1", "send_safety"))       // and so does its code
	older(newer, later, false)                                // it is over
	rows, err := s.CalendarSends(ctx, "u1", []string{"m1", "m9"})
	if r := rows["m1"]; err != nil || len(rows) != 1 || r.State != "failed" || r.Code != "superseded" || r.Event != "" || r.Job != "j1" {
		t.Fatalf("%+v %v", rows, err)
	}
	if rows, err := s.CalendarSends(ctx, "u2", []string{"m1"}); err != nil || len(rows) != 0 {
		t.Fatal("somebody else's", rows, err)
	}
	must(s.KeepCalendarEnd(ctx, "m1", at))
	must(s.KeepCalendarEnd(ctx, "m2", at)) // has no end: untouched
	rows, err = s.CalendarSends(ctx, "u1", []string{"m1", "m2"})
	if r := rows["m1"]; err != nil || r.Job != "" || r.Mailbox != "" || r.ExpiresAt != at.Add(SealedStateKept).Unix() || rows["m2"].Job != "j4" {
		t.Fatalf("%+v %v", rows, err)
	}
	claim(&third, at.Add(29*24*time.Hour), SealedStored, "j3")
}
