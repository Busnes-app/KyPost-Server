package state

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// A request whose claim another one took up meanwhile, under the same job, doesn't hold it any more.
func TestSealedSendTakenUpIsNotFresh(t *testing.T) {
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: 100}
	if _, fresh, err := s.ClaimSealedSend(t.Context(), r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if moved, err := s.MoveSealedSend(t.Context(), r, r.Job, 200); err != nil || !moved {
		t.Fatal(moved, err)
	}
	if _, fresh, err := s.ClaimSealedSend(t.Context(), r); err != nil || fresh {
		t.Fatal("two requests hold one claim", fresh, err)
	}
}

// A message ID is claimed once; a released claim can be taken again; the org purge deletes
// a user's rows and counts them first.
func TestSealedSendRows(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: 100}
	if got, ok, err := s.ClaimSealedSend(ctx, r); !ok || got != r || err != nil {
		t.Fatal("first claim", ok, err)
	}
	if got, ok, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: "m1", UserID: "u1", Job: "j2", ExpiresAt: 100}); ok || got != r || err != nil {
		t.Fatal("second claim", ok, err)
	}
	if err := s.ForgetSealedSend(ctx, SealedSend{MessageID: "m1", UserID: "u1", Job: "j2", ExpiresAt: 100}); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 100, SealedSend{}, 10); err != nil || len(rows) != 1 || rows[0].SealedSend != r {
		t.Fatal("another attempt released the claim", rows, err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 99, SealedSend{}, 10); err != nil || len(rows) != 0 {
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

// A refused attempt gives back only its own claim, not one that a repeat took over meanwhile or that
// holds a stored message.
func TestCalendarSendReleaseSparesATakeover(t *testing.T) {
	s, at := newScheduledStore(t), time.Unix(1_800_000_000, 0)
	slow := CalendarSend{SealedSend: SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: at.Add(time.Hour).Unix()}, Event: "e1"}
	repeat := slow
	claim := func(r *CalendarSend, now time.Time, want SealedClaim) {
		t.Helper()
		if got, err := s.ClaimCalendarSend(t.Context(), r, now); err != nil || got != want {
			t.Fatal(got, err, "want", want)
		}
	}
	release := func(r CalendarSend) {
		t.Helper()
		if err := s.ReleaseCalendarSend(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	claim(&slow, at, SealedFree)
	claim(&repeat, at.Add(2*time.Minute), SealedFree)
	release(slow)
	third := slow
	claim(&third, at.Add(3*time.Minute), SealedRuns)
	release(repeat)
	claim(&third, at.Add(3*time.Minute), SealedFree)
	if err := s.MarkCalendarQueued(t.Context(), "m1", "j1"); err != nil {
		t.Fatal(err)
	}
	release(third)
	claim(&repeat, at.Add(4*time.Minute), SealedStored)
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
			if o.Stuck {
				o.Job += " stuck"
			}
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
	older(newer, later.Add(15*time.Minute), false, "j1 stuck")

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

// Messages about one event keep the order they arrived in: within one second whatever their IDs are,
// and after a takeover, which is later than the newer message. A takeover hears that it was replaced,
// and the newer message hears when one it is about to replace was taken over.
func TestCalendarSendOrder(t *testing.T) {
	ctx, s, at := t.Context(), newScheduledStore(t), time.Unix(1_800_000_000, 0)
	claim := func(id, event string, now time.Time) CalendarSend {
		t.Helper()
		r := CalendarSend{SealedSend: SealedSend{MessageID: id, UserID: "u1", Mailbox: "u1", Job: "job-" + id + now.String(), ExpiresAt: at.Add(time.Hour).Unix()}, Event: event}
		if got, err := s.ClaimCalendarSend(ctx, &r, now); err != nil || got != SealedFree {
			t.Fatal(id, got, err)
		}
		return r
	}
	older := func(r CalendarSend) (out []CalendarSend) {
		t.Helper()
		out, _, err := s.OlderCalendarSends(ctx, r, at.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	invitation, cancel := claim("z", "e1", at), claim("a", "e1", at)
	if rows := older(cancel); len(rows) != 1 || rows[0].MessageID != "z" || len(older(invitation)) != 0 {
		t.Fatal("two in one second", rows, older(invitation))
	}
	read := older(cancel)[0]
	again := claim("z", "e1", at.Add(5*time.Minute))
	if rows := older(cancel); again.Job != invitation.Job || again.Code != "" || len(rows) != 1 || len(older(again)) != 0 {
		t.Fatal("after a takeover", again, rows, older(again))
	}
	if still, err := s.NoteSuperseded(ctx, read); err != nil || still {
		t.Fatal("replaced while another attempt runs", err)
	}
	note := func(want bool) {
		t.Helper()
		if still, err := s.NoteSuperseded(ctx, older(cancel)[0]); err != nil || still != want {
			t.Fatal(still, err)
		}
	}
	note(true)
	if r := claim("z", "e1", at.Add(10*time.Minute)); r.Code != "superseded" {
		t.Fatal("a repeat doesn't hear that it was replaced", r)
	}
	code := func(want string) {
		t.Helper()
		if rows, err := s.CalendarSends(ctx, "u1", []string{"z"}); err != nil || rows["z"].Code != want {
			t.Fatal(rows, err, "want", want)
		}
	}
	if err := s.ClearSuperseded(ctx, again.Job); err != nil {
		t.Fatal(err)
	}
	code("")
	// A reason that is there stays, and isn't taken back with the note.
	if err := s.NoteSealedSendEnd(ctx, again.Job, "send_safety"); err != nil {
		t.Fatal(err)
	}
	note(true)
	if err := s.ClearSuperseded(ctx, again.Job); err != nil {
		t.Fatal(err)
	}
	code("send_safety")
	if r := claim("other", "e2", at); r.Arrival != 1 {
		t.Fatal("events count apart", r.Arrival)
	}
}

// An attempt that took a claim over and stored nothing gives back its lease only: the row and its
// job stay, since the attempt before it may still store that job.
func TestCalendarSendLeave(t *testing.T) {
	ctx, s, at := t.Context(), newScheduledStore(t), time.Unix(1_800_000_000, 0)
	claim := func(job string, now time.Time) CalendarSend {
		t.Helper()
		r := CalendarSend{SealedSend: SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: job, ExpiresAt: at.Add(time.Hour).Unix()}, Event: "e1"}
		if got, err := s.ClaimCalendarSend(ctx, &r, now); err != nil || got != SealedFree || r.Job != "j1" || r.Arrival != 1 {
			t.Fatal(r, got, err)
		}
		return r
	}
	first, second := claim("j1", at), claim("j2", at.Add(2*time.Minute))
	for _, r := range []CalendarSend{first, second} { // the first one's lease is over: nothing to give back
		if err := s.LeaveCalendarSend(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	claim("j3", at.Add(2*time.Minute))
}

// The sweep read an expired claim; before it deletes it, a retry takes the claim up, under a new
// job or its old one. It stays, so a third request can't take the message ID as new and send again.
func TestSweepSparesAClaimTakenUpAgain(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	for i, next := range []string{"new", "old"} {
		r := SealedSend{MessageID: "m" + next, UserID: "u1", Mailbox: "u1", Job: "old", ExpiresAt: 100}
		if _, fresh, err := s.ClaimSealedSend(ctx, r); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
		read, err := s.ExpiredSealedSends(ctx, 100, SealedSend{}, 10)
		if err != nil || len(read) != 1 || read[0].SealedSend != r {
			t.Fatal(i, read, err)
		}
		if moved, err := s.MoveSealedSend(ctx, r, next, 200); err != nil || !moved {
			t.Fatal(moved, err)
		}
		if moved, err := s.MoveSealedSend(ctx, r, "third", 200); err != nil || moved {
			t.Fatal("two requests took up one claim", moved, err)
		}
		if err := s.ForgetSealedSend(ctx, read[0].SealedSend); err != nil {
			t.Fatal(err)
		}
		got, fresh, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: r.MessageID, UserID: "u1", Mailbox: "u1", Job: "third", ExpiresAt: 200})
		if err != nil || fresh || got.Job != next || got.ExpiresAt != 200 {
			t.Fatal("the message ID was free again", got, fresh, err)
		}
		if err := s.ForgetSealedSend(ctx, got); err != nil {
			t.Fatal(err)
		}
		if rows, err := s.ExpiredSealedSends(ctx, 200, SealedSend{}, 10); err != nil || len(rows) != 0 {
			t.Fatal("not deleted as read", rows, err)
		}
	}
}

// Retries that give a claim the job and expiry it already has are still told apart: one of them
// goes on, and a sweep that read the claim before that deletes nothing.
func TestSealedSendMoveWithTheSameValues(t *testing.T) {
	ctx := context.Background()
	s := newScheduledStore(t)
	r := SealedSend{MessageID: "m", UserID: "u1", Mailbox: "u1", Job: "j", ExpiresAt: 100}
	if _, fresh, err := s.ClaimSealedSend(ctx, r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	const retries = 8
	moved, errs := make([]bool, retries), make([]error, retries)
	var wg sync.WaitGroup
	for i := range retries {
		wg.Go(func() { moved[i], errs[i] = s.MoveSealedSend(ctx, r, r.Job, r.ExpiresAt) })
	}
	wg.Wait()
	won := 0
	for i := range retries {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if moved[i] {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%d of %d retries took up one claim, want 1", won, retries)
	}
	if err := s.ForgetSealedSend(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Generation = 1
	if got, fresh, err := s.ClaimSealedSend(ctx, SealedSend{MessageID: "m", UserID: "u1", Mailbox: "u1", Job: "other", ExpiresAt: 100}); err != nil || fresh || got != r {
		t.Fatalf("after an old sweep: %+v fresh=%v %v, want %+v", got, fresh, err, r)
	}
	if err := s.ForgetSealedSend(ctx, r); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.ExpiredSealedSends(ctx, 100, SealedSend{}, 10); err != nil || len(rows) != 0 {
		t.Fatal("not deleted as read", rows, err)
	}
}
