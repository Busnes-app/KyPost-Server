package state

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// limits drives the counting as the API does: claim, count, then an end.
type limits struct {
	t *testing.T
	*Store
	at  time.Time
	n   int
	ids map[string]string // the last message by event
}

func newLimits(t *testing.T) *limits {
	return &limits{t: t, Store: newScheduledStore(t), at: time.Unix(1_800_000_000, 0), ids: map[string]string{}}
}

func (l *limits) send(user, org, event, address, method string) (string, error) {
	l.t.Helper()
	l.n++
	id := fmt.Sprint("m", l.n)
	r := CalendarSend{SealedSend: SealedSend{MessageID: id, UserID: user, Mailbox: user, Job: "j-" + id, ExpiresAt: l.at.Add(24 * time.Hour).Unix()}, Event: event}
	if claim, err := l.ClaimCalendarSend(context.Background(), &r, l.at); err != nil || claim != SealedFree {
		l.t.Fatal(claim, err)
	}
	kind, wait, err := l.CountCalendarSend(context.Background(), CalendarCount{MessageID: id, UserID: user, Org: org, Event: event, Address: address, Method: method, Ends: l.at.Add(48 * time.Hour)}, l.at)
	if errors.Is(err, ErrInviteLimit) != (wait > 0) || wait > 24*time.Hour {
		l.t.Fatalf("%v with a wait of %s", err, wait)
	}
	if err != nil {
		if err := l.ReleaseCalendarSend(context.Background(), r); err != nil {
			l.t.Fatal(err)
		}
		return "", err
	}
	l.ids[event] = id
	return kind, nil
}

func (l *limits) end(event, end, code string) {
	l.t.Helper()
	if err := l.EndCalendarSend(context.Background(), l.ids[event], end, code, l.at); err != nil {
		l.t.Fatal(err)
	}
}

func (l *limits) want(kind string, wantErr error) func(string, error) {
	l.t.Helper()
	return func(got string, err error) {
		l.t.Helper()
		if got != kind || !errors.Is(err, wantErr) {
			l.t.Fatalf("%q %v, want %q %v", got, err, kind, wantErr)
		}
	}
}

func TestCalendarNewLimits(t *testing.T) {
	for name, c := range map[string]struct {
		n               int
		user, org, addr func(i int) string
		full            error
	}{
		"person":                   {25, one("u"), one("o"), each("a"), ErrInviteLimit},
		"person and address":       {3, one("u"), one("o"), one("a"), ErrInviteLimit},
		"organisation":             {100, each("u"), one("o"), each("a"), ErrInviteLimit},
		"organisation and address": {5, each("u"), one("o"), one("a"), ErrInviteLimit},
		"address":                  {20, each("u"), each("o"), one("a"), ErrAddressLimit},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimits(t)
			try := func(i int) (string, error) {
				return l.send(c.user(i), c.org(i), fmt.Sprint("e", i), c.addr(i), "REQUEST")
			}
			for i := range c.n {
				l.want(CalendarNew, nil)(try(i))
			}
			l.want("", c.full)(try(c.n))
			// One that ended without leaving frees its place, one that may have left doesn't.
			l.end("e0", "failed", "uncertain")
			l.want("", c.full)(try(c.n))
			l.end("e1", "failed", "refused_by_server")
			l.want(CalendarNew, nil)(try(c.n))
			l.want("", c.full)(try(c.n + 1))
			l.at = l.at.Add(24 * time.Hour)
			l.want(CalendarNew, nil)(try(c.n + 1))
		})
	}
}

func one(s string) func(int) string  { return func(int) string { return s } }
func each(s string) func(int) string { return func(i int) string { return fmt.Sprint(s, i) } }

// Invitations stay open over days: 100 for a person, 10 to one address, until they end.
func TestCalendarOpenLimits(t *testing.T) {
	for name, c := range map[string]struct {
		n, day int
		addr   func(int) string
	}{"person": {100, 25, each("a")}, "address": {10, 3, one("a")}} {
		t.Run(name, func(t *testing.T) {
			l := newLimits(t)
			start := l.at
			for i := range c.n {
				l.at = start.Add(time.Duration(i/c.day) * 25 * time.Hour)
				if _, err := l.db.Exec(`UPDATE calendar_open_invites SET ends = ends + 1000000`); err != nil {
					t.Fatal(err)
				}
				l.want(CalendarNew, nil)(l.send("u", "o", fmt.Sprint("e", i), c.addr(i), "REQUEST"))
				l.end(fmt.Sprint("e", i), "handed_over", "")
			}
			l.at = l.at.Add(25 * time.Hour)
			l.want("", ErrTooManyOpen)(l.send("u", "o", "over", c.addr(0), "REQUEST"))
			if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || name == "person" && n != 0 || name == "address" && n != 25 {
				t.Fatal(n, err)
			}
			l.want(CalendarCancel, nil)(l.send("u", "o", "e0", c.addr(0), "CANCEL"))
			l.want("", ErrTooManyOpen)(l.send("u", "o", "over", c.addr(0), "REQUEST"))
			l.end("e0", "handed_over", "")
			l.want(CalendarNew, nil)(l.send("u", "o", "over", c.addr(0), "REQUEST"))
			l.at = l.at.Add(3000 * 24 * time.Hour)
			l.want(CalendarNew, nil)(l.send("u", "o", "e1", c.addr(0), "REQUEST"))
		})
	}
}

// The first message that reaches the guest is new, whatever was replaced before it. Then three
// changes a day and ten altogether, counted as they leave; the cancellation always goes.
func TestCalendarChangesOfAnInvitation(t *testing.T) {
	l := newLimits(t)
	send := func(method string) (string, error) { return l.send("u", "o", "e", "a", method) }
	l.want(CalendarNew, nil)(send("REQUEST"))
	first := l.ids["e"]
	l.want(CalendarNew, nil)(send("REQUEST"))
	second := l.ids["e"]
	l.ids["e"] = first
	l.end("e", "failed", "superseded")
	if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != 24 {
		t.Fatal("the replaced one still counts", n, err)
	}
	l.ids["e"] = second
	l.end("e", "handed_over", "")
	for i := range 10 {
		l.want(CalendarChange, nil)(send("REQUEST"))
		l.end("e", "failed", "expired") // never left
		l.want(CalendarChange, nil)(send("REQUEST"))
		l.end("e", "handed_over", "")
		if i%3 == 2 {
			l.want("", ErrInviteLimit)(send("REQUEST"))
			l.at = l.at.Add(25 * time.Hour)
			l.prolong("e")
		}
	}
	l.want("", ErrTooManyChanges)(send("REQUEST"))
	l.want(CalendarCancel, nil)(send("CANCEL"))
	l.end("e", "failed", "uncertain")
	l.want(CalendarCancel, nil)(send("CANCEL"))
	l.end("e", "handed_over", "")
	l.want(CalendarLate, nil)(send("CANCEL"))
	l.end("e", "handed_over", "")
	l.want(CalendarNew, nil)(send("REQUEST"))
	l.end("e", "failed", "refused_by_server")
	l.want(CalendarLate, nil)(send("CANCEL")) // nothing reached the guest
	l.want(CalendarAnswer, nil)(send("REPLY"))
}

// Changes have a day's limit for a person and for an organization. The ones that wait count too,
// one that ended unsent doesn't, and cancellations always go.
func TestCalendarChangesOfADay(t *testing.T) {
	for name, c := range map[string]struct {
		n    int
		user func(int) string
	}{
		"person":       {calendarChangesPerPerson, one("u")},
		"organisation": {calendarChangesPerOrg, func(i int) string { return fmt.Sprint("u", i%4) }},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimits(t)
			open := func(user, org, event string) {
				t.Helper()
				if _, err := l.db.Exec(`INSERT INTO calendar_open_invites (event, user_id, org, address, repeats, ends, reached, changes) VALUES (?, ?, ?, 'a', 0, ?, 1, 0)`,
					event, user, org, l.at.Add(72*time.Hour).Unix()); err != nil {
					t.Fatal(err)
				}
			}
			event := func(i int) string { return fmt.Sprint("e", i) }
			try := func(i int, method string) (string, error) { return l.send(c.user(i), "o", event(i), "a", method) }
			for i := range c.n + 1 {
				open(c.user(i), "o", event(i))
			}
			start := l.at
			for i := range c.n {
				l.want(CalendarChange, nil)(try(i, "REQUEST"))
				if i%2 == 0 { // the others wait
					l.end(event(i), "handed_over", "")
				}
			}
			l.want("", ErrInviteLimit)(try(c.n, "REQUEST"))
			l.want("", ErrInviteLimit)(try(0, "REQUEST"))
			l.want(CalendarCancel, nil)(try(0, "CANCEL"))
			open("w", "p", "other")
			l.want(CalendarChange, nil)(l.send("w", "p", "other", "a", "REQUEST"))

			// It takes the place of the waiting one about the same invitation, if that hasn't started.
			waiting := l.ids[event(1)]
			l.want(CalendarChange, nil)(try(1, "REQUEST"))
			if err := l.EndCalendarSend(t.Context(), waiting, "failed", "superseded", l.at); err != nil {
				t.Fatal(err)
			}
			if err := l.NoteCalendarBusy(t.Context(), []CalendarSend{{SealedSend: SealedSend{MessageID: l.ids[event(1)]}}}, l.at); err != nil {
				t.Fatal(err)
			}
			l.want("", ErrInviteLimit)(try(1, "REQUEST"))

			// One that ended unsent frees its place, one that may have left doesn't.
			l.end(event(3), "failed", "uncertain")
			l.want("", ErrInviteLimit)(try(c.n, "REQUEST"))
			l.end(event(5), "failed", "expired")
			l.want(CalendarChange, nil)(try(c.n, "REQUEST"))
			l.want("", ErrInviteLimit)(try(5, "REQUEST"))

			// Those that left a day ago make room for as many again.
			l.at = start.Add(24 * time.Hour)
			l.want(CalendarChange, nil)(try(5, "REQUEST"))
		})
	}
}

// An invitation that has left gives back only what a cancellation of the same event counted.
func TestCalendarInvitationSettlesItsOwnEvent(t *testing.T) {
	l := newLimits(t)
	l.want(CalendarNew, nil)(l.send("u", "o", "e", "a", "REQUEST"))
	invitation := l.ids["e"]
	l.want(CalendarCancel, nil)(l.send("u", "o", "e", "a", "CANCEL"))
	if _, err := l.db.Exec(`UPDATE calendar_invite_counts SET event = 'f' WHERE id = ?`, l.ids["e"]); err != nil {
		t.Fatal(err)
	}
	if err := l.EndCalendarSend(t.Context(), invitation, "handed_over", "", l.at); err != nil {
		t.Fatal(err)
	}
	if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != 23 {
		t.Fatal(n, err)
	}
}

// A cancellation that goes out in place of an invitation that hasn't left takes over its count, and
// is free as soon as the invitation turns out to have left. It is never refused.
func TestCalendarCancelInPlaceOfAnInvitation(t *testing.T) {
	l := newLimits(t)
	left := func(want int) {
		t.Helper()
		if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != want {
			t.Fatal(n, err, "want", want)
		}
	}
	both := func(event, address string) (invitation, cancellation string) {
		t.Helper()
		l.want(CalendarNew, nil)(l.send("u", "o", event, address, "REQUEST"))
		invitation = l.ids[event]
		l.want(CalendarCancel, nil)(l.send("u", "o", event, address, "CANCEL"))
		return invitation, l.ids[event]
	}
	end := func(id, state, code string) {
		t.Helper()
		if err := l.EndCalendarSend(t.Context(), id, state, code, l.at); err != nil {
			t.Fatal(err)
		}
	}

	invitation, cancellation := both("neither", "a") // left
	end(invitation, "failed", "superseded")
	end(cancellation, "failed", "expired")
	left(25)
	invitation, cancellation = both("invitation", "a")
	end(invitation, "handed_over", "")
	left(24)
	end(cancellation, "handed_over", "")
	left(24)
	invitation, cancellation = both("unknown", "a")
	end(invitation, "failed", "superseded")
	end(cancellation, "failed", "uncertain")
	left(23)
	l.want(CalendarChange, nil)(l.send("u", "o", "unknown", "a", "REQUEST")) // the guest may know of it
	for i := range 23 {
		invitation, cancellation = both(fmt.Sprint("e", i), fmt.Sprint("a", i))
		end(invitation, "failed", "superseded")
		end(cancellation, "handed_over", "")
		left(22 - i)
	}
	l.want("", ErrInviteLimit)(l.send("u", "o", "over", "b", "REQUEST"))

	// The same for one address across all senders, also with the limit reached in between.
	for i := range 20 {
		user, event := fmt.Sprint("v", i), fmt.Sprint("f", i)
		l.want(CalendarNew, nil)(l.send(user, user, event, "c", "REQUEST"))
		if i == 19 {
			l.want("", ErrAddressLimit)(l.send("w", "w", "g", "c", "REQUEST"))
		}
		invitation = l.ids[event]
		l.want(CalendarCancel, nil)(l.send(user, user, event, "c", "CANCEL"))
		end(invitation, "failed", "superseded")
		l.end(event, "handed_over", "")
	}
	l.want("", ErrAddressLimit)(l.send("w", "w", "g", "c", "REQUEST"))
}

func (l *limits) prolong(event string) {
	if _, err := l.db.Exec(`UPDATE calendar_open_invites SET repeats = 1`); err != nil {
		l.t.Fatal(err)
	}
	if err := l.ProlongCalendarInvite(context.Background(), event, l.at.Add(48*time.Hour)); err != nil {
		l.t.Fatal(err)
	}
}

func TestCalendarLateCancellations(t *testing.T) {
	l := newLimits(t)
	for i := range 5 {
		l.want(CalendarLate, nil)(l.send("u", "o", fmt.Sprint("e", i), "a", "CANCEL"))
	}
	l.want("", ErrInviteLimit)(l.send("u", "o", "e5", "a", "CANCEL"))
	for i := range 20 {
		l.want(CalendarLate, nil)(l.send("u", "o", fmt.Sprint("f", i), fmt.Sprint("a", i), "CANCEL"))
	}
	l.want("", ErrInviteLimit)(l.send("u", "o", "f", "b", "CANCEL"))
	if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != 25 {
		t.Fatal("they count as the person's invitations", n, err)
	}
	l.want(CalendarNew, nil)(l.send("u", "o", "g", "c", "REQUEST"))
}

// For the organization and for one address across all senders, a cancellation nobody expects counts
// as an invitation does, in both directions.
func TestCalendarLateCancellationsCountForAll(t *testing.T) {
	for name, c := range map[string]struct {
		n               int
		user, org, addr func(i int) string
		full            error
	}{
		"organisation":             {100, each("u"), one("o"), each("a"), ErrInviteLimit},
		"organisation and address": {5, each("u"), one("o"), one("a"), ErrInviteLimit},
		"address":                  {20, each("u"), each("o"), one("a"), ErrAddressLimit},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimits(t)
			try := func(i int, method string) (string, error) {
				return l.send(c.user(i), c.org(i), fmt.Sprint("e", i), c.addr(i), method)
			}
			l.want(CalendarNew, nil)(try(0, "REQUEST"))
			for i := range c.n - 1 {
				l.want(CalendarLate, nil)(try(i+1, "CANCEL"))
			}
			l.want("", c.full)(try(c.n, "CANCEL"))
			l.want("", c.full)(try(c.n, "REQUEST"))
			l.want(CalendarCancel, nil)(try(0, "CANCEL")) // the open one is free
			if n, err := l.CalendarInvitesLeft(t.Context(), "w", "o", l.at); err != nil || name == "organisation" && n != 0 {
				t.Fatal(n, err)
			}
			l.at = l.at.Add(24 * time.Hour)
			l.want(CalendarLate, nil)(try(c.n, "CANCEL"))
		})
	}
}

// A repeat of the same message isn't counted twice, and the account's rows go with it.
func TestCalendarCountOnce(t *testing.T) {
	l := newLimits(t)
	l.want(CalendarNew, nil)(l.send("u", "o", "e", "a", "REQUEST"))
	c := CalendarCount{MessageID: l.ids["e"], UserID: "u", Org: "o", Event: "e", Address: "a", Method: "REQUEST", Ends: l.at.Add(time.Hour)}
	for range 5 {
		if kind, _, err := l.CountCalendarSend(t.Context(), c, l.at); err != nil || kind != CalendarNew {
			t.Fatal(kind, err)
		}
	}
	if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != 24 {
		t.Fatal(n, err)
	}
	if n, err := l.UserRows(t.Context(), []string{"u"}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if err := l.PurgeUsers(t.Context(), []string{"u"}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.UserRows(t.Context(), []string{"u"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

// Many guests are invited together: no hourly limit counts calendar mail, and it uses up nobody
// else's hour, but it counts towards the day.
func TestCalendarMailHasNoHourlyLimit(t *testing.T) {
	s := newScheduledStore(t)
	now := time.Now().Unix()
	org := OrgSendLimit{OrgID: "o", Members: []string{"u"}, MessagesPerHour: 2, RecipientsPerDay: 7, ExternalRecipients: 1, ExternalMessagesPerHour: 2, ExternalRecipientsPerDay: 7}
	if dbbackend.Postgres() {
		org.Members = nil // without the tenancy's table only the person's own limits apply
	}
	send := func(id string, want error) {
		t.Helper()
		if _, err := s.AdmitOrgSend(t.Context(), id, "u", 1, 2, 7, org, now); !errors.Is(err, want) {
			t.Fatal(id, err)
		}
	}
	for i := range 5 {
		send(fmt.Sprint(CalendarSendID, i), nil)
	}
	send("native:1", nil)
	send("native:2", nil)
	send("native:3", ErrSendQuota)
	send(CalendarSendID+"over", ErrSendQuota) // seven a day
}

// Giving back a claim gives back its count, but not the count of an attempt that took it over.
func TestCalendarSendReleaseCounts(t *testing.T) {
	s, at := newScheduledStore(t), time.Unix(1_800_000_000, 0)
	slow := CalendarSend{SealedSend: SealedSend{MessageID: "m1", UserID: "u1", Mailbox: "u1", Job: "j1", ExpiresAt: at.Add(time.Hour).Unix()}, Event: "e1"}
	repeat := slow
	left := func(want int) {
		t.Helper()
		if n, err := s.CalendarInvitesLeft(t.Context(), "u1", "o1", at); err != nil || n != want {
			t.Fatal(n, err, "want", want)
		}
	}
	for i, r := range []*CalendarSend{&slow, &repeat} {
		now := at.Add(time.Duration(i) * 2 * time.Minute)
		if got, err := s.ClaimCalendarSend(t.Context(), r, now); err != nil || got != SealedFree {
			t.Fatal(got, err)
		}
		if _, _, err := s.CountCalendarSend(t.Context(), CalendarCount{MessageID: "m1", UserID: "u1", Org: "o1", Event: "e1", Address: "a1", Method: "REQUEST", Ends: at.Add(time.Hour)}, now); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range []CalendarSend{slow, repeat} {
		if err := s.ReleaseCalendarSend(t.Context(), r); err != nil {
			t.Fatal(err)
		}
		left(calendarNewPerPerson - 1 + i)
	}
}

// Ending a lease alone keeps what the message counted: an earlier attempt may still store it. Its
// end, also as replaced, gives the count back.
func TestCalendarSendLeaveKeepsCount(t *testing.T) {
	l := newLimits(t)
	left := func(want int) {
		t.Helper()
		if n, err := l.CalendarInvitesLeft(t.Context(), "u", "o", l.at); err != nil || n != want {
			t.Fatal(n, err, "want", want)
		}
	}
	l.want(CalendarNew, nil)(l.send("u", "o", "e", "a", "REQUEST"))
	left(calendarNewPerPerson - 1)
	rows, err := l.CalendarSends(t.Context(), "u", []string{l.ids["e"]})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.LeaveCalendarSend(t.Context(), rows[l.ids["e"]]); err != nil {
		t.Fatal(err)
	}
	left(calendarNewPerPerson - 1)
	l.end("e", "failed", "superseded")
	left(calendarNewPerPerson)
}

// Only an invitation that left counts as reached, until it ends, and so does a message that comes again.
func TestCalendarInviteReached(t *testing.T) {
	l := newLimits(t)
	want := func(what, id, event string, at time.Time, want bool) {
		t.Helper()
		if got, err := l.CalendarInviteReached(t.Context(), id, event, at); err != nil || got != want {
			t.Errorf("%s: %v %v", what, got, err)
		}
	}
	want("nothing sent", "x", "e", l.at, false)
	l.want(CalendarNew, nil)(l.send("u", "o", "e", "a", "REQUEST"))
	want("it waits", "x", "e", l.at, false)
	want("it comes again", l.ids["e"], "e", l.at, true)
	want("its ID for another event", l.ids["e"], "f", l.at, false)
	l.end("e", "handed_over", "")
	want("it left", "x", "e", l.at, true)
	want("it comes again after its end", l.ids["e"], "e", l.at.Add(48*time.Hour), true)
	want("another event", "x", "f", l.at, false)
	want("the event is over", "x", "e", l.at.Add(48*time.Hour), false)
}
