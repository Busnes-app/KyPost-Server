package ingress

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func calendarPart(owner, id string, size int) *CalendarPart {
	return &CalendarPart{ID: id, Org: "org-a", Owner: owner, Sender: "s-" + id, Domain: "d-" + id, Sealed: []byte(strings.Repeat("x", size))}
}

// acceptPart accepts one mail for a1 that brings part.
func acceptPart(t *testing.T, s *Store, id string, part *CalendarPart) error {
	t.Helper()
	if err := s.Bind(t.Context(), "g", id, "", "a1@example.test"); err != nil {
		t.Fatal(err)
	}
	return s.AcceptSealed(t.Context(), "g", id, "", []byte("m"), map[string]Copy{"a1": {Raw: []byte("c"), Kind: CopyOwner, Calendar: part}})
}

func calendarStore(t *testing.T) *Store {
	return fairStore(t, Limits{MessageBytes: 1 << 20, PayloadBytes: 1 << 30, Records: 4000}, true)
}

func calendarCount(t *testing.T, s *Store, query string, args ...any) (n int) {
	t.Helper()
	if err := s.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const missedOf = `SELECT COALESCE(SUM(n),0) FROM calendar_missed WHERE owner=? AND code=?`

// A part is stored with its mail or not at all, and whatever is wrong with it, the mail is accepted.
func TestCalendarPartNeverRefusesTheMail(t *testing.T) {
	s := calendarStore(t)
	if err := acceptPart(t, s, "one", calendarPart("a1", "p1", 10)); err != nil {
		t.Fatal(err)
	}
	// The same ID breaks the primary key in the middle of the transaction.
	if err := acceptPart(t, s, "two", calendarPart("a1", "p1", 10)); err != nil {
		t.Fatalf("a part that can't be stored refused the mail: %v", err)
	}
	if d, err := s.Get(t.Context(), "g", "two"); err != nil || d.State != "pending" {
		t.Fatal(d.State, err)
	}
	if n := calendarCount(t, s, `SELECT count(*) FROM calendar_parts`); n != 1 {
		t.Fatalf("%d parts", n)
	}
	// A refused mail leaves no part behind.
	if err := s.Bind(t.Context(), "g", "big", "", "a1@example.test"); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptSealed(t.Context(), "g", "big", "", []byte("m"), map[string]Copy{"a1": {Raw: []byte("c"), Kind: CopyOwner, Calendar: calendarPart("a1", "p2", 10)}, "a2": {Raw: []byte("c"), Kind: CopyOwner}}); err == nil {
		t.Fatal("a copy for somebody who isn't bound was accepted")
	}
	if n := calendarCount(t, s, `SELECT count(*) FROM calendar_parts WHERE id='p2'`); n != 0 {
		t.Fatal("a refused mail left its part")
	}
	// Another person's part and single mode are programming errors.
	if err := acceptPart(t, s, "other", calendarPart("a2", "p3", 10)); err == nil {
		t.Fatal("a part for another mailbox was stored")
	}
	single := fairStore(t, Limits{MessageBytes: 1024, PayloadBytes: 4096, Records: 8}, false)
	if err := acceptPart(t, single, "one", calendarPart("a1", "p1", 10)); err == nil {
		t.Fatal("single mode stored a part")
	}
}

// Each bound of contract 4c drops the new part and counts it; the mail and the older parts stay.
func TestCalendarPartBounds(t *testing.T) {
	for name, c := range map[string]struct {
		held int
		size int
		tag  func(i int, p *CalendarPart)
	}{
		"parts":  {maxCalendarParts, 10, func(int, *CalendarPart) {}},
		"bytes":  {8, maxCalendarBytes / 8, func(int, *CalendarPart) {}},
		"sender": {maxCalendarPerSender, 10, func(_ int, p *CalendarPart) { p.Sender = "same" }},
		"domain": {maxCalendarPerDomain, 10, func(_ int, p *CalendarPart) { p.Domain = "same" }},
	} {
		t.Run(name, func(t *testing.T) {
			s := calendarStore(t)
			tx, err := s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			for i := range c.held {
				p := calendarPart("a1", fmt.Sprint("p", i), c.size)
				c.tag(i, p)
				if err := addCalendarPart(t.Context(), tx, p); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if n := calendarCount(t, s, missedOf, "a1", "queue_full"); n != 0 {
				t.Fatalf("%d dropped below the bound", n)
			}
			over := calendarPart("a1", "over", c.size)
			c.tag(0, over)
			if err := acceptPart(t, s, "over", over); err != nil {
				t.Fatal(err)
			}
			if held := calendarCount(t, s, `SELECT count(*) FROM calendar_parts`); held != c.held || calendarCount(t, s, missedOf, "a1", "queue_full") != 1 {
				t.Fatalf("%d held", held)
			}
			// Another person isn't affected.
			other := calendarPart("a2", "other", 10)
			c.tag(0, other)
			tx, err = s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if err := addCalendarPart(t.Context(), tx, other); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if n := calendarCount(t, s, `SELECT count(*) FROM calendar_parts WHERE owner='a2'`); n != 1 {
				t.Fatal("another person's part was dropped")
			}
		})
	}
}

func TestCalendarKeyIsAskedForOnceAndAgain(t *testing.T) {
	s, ctx, now := calendarStore(t), t.Context(), time.Now()
	claim := func(at time.Time) int {
		t.Helper()
		owners, err := s.ClaimCalendarKeys(ctx, at, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(owners)
	}
	if err := acceptPart(t, s, "one", &CalendarPart{Org: "org-a", Owner: "a1", Ask: true}); err != nil {
		t.Fatal(err)
	}
	if claim(now) != 1 || claim(now.Add(time.Minute)) != 0 {
		t.Fatal("not asked for exactly once in 15 minutes")
	}
	// No answer: it is asked for again after the pause.
	now = now.Add(CalendarKeyEvery)
	if claim(now) != 1 {
		t.Fatal("not asked for again")
	}
	// A wish during the request isn't lost to its answer.
	if err := s.WantCalendarKey(ctx, "a1", "org-a"); err != nil {
		t.Fatal(err)
	}
	key := CalendarKey{Owner: "a1", Cell: "c", Account: "acct", Version: 4, Key: []byte("key"), Hash: "hash"}
	if err := s.SetCalendarKey(ctx, key, now); err != nil {
		t.Fatal(err)
	}
	since := now.Unix()
	now = now.Add(CalendarKeyEvery)
	if claim(now) != 1 {
		t.Fatal("a wish during the request was lost")
	}
	key.Version = 5
	if err := s.SetCalendarKey(ctx, key, now); err != nil {
		t.Fatal(err)
	}
	k, err := s.CalendarKeyOf(ctx, "a1")
	if err != nil || k.Org != "org-a" || k.Version != 5 || string(k.Key) != "key" || k.Hash != "hash" || k.Since != since {
		t.Fatalf("%+v %v", k, err)
	}
	if claim(now.Add(24*time.Hour)) != 0 {
		t.Fatal("asked for without a wish")
	}
	if err := s.SetCalendarKey(ctx, CalendarKey{Owner: "a1"}, now); err != nil {
		t.Fatal(err)
	}
	if k, err := s.CalendarKeyOf(ctx, "a1"); err != nil || k.Hash != "" || k.Since != 0 || len(k.Key) != 0 {
		t.Fatalf("%+v %v", k, err)
	}
	// SetCalendarKey never brings back the row of somebody deleted meanwhile.
	if err := s.ForgetCalendar(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCalendarKey(ctx, key, now); err != nil || calendarCount(t, s, `SELECT count(*) FROM calendar_keys`) != 0 {
		t.Fatal("a deleted person has a key again", err)
	}
}

func TestCalendarPartsWaitAndEnd(t *testing.T) {
	s, ctx, now := calendarStore(t), t.Context(), time.Now().Add(time.Second)
	part := calendarPart("a1", "p1", 10)
	part.Invitation = "tag"
	if err := acceptPart(t, s, "one", part); err != nil {
		t.Fatal(err)
	}
	claim := func(at time.Time) *WaitingPart {
		t.Helper()
		p, err := s.ClaimCalendarPart(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := claim(now)
	if p == nil || p.ID != "p1" || p.Owner != "a1" || p.Org != "org-a" || string(p.Sealed) != "xxxxxxxxxx" {
		t.Fatalf("%+v", p)
	}
	if claim(now) != nil || claim(now.Add(59*time.Second)) != nil {
		t.Fatal("a claimed part was handed out twice")
	}
	if p = claim(now.Add(time.Minute)); p == nil || p.Attempts != 1 {
		t.Fatalf("%+v", p)
	}
	if claim(now.Add(2*time.Minute)) != nil {
		t.Fatal("the pause doesn't grow")
	}
	if CalendarPause(0) != time.Minute || CalendarPause(3) != 8*time.Minute || CalendarPause(500) != time.Hour {
		t.Fatal("pauses")
	}
	if err := s.FinishCalendarPart(ctx, *p, "refused"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCalendarPart(ctx, *p, "refused"); err != nil || calendarCount(t, s, missedOf, "a1", "refused") != 1 {
		t.Fatal("not counted exactly once", err)
	}
	if err := acceptPart(t, s, "two", calendarPart("a1", "p2", 10)); err != nil {
		t.Fatal(err)
	}
	if ended, err := s.PruneCalendar(ctx, now.Add(CalendarPartRetention-time.Hour)); err != nil || len(ended) != 0 {
		t.Fatal(ended, err)
	}
	later := now.Add(CalendarPartRetention + time.Second)
	if ended, err := s.PruneCalendar(ctx, later); err != nil || len(ended) != 1 || ended[0] != "p2" {
		t.Fatal(ended, err)
	}
	if calendarCount(t, s, missedOf, "a1", "expired") != 1 || calendarCount(t, s, `SELECT count(*) FROM calendar_invitations`) != 1 {
		t.Fatal("the end wasn't counted, or the invitation went too early")
	}
	if _, err := s.PruneCalendar(ctx, now.Add(calendarInvitationKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CalendarRows(ctx, []string{"a1"}); err != nil || n != 0 {
		t.Fatalf("%d rows outlive their time: %v", n, err)
	}
}

func TestCalendarInvitationsAreBoundedAndForgotten(t *testing.T) {
	s, ctx := calendarStore(t), context.Background()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxCalendarInvitations {
		if _, err := tx.Exec(`INSERT INTO calendar_invitations(owner,tag,seen) VALUES('a1',?,?)`, fmt.Sprint("t", i), time.Now().Unix()-int64(maxCalendarInvitations-i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	part := calendarPart("a1", "p1", 10)
	part.Invitation = "newest"
	if err := acceptPart(t, s, "one", part); err != nil {
		t.Fatal(err)
	}
	if n := calendarCount(t, s, `SELECT count(*) FROM calendar_invitations`); n != maxCalendarInvitations {
		t.Fatalf("%d invitations", n)
	}
	if calendarCount(t, s, `SELECT count(*) FROM calendar_invitations WHERE tag='t0'`) != 0 || calendarCount(t, s, `SELECT count(*) FROM calendar_invitations WHERE tag='newest'`) != 1 {
		t.Fatal("the oldest should have gone")
	}
	if n, err := s.CalendarRows(ctx, []string{"a1", "a2"}); err != nil || n != maxCalendarInvitations+1 {
		t.Fatal(n, err)
	}
	if err := s.ForgetCalendar(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CalendarRows(ctx, []string{"a1"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

// One organisation can't use up the room for the others' parts.
func TestCalendarPartBoundOfAnOrganisation(t *testing.T) {
	s := calendarStore(t)
	add := func(org, owner, id string, size int) {
		t.Helper()
		p := calendarPart(owner, id, size)
		p.Org = org
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := addCalendarPart(t.Context(), tx, p); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 9 {
		add("org-a", fmt.Sprint("a", i), fmt.Sprint("p", i), maxCalendarBytes)
	}
	if held := calendarCount(t, s, `SELECT count(*) FROM calendar_parts`); held != maxCalendarOrg/maxCalendarBytes {
		t.Fatalf("org-a holds %d parts", held)
	}
	if n := calendarCount(t, s, missedOf, "a8", "queue_full"); n != 1 {
		t.Fatalf("%d counted", n)
	}
	add("org-b", "b1", "other", maxCalendarBytes)
	if n := calendarCount(t, s, `SELECT count(*) FROM calendar_parts WHERE org='org-b'`); n != 1 {
		t.Fatal("another organisation's part was dropped")
	}
}
