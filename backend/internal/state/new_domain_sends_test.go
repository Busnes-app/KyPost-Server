package state

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// newDomainSend charges one message of user in org to outside recipients from domain.
func newDomainSend(t *testing.T, s *Store, id, user, org, domain string, recipients int, now int64) (time.Duration, error) {
	t.Helper()
	return s.AdmitOrgSend(t.Context(), id, user, recipients, 1000, 10000, OrgSendLimit{OrgID: org, NewDomain: domain,
		ExternalRecipients: recipients, ExternalMessagesPerHour: 1000, ExternalRecipientsPerDay: 10000}, now)
}

func newDomainUsed(t *testing.T, s *Store, domain string) (n int) {
	t.Helper()
	if err := s.db.QueryRow(`SELECT coalesce(sum(recipients),0) FROM domain_send_ledger WHERE domain=?`, domain).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Everybody who sends from a new domain shares one count, whichever member, organisation or
// replica it is.
func TestNewDomainCapAtomic(t *testing.T) {
	dir := t.TempDir()
	var stores [2]*Store
	for i := range stores {
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stores[i] = s
	}
	now := time.Now().Unix()
	var mu sync.Mutex
	var wg sync.WaitGroup
	admitted := 0
	for i := range 40 {
		wg.Go(func() {
			_, err := newDomainSend(t, stores[i%2], fmt.Sprintf("native:%d", i), fmt.Sprintf("u%d", i), fmt.Sprintf("org%d", i%3), "acme.example", 10, now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				admitted++
			} else if !errors.Is(err, ErrNewDomainQuota) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if used := newDomainUsed(t, stores[0], "acme.example"); admitted != 20 || used != NewDomainRecipientsPerDay {
		t.Fatalf("%d messages went out to %d recipients, want 20 to %d", admitted, used, NewDomainRecipientsPerDay)
	}
	if _, err := newDomainSend(t, stores[0], "native:other", "u1", "org1", "aaa.example", 10, now); err != nil {
		t.Error("another domain:", err)
	}
	if _, err := newDomainSend(t, stores[0], "native:old", "u1", "org1", "", 10, now); err != nil {
		t.Error("after the first week:", err)
	}
}

func TestNewDomainCap(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const d = "acme.example"
	now := time.Now().Unix()
	send := func(id string, n int, at int64) (time.Duration, error) {
		t.Helper()
		return newDomainSend(t, s, id, "u1", "org1", d, n, at)
	}
	want := func(what string, n int) {
		t.Helper()
		if got := newDomainUsed(t, s, d); got != n {
			t.Errorf("%s: %d recipients counted, want %d", what, got, n)
		}
	}
	for i, id := range []string{"native:a", "native:b"} {
		if _, err := send(id, 90, now+int64(i)*600); err != nil {
			t.Fatal(err)
		}
	}
	now += 600
	// 20 are left. A refusal says when the first message leaves the day and counts nothing.
	wait, err := send("native:c", 21, now)
	if !errors.Is(err, ErrNewDomainQuota) || !errors.Is(err, ErrSendQuota) || wait != time.Duration(sendDay-600)*time.Second {
		t.Errorf("over the cap: %v %v", wait, err)
	}
	if wait, _ := send("native:c", 111, now); wait != time.Duration(sendDay)*time.Second {
		t.Errorf("a message that needs both gone waits %v", wait)
	}
	if ok, err := s.SendCharged(t.Context(), "native:c"); ok || err != nil {
		t.Error("a refused message counts for its member:", ok, err)
	}
	want("after a refusal", 180)

	// The same message again, within the hour and after it, counts once, from its last attempt.
	for _, at := range []int64{now + 60, now + 2*sendHour} {
		if _, err := send("native:b", 90, at); err != nil {
			t.Fatal("a retry:", err)
		}
		var last int64
		if err := s.db.QueryRow(`SELECT max(at) FROM domain_send_ledger`).Scan(&last); err != nil || last != at {
			t.Errorf("the retry at %d is counted at %d (%v)", at, last, err)
		}
	}
	// Fewer of its recipients count as outside now; what it had taken stays taken.
	if _, err := send("native:b", 90, now+2*sendHour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdmitOrgSend(t.Context(), "native:b", "u1", 90, 1000, 10000, OrgSendLimit{OrgID: "org1", NewDomain: d, ExternalRecipients: 10, ExternalMessagesPerHour: 1000, ExternalRecipientsPerDay: 10000}, now+2*sendHour); err != nil {
		t.Fatal(err)
	}
	want("after retries", 180)
	if _, err := send("native:c", 110, now+sendDay-600); err != nil {
		t.Error("the first one left the day:", err)
	}
	if _, err := send("native:d", 1, now+sendDay); !errors.Is(err, ErrNewDomainQuota) {
		t.Error("the retried one left the day with its first attempt:", err)
	}

	if _, err := send("native:e", NewDomainRecipientsPerDay+1, now); !errors.Is(err, ErrSendTooLarge) {
		t.Error("a message that never fits:", err)
	}
	if _, err := s.AdmitOrgSend(t.Context(), "native:f", "u9", 1, 100, 100, OrgSendLimit{NewDomain: d, ExternalRecipients: 1, ExternalMessagesPerHour: 1, ExternalRecipientsPerDay: 1}, now); err == nil {
		t.Error("a new domain without an organisation")
	}
}

// A message that another limit refuses, or that isn't the sender's, leaves nothing on the
// domain's count, and mail inside Krotri never counts there.
func TestNewDomainCapWithOtherLimits(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const d = "acme.example"
	now := time.Now().Unix()
	limit := OrgSendLimit{OrgID: "org1", NewDomain: d, ExternalRecipients: 5, ExternalMessagesPerHour: 1, ExternalRecipientsPerDay: 100}
	if _, err := s.AdmitOrgSend(t.Context(), "native:a", "u1", 5, 100, 100, limit, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdmitOrgSend(t.Context(), "native:b", "u1", 5, 100, 100, limit, now); !errors.Is(err, ErrSendQuota) || errors.Is(err, ErrNewDomainQuota) {
		t.Error("over the member's limit:", err)
	}
	if _, err := s.AdmitOrgSend(t.Context(), "native:a", "u2", 50, 100, 100, OrgSendLimit{OrgID: "org1", NewDomain: d, ExternalRecipients: 50, ExternalMessagesPerHour: 1, ExternalRecipientsPerDay: 100}, now); err == nil {
		t.Error("somebody else's message ID was taken")
	}
	if _, err := s.AdmitOrgSend(t.Context(), "native:a", "u1", 5, 100, 100, OrgSendLimit{OrgID: "org1", NewDomain: "beta.example", ExternalRecipients: 5, ExternalMessagesPerHour: 1, ExternalRecipientsPerDay: 100}, now); err != nil {
		t.Error(err)
	}
	// Its charge is a day old and its member's limit is lower now: refused, not taken as paid.
	if _, err := s.AdmitOrgSend(t.Context(), "native:a", "u1", 5, 100, 4, limit, now+sendDay); !errors.Is(err, ErrSendTooLarge) {
		t.Error("an old charge let it through:", err)
	}
	limit.ExternalRecipients = 0
	if _, err := s.AdmitOrgSend(t.Context(), "native:c", "u1", 90, 100, 100, limit, now); err != nil {
		t.Error("inside Krotri:", err)
	}
	if got := newDomainUsed(t, s, d); got != 5 {
		t.Errorf("%d recipients counted, want 5", got)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT count(*) FROM domain_send_ledger WHERE domain=?`, d).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("%d messages counted, want 1 (%v)", rows, err)
	}
}

// The day's old rows go, today's stay.
func TestNewDomainLedgerCleanUp(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for id, at := range map[string]int64{"native:old": now.Unix() - sendDay - 60, "native:new": now.Unix() - sendDay + 3600} {
		if _, err := newDomainSend(t, s, id, id, "org1", "acme.example", 7, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SpendExternalCell(t.Context(), "delivery", 1, 500, 0, now); err != nil {
		t.Fatal(err)
	}
	if got := newDomainUsed(t, s, "acme.example"); got != 7 {
		t.Errorf("%d recipients kept, want 7", got)
	}
	if dbbackend.Postgres() { // the store's clock jumped ahead of the replica's: nothing is over
		if _, err := newDomainSend(t, s, "native:jump", "u", "org1", "jump.example", 7, now.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec(`UPDATE domain_send_ledger SET at=? WHERE id='native:jump'`, now.Unix()-sendDay-60); err != nil {
			t.Fatal(err)
		}
		behind := now.Add(-2 * time.Hour)
		if _, err := s.SpendExternalCell(t.Context(), "jump", 1, 500, 0, behind); err != nil {
			t.Fatal(err)
		}
		s.sesSwept.Store(0)
		if err := s.SweepSES(t.Context(), behind.Unix()); err != nil {
			t.Fatal(err)
		}
		if got := newDomainUsed(t, s, "jump.example"); got != 7 {
			t.Errorf("%d recipients kept after the store's clock jumped, want 7", got)
		}
	}
	// A cell that sends nothing outside any more forgets them too, by the store's clock: on
	// PostgreSQL a replica that is hours ahead forgets nothing early.
	if _, err := newDomainSend(t, s, "native:quiet", "u", "org1", "quiet.example", 7, now.Unix()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		after int64
		want  int
	}{{sendDay - sesSweepEvery, 7}, {sendDay, 0}} {
		clock := now.Unix() + c.after
		if dbbackend.Postgres() { // its clock stands, so the count gets older instead
			if _, err := s.db.Exec(`UPDATE domain_send_ledger SET at=? WHERE id='native:quiet'`, now.Unix()-c.after); err != nil {
				t.Fatal(err)
			}
			clock += 2 * sendHour
		}
		if err := s.SweepSES(t.Context(), clock); err != nil {
			t.Fatal(err)
		}
		if got := newDomainUsed(t, s, "quiet.example"); got != c.want {
			t.Errorf("after %d seconds %d recipients kept, want %d", c.after, got, c.want)
		}
	}
}

// A message charged before, tried again when a limit has become lower than what was charged: it
// waits, and its place on the domain's count ends with its last admitted attempt.
func TestNewDomainRefusedRetryRenewsNothing(t *testing.T) {
	const d = "acme.example"
	now := time.Now().Unix()
	full := OrgSendLimit{OrgID: "org1", Members: []string{"u1"}, NewDomain: d, MessagesPerHour: 10, RecipientsPerDay: 100,
		ExternalRecipients: 5, ExternalMessagesPerHour: 10, ExternalRecipientsPerDay: 100}
	for name, lower := range map[string]func(member *int, org *OrgSendLimit){
		"member":       func(m *int, _ *OrgSendLimit) { *m = 4 },
		"outside":      func(_ *int, o *OrgSendLimit) { o.ExternalRecipientsPerDay = 4 },
		"organisation": func(_ *int, o *OrgSendLimit) { o.RecipientsPerDay = 4 },
		"more outside": func(_ *int, o *OrgSendLimit) { o.ExternalRecipients = 6 },
	} {
		for _, id := range []string{"native:a", "other:a"} {
			t.Run(name+" "+id, func(t *testing.T) {
				s, err := New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				counted := func(want int64) {
					t.Helper()
					var at, n int64
					if err := s.db.QueryRow(`SELECT at, recipients FROM domain_send_ledger WHERE domain=? AND id=?`, d, id).Scan(&at, &n); err != nil || at != want || n != 5 {
						t.Errorf("%d recipients counted at %d, want 5 at %d (%v)", n, at, want, err)
					}
				}
				if _, err := s.AdmitOrgSend(t.Context(), id, "u1", 5, 10, 100, full, now); err != nil {
					t.Fatal(err)
				}
				member, org := 100, full
				lower(&member, &org)
				for _, later := range []int64{60, 2 * sendHour} {
					if later != 60 && name == "more outside" && id == "native:a" {
						continue // charged afresh after an hour, with all its recipients
					}
					if wait, err := s.AdmitOrgSend(t.Context(), id, "u1", 5, 10, member, org, now+later); !errors.Is(err, ErrSendQuota) || errors.Is(err, ErrNewDomainQuota) || wait <= 0 {
						// After an hour a queued message is charged afresh, so one that never fits says so.
						if later == 60 || !errors.Is(err, ErrSendTooLarge) {
							t.Errorf("after %d s: %v %v", later, wait, err)
						}
					}
					counted(now)
				}
				if _, err := s.AdmitOrgSend(t.Context(), id, "u1", 5, 10, 100, full, now+60); err != nil {
					t.Fatal(err)
				}
				counted(now + 60)
			})
		}
	}
}
