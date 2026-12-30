package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func gone(sub, org string, rev int64) suitedir.ErasedSubject {
	return suitedir.ErasedSubject{Sub: sub, OrgID: org, Revision: rev}
}

// purgesOf lists every purge, live or done.
func purgesOf(t *testing.T, db *sql.DB) (scopes []tenancy.PurgeScope) {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT org_id, subject FROM org_purges`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s tenancy.PurgeScope
		if err := rows.Scan(&s.Org, &s.Subject); err != nil {
			t.Fatal(err)
		}
		scopes = append(scopes, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return scopes
}

// erasedList is the org fixture with a KyIdentity that lists erased people, and one reader.
type erasedList struct {
	*orgFixture
	logs *syncBuffer
	idp  *orgsIdP
	at   erasedPosition
	now  time.Time
}

func newErasedList(t *testing.T) *erasedList {
	t.Helper()
	fx, logs := newOrgFixture(t)
	l := &erasedList{orgFixture: fx, logs: logs, idp: newOrgsIdP(t), now: time.Now()}
	pointAtOrgs(t, fx.srv, l.idp, "suite-secret")
	return l
}

// read is one poll; it returns the since of every request it sent.
func (l *erasedList) read(want error) string {
	l.t.Helper()
	if _, err := l.srv.readErased(l.t.Context(), &l.at, l.now); !errors.Is(err, want) {
		l.t.Fatalf("read: %v, want %v", err, want)
	}
	return l.idp.takeAsked()
}

// begun names whose purge is recorded, in order.
func (l *erasedList) begun(want ...string) {
	l.t.Helper()
	got := []string{}
	for _, s := range purgesOf(l.t, l.srv.tenancy) {
		got = append(got, s.Subject)
	}
	slices.Sort(got)
	if !slices.Equal(got, append([]string{}, want...)) {
		l.t.Fatalf("purges of %q, want %q", got, want)
	}
}

func (l *erasedList) asked(got, want string) {
	l.t.Helper()
	if got != want {
		l.t.Fatalf("asked since %q, want %q", got, want)
	}
}

// TestErasedListByTwoServers: both read the list at the same moment, one entry is stored once.
func TestErasedListByTwoServers(t *testing.T) {
	dbbackend.RequirePostgres(t)
	l := newErasedList(t)
	b := replicaOf(t, l.srv)
	b.useTenancy(l.srv.tenancy, staffOrg)
	l.srv.UseSharedState(l.srv.globalStore)
	b.UseSharedState(b.globalStore)
	l.idp.setErased(gone("member-a2", orgA, 1), gone("member-b", orgB, 2))
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		srv := []*Server{l.srv, b}[i%2]
		wg.Go(func() { _, errs[i] = srv.readErased(t.Context(), new(erasedPosition), l.now) })
	}
	wg.Wait()
	check(l.orgFixture, errors.Join(errs...))
	l.begun("member-a2", "member-b")
}

// TestErasedListPosition: the position moves past recorded entries only, a poll without news
// needs one request and no database, and KyIdentity down costs one request per poll.
func TestErasedListPosition(t *testing.T) {
	l := newErasedList(t)
	poll := func() string {
		l.srv.pollErased(t.Context(), &l.at, l.now)
		return l.idp.takeAsked()
	}
	const unread = "the list of erased people not read"
	l.idp.set(http.StatusServiceUnavailable)
	l.logs.take()
	l.asked(poll(), "0")
	l.asked(poll(), "0")
	if out := l.logs.take(); strings.Count(out, unread) != 2 {
		t.Fatal("KyIdentity down:", out)
	}

	l.idp.set(0)
	l.idp.setErased(gone("member-a2", orgA, 3))
	l.asked(l.read(nil), "0")
	l.begun("member-a2")

	db := l.srv.tenancy
	l.srv.tenancy = nil // a poll without news would panic here if it read anything
	l.asked(l.read(nil), "2")
	l.srv.tenancy = db

	l.idp.setErased(gone("member-a2", orgA, 3), gone("member-b", orgB, 8))
	l.idp.set(http.StatusServiceUnavailable)
	l.asked(poll(), "2")
	l.begun("member-a2")
	l.idp.set(0)
	l.asked(l.read(nil), "2")
	l.begun("member-a2", "member-b")
	l.asked(l.read(nil), "7")
	if _, err := l.srv.users.Get(l.a.ID); err != nil {
		t.Fatal("somebody not on the list:", err)
	}
}

// TestErasedListOverSeveralPages: more people than one page holds; none is left out.
func TestErasedListOverSeveralPages(t *testing.T) {
	l := newErasedList(t)
	setOrg(t, l.srv.tenancy, orgB, "deleted", false, `{}`) // whose people need nothing of their own
	var list []suitedir.ErasedSubject
	for rev := int64(1); rev <= 1001; rev++ {
		list = append(list, gone("somebody", orgB, rev))
	}
	l.idp.setErased(append(list, gone("member-a2", orgA, 1002))...)
	l.asked(l.read(nil), "0 500 1000")
	l.begun("member-a2")
	l.asked(l.read(nil), "1001")
}

// TestErasedListThatStartsAgain: after a restore of KyIdentity its list begins again, goes
// backwards or is numbered higher. The next poll but one reads all of it, so nobody is skipped,
// and nobody who is not on it is erased.
func TestErasedListThatStartsAgain(t *testing.T) {
	for name, list := range map[string][]suitedir.ErasedSubject{
		"backwards":           {gone("member-b", orgB, 2)},
		"backwards, and both": {gone("member-b", orgB, 2), gone("member-a2", orgA, 4)},
		"higher revisions":    {gone("member-b", orgB, 5), gone("member-a2", orgA, 20)},
		"the same revision":   {gone("member-b", orgB, 9)},
	} {
		t.Run(name, func(t *testing.T) {
			l := newErasedList(t)
			l.idp.setErased(gone("member-a2", orgA, 9))
			l.asked(l.read(nil), "0")
			l.idp.setErased()
			l.asked(l.read(nil), "8") // an empty list erases nobody
			l.asked(l.read(nil), "0")
			l.begun("member-a2")
			l.at = erasedPosition{last: gone("member-a2", orgA, 9), fullAt: l.now}
			l.idp.setErased(list...)
			l.asked(l.read(nil), "8")
			l.begun("member-a2")
			l.asked(l.read(nil), "0")
			l.begun("member-a2", "member-b")
			if _, err := l.srv.users.Get(l.a.ID); err != nil {
				t.Fatal("a living account:", err)
			}
		})
	}
}

// TestErasedListIsReadInFullEveryDay finds an entry that was not listed for Mail before.
func TestErasedListIsReadInFullEveryDay(t *testing.T) {
	l := newErasedList(t)
	l.idp.setErased(gone("member-a2", orgA, 9))
	l.read(nil)
	l.idp.setErased(gone("member-b", orgB, 3), gone("member-a2", orgA, 9))
	l.now = l.now.Add(erasedFullRead - time.Second)
	l.asked(l.read(nil), "8")
	l.begun("member-a2")
	l.now = l.now.Add(time.Second)
	l.asked(l.read(nil), "0")
	l.begun("member-a2", "member-b")
	l.asked(l.read(nil), "8")
}

// TestErasedListGoesOnPastAStuckEntry: an erasure that cannot start is not skipped, and those
// after it do not wait.
func TestErasedListGoesOnPastAStuckEntry(t *testing.T) {
	const orgC = "cccccccc-3333-4333-8333-cccccccccccc" // which the org poll has not brought yet
	l := newErasedList(t)
	l.idp.setErased(gone("member-a2", orgA, 1), gone("early", orgC, 2), gone("member-b", orgB, 3))
	l.asked(l.read(errErasedOrgUnknown), "0")
	l.begun("member-a2", "member-b")
	l.logs.take()
	l.srv.pollErased(t.Context(), &l.at, l.now)
	l.asked(l.idp.takeAsked(), "2") // it waits, and the position went on
	out := l.logs.take()
	if !strings.Contains(out, "an erased person's purge cannot start") || !strings.Contains(out, `"2"`) {
		t.Error("the log line:", out)
	}

	// With KyIdentity down it still waits; with a new entry both are tried.
	l.idp.set(http.StatusServiceUnavailable)
	l.srv.pollErased(t.Context(), &l.at, l.now)
	l.idp.set(0)
	l.idp.setErased(gone("member-a2", orgA, 1), gone("early", orgC, 2), gone("member-b", orgB, 3), gone("later", orgB, 4))
	l.read(errErasedOrgUnknown)
	l.begun("later", "member-a2", "member-b")
	setOrg(t, l.srv.tenancy, orgC, "active", true, `{}`)
	l.asked(l.read(nil), "3")
	l.begun("early", "later", "member-a2", "member-b")
	if len(l.at.waiting) != 0 {
		t.Fatal("somebody still waits", l.at.waiting)
	}
}

// TestErasedListGoesOnFromAStuckEntryPastOneCall: a first entry that cannot start keeps nobody
// behind the 100 pages of one call waiting for good, and a restore read goes on with the next
// poll and is recorded only when it has seen the end and nobody waits. The pages are small, so
// that 100 of them hold 500 entries.
func TestErasedListGoesOnFromAStuckEntryPastOneCall(t *testing.T) {
	const orgC = "cccccccc-3333-4333-8333-cccccccccccc"
	l := newErasedList(t)
	setOrg(t, l.srv.tenancy, orgB, "deleted", false, `{}`) // whose people need nothing of their own
	list := []suitedir.ErasedSubject{gone("early", orgC, 1)}
	for rev := int64(2); rev <= 1001; rev++ {
		list = append(list, gone("somebody", orgB, rev))
	}
	l.idp.setErased(append(list, gone("member-a2", orgA, 1002))...)
	l.idp.page = 5
	requests := func(asked string) int { return len(strings.Fields(asked)) }
	for range 3 {
		if n := requests(l.read(errErasedOrgUnknown)); n > 100 {
			t.Fatal(n, "requests in one poll")
		}
	}
	l.begun("member-a2")

	restore, epoch := new(erasedPosition), "epoch-of-this-hold"
	l.idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgDeleted, 6), listed(orgC, suitedir.OrgActive, 7))
	for poll := 1; ; poll++ {
		check(l.orgFixture, l.srv.restoreReads(t.Context(), epoch, restore, l.now))
		if n := requests(l.idp.takeAsked()); n > 200 {
			t.Fatal(n, "requests in one restore poll")
		}
		read, err := tenancy.RestoreRead(t.Context(), l.srv.tenancy, epoch)
		check(l.orgFixture, err)
		if read != (poll == 2) {
			t.Fatal("recorded", read, "after poll", poll)
		}
		if read {
			break
		}
	}
	l.begun("early", "member-a2")
}

// TestErasedListWithManyWaiting: one read tries a bounded number again, the longest untried
// first, and does not say that it is done before everybody was tried.
func TestErasedListWithManyWaiting(t *testing.T) {
	const orgC = "cccccccc-3333-4333-8333-cccccccccccc"
	l := newErasedList(t)
	l.at.fullAt = l.now
	for i := range 2*erasedRetries + 1 {
		org := staffOrg // whose people need nothing
		if i == 0 {
			org = orgC // not known yet
		}
		l.at.waiting = append(l.at.waiting, gone("somebody", org, int64(i+1)))
	}
	for _, want := range []struct {
		err     error
		more    bool
		waiting int
	}{{errErasedOrgUnknown, true, erasedRetries + 2}, {nil, true, 2}, {errErasedOrgUnknown, false, 1}} {
		more, err := l.srv.readErased(t.Context(), &l.at, l.now)
		if !errors.Is(err, want.err) || more != want.more || len(l.at.waiting) != want.waiting {
			t.Fatalf("more %v, %d wait, %v; want %+v", more, len(l.at.waiting), err, want)
		}
	}

	if dbbackend.OnPostgresTest() { // one read's largest query
		orgs := make([]string, 50_000+erasedRetries)
		for i := range orgs {
			orgs[i] = strconv.Itoa(i)
		}
		_, _, err := tenancy.HandOverMembers(t.Context(), l.srv.tenancy, nil, orgs)
		check(l.orgFixture, err)
	}
}

// TestErasedListAfterARestoreOfTheRunningPoller: a restore takes back what was recorded, so
// the poller that had read the list reads it from the start under the hold.
func TestErasedListAfterARestoreOfTheRunningPoller(t *testing.T) {
	px := newPurgeFixture(t)
	idp := newOrgsIdP(t)
	pointAtOrgs(t, px.srv, idp, "suite-secret")
	idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6))
	idp.setErased(gone("member-a2", orgA, 5))
	was := orgPollInterval
	orgPollInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait(); orgPollInterval = was }()
	wg.Go(func() { px.srv.StartOrgPoller(ctx) })
	wait := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); !done(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("never:", what)
			}
		}
	}
	wait("a poll that goes on from the entry", func() bool { return strings.HasSuffix(idp.takeAsked(), "4") })

	epoch := heldAfterRestore(t, px)
	asked := ""
	wait("a restore read recorded", func() bool {
		asked += " " + idp.takeAsked()
		read, err := tenancy.RestoreRead(t.Context(), px.db, epoch)
		check(px.orgFixture, err)
		return read
	})
	asked += " " + idp.takeAsked()
	if !slices.Contains(strings.Fields(asked), "0") {
		t.Fatal("the list was not read from the start under the hold:", asked)
	}
	if scopes := purgesOf(t, px.db); !slices.Contains(scopes, tenancy.PurgeScope{Org: orgA, Subject: "member-a2"}) {
		t.Fatal("purges after the restore:", scopes)
	}

	// Nobody has released the hold yet, and the list is still read.
	// Staff confirmed that nobody but member-b had access to their other mailbox.
	check(px.orgFixture, tenancy.SetMailboxMembers(t.Context(), px.db, px.b.extra, nil))
	idp.setErased(gone("member-a2", orgA, 5), gone("member-b", orgB, 7))
	wait("the purge of somebody listed after the restore read", func() bool {
		return slices.Contains(purgesOf(t, px.db), tenancy.PurgeScope{Org: orgB, Subject: "member-b"})
	})
	if _, held := px.srv.heldEpoch(); !held {
		t.Fatal("the hold is gone")
	}
}

// TestErasedListOfAnotherIssuer: the same subject under another issuer is another person, with
// an account or only a binding, and in the listed person's org too.
func TestErasedListOfAnotherIssuer(t *testing.T) {
	l := newErasedList(t)
	settings := l.srv.ssoStore.Load()
	settings.IssuerURL = "https://new-idp.example"
	check(l.orgFixture, l.srv.ssoStore.Save(settings))
	pointAtOrgs(t, l.srv, l.idp, "suite-secret")
	check(l.orgFixture, tenancy.BindSubject(t.Context(), l.srv.tenancy, "https://idp.example", "bound-only", orgA))
	for _, living := range []string{"member-a2", "bound-only"} {
		l.at = erasedPosition{}
		l.idp.setErased(gone(living, orgA, 1), gone("of-the-new-issuer", orgB, 2))
		l.read(errErasedOtherIssuer)
		l.begun("of-the-new-issuer")
		if org, err := tenancy.SubjectOrg(t.Context(), l.srv.tenancy, settings.IssuerURL, living); err != nil || org != "" {
			t.Fatal("a refused entry was bound", org, err)
		}
		// Nor does a restore's read take them; its hold stays.
		if err := l.srv.restoreReads(t.Context(), "epoch-"+living, new(erasedPosition), l.now); !errors.Is(err, errErasedOtherIssuer) {
			t.Fatal("restore read:", err)
		}
		l.begun("of-the-new-issuer")
	}
	living := func() {
		t.Helper()
		if u, err := l.srv.users.Get(l.other.ID); err != nil || !u.Active {
			t.Fatal("a living account of another issuer:", u.Active, err)
		}
	}
	living()

	// With an account under each issuer nobody can tell whose rows a purge would take.
	_, err := l.srv.users.CreateSSOUserIssuer(settings.IssuerURL, "second", users.RoleUser, "member-a2", "", "", orgA)
	if errors.Is(err, users.ErrSSOSubTaken) {
		return // accounts in users.json: one for each subject
	}
	check(l.orgFixture, err)
	l.at = erasedPosition{}
	l.idp.setErased(gone("member-a2", orgA, 1))
	l.read(errErasedOtherIssuer)
	l.begun("of-the-new-issuer")
	living()
}

// TestErasedListByOrg: what each kind of org makes of an entry. One that contradicts the org a
// subject is bound to erases nobody.
func TestErasedListByOrg(t *testing.T) {
	const orgC, orgD = "cccccccc-3333-4333-8333-cccccccccccc", "dddddddd-4444-4444-8444-dddddddddddd"
	l := newErasedList(t)
	ctx, srv := t.Context(), l.srv
	elsewhere := listed(orgC, suitedir.OrgActive, 9)
	elsewhere.HomeRegion = "another-cell"
	l.idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6), elsewhere)
	check(l.orgFixture, srv.pollOrgs(ctx, l.now))

	l.idp.setErased(gone("staff", staffOrg, 1), gone("far", orgC, 2))
	l.read(nil)
	l.begun()
	if l.at.last.Revision != 2 {
		t.Fatal("position", l.at.last.Revision)
	}

	l.idp.setErased(gone("far", orgC, 2), gone("early", orgD, 3))
	l.read(errErasedOrgUnknown)
	l.begun()
	if len(l.at.waiting) != 1 {
		t.Fatal("an entry of an org nobody knows yet does not wait", l.at.waiting)
	}
	setOrg(t, srv.tenancy, orgD, "deleted", false, `{}`)
	l.read(nil)
	l.begun()
	if len(l.at.waiting) != 0 {
		t.Fatal("an entry of a deleted org waits", l.at.waiting)
	}

	l.logs.take()
	// One has an account in org B, the other only the binding, as after a cut-short set-up.
	check(l.orgFixture, tenancy.BindSubject(ctx, srv.tenancy, srv.ssoStore.Load().IssuerURL, "bound-only", orgB))
	for _, living := range []string{"member-b", "bound-only"} {
		l.at = erasedPosition{}
		l.idp.setErased(gone("early", orgD, 3), gone(living, orgA, 4))
		l.read(errErasedElsewhere)
		l.begun()
		if out := l.logs.take(); !strings.Contains(out, "org binding refused") {
			t.Error("the refusal is not logged:", out)
		}
	}
	if u, err := srv.users.Get(l.b.ID); err != nil || !u.Active || u.OrgID != orgB {
		t.Fatal("a living account of another org:", u.Active, u.OrgID, err)
	}

	// Somebody of whom Mail never heard: a late message makes no account for them.
	l.at = erasedPosition{}
	l.idp.setErased(gone("early", orgD, 3), gone("never-seen", orgA, 5))
	l.read(nil)
	l.begun("never-seen")
	postDirectory(t, srv, testSyncKey, "user.created", "ev-late", 1, orgUser("never-seen", orgA, true))
	if _, err := srv.users.GetBySSOSub("never-seen"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("a late message made an account for an erased person:", err)
	}
}

// TestLateMessageAfterTheErasedList: the lost user.erased arrives after all, and so does an
// older update. Neither starts a second erasure nor gives access back.
func TestLateMessageAfterTheErasedList(t *testing.T) {
	px := newPurgeFixture(t)
	bound := px.srv.ssoStore.Load()
	idp := newOrgsIdP(t)
	pointAtOrgs(t, px.srv, idp, "suite-secret")
	idp.setErased(gone("member-a2", orgA, 1))
	_, err := px.srv.readErased(t.Context(), new(erasedPosition), time.Now())
	check(px.orgFixture, err)
	check(px.orgFixture, px.srv.ssoStore.Save(bound))
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))

	postDirectory(t, px.srv, testSyncKey, "user.updated", "ev-older", 2, orgUser("member-a2", orgA, true))
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-late", 3, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal("the late user.erased:", w.Code, w.Body)
	}
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	if _, err := px.srv.users.GetBySSOSub("member-a2"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("the account came back:", err)
	}
	if scopes := purgesOf(t, px.db); len(scopes) != 1 {
		t.Fatal("purges", scopes)
	}
	px.noProfile("member-a2")
	if px.orgDigest(px.b) != px.bDigest {
		t.Error("another org changed")
	}
}
