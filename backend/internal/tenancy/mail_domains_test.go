package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

const oneCell = "eu"

func bindID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func binding(n int, org, domain, state string, rev int64) MailDomain {
	d := MailDomain{ID: bindID(n), Org: org, HomeRegion: oneCell, Domain: domain, State: state, Revision: rev}
	switch state {
	case DomainVerified:
		d.ProofName, d.Proof = "_kcdx."+domain, "kcdx-v1=token"
	case DomainLapsed:
		d.LapsedAt = 1700000000
	case DomainReleasing:
		d.ReleaseAt = 1700000000
	}
	return d
}

func applyDomains(t *testing.T, g *Gate, at time.Time, listed ...MailDomain) {
	t.Helper()
	if err := ApplyMailDomains(context.Background(), g.DB, noFence, []string{oneCell}, listed, at); err != nil {
		t.Fatal(err)
	}
}

// domainStates is every cached binding as "<number> <state> <revision>".
func domainStates(t *testing.T, g *Gate) []string {
	t.Helper()
	rows, err := g.DB.Query(`SELECT id, state, revision FROM mail_domains ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id, state string
		var rev int64
		if err := rows.Scan(&id, &state, &rev); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %d", strings.TrimLeft(id[24:], "0"), state, rev))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func wantDomains(t *testing.T, g *Gate, what string, want ...string) {
	t.Helper()
	if got := domainStates(t, g); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func polledAt(t *testing.T, g *Gate) (at int64) {
	t.Helper()
	if err := g.DB.QueryRow(`SELECT polled_at FROM mail_domain_poll`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestApplyMailDomains(t *testing.T) {
	now := time.Now()
	t.Run("a binding moves through its states", func(t *testing.T) {
		g := openCache(t)
		for i, state := range []string{DomainPending, DomainVerified, DomainLapsed, DomainVerified, DomainReleasing, DomainRemoved} {
			applyDomains(t, g, now, binding(1, orgOne, "acme.example", state, int64(i+1)))
			wantDomains(t, g, state, fmt.Sprintf("1 %s %d", state, i+1))
		}
	})
	t.Run("a stale revision changes nothing, and an equal one can renew the proof", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainRemoved, 9))
		applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 8))
		wantDomains(t, g, "stale", "1 removed 9")
		// Nor does it take the domain from the binding that holds it now.
		applyDomains(t, g, now, binding(3, orgTwo, "acme.example", DomainVerified, 5), binding(1, orgOne, "acme.example", DomainVerified, 8))
		wantDomains(t, g, "stale holder", "1 removed 9", "3 verified 5")
		d := binding(2, orgOne, "other.example", DomainVerified, 10)
		applyDomains(t, g, now, d)
		d.Proof = "kcdx-v1=renewed"
		applyDomains(t, g, now, d)
		var proof string
		if err := g.DB.QueryRow(`SELECT proof FROM mail_domains WHERE id = ?`, d.ID).Scan(&proof); err != nil || proof != d.Proof {
			t.Errorf("proof %q, %v", proof, err)
		}
	})
	t.Run("a binding the read lacks stays, a pending one goes", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 1), binding(2, orgOne, "new.example", DomainPending, 2),
			binding(3, orgOne, "old.example", DomainRemoved, 3))
		applyDomains(t, g, now)
		wantDomains(t, g, "empty answer", "1 verified 1", "3 removed 3")
	})
	t.Run("one holder per domain", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, now, binding(2, orgOne, "acme.example", DomainVerified, 1))
		// The new holder sorts before the old one, so writing in ID order would hit the index.
		applyDomains(t, g, now, binding(2, orgOne, "acme.example", DomainRemoved, 2), binding(1, orgTwo, "acme.example", DomainVerified, 3))
		wantDomains(t, g, "handed over", "1 verified 3", "2 removed 2")
		// The former holder's end was missed: the newer binding still wins, whichever comes first.
		applyDomains(t, g, now, binding(3, orgOne, "acme.example", DomainVerified, 4))
		wantDomains(t, g, "end missed", "1 removed 3", "2 removed 2", "3 verified 4")
		var proof string
		if err := g.DB.QueryRow(`SELECT proof_name || proof FROM mail_domains WHERE id = ?`, bindID(1)).Scan(&proof); err != nil || proof != "" {
			t.Errorf("the loser kept its proof %q, %v", proof, err)
		}
		// A claim on a held domain is no holder.
		applyDomains(t, g, now, binding(4, orgTwo, "acme.example", DomainPending, 5))
		wantDomains(t, g, "claimed", "1 removed 3", "2 removed 2", "3 verified 4", "4 pending 5")
	})
	t.Run("another cell's org has none here", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 1), binding(2, orgTwo, "two.example", DomainVerified, 2))
		moved := binding(1, orgOne, "acme.example", DomainVerified, 3)
		moved.HomeRegion = "ca"
		applyDomains(t, g, now, moved)
		wantDomains(t, g, "moved away", "2 verified 2")
		if err := ApplyForeignOrg(context.Background(), g.DB, suitedir.Org{ID: orgTwo, Status: "active", Revision: 5, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "ca"}); err != nil {
			t.Fatal(err)
		}
		wantDomains(t, g, "recorded as foreign, before any domain poll")
		applyDomains(t, g, now, binding(2, orgTwo, "two.example", DomainVerified, 2))
		wantDomains(t, g, "known as foreign")
	})
	t.Run("an old answer about another cell ends nothing", func(t *testing.T) {
		g := openCache(t)
		if err := apply(t, g, "active", 5, true, `{}`, now); err != nil {
			t.Fatal(err)
		}
		applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 1))
		if err := ApplyForeignOrg(context.Background(), g.DB, suitedir.Org{ID: orgOne, Status: "active", Revision: 4, Enabled: true, HomeRegion: "ca"}); err != nil {
			t.Fatal(err)
		}
		wantDomains(t, g, "a newer answer says it is ours", "1 verified 1")
		// Nor does the next domain poll: no marker says the org is another cell's.
		if is, err := Foreign(context.Background(), g.DB, orgOne); err != nil || is {
			t.Errorf("Foreign = %v %v", is, err)
		}
		applyDomains(t, g, now)
		wantDomains(t, g, "after the next domain poll", "1 verified 1")
	})
	// A slow poll that began before a refresh and ends after it lacks what the refresh found.
	t.Run("an older read changes nothing", func(t *testing.T) {
		g := openCache(t)
		added := binding(1, orgOne, "acme.example", DomainPending, 1)
		applyDomains(t, g, now, added)
		applyDomains(t, g, now.Add(-time.Second), binding(2, orgOne, "old.example", DomainVerified, 2))
		wantDomains(t, g, "older read", "1 pending 1")
		// A newer one does, also over the stamp of a clock that ran ahead.
		applyDomains(t, g, now)
		wantDomains(t, g, "newer read")
		applyDomains(t, g, now.Add(time.Hour), added)
		applyDomains(t, g, now)
		wantDomains(t, g, "after a clock ran ahead")
	})
	t.Run("the poll stamp only moves on", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, now)
		applyDomains(t, g, now.Add(-time.Minute))
		if got := polledAt(t, g); got != now.Unix() {
			t.Errorf("polled at %d, want %d", got, now.Unix())
		}
		// One from a clock that ran ahead is replaced, a small difference is not.
		applyDomains(t, g, now.Add(MailDomainClockSkew))
		applyDomains(t, g, now)
		if got, want := polledAt(t, g), now.Add(MailDomainClockSkew).Unix(); got != want {
			t.Errorf("polled at %d, want %d", got, want)
		}
		applyDomains(t, g, now.Add(time.Hour))
		applyDomains(t, g, now)
		if got := polledAt(t, g); got != now.Unix() {
			t.Errorf("polled at %d after a clock ran ahead, want %d", got, now.Unix())
		}
	})
}

// A deleted org's domains end in the same step as the org, and an answer that was under way
// cannot bring them back. Every other status keeps them.
func TestDeletedOrgLosesItsDomains(t *testing.T) {
	g, now := openCache(t), time.Now()
	acme, two := binding(1, orgOne, "acme.example", DomainVerified, 1), binding(2, orgTwo, "two.example", DomainVerified, 2)
	applyDomains(t, g, now, acme, two)
	for i, status := range []string{"active", "suspended", "deletion_scheduled"} {
		if err := apply(t, g, status, int64(i+1), true, `{}`, now); err != nil {
			t.Fatal(err)
		}
		applyDomains(t, g, now, acme, two)
		wantDomains(t, g, status, "1 verified 1", "2 verified 2")
	}
	if err := apply(t, g, "deleted", 9, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	wantDomains(t, g, "deleted", "2 verified 2")
	applyDomains(t, g, now, acme, two)
	wantDomains(t, g, "listed once more", "2 verified 2")
}

// A domain poll that lands between the statements of an org's deletion, here a trigger just
// before its status is written, brings none of its bindings back.
func TestOrgDeletedDuringADomainPoll(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("SQLite trigger; the statements and their order are the same")
	}
	g, now := openCache(t), time.Now()
	if err := apply(t, g, "active", 1, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := g.DB.Exec(`CREATE TRIGGER poll BEFORE UPDATE ON orgs BEGIN
 INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at)
 VALUES('` + bindID(1) + `', NEW.id, 'acme.example', 'verified', 1, '', '', 0, 0); END`); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, g, "deleted", 2, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	wantDomains(t, g, "after the deletion")
}

// A move that fails at its last step leaves the org as it was, for the next poll to repeat.
func TestForeignOrgIsRecordedAsAWhole(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("SQLite trigger; the transaction is the same")
	}
	g, now := openCache(t), time.Now()
	if err := apply(t, g, "active", 1, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 1))
	if _, err := g.DB.Exec(`CREATE TRIGGER stop BEFORE DELETE ON mail_domains BEGIN SELECT RAISE(ABORT, 'stop'); END`); err != nil {
		t.Fatal(err)
	}
	moved := suitedir.Org{ID: orgOne, Status: "active", Revision: 2, Enabled: true, HomeRegion: "ca"}
	if err := ApplyForeignOrg(context.Background(), g.DB, moved); err == nil {
		t.Fatal("the failed step was not reported")
	}
	if is, err := Foreign(context.Background(), g.DB, orgOne); err != nil || is || !lookup1(t, g).Known {
		t.Errorf("half a move is left: Foreign = %v %v, %+v", is, err, lookup1(t, g))
	}
	if _, err := g.DB.Exec(`DROP TRIGGER stop`); err != nil {
		t.Fatal(err)
	}
	if err := ApplyForeignOrg(context.Background(), g.DB, moved); err != nil {
		t.Fatal(err)
	}
	wantDomains(t, g, "after the next poll")
}

// A restored copy grants nothing until KyIdentity lists the binding again, whatever its
// revision, and keeps only what the feed does not hold.
func TestForgetRestoredDoubtsMailDomains(t *testing.T) {
	g, now := openCache(t), time.Now()
	old := binding(1, orgOne, "acme.example", DomainVerified, 5)
	applyDomains(t, g, now, old)
	again := binding(2, orgOne, "acme.example", DomainVerified, 7)
	gone := old
	gone.State, gone.ProofName, gone.Proof, gone.Revision = DomainRemoved, "", "", 6
	applyDomains(t, g, now, gone, again)
	wantScope(t, g, "before the restore", "acme.example", bindID(1))
	if err := ForgetRestored(context.Background(), g.DB); err != nil {
		t.Fatal(err)
	}
	wantDomains(t, g, "restored", "1 pending 0", "2 pending 0")
	wantScope(t, g, "restored", "acme.example", "")
	if d, polled, err := LookupMailDomain(context.Background(), g.DB, "acme.example"); err != nil || d.State != DomainPending || !polled.Equal(time.Unix(0, 0)) && !polled.IsZero() {
		t.Errorf("restored: %+v at %v, %v", d, polled, err)
	}
	var n int
	if err := g.DB.QueryRow(`SELECT (SELECT count(*) FROM mail_domains WHERE proof <> '' OR proof_name <> '') + (SELECT count(*) FROM mail_domain_poll)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows left, %v", n, err)
	}
	applyDomains(t, g, now, gone, again)
	wantDomains(t, g, "listed again", "1 removed 6", "2 verified 7")
	wantScope(t, g, "listed again", "acme.example", bindID(1))
}

// Who a recipient's domain belongs to: an organisation, nobody here, or not to be told yet.
func TestRecipientDomainScope(t *testing.T) {
	g, now := openCache(t), time.Now()
	want := func(what, scope string, known bool) {
		t.Helper()
		if s, k, err := MailDomainScope(context.Background(), g.DB, "acme.example"); err != nil || s != scope || k != known {
			t.Errorf("%s: %q %t %v, want %q %t", what, s, k, err, scope, known)
		}
	}
	want("never listed", "", true)
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainPending, 1))
	want("not proven yet", "", true)
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 2))
	want("verified", bindID(1), true)
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainLapsed, 3))
	want("lapsed", bindID(1), true)
	if err := ForgetRestored(context.Background(), g.DB); err != nil {
		t.Fatal(err)
	}
	want("restored", bindID(1), false)
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainReleasing, 4))
	want("releasing", "", true)
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainRemoved, 5))
	want("removed", "", true)
}

// wantScope compares the scope a live domain's addresses are found by, "" for a domain that
// has none.
func wantScope(t *testing.T, g *Gate, what, domain, want string) {
	t.Helper()
	live, _, err := LiveMailDomains(context.Background(), g.DB, domain)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, d := range live {
		got = d.Scope
	}
	if got != want || len(live) > 1 {
		t.Errorf("%s: %s has the scope %q (%d rows), want %q", what, domain, got, len(live), want)
	}
}

// An organisation that comes back to its domain in time gets its addresses back; a later one,
// or one after somebody else had the domain, starts afresh.
func TestMailDomainScope(t *testing.T) {
	const domain, elsewhere = "acme.example", "us"
	start := time.Unix(1800000000, 0)
	removed := func(n int, org string, rev int64) MailDomain { return binding(n, org, domain, DomainRemoved, rev) }
	verified := func(n int, org string, rev int64) MailDomain { return binding(n, org, domain, DomainVerified, rev) }
	far := func(d MailDomain) MailDomain { d.HomeRegion = elsewhere; return d }
	for name, tc := range map[string]struct {
		between []MailDomain  // listed with the removal
		after   time.Duration // from the removal to the new binding
		late    []MailDomain  // listed with the new binding
		org     string
		want    string
	}{
		"in time":                         {after: RelinkWithin, org: orgOne, want: bindID(1)},
		"too late":                        {after: RelinkWithin + time.Second, org: orgOne, want: bindID(9)},
		"another organisation":            {after: time.Hour, org: orgTwo, want: bindID(9)},
		"another one in between":          {between: []MailDomain{removed(2, orgTwo, 3)}, after: time.Hour, org: orgOne, want: bindID(9)},
		"another cell's one in between":   {late: []MailDomain{far(removed(2, orgTwo, 3))}, after: time.Hour, org: orgOne, want: bindID(9)},
		"another one that proved nothing": {between: []MailDomain{binding(2, orgTwo, domain, DomainPending, 3)}, after: time.Hour, org: orgOne, want: bindID(1)},
		"its own that proved nothing":     {between: []MailDomain{removed(2, orgOne, 3)}, after: time.Hour, org: orgOne, want: bindID(1)},
		"another one before":              {between: []MailDomain{removed(2, orgTwo, 1)}, after: time.Hour, org: orgOne, want: bindID(1)},
	} {
		t.Run(name, func(t *testing.T) {
			g := openCache(t)
			applyDomains(t, g, start.Add(-time.Hour), verified(1, orgOne, 1))
			wantScope(t, g, "first", domain, bindID(1))
			applyDomains(t, g, start, append(tc.between, removed(1, orgOne, 2))...)
			wantScope(t, g, "removed", domain, "")
			// Listed again and again: the time of the removal stays the first one.
			applyDomains(t, g, start.Add(time.Minute), append(tc.between, removed(1, orgOne, 2))...)
			back := append(slices.Clone(tc.between), removed(1, orgOne, 2))
			applyDomains(t, g, start.Add(tc.after), append(append(back, tc.late...), verified(9, tc.org, 10))...)
			wantScope(t, g, "back", domain, tc.want)
			// It never changes again, and a lapsed domain keeps it.
			applyDomains(t, g, start.Add(tc.after+RelinkWithin), binding(9, tc.org, domain, DomainLapsed, 11))
			wantScope(t, g, "lapsed", domain, tc.want)
			applyDomains(t, g, start.Add(tc.after+RelinkWithin), binding(9, tc.org, domain, DomainReleasing, 12))
			wantScope(t, g, "releasing", domain, "")
		})
	}
	t.Run("twice", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, start, verified(1, orgOne, 1))
		applyDomains(t, g, start, removed(1, orgOne, 2), verified(2, orgOne, 3))
		applyDomains(t, g, start, removed(1, orgOne, 2), removed(2, orgOne, 4), verified(3, orgOne, 5))
		wantScope(t, g, "third binding", domain, bindID(1))
	})
	t.Run("added again before the old one ended", func(t *testing.T) {
		g := openCache(t)
		applyDomains(t, g, start, verified(1, orgOne, 1))
		applyDomains(t, g, start, binding(1, orgOne, domain, DomainReleasing, 2), binding(2, orgOne, domain, DomainPending, 3))
		applyDomains(t, g, start, removed(1, orgOne, 4), verified(2, orgOne, 5))
		wantScope(t, g, "second binding", domain, bindID(1))
	})
}

// A domain that does not work now is dormant for as long as its addresses may come back.
func TestLiveAndDormantMailDomains(t *testing.T) {
	g, now := openCache(t), time.Now()
	const domain = "acme.example"
	want := func(what string, live, dormant int) {
		t.Helper()
		for _, name := range []string{"", domain} {
			l, d, err := LiveMailDomains(t.Context(), g.DB, name)
			if err != nil || len(l) != live || len(d) != dormant || dormant == 1 && (d[0].Scope != bindID(1) || d[0].Org != orgOne) {
				t.Errorf("%s: live %+v, dormant %+v, %v", what, l, d, err)
			}
		}
	}
	for i, tc := range []struct {
		state         string
		live, dormant int
	}{
		{DomainPending, 0, 0}, // never proven: no scope yet
		{DomainVerified, 1, 0},
		{DomainLapsed, 1, 0},
		{DomainPending, 0, 1},
		{DomainReleasing, 0, 1},
		{DomainRemoved, 0, 1},
	} {
		applyDomains(t, g, now, binding(1, orgOne, domain, tc.state, int64(i+1)))
		want(tc.state, tc.live, tc.dormant)
	}
	for dormant, past := range []time.Duration{time.Hour, -time.Hour} {
		if _, err := g.DB.Exec(`UPDATE mail_domains SET removed_at = ? WHERE state = 'removed'`, now.Add(-RelinkWithin-past).Unix()); err != nil {
			t.Fatal(err)
		}
		want("removed "+(RelinkWithin+past).String()+" ago", 0, dormant)
	}
}

// The account holder counts only with the organisation's present revision.
func TestAccountHolder(t *testing.T) {
	g, now, ctx := openCache(t), time.Now(), context.Background()
	holder := func(what, want string, known bool) {
		t.Helper()
		got, err := AccountHolder(ctx, g.DB, orgOne)
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", what, got, err, want)
		}
		live, _, err := LiveMailDomains(ctx, g.DB, "acme.example")
		if err != nil || len(live) != 1 || live[0].Holder != want || live[0].HolderKnown != known || live[0].Org != orgOne {
			t.Errorf("%s: the domain has %+v %v, want the holder %q, known %t", what, live, err, want, known)
		}
	}
	set := func(sub string, rev int64) {
		t.Helper()
		if err := SetHolder(ctx, g.DB, noFence, orgOne, sub, rev); err != nil {
			t.Fatal(err)
		}
	}
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainVerified, 1))
	holder("unknown organisation", "", false)
	if err := apply(t, g, "active", 5, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	holder("not named", "", false)
	set("sub-1", 5)
	holder("named", "sub-1", true)
	set("sub-2", 4)
	holder("an older answer", "sub-1", true)
	if err := apply(t, g, "active", 6, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	holder("a newer revision without a holder yet", "", false)
	set(strings.Repeat("x", 256), 6)
	holder("an unusable one", "", true)
	set("sub-2", 6)
	holder("named again", "sub-2", true)
	set("", 6)
	holder("none any more", "", true)
}

// A database from before the scope and the account holder gets both, once.
func TestMailDomainMigration(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("TestFixedDDLUpgrades")
	}
	g := openCache(t)
	if err := apply(t, g, "active", 5, true, `{}`, time.Now()); err != nil {
		t.Fatal(err)
	}
	if at, err := OrgCursor(context.Background(), g.DB); err != nil || at != 4 {
		t.Fatalf("cursor %d before the upgrade, %v", at, err)
	}
	if _, err := g.DB.Exec(`ALTER TABLE mail_domains DROP COLUMN scope; ALTER TABLE mail_domains DROP COLUMN removed_at;
		ALTER TABLE orgs DROP COLUMN holder; ALTER TABLE orgs DROP COLUMN holder_revision;
		DROP TABLE mail_domain_holds; ALTER TABLE mail_domain_labels DROP COLUMN send_since;
		ALTER TABLE mail_domain_labels DROP COLUMN dmarc_at; ALTER TABLE mail_domain_labels DROP COLUMN dmarc_ok_at`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSQLiteMailDomains(g.DB); err != nil {
			t.Fatal(err)
		}
		if err := migrateSQLiteMailDomainSending(g.DB); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.DB.Exec(`UPDATE mail_domain_labels SET send_since = 0, dmarc_at = 0, dmarc_ok_at = 0`); err != nil {
		t.Error(err)
	}
	applyDomains(t, g, time.Now(), binding(1, orgOne, "acme.example", DomainVerified, 1))
	wantScope(t, g, "migrated", "acme.example", bindID(1))
	// Until the next full read has named every holder, the feed is read from its start.
	if at, err := OrgCursor(context.Background(), g.DB); err != nil || at != 0 {
		t.Errorf("cursor %d, %v", at, err)
	}
}

func feedOf(t *testing.T, answer func(q map[string]string) (int, any)) suitedir.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); !ok || id != "kypost" || secret != "suite-secret" || r.URL.Path != "/api/suite/v1/org-domains" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		q := map[string]string{}
		for k := range r.URL.Query() {
			q[k] = r.URL.Query().Get(k)
		}
		code, body := answer(q)
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return suitedir.Client{Issuer: srv.URL, ClientID: "kypost", ClientSecret: "suite-secret"}
}

func TestListMailDomainsReadsEveryPage(t *testing.T) {
	want := []MailDomain{}
	for i := range 5 {
		// Two entries share a revision: the page boundary between them is by ID.
		want = append(want, binding(i+1, orgOne, fmt.Sprintf("d%d.example", i), DomainVerified, int64(i/2+1)))
	}
	dir := feedOf(t, func(q map[string]string) (int, any) {
		from := 0
		if c := q["cursor"]; c != "" {
			from, _ = strconv.Atoi(c)
		} else if q["since"] != "0" {
			t.Errorf("first page asked with %v", q)
		}
		page, next := want[from:], ""
		if len(page) > 2 {
			page, next = page[:2], strconv.Itoa(from+2)
		}
		return http.StatusOK, map[string]any{"domains": page, "next": next}
	})
	got, err := ListMailDomains(context.Background(), dir)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestListMailDomainsRefusesTheWholeAnswer(t *testing.T) {
	good := binding(1, orgOne, "acme.example", DomainVerified, 1)
	with := func(change func(*MailDomain)) any {
		d := binding(2, orgOne, "b.example", DomainVerified, 2)
		change(&d)
		return map[string]any{"domains": []MailDomain{good, d}}
	}
	for name, body := range map[string]any{
		"no list":            map[string]any{},
		"bad id":             with(func(d *MailDomain) { d.ID = "x" }),
		"bad org":            with(func(d *MailDomain) { d.Org = "ACME" }),
		"no cell":            with(func(d *MailDomain) { d.HomeRegion = "" }),
		"upper case":         with(func(d *MailDomain) { d.Domain = "B.example"; d.ProofName = "_kcdx.B.example" }),
		"one label":          with(func(d *MailDomain) { d.Domain = "example"; d.ProofName = "_kcdx.example" }),
		"trailing dot":       with(func(d *MailDomain) { d.Domain = "b.example."; d.ProofName = "_kcdx.b.example." }),
		"unknown state":      with(func(d *MailDomain) { d.State = "paused"; d.ProofName, d.Proof = "", "" }),
		"no revision":        with(func(d *MailDomain) { d.Revision = 0 }),
		"no proof":           with(func(d *MailDomain) { d.Proof = "" }),
		"proof elsewhere":    with(func(d *MailDomain) { d.ProofName = "_kcdx.evil.example" }),
		"proof at the apex":  with(func(d *MailDomain) { d.ProofName = "b.example" }),
		"proof with a slash": with(func(d *MailDomain) { d.ProofName = "_bad/name.b.example" }),
		"proof with a space": with(func(d *MailDomain) { d.ProofName = "_bad name.b.example" }),
		"empty proof label":  with(func(d *MailDomain) { d.ProofName = "_.b.example" }),
		"long proof label":   with(func(d *MailDomain) { d.ProofName = "_" + strings.Repeat("a", 63) + ".b.example" }),
		"proof below a host": with(func(d *MailDomain) { d.ProofName = "_kcdx.www.b.example" }),
		"proof on removed":   with(func(d *MailDomain) { d.State = DomainRemoved }),
		"lapsed, no date":    with(func(d *MailDomain) { *d = binding(2, orgOne, "b.example", DomainLapsed, 2); d.LapsedAt = 0 }),
		"out of order":       map[string]any{"domains": []MailDomain{binding(2, orgOne, "b.example", DomainVerified, 2), good}},
		"twice":              map[string]any{"domains": []MailDomain{good, good}},
		"never ends":         map[string]any{"domains": []MailDomain{good}, "next": "1"},
	} {
		dir := feedOf(t, func(map[string]string) (int, any) { return http.StatusOK, body })
		if got, err := ListMailDomains(context.Background(), dir); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		} else if strings.Contains(err.Error(), "example") || strings.Contains(err.Error(), orgOne) {
			t.Errorf("%s: the error names a customer: %v", name, err)
		}
	}
	dir := feedOf(t, func(map[string]string) (int, any) { return http.StatusNotFound, map[string]any{} })
	if _, err := ListMailDomains(context.Background(), dir); err == nil {
		t.Error("a 404 counted as an answer")
	}
	// Every state in one good answer.
	all := []MailDomain{}
	for i, s := range []string{DomainPending, DomainVerified, DomainLapsed, DomainReleasing, DomainRemoved} {
		all = append(all, binding(i+1, orgOne, s+".example", s, int64(i+1)))
	}
	dir = feedOf(t, func(map[string]string) (int, any) { return http.StatusOK, map[string]any{"domains": all} })
	if got, err := ListMailDomains(context.Background(), dir); err != nil || !slices.Equal(got, all) {
		t.Errorf("good answer: %v %v", got, err)
	}
}

// The binding that holds a domain answers for it, whatever others say, and the copy's age
// comes with every answer.
func TestLookupMailDomain(t *testing.T) {
	g := openCache(t)
	ctx := context.Background()
	want := func(domain, id, state string, at int64) {
		t.Helper()
		d, polled, err := LookupMailDomain(ctx, g.DB, domain)
		if err != nil || d.ID != id || d.State != state || polled.IsZero() != (at == 0) || at != 0 && polled.Unix() != at {
			t.Errorf("%s: %+v %v %v, want %s %s %d", domain, d, polled, err, id, state, at)
		}
	}
	want("acme.example", "", "", 0)
	now := time.Now()
	for i, state := range []string{DomainVerified, DomainLapsed, DomainReleasing} {
		held := binding(1, orgOne, fmt.Sprintf("held%d.example", i), state, 5)
		held.ID = bindID(10 + i)
		applyDomains(t, g, now, held, binding(20+i, orgTwo, held.Domain, DomainPending, 9), binding(30+i, orgTwo, held.Domain, DomainRemoved, 9))
		want(held.Domain, held.ID, state, now.Unix())
	}
	applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainPending, 1), binding(2, orgTwo, "acme.example", DomainRemoved, 2))
	want("acme.example", bindID(1), DomainPending, now.Unix())
	applyDomains(t, g, now, binding(2, orgTwo, "acme.example", DomainRemoved, 2))
	want("acme.example", bindID(2), DomainRemoved, now.Unix())
	want("www.acme.example", "", "", now.Unix())

	// Strangers choose the domains asked for: an unknown one must not read the whole table.
	if dbbackend.Postgres() {
		return
	}
	var id, parent, unused int
	var plan string
	if err := g.DB.QueryRow(`EXPLAIN QUERY PLAN SELECT id FROM mail_domains WHERE domain = 'x.example'`).Scan(&id, &parent, &unused, &plan); err != nil || !strings.Contains(plan, "mail_domains_domain") {
		t.Errorf("plan %q %v", plan, err)
	}
}

// noFence lets everything pass.
func noFence(ctx context.Context) (context.Context, func(), error) { return ctx, func() {}, nil }

// A binding or a holder changes only under the fence, an unchanged one is written without it, and
// what was decided before the fence is decided again under it.
func TestDomainFence(t *testing.T) {
	g, now, ctx := openCache(t), time.Now(), t.Context()
	taken, held, during := 0, false, func() {}
	hold := func(ctx context.Context) (context.Context, func(), error) {
		taken++
		held = true
		during()
		return ctx, func() { held = false }, nil
	}
	busy := errors.New("busy")
	away := func(context.Context) (context.Context, func(), error) { return nil, nil, busy }
	list := func(hold DomainFence, listed ...MailDomain) error {
		return ApplyMailDomains(ctx, g.DB, hold, []string{oneCell}, listed, now)
	}
	want := func(what string, err error, n int) {
		t.Helper()
		if err != nil || taken != n || held {
			t.Errorf("%s: %v, fence taken %d times, want %d, held %t", what, err, taken, n, held)
		}
	}
	verified := binding(1, orgOne, "acme.example", DomainVerified, 1)
	pending := binding(2, orgOne, "new.example", DomainPending, 2)
	if err := list(away, verified); !errors.Is(err, busy) {
		t.Error("written without the fence", err)
	}
	wantDomains(t, g, "no fence")
	want("new", list(hold, verified, pending), 1)
	want("unchanged", list(hold, verified, pending), 1)
	want("a pending one goes", list(hold, verified), 2)
	during = func() { applyDomains(t, g, now, binding(1, orgOne, "acme.example", DomainRemoved, 9)) }
	want("changed meanwhile", list(hold, binding(1, orgOne, "acme.example", DomainLapsed, 8)), 3)
	wantDomains(t, g, "changed meanwhile", "1 removed 9")

	during = func() {}
	if err := apply(t, g, "active", 5, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	holder := func(hold DomainFence, sub string, rev int64) error {
		return SetHolder(ctx, g.DB, hold, orgOne, sub, rev)
	}
	if err := holder(away, "sub-1", 5); !errors.Is(err, busy) {
		t.Error("a holder without the fence", err)
	}
	want("first holder", holder(hold, "sub-1", 5), 4)
	want("the same", holder(hold, "sub-1", 5), 4)
	want("an older answer", holder(hold, "sub-2", 4), 4)
	if err := apply(t, g, "active", 6, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	want("the same in a newer revision", holder(hold, "sub-1", 6), 4)
	want("another", holder(hold, "sub-2", 6), 5)
	if got, err := AccountHolder(ctx, g.DB, orgOne); err != nil || got != "sub-2" {
		t.Errorf("holder %q %v", got, err)
	}
}

// The sending gateway's list: domains proven now, sorted by bytes, with the time of the copy.
func TestSendingDomainsList(t *testing.T) {
	g, now, ctx := openCache(t), time.Now(), context.Background()
	if domains, polled, err := SendingDomains(ctx, g.DB); err != nil || len(domains) != 0 || !polled.IsZero() {
		t.Fatalf("never read: %v %v %v", domains, polled, err)
	}
	applyDomains(t, g, now)
	if domains, polled, err := SendingDomains(ctx, g.DB); err != nil || domains == nil || len(domains) != 0 || polled.Unix() != now.Unix() {
		t.Fatalf("an empty copy: %v %v %v", domains, polled, err)
	}
	applyDomains(t, g, now.Add(time.Minute),
		binding(1, orgOne, "z.example", DomainVerified, 1), binding(2, orgTwo, "ab.example", DomainVerified, 2), binding(3, orgOne, "a-b.example", DomainVerified, 3),
		binding(4, orgOne, "pending.example", DomainPending, 4), binding(5, orgOne, "lapsed.example", DomainLapsed, 5),
		binding(6, orgOne, "releasing.example", DomainReleasing, 6), binding(7, orgOne, "removed.example", DomainRemoved, 7))
	domains, polled, err := SendingDomains(ctx, g.DB)
	if err != nil || !slices.Equal(domains, []string{"a-b.example", "ab.example", "z.example"}) || polled.Unix() != now.Add(time.Minute).Unix() {
		t.Fatalf("%v %v %v", domains, polled, err)
	}
	if err := apply(t, g, "deleted", 9, true, `{}`, now); err != nil {
		t.Fatal(err)
	}
	if domains, _, err := SendingDomains(ctx, g.DB); err != nil || !slices.Equal(domains, []string{"ab.example"}) {
		t.Fatalf("after an organisation was deleted: %v %v", domains, err)
	}
}
