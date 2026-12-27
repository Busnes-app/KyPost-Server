package tenancy

import (
	"context"
	"encoding/json"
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
	if err := ApplyMailDomains(context.Background(), g.DB, []string{oneCell}, listed, at); err != nil {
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

func TestForgetRestoredEmptiesMailDomains(t *testing.T) {
	g := openCache(t)
	applyDomains(t, g, time.Now(), binding(1, orgOne, "acme.example", DomainVerified, 1))
	if err := ForgetRestored(context.Background(), g.DB); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := g.DB.QueryRow(`SELECT (SELECT count(*) FROM mail_domains) + (SELECT count(*) FROM mail_domain_poll)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows left, %v", n, err)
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
