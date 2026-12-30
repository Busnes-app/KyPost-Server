package tenancy

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dnscheck"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

const dmarcName = "_dmarc.acme.example"

func (f *keeperFixture) policy(record string) {
	f.zone.public[dmarcName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{record}, TTL: time.Minute}
}

func (f *keeperFixture) paid() {
	f.exec(`UPDATE orgs SET external_send_revision = revision, external_send = 'ramp', external_send_since = ? WHERE id = ?`, f.now.Unix()-1, orgOne)
}

// maySend brings binding 1 to a state in which it may send.
func (f *keeperFixture) maySend() {
	f.Helper()
	f.policy("v=DMARC1; p=reject")
	f.signs()
	f.paid()
}

func (f *keeperFixture) grant() (SendGrant, error) {
	return f.k.SendGrant(f.Context(), "acme.example", orgOne, []string{oneCell})
}

func TestSendGrant(t *testing.T) {
	f := newKeeper(t)
	f.maySend()
	g, err := f.grant()
	if err != nil {
		t.Fatal(err)
	}
	if g.Binding != bindID(1) || g.Scope == "" || g.Key.Domain != "acme.example" || g.Key.State != mailmsg.DKIMActive || g.Key.Selector != "k1" {
		t.Errorf("grant %s %s %s %s", g.Binding, g.Scope, g.Key.Domain, g.Key.Selector)
	}
	if left := g.Until.Sub(f.now); left <= 0 || left > checkCounts-sendTime {
		t.Error("it counts for", left)
	}
	// The first piece of evidence to run out ends it, whichever that is.
	until := func(what string, want time.Duration) {
		t.Helper()
		if g, err := f.grant(); err != nil || g.Until.Sub(f.now).Round(time.Second) != want {
			t.Errorf("%s: it counts until %v, want %v from now (%v)", what, g.Until, want, err)
		}
	}
	f.exec(`UPDATE mail_domain_keys SET checked_at = ? WHERE selector = 'k3'`, f.now.Unix()-120)
	until("an unused CNAME", checkCounts-120*time.Second-sendTime)
	f.exec(`UPDATE mail_domain_labels SET dmarc_ok_at = ?`, f.now.Add(time.Minute+sendTime-dmarcCounts).Unix())
	until("DMARC", time.Minute)

	for name, tc := range map[string]struct {
		set  func(f *keeperFixture)
		gone bool
	}{
		"lapsed":        {set: func(f *keeperFixture) { f.domain(DomainLapsed, 2) }},
		"pending":       {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domains SET state = 'pending'`) }},
		"releasing":     {set: func(f *keeperFixture) { f.domain(DomainReleasing, 2) }, gone: true},
		"removed":       {set: func(f *keeperFixture) { f.domain(DomainRemoved, 2) }, gone: true},
		"another org's": {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domains SET org_id = ?`, orgTwo) }, gone: true},
		"no label yet":  {set: func(f *keeperFixture) { f.exec(`DELETE FROM mail_domain_labels`) }},
		"no keys":       {set: func(f *keeperFixture) { f.exec(`DELETE FROM mail_domain_keys`) }},
		"staff hold":    {set: func(f *keeperFixture) { _ = f.k.HoldSending(f.Context(), bindID(1), true) }},
		"held keys":     {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET held = 'restored'`) }},
		"restored":      {set: func(f *keeperFixture) { _ = ForgetRestored(f.Context(), f.g.DB) }},
		"reset":         {set: func(f *keeperFixture) { _ = f.k.Reset(f.Context(), bindID(1)) }},
		"not paid":      {set: func(f *keeperFixture) { f.exec(`UPDATE orgs SET external_send = ''`) }},
		"a grant": {set: func(f *keeperFixture) {
			f.exec(`UPDATE orgs SET external_send = 'granted', external_send_since = ?`, f.now.Add(24*time.Hour).Unix())
		}},
		"suspended": {set: func(f *keeperFixture) { f.org("suspended", 5, true) }},
		"old proof": {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET proof_ok_at = proof_ok_at - 400`) }},
		"no proof":  {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET proof_ok_at = 0`) }},
		"old key check": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET ok_at = ok_at - 400 WHERE state = 'active'`)
		}},
		"wrong key": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET key_check = 'wrong' WHERE state = 'active'`)
		}},
		"one CNAME missing": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET delegation = 'missing' WHERE selector = 'k3'`)
		}},
		"one CNAME old": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET checked_at = checked_at - 400 WHERE selector = 'k3'`)
		}},
		"no time left to send": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_keys SET checked_at = ? WHERE selector = 'k3'`, f.now.Add(sendTime-checkCounts).Unix())
		}},
		"cache wait":        {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domain_keys SET ready_at = ?`, f.now.Unix()+1) }},
		"key does not open": {set: func(f *keeperFixture) { f.k.Wrap = make([]byte, 32) }},
		"another suffix":    {set: func(f *keeperFixture) { f.k.Suffix = "dkim.other.example" }},
		"no DMARC policy":   {set: func(f *keeperFixture) { f.exec(`UPDATE mail_domain_labels SET dmarc_ok_at = 0`) }},
		"old DMARC evidence": {set: func(f *keeperFixture) {
			f.exec(`UPDATE mail_domain_labels SET dmarc_ok_at = ?`, f.now.Add(-dmarcCounts).Unix())
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newKeeper(t)
			f.maySend()
			if _, err := f.grant(); err != nil {
				t.Fatal("not ready before:", err)
			}
			tc.set(f)
			want := ErrDomainWaits
			if tc.gone {
				want = ErrDomainGone
			}
			g, err := f.grant()
			if !errors.Is(err, want) || g.Key.Private != nil {
				t.Errorf("%v, want %v", err, want)
			}
			if err != nil && (strings.Contains(err.Error(), "acme") || strings.Contains(err.Error(), orgOne)) {
				t.Error("the error names the customer:", err)
			}
		})
	}
	for name, ask := range map[string]func() (SendGrant, error){
		"another org": func() (SendGrant, error) {
			return f.k.SendGrant(t.Context(), "acme.example", orgTwo, []string{oneCell})
		},
		"no org": func() (SendGrant, error) { return f.k.SendGrant(t.Context(), "acme.example", "", []string{oneCell}) },
		"unknown domain": func() (SendGrant, error) {
			return f.k.SendGrant(t.Context(), "sub.acme.example", orgOne, []string{oneCell})
		},
	} {
		if _, err := ask(); !errors.Is(err, ErrDomainGone) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.k.SendGrant(t.Context(), "acme.example", orgOne, []string{"other"}); !errors.Is(err, ErrDomainWaits) {
		t.Error("another cell's domain:", err)
	}
}

// Every replica judges by the store's clock: one that is hours off neither takes old evidence
// nor refuses fresh one, and the grant ends at the right moment of its own time.
func TestSendGrantStoreClock(t *testing.T) {
	for _, skew := range []time.Duration{0, -4 * time.Minute, 4 * time.Minute} {
		f := newKeeper(t)
		f.maySend()
		began := time.Now()
		seen := func(ago time.Duration) {
			at := began.Add(skew - ago).Unix()
			f.exec(`UPDATE orgs SET polled_at = ?, external_send = 'plan'`, at)
			f.exec(`UPDATE mail_domain_labels SET proof_ok_at = ?, dmarc_ok_at = ?`, at, at)
			f.exec(`UPDATE mail_domain_keys SET checked_at = ?, ready_at = 1`, at)
			f.exec(`UPDATE mail_domain_keys SET ok_at = ? WHERE state = 'active'`, at)
		}
		k, err := f.k.follow(began, began.Add(skew))
		if err != nil {
			t.Fatal(skew, err)
		}
		f.k = k
		seen(time.Minute)
		g, err := f.grant()
		if err != nil {
			t.Fatal(skew, err)
		}
		if left, want := time.Until(g.Until), checkCounts-time.Minute-sendTime; left > want || left < want-20*time.Second {
			t.Errorf("%v: %v left, want about %v", skew, left, want)
		}
		// Printed with m=, so a step of the system's time doesn't move it.
		if skew == 0 && !strings.Contains(g.Until.String(), "m=") {
			t.Error("not on the monotonic clock:", g.Until)
		}
		for what, ago := range map[string]time.Duration{"old": checkCounts, "from the future": -clockSlack - 15*time.Second} {
			seen(ago)
			if _, err := f.grant(); !errors.Is(err, ErrDomainWaits) {
				t.Errorf("%v: evidence %s: %v", skew, what, err)
			}
		}
	}
	for _, column := range []string{"mail_domain_labels SET proof_ok_at", "mail_domain_labels SET dmarc_ok_at", "mail_domain_keys SET ok_at", "mail_domain_keys SET checked_at"} {
		f := newKeeper(t)
		f.maySend()
		f.exec(`UPDATE `+column+` = ? WHERE org_id = ?`, f.now.Add(time.Hour).Unix(), orgOne)
		if _, err := f.grant(); !errors.Is(err, ErrDomainWaits) {
			t.Errorf("%s in the future: %v", column, err)
		}
		// It holds the next check up no longer than an old one would.
		f.exec(`UPDATE mail_domain_labels SET checked_at = ?, dmarc_at = ?`, f.now.Add(time.Hour).Unix(), f.now.Add(time.Hour).Unix())
		f.pass()
		if _, err := f.grant(); err != nil {
			t.Errorf("%s: not looked at again: %v", column, err)
		}
	}
	// Clocks this far apart say that one jumped, and a jump must not end a day or a week early.
	for _, skew := range []time.Duration{ClocksApart + time.Minute, -ClocksApart - time.Minute, 25 * time.Hour} {
		if k, err := (DomainKeeper{}).follow(time.Now(), time.Now().Add(skew)); !errors.Is(err, errClocksApart) || k.now != nil {
			t.Errorf("%v apart: %v", skew, err)
		}
	}
	// The clock itself, as the server uses it.
	k, err := DomainKeeper{DB: newKeeper(t).g.DB}.onStoreClock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(k.now()); d.Abs() > 2*time.Second || k.skew.Abs() > 2*time.Second || !dbbackend.Postgres() && k.skew != 0 {
		t.Errorf("the store's clock is off by %v, skew %v", d, k.skew)
	}
}

// What DNS said is as old as the question, however long the process stood still after it.
func TestDomainKeeperEvidenceAge(t *testing.T) {
	f := newKeeper(t)
	f.maySend()
	f.now = f.now.Add(dmarcEvery)
	asked := f.now
	f.zone.onTXT = func() { f.now = f.now.Add(time.Minute) }
	if err := f.k.check(t.Context(), f.due()); err != nil {
		t.Fatal(err)
	}
	if proof, policy := f.num("l.proof_ok_at"), f.num("l.dmarc_ok_at"); proof != asked.Unix() || policy != asked.Add(time.Minute).Unix() {
		t.Errorf("proof %d, policy %d, asked from %d on", proof, policy, asked.Unix())
	}
	if ok, checked := f.num("k.ok_at"), f.num("k.checked_at"); ok != asked.Add(2*time.Minute).Unix() || checked != ok {
		t.Errorf("key %d, delegation %d, asked at %d", ok, checked, asked.Add(2*time.Minute).Unix())
	}
}

// A domain sends as soon as it is ready. Its first week starts then, once, and nothing staff
// do, nor a lapse, moves it.
func TestNewDomainFirstWeek(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	f.policy("v=DMARC1; p=reject")
	f.pass()
	since := func(want int64) {
		t.Helper()
		if list, err := f.k.CustomerDomains(t.Context()); err != nil || len(list) != 1 || list[0].SendSince != want {
			t.Errorf("staff see %+v, %v, want sendSince %d", list, err, want)
		}
	}
	capped := func(what, want string) {
		t.Helper()
		if g, err := f.grant(); err != nil || g.NewDomain != want {
			t.Errorf("%s: counts under %q, %v, want %q", what, g.NewDomain, err, want)
		}
	}
	since(0)
	f.maySend()
	capped("before the week is stored", "acme.example")
	f.pass()
	start := f.num("l.send_since")
	if start != f.now.Unix() {
		t.Fatalf("the week starts at %d, not at %d", start, f.now.Unix())
	}
	since(start)
	for _, hold := range []bool{true, false} {
		if err := f.k.HoldSending(t.Context(), bindID(1), hold); err != nil {
			t.Fatal(err)
		}
	}
	f.jump(time.Hour)
	f.domain(DomainLapsed, 2)
	f.pass()
	f.domain(DomainVerified, 3)
	f.pass()
	since(start)
	// Only the clock of the grant moves; the evidence is renewed for it.
	at := func(when int64) {
		t.Helper()
		f.now = time.Unix(when, 0)
		f.exec(`UPDATE orgs SET polled_at = ?`, when)
		f.exec(`UPDATE mail_domain_labels SET proof_ok_at = ?, dmarc_ok_at = ?`, when, when)
		f.exec(`UPDATE mail_domain_keys SET checked_at = ?`, when)
		f.exec(`UPDATE mail_domain_keys SET ok_at = ? WHERE state = 'active'`, when)
		f.exec(`UPDATE orgs SET external_send = 'plan'`)
	}
	const week = int64(newDomainWeek / time.Second)
	at(start + week - 1)
	capped("the week's last second", "acme.example")
	at(start + week)
	capped("after the week", "")

	if err := f.k.HoldSending(t.Context(), bindID(1), true); err != nil {
		t.Fatal(err)
	}
	f.jump(time.Hour)
	if _, err := f.grant(); !errors.Is(err, ErrDomainWaits) {
		t.Error("the hold ended by itself:", err)
	}
	if err := f.k.HoldSending(t.Context(), bindID(2), true); !errors.Is(err, ErrDomainBinding) {
		t.Error("an unknown binding:", err)
	}
	f.domain(DomainRemoved, 4)
	if err := f.k.HoldSending(t.Context(), bindID(1), false); !errors.Is(err, ErrDomainBinding) {
		t.Error("a removed binding:", err)
	}
}

// A subdomain brings no count of its own, but customers of one public suffix don't share one.
func TestRegistrable(t *testing.T) {
	for domain, want := range map[string]string{
		"acme.example": "acme.example", "mail.acme.example": "acme.example", "a.b.acme.co.uk": "acme.co.uk", "acme.github.io": "acme.github.io", "co.uk": "co.uk",
	} {
		if got := registrable(domain); got != want {
			t.Errorf("%s counts under %s, want %s", domain, got, want)
		}
	}
}

func TestDomainKeeperDMARC(t *testing.T) {
	f := newKeeper(t)
	f.signs()
	if f.num("l.dmarc_ok_at") != 0 {
		t.Fatal("no record counts as a policy")
	}
	f.policy("v=DMARC1; p=none")
	f.jump(dmarcEveryOpen)
	if f.num("l.dmarc_ok_at") != 0 {
		t.Fatal("p=none counts")
	}
	f.policy("v=DMARC1; p=quarantine")
	f.jump(dmarcEveryOpen)
	seen := f.num("l.dmarc_ok_at")
	if seen == 0 {
		t.Fatal("p=quarantine does not count")
	}
	f.jump(dmarcEvery / 2)
	if f.num("l.dmarc_ok_at") != seen {
		t.Error("asked again before the hour was over")
	}
	f.zone.public[dmarcName] = dnscheck.Answer{Result: dnscheck.Temporary}
	f.jump(dmarcEvery)
	if f.num("l.dmarc_ok_at") != seen || f.num("l.dmarc_at") == seen {
		t.Error("no answer changed the evidence, or was not tried")
	}
	f.policy("v=DMARC1; p=none")
	f.jump(dmarcEvery)
	if f.num("l.dmarc_ok_at") != 0 {
		t.Error("a policy that is gone still counts")
	}
}

// A label KyIdentity has and this store lacks may have been held by staff.
func TestTakenOverLabelWaitsForStaff(t *testing.T) {
	f := newKeeper(t)
	f.labels[bindID(1)] = strings.Repeat("a", 52)
	f.domain(DomainVerified, 1)
	if f.one(`SELECT held || ' ' || (SELECT count(*) FROM mail_domain_holds) FROM mail_domain_labels`) != "restored 1" {
		t.Error("it is not held")
	}
}

// A hold is the domain's: adding the domain again, in the same organization or another, does
// not end it. Only staff do, and what they released does not come back.
func TestStaffHoldSurvivesNewBinding(t *testing.T) {
	f := newKeeper(t)
	f.maySend()
	held := func(n int) bool {
		t.Helper()
		rows, err := f.k.labels(t.Context(), `WHERE d.id = ?`, bindID(n))
		if err != nil || len(rows) != 1 {
			t.Fatal(len(rows), err)
		}
		return rows[0].sendHeld
	}
	hold := func(n int, on bool) {
		t.Helper()
		if err := f.k.HoldSending(t.Context(), bindID(n), on); err != nil {
			t.Fatal(err)
		}
	}
	rev := int64(1)
	list := func(n int, org, domain, state string) {
		t.Helper()
		rev++
		d := binding(n, org, domain, state, rev)
		if d.Proof != "" {
			f.zone.public[d.ProofName] = dnscheck.Answer{Result: dnscheck.Found, TXT: []string{d.Proof}, TTL: time.Minute}
		}
		applyDomains(t, f.g, f.now, d)
	}
	move := func(from int, fromOrg string, to int, org string) {
		t.Helper()
		list(from, fromOrg, "acme.example", DomainRemoved)
		f.pass()
		list(to, org, "acme.example", DomainVerified)
		f.pass()
	}
	hold(1, true)
	clear(f.zone.cname) // the customer takes the old records away
	move(1, orgOne, 2, orgOne)
	for _, s := range domainSelectors {
		f.zone.cname[s+"._domainkey.acme.example"] = s + "." + f.one(`SELECT label FROM mail_domain_labels WHERE binding_id = ?`, bindID(2)) + "." + testSuffix
	}
	f.pass()
	f.jump(absentCache)
	f.paid()
	if _, err := f.grant(); !errors.Is(err, ErrDomainWaits) || !strings.Contains(err.Error(), "staff") {
		t.Fatal("a domain that was added again sends in spite of the hold:", err)
	}
	if all, err := f.k.CustomerDomains(t.Context()); err != nil || !slices.ContainsFunc(all, func(d CustomerDomain) bool { return d.ID == bindID(2) && d.SendHeld }) {
		t.Errorf("staff do not see the hold: %+v, %v", all, err)
	}
	hold(2, false)
	if g, err := f.grant(); err != nil || g.Binding != bindID(2) {
		t.Fatal("after the release:", g.Binding, err)
	}
	move(2, orgOne, 3, orgOne)
	if held(3) {
		t.Error("a hold that was released came back")
	}
	hold(3, true)
	hold(3, true) // again changes nothing
	// A binding that ended before it had a label passes nothing on and hides nothing.
	list(3, orgOne, "acme.example", DomainRemoved)
	list(4, orgOne, "acme.example", DomainVerified)
	if err := ApplyOrg(t.Context(), f.g.DB, suitedir.Org{ID: orgTwo, Status: "active", Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: oneCell}, f.now); err != nil {
		t.Fatal(err)
	}
	move(4, orgOne, 5, orgTwo)
	if !held(5) {
		t.Error("another organization's binding ended the hold")
	}
	// Nor does the end of the organization that had it, which takes the binding and its label.
	if err := ApplyOrg(t.Context(), f.g.DB, suitedir.Org{ID: orgTwo, Status: "deleted", Revision: 2, Quotas: json.RawMessage(`{}`), HomeRegion: oneCell}, f.now); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(publishSettled)
	if err := f.k.PurgeOrg(t.Context(), orgTwo); err != nil {
		t.Fatal(err)
	}
	if err := PurgeMailDomains(t.Context(), f.g.DB, orgTwo); err != nil {
		t.Fatal(err)
	}
	if n := f.one(`SELECT (SELECT count(*) FROM mail_domains WHERE id = ?) + (SELECT count(*) FROM mail_domain_labels WHERE binding_id = ?)`, bindID(5), bindID(5)); n != "0" {
		t.Fatal(n, "rows of the deleted organization are left")
	}
	list(7, orgOne, "acme.example", DomainVerified)
	list(6, orgOne, "beta.example", DomainVerified)
	f.pass()
	if !held(7) {
		t.Error("the deletion of an organization ended the hold")
	}
	if held(6) {
		t.Error("another domain is held")
	}
	hold(6, true)
	hold(7, false)
	if held(7) || !held(6) {
		t.Error("a release is not for its own domain alone")
	}
}
