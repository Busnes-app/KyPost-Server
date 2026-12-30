package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
)

func TestExternalPaymentClock(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := Org{Known: true, Status: "active", Enabled: true, PolledAt: now, External: ExternalSend{State: "ramp", Since: now.Add(-ExternalRamp + time.Second).Unix()}}
	if allowed, ramp := o.ExternalAllowed(now); !allowed || !ramp {
		t.Fatal("ramp ended early")
	}
	o.PolledAt = now.Add(time.Second)
	if allowed, ramp := o.ExternalAllowed(now.Add(time.Second)); !allowed || ramp {
		t.Fatal("ramp did not end at seven days")
	}
	o.External.State = "plan"
	if allowed, _ := o.ExternalAllowed(now); allowed {
		t.Fatal("future poll or premature plan granted sending")
	}
	o.PolledAt = now
	if allowed, _ := o.ExternalAllowed(now); allowed {
		t.Fatal("premature plan granted sending")
	}
	o.External.Since = now.Add(-ExternalRamp).Unix()
	if allowed, ramp := o.ExternalAllowed(now); !allowed || ramp {
		t.Fatal("paid plan denied")
	}
	o.PolledAt = now.Add(-StaleAfter - time.Second)
	if allowed, _ := o.ExternalAllowed(now); allowed {
		t.Fatal("stale payment authority granted sending")
	}
}

func TestLocalOrgFeedPaymentAndTransport(t *testing.T) {
	ctx := context.Background()
	var answer string
	var redirects int
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirects++; w.WriteHeader(200) }))
	defer sink.Close()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "kypost" || secret != "test-secret" || r.URL.Path != "/api/suite/orgs" {
			t.Error("missing scoped credentials or wrong route")
			w.WriteHeader(401)
			return
		}
		if answer == "redirect" {
			http.Redirect(w, r, sink.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer idp.Close()
	dir := suitedir.Client{Issuer: idp.URL, ClientID: "kypost", ClientSecret: "test-secret"}
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	answer = `{"orgs":[{"id":"` + id + `","status":"active","revision":3,"enabled":true,"home_region":"cell-a","quotas":{"external_send":"plan"},"external_send":"ramp","external_send_since":1700000000}],"next":""}`
	orgs, next, err := ListOrgs(ctx, dir, 0)
	if err != nil || len(orgs) != 1 || next != 3 || orgs[0].ExternalSend != (ExternalSend{State: "ramp", Since: 1700000000}) {
		t.Fatalf("decode: %+v %d %v", orgs, next, err)
	}
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	if err := ApplyOrg(ctx, db, orgs[0].Org, now, orgs[0].ExternalSend); err != nil {
		t.Fatal(err)
	}
	got, err := LookupOrg(ctx, db, id)
	if err != nil || got.External != orgs[0].ExternalSend {
		t.Fatal(got, err)
	}
	// Older revisions and edited quotas cannot replace payment authority.
	old := orgs[0].Org
	old.Revision = 2
	if err := ApplyOrg(ctx, db, old, now, ExternalSend{State: "none"}); err != nil {
		t.Fatal(err)
	}
	got, _ = LookupOrg(ctx, db, id)
	if got.External.State != "ramp" {
		t.Fatal("old revision replaced authority")
	}
	current := orgs[0].Org
	current.Revision = 4
	if err := ApplyOrg(ctx, db, current, now); err != nil {
		t.Fatal(err)
	}
	got, _ = LookupOrg(ctx, db, id)
	if allowed, _ := got.ExternalAllowed(now); allowed {
		t.Fatal("editable quota or omitted entitlement granted sending")
	}
	answer = "redirect"
	if _, _, err := ListOrgs(ctx, dir, 0); err == nil || redirects != 0 {
		t.Fatal("redirect followed", redirects, err)
	}
	for _, bad := range []string{`{"orgs":null}`, `{"orgs":[{"id":"` + id + `","status":"active","revision":0,"quotas":{}}]}`, `{"orgs":[{"id":"` + id + `","status":"active","revision":4,"quotas":null}]}`, strings.Repeat("x", (4<<20)+1)} {
		answer = bad
		if _, _, err := ListOrgs(ctx, dir, 0); err == nil {
			t.Fatal("malformed or oversized feed accepted")
		}
	}
	dir.Issuer = "http://not-loopback.invalid"
	if _, _, err := ListOrgs(ctx, dir, 0); !errors.Is(err, suitedir.ErrInsecureIssuer) {
		t.Fatal(err)
	}
}

// A grant opens outside mail and files until its end, by no other date and in no other state, and
// its limits can be lowered by the feed but not raised.
func TestExternalGrant(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	org := func(e ExternalSend) Org {
		return Org{Known: true, Status: suitedir.OrgActive, Enabled: true, PolledAt: now, External: e}
	}
	soon, past := now.Unix()+1, now.Add(-time.Hour).Unix()
	suspended := org(ExternalSend{State: "granted", Until: soon})
	suspended.Status = suitedir.OrgSuspended
	for name, tc := range map[string]struct {
		org  Org
		want bool
	}{
		"a second before the end":  {org(ExternalSend{State: "granted", Until: soon}), true},
		"at the end":               {org(ExternalSend{State: "granted", Until: now.Unix()}), false},
		"no end":                   {org(ExternalSend{State: "granted"}), false},
		"no end, a payment date":   {org(ExternalSend{State: "granted", Since: past}), false},
		"an end before 1970":       {org(ExternalSend{State: "granted", Until: -1}), false},
		"an end, but state none":   {org(ExternalSend{State: "none", Until: soon}), false},
		"an end, but state ramp":   {org(ExternalSend{State: "ramp", Until: soon}), false},
		"an end, but state plan":   {org(ExternalSend{State: "plan", Until: soon}), false},
		"an end, but no state":     {org(ExternalSend{Until: soon}), false},
		"an end, another state":    {org(ExternalSend{State: "Granted", Until: soon}), false},
		"a suspended organisation": {suspended, false},
	} {
		if allowed, ramp := tc.org.ExternalAllowed(now); allowed != tc.want || ramp {
			t.Errorf("%s: mail %v, ramp %v", name, allowed, ramp)
		}
		if got := tc.org.FilesAllowed(now); got != tc.want {
			t.Errorf("%s: files %v", name, got)
		}
		if tc.org.paidExternal(now) {
			t.Errorf("%s: counts as paid", name)
		}
	}
	for _, tc := range []struct{ hour, day, wantHour, wantDay int }{{0, 0, 10, 30}, {10, 30, 10, 30}, {30, 200, 10, 30}, {3, 7, 3, 7}, {-1, -1, 0, 0}} {
		if q := (ExternalSend{State: "granted", PerHour: tc.hour, RecipientsPerDay: tc.day}).Ceiling(false); q.MessagesPerHour != tc.wantHour || q.RecipientsPerDay != tc.wantDay {
			t.Errorf("the feed says %d and %d: %+v", tc.hour, tc.day, q)
		}
	}

	// From the feed through the store, and replaced by a payment, whose date is not read as an end.
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	rev := int64(0)
	stored := func(feed string) Org {
		t.Helper()
		var e ExternalSend
		if err := json.Unmarshal([]byte(feed), &e); err != nil {
			t.Fatal(err)
		}
		rev++
		if err := ApplyOrg(t.Context(), db, suitedir.Org{ID: id, Status: suitedir.OrgActive, Enabled: true, Revision: rev, HomeRegion: "a-1", Quotas: []byte(`{}`)}, now, e); err != nil {
			t.Fatal(err)
		}
		o, err := LookupOrg(t.Context(), db, id)
		if err != nil {
			t.Fatal(err)
		}
		if files, err := (&Gate{DB: db}).FilesAllowed(t.Context(), id); err != nil || files != o.FilesAllowed(now) {
			t.Errorf("%s: files %v %v", feed, files, err)
		}
		return o
	}
	end := now.Add(180 * 24 * time.Hour).Unix()
	if o := stored(fmt.Sprintf(`{"external_send":"granted","external_send_until":%d,"externalSendPerHour":10,"externalRecipientsPerDay":30}`, end)); o.External != (ExternalSend{State: "granted", Until: end, PerHour: 10, RecipientsPerDay: 30}) || !o.FilesAllowed(now) {
		t.Errorf("stored %+v", o.External)
	}
	// The payment date is not an end: a grant that names only that stays closed.
	if o := stored(fmt.Sprintf(`{"external_send":"granted","external_send_since":%d}`, end)); o.External.Until != 0 || o.FilesAllowed(now) {
		t.Errorf("a grant without an end: %+v", o.External)
	}
	o := stored(fmt.Sprintf(`{"external_send":"ramp","external_send_since":%d,"external_send_until":%d}`, past, end))
	if allowed, ramp := o.ExternalAllowed(now); !allowed || !ramp || o.External.Until != 0 || o.FilesAllowed(now) || !o.paidExternal(now) {
		t.Errorf("after the first payment: %+v", o.External)
	}
}

// A grant's limit of 0 closes outside mail, from the feed through the store. A missing one is the
// default, and after a payment 0 still is too.
func TestExternalGrantZeroLimit(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	var entry string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"orgs":[`+entry+`]}`)
	}))
	defer server.Close()
	now, g := time.Now(), &Gate{DB: db}
	granted := fmt.Sprintf(`"external_send":"granted","external_send_until":%d`, now.Add(time.Hour).Unix())
	ramp := fmt.Sprintf(`"external_send":"ramp","external_send_since":%d`, now.Add(-time.Hour).Unix())
	plan := fmt.Sprintf(`"external_send":"plan","external_send_since":%d`, now.Add(-8*24*time.Hour).Unix())
	for i, c := range []struct {
		state, limits string
		hour, day     int // both 0: refused
	}{
		{granted, ``, 10, 30},
		{granted, `,"externalSendPerHour":null,"externalRecipientsPerDay":null`, 10, 30},
		{granted, `,"externalSendPerHour":0`, 0, 0},
		{granted, `,"externalRecipientsPerDay":0`, 0, 0},
		{granted, `,"externalSendPerHour":0,"externalRecipientsPerDay":0`, 0, 0},
		{granted, `,"externalSendPerHour":0,"externalRecipientsPerDay":30`, 0, 0},
		{granted, `,"externalSendPerHour":3`, 3, 30},
		{granted, `,"externalRecipientsPerDay":7`, 10, 7},
		{granted, `,"externalSendPerHour":11`, 10, 30},
		{granted, `,"externalRecipientsPerDay":31`, 10, 30},
		{ramp, `,"externalSendPerHour":0,"externalRecipientsPerDay":0`, 10, 50},
		{plan, `,"externalSendPerHour":0,"externalRecipientsPerDay":0`, 10, 50},
		{plan, `,"externalSendPerHour":30,"externalRecipientsPerDay":200`, 30, 200},
		{plan, `,"externalSendPerHour":-1`, 0, 0},
	} {
		entry = fmt.Sprintf(`{"id":%q,"status":"active","enabled":true,"revision":%d,"home_region":"a-1","quotas":{},%s%s}`, id, i+1, c.state, c.limits)
		orgs, _, err := ListOrgs(t.Context(), suitedir.Client{Issuer: server.URL, ClientID: "c", ClientSecret: "s"}, int64(i))
		if err != nil || len(orgs) != 1 {
			t.Fatal(entry, orgs, err)
		}
		if err := ApplyOrg(t.Context(), db, orgs[0].Org, now, orgs[0].ExternalSend); err != nil {
			t.Fatal(err)
		}
		if o, err := LookupOrg(t.Context(), db, id); err != nil || o.External != orgs[0].ExternalSend {
			t.Errorf("%s: stored %+v, listed %+v, %v", entry, o.External, orgs[0].ExternalSend, err)
		}
		_, ceiling, err := g.CheckExternal(t.Context(), id, []string{"b@outside.test"}, nil, now)
		if closed := errors.As(err, new(*ExternalSendError)); closed != (c.hour == 0) || !closed && err != nil || ceiling.MessagesPerHour != c.hour || ceiling.RecipientsPerDay != c.day {
			t.Errorf("%s: %+v %v", entry, ceiling, err)
		}
		if _, _, err := g.CheckExternal(t.Context(), id, []string{"a@here.test"}, []string{"here.test"}, now); err != nil {
			t.Errorf("%s, on Krotri: %v", entry, err)
		}
	}
}

// Calendar mail goes outside only after a payment. Nothing else about the answer differs.
func TestCheckCalendar(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	now, g := time.Now(), &Gate{DB: db}
	hour := now.Add(time.Hour).Unix()
	for i, c := range []struct {
		external       ExternalSend
		mail, calendar bool
	}{
		{ExternalSend{State: "granted", Until: hour}, true, false},
		{ExternalSend{State: "granted", Until: now.Unix() - 1}, false, false},
		{ExternalSend{State: "granted"}, false, false},
		{ExternalSend{State: "later", Until: hour}, false, false},
		{ExternalSend{}, false, false},
		{ExternalSend{State: "ramp", Since: now.Unix() - 60}, true, true},
		{ExternalSend{State: "plan", Since: now.Add(-8 * 24 * time.Hour).Unix()}, true, true},
	} {
		if err := ApplyOrg(t.Context(), db, suitedir.Org{ID: id, Status: suitedir.OrgActive, Enabled: true, Revision: int64(i + 1), HomeRegion: "a-1", Quotas: []byte(`{}`)}, now, c.external); err != nil {
			t.Fatal(err)
		}
		to, local := []string{"a@here.test", "b@outside.test"}, []string{"here.test"}
		_, _, mail := g.CheckExternal(t.Context(), id, to, local, now)
		_, _, calendar := g.CheckCalendar(t.Context(), id, to, local, now)
		if (mail == nil) != c.mail || (calendar == nil) != c.calendar {
			t.Errorf("%+v: mail %v, calendar %v", c.external, mail, calendar)
		}
		if refused := new(ExternalSendError); calendar != nil && (!errors.As(calendar, &refused) || refused.Calendar != c.mail || len(refused.Recipients) != 1 || refused.Recipients[0] != to[1]) {
			t.Errorf("%+v: %+v", c.external, refused)
		}
		if external, _, err := g.CheckCalendar(t.Context(), id, to[:1], local, now); err != nil || len(external) != 0 {
			t.Errorf("%+v, on Krotri: %v %v", c.external, external, err)
		}
	}
}

func TestExternalDomainExemptionsExpire(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	ctx := context.Background()
	if err := SetSendDomains(ctx, db, []string{"remote.test"}, now); err != nil {
		t.Fatal(err)
	}
	recipients := []string{"a@local.test", "b@REMOTE.TEST", "x@remote.test.evil.test"}
	got, err := ExternalRecipients(ctx, db, recipients, []string{"local.test"}, now)
	if err != nil || len(got) != 1 || got[0] != recipients[2] {
		t.Fatal(got, err)
	}
	got, err = ExternalRecipients(ctx, db, recipients, []string{"local.test"}, now.Add(StaleAfter+time.Second))
	if err != nil || len(got) != 2 {
		t.Fatal("stale suite domain policy conferred exemption", got, err)
	}
	// Wire authority has no payment until the top-level fields are present.
	var listed ListedOrg
	if err := json.Unmarshal([]byte(`{"quotas":{"external_send":"plan","external_send_since":1}}`), &listed); err != nil || listed.ExternalSend != (ExternalSend{}) {
		t.Fatal(listed, err)
	}
}

// Files are allowed from exactly seven days after the first payment, whichever state the feed
// names, and never without a date, for an organisation that isn't served or from an old cache.
func TestFilesAllowed(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	paid := func(age time.Duration, state string) Org {
		return Org{Known: true, Status: suitedir.OrgActive, Enabled: true, PolledAt: now, External: ExternalSend{State: state, Since: now.Add(-age).Unix()}}
	}
	with := func(o Org, change func(*Org)) Org { change(&o); return o }
	for name, tc := range map[string]struct {
		org  Org
		want bool
	}{
		"seven days, ramp":         {paid(ExternalRamp, "ramp"), true},
		"seven days, plan":         {paid(ExternalRamp, "plan"), true},
		"a second before, ramp":    {paid(ExternalRamp-time.Second, "ramp"), false},
		"a second before, plan":    {paid(ExternalRamp-time.Second, "plan"), false},
		"no state":                 {paid(2*ExternalRamp, ""), false},
		"unknown state":            {paid(2*ExternalRamp, "blocked"), false},
		"no date":                  {with(paid(0, "plan"), func(o *Org) { o.External.Since = 0 }), false},
		"paid tomorrow":            {paid(-24*time.Hour, "plan"), false},
		"suspended":                {with(paid(2*ExternalRamp, "plan"), func(o *Org) { o.Status = suitedir.OrgSuspended }), false},
		"switched off":             {with(paid(2*ExternalRamp, "plan"), func(o *Org) { o.Enabled = false }), false},
		"the cache is too old":     {with(paid(2*ExternalRamp, "plan"), func(o *Org) { o.PolledAt = now.Add(-StaleAfter - time.Second) }), false},
		"an organisation unknown":  {Org{}, false},
		"payment of an older feed": {with(paid(0, ""), func(o *Org) { o.External = ExternalSend{}; o.SetExternal(5, 4, "plan", 1) }), false},
		"payment of this feed":     {with(paid(0, ""), func(o *Org) { o.External = ExternalSend{}; o.SetExternal(5, 5, "plan", 1) }), true},
	} {
		if got := tc.org.FilesAllowed(now); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Only a known, served organisation is told no. Otherwise nobody can tell, which is an error, and
// no server's own clock moves the seven days.
func TestGateFilesAllowed(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const org, staff = "11111111-1111-4111-8111-111111111111", "99999999-9999-4999-8999-999999999999"
	var now int64
	if err := db.QueryRowContext(ctx, `SELECT unixepoch()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	rev := int64(0)
	apply := func(status string, enabled bool, polled time.Time, since int64) {
		t.Helper()
		rev++
		if err := ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: status, Enabled: enabled, Revision: rev, HomeRegion: "a-1", Quotas: []byte(`{}`)}, polled, ExternalSend{State: "plan", Since: since}); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(what, org string, want bool, wantErr error) {
		t.Helper()
		for _, skew := range []time.Duration{-time.Hour, 0, time.Hour} {
			g := &Gate{DB: db, StaffOrg: staff, Now: func() time.Time { return time.Now().Add(skew) }}
			if got, err := g.FilesAllowed(ctx, org); got != want || !errors.Is(err, wantErr) {
				t.Errorf("%s, this server's clock off by %s: %v %v, want %v %v", what, skew, got, err, want, wantErr)
			}
		}
	}
	fresh, week := time.Unix(now, 0), now-int64(ExternalRamp/time.Second)
	ask("never heard of", org, false, ErrNotServed)
	apply(suitedir.OrgActive, true, fresh, week)
	ask("seven days", org, true, nil)
	apply(suitedir.OrgActive, true, fresh, week+600)
	ask("ten minutes short", org, false, nil)
	apply(suitedir.OrgActive, true, fresh, 0)
	ask("no payment", org, false, nil)
	apply(suitedir.OrgSuspended, true, fresh, week)
	ask("suspended", org, false, ErrNotServed)
	apply(suitedir.OrgActive, false, fresh, week)
	ask("switched off", org, false, ErrNotServed)
	ask("the staff organisation", staff, false, nil)
	ask("no organisation", "", false, ErrNotServed)
	if _, err := (*Gate)(nil).FilesAllowed(ctx, org); !errors.Is(err, ErrNotServed) {
		t.Error(err)
	}
	old := Org{Known: true, Status: suitedir.OrgActive, Enabled: true, PolledAt: fresh.Add(-StaleAfter - time.Second), External: ExternalSend{State: "plan", Since: week}}
	if _, err := (&Gate{DB: db}).FilesAllowedAt(org, old, fresh); !errors.Is(err, ErrStale) {
		t.Errorf("a cache too old: %v", err)
	}
}
