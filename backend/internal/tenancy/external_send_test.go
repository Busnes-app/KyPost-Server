package tenancy

import (
	"context"
	"encoding/json"
	"errors"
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
