package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Busnes-app/ky-primitives/suitedir"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type testNameCheckTransport func(*http.Request) (*http.Response, error)

func (f testNameCheckTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHostedSendAsNamePolicyPoller(t *testing.T) {
	stubVerifiedDKIM(t)
	p, _ := newTestPollerWithUsers(t)
	p.configDir = t.TempDir()
	p.imapKeyPath = filepath.Join(p.configDir, "imap.key")
	const email = "sender@example.net"
	const label = "Oracle Nguyen"
	const secret = "local-test-secret"
	var mu sync.Mutex
	var allowTarget, checkedTarget string
	var allowedAutoprobe bool
	var checked int
	var beforeDecision func()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var check struct {
			Org    string              `json:"org_id"`
			Region string              `json:"home_region"`
			Target string              `json:"target"`
			Claims []tenancy.NameClaim `json:"claims"`
		}
		id, pass, _ := r.BasicAuth()
		if id != "kypost" || pass != secret || r.Method != http.MethodPost || r.URL.Path != "/api/suite/v1/reserved-names/check" || json.NewDecoder(r.Body).Decode(&check) != nil ||
			check.Org != orgA || check.Region != "cell-a" || len(check.Claims) < 1 || check.Claims[0] != (tenancy.NameClaim{Field: "send_as_address", Value: email}) ||
			len(check.Claims) == 2 && check.Claims[1] != (tenancy.NameClaim{Field: "sender_label", Value: label, Address: email}) {
			t.Error("poller did not check the exact sender in its org and cell")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		checked++
		checkedTarget = check.Target
		if len(check.Claims) == 1 && !allowedAutoprobe || len(check.Claims) == 2 && check.Target != allowTarget {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if beforeDecision != nil {
			beforeDecision()
		}
		_, _ = w.Write([]byte(`{"policy_revision":"1.2","decision_id":"40a070fa-81ec-4ef5-bc61-0d0cfbb0dd27"}`))
	}))
	t.Cleanup(idp.Close)
	issuer := "https://name-policy.test"
	if config.HostedBuild {
		issuer = "https://id.staging.krotri.app"
	}
	fixtureURL := must1(url.Parse(idp.URL))
	prior := sso.SetTransport(testNameCheckTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != issuer {
			t.Error("poller did not use the configured issuer")
		}
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = fixtureURL.Scheme, fixtureURL.Host
		return idp.Client().Transport.RoundTrip(r)
	}))
	t.Cleanup(func() { sso.SetTransport(prior) })
	settings := sso.NewStoreWithState(p.configDir, p.stateDir)
	if err := settings.Save(sso.SSOSettings{Enabled: true, IssuerURL: issuer, ClientID: "kypost", ClientSecret: secret}); err != nil {
		t.Fatal(err)
	}
	u, err := p.users.CreateSSOUserIssuer(issuer, "sender", users.RoleUser, "sender", "sender", email, orgA)
	if err != nil {
		t.Fatal(err)
	}
	db := multiGate(t)
	applyOrg(t, db, orgA, suitedir.OrgActive, `{}`)
	p.SetOrgGate(&tenancy.Gate{DB: db, Cells: []string{"cell-a"}})
	store := must1(p.userSendAsStore(u.ID))
	alias := must1(store.Create(u.ID, email, label))
	mail := &stubSendAsMailClient{
		searchResults: map[string][]imapadapter.Overview{alias.VerificationCode: {{UID: 1}}},
		rawResults:    map[int][]byte{1: signedProbe(t, alias)},
	}
	p.checkPendingSendAsAliases(t.Context(), u.ID, mail)
	if a, _ := must2(store.Get(alias.ID)); a.Status != "pending" {
		t.Error("valid DKIM proof activated an identity denied by policy")
	}
	mu.Lock()
	allowTarget = alias.ID
	mu.Unlock()
	p.checkPendingSendAsAliases(t.Context(), u.ID, mail)
	if a, _ := must2(store.Get(alias.ID)); !a.DomainProven() {
		t.Error("valid DKIM proof plus KyIdentity allow did not activate the sender")
	}
	mu.Lock()
	if checked != 2 || checkedTarget != alias.ID {
		t.Error("the DKIM path did not recheck the same pending UUID on retry")
	}
	mu.Unlock()
	if err := store.Delete(alias.ID); err != nil {
		t.Fatal(err)
	}
	race := must1(store.Create(u.ID, email, label))
	mail.searchResults[race.VerificationCode] = []imapadapter.Overview{{UID: 2}}
	mail.rawResults[2] = signedProbe(t, race)
	mu.Lock()
	allowTarget = race.ID
	beforeDecision = func() {
		if err := store.MarkFailed(race.ID); err != nil {
			t.Error(err)
		}
	}
	mu.Unlock()
	p.checkPendingSendAsAliases(t.Context(), u.ID, mail)
	mu.Lock()
	beforeDecision = nil
	mu.Unlock()
	if a, _ := must2(store.Get(race.ID)); a.Status != "failed" {
		t.Error("DKIM activated a claim that failed during policy admission")
	}
	if err := store.Delete(race.ID); err != nil {
		t.Fatal(err)
	}
	writeTestIMAPConfig(t, p.configDir, p.imapKeyPath, u.ID, email, "unused")
	seedPollerPGPIdentity(t, p, u.ID, "Sender", email)
	probes := stubSelfProbeSender(t, nil)
	p.ensureOwnAddressProven(u.ID)
	if len(*probes) != 0 || len(must1(store.List())) != 0 {
		t.Error("a denied automatic proof sent mail or created a record")
	}
	mu.Lock()
	allowedAutoprobe = true
	mu.Unlock()
	p.ensureOwnAddressProven(u.ID)
	list := must1(store.List())
	mu.Lock()
	if len(*probes) != 1 || len(list) != 1 || list[0].ID != checkedTarget || checked != 5 {
		t.Error("automatic proof did not bind an allowed decision to its pending identity")
	}
	mu.Unlock()
}
