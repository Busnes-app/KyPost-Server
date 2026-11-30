//go:build linux

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const nameDecision = "40a070fa-81ec-4ef5-bc61-0d0cfbb0dd27"
const neutralNameError = `{"code":"name_unavailable","error":"This name isn’t available. Choose another or contact support."}` + "\n"

type suiteNameRequest struct {
	Org    string              `json:"org_id"`
	Region string              `json:"home_region"`
	Target string              `json:"target"`
	Claims []tenancy.NameClaim `json:"claims"`
}

type namePolicyTransport func(*http.Request) (*http.Response, error)

func (f namePolicyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func namePolicyFixture(t *testing.T, srv *Server, handler func(w http.ResponseWriter, check suiteNameRequest)) *httptest.Server {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		var check suiteNameRequest
		if id != "kypost" || secret != testSyncKey || r.Method != http.MethodPost || r.URL.RequestURI() != "/api/suite/v1/reserved-names/check" ||
			r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&check) != nil || !config.ValidOrgID(check.Target) || check.Region != testCell {
			t.Errorf("invalid KyIdentity contract request: %s %s, org=%q cell=%q target=%q", r.Method, r.URL, check.Org, check.Region, check.Target)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		handler(w, check)
	}))
	t.Cleanup(idp.Close)
	settings := srv.ssoStore.Load()
	if _, ok := settings.SuiteDirectory(); !ok || settings.ClientID != "kypost" || settings.ClientSecret != testSyncKey {
		t.Fatal("test server must have its suite client configured before starting the policy fixture")
	}
	testURL := must1(url.Parse(idp.URL))
	var prior http.RoundTripper
	prior = sso.SetTransport(namePolicyTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/api/suite/v1/reserved-names/check" {
			return prior.RoundTrip(r)
		}
		if r.URL.Scheme+"://"+r.URL.Host != settings.IssuerURL {
			t.Error("name check did not use the configured issuer")
		}
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = testURL.Scheme, testURL.Host
		return idp.Client().Transport.RoundTrip(r)
	}))
	t.Cleanup(func() { sso.SetTransport(prior) })
	return idp
}

func allowTestName(w http.ResponseWriter, _ suiteNameRequest) {
	writeJSON(w, http.StatusOK, map[string]string{"policy_revision": "1.2", "decision_id": nameDecision})
}

func TestHostedNativeAliasNamePolicy(t *testing.T) {
	fx, _, staff := staffFixture(t)
	srv := fx.srv
	var mu sync.Mutex
	var checks []suiteNameRequest
	idp := namePolicyFixture(t, srv, func(w http.ResponseWriter, check suiteNameRequest) {
		mu.Lock()
		defer mu.Unlock()
		checks = append(checks, check)
		if check.Org != orgA || len(check.Claims) != 1 || check.Claims[0].Field != "native_address" {
			t.Error("check did not use the admitted mailbox org and native_address field")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch check.Claims[0].Value {
		case "blocked@example.test", "retired@example.test":
			w.WriteHeader(http.StatusConflict)
		case "ordinary@example.test", "reassigned@example.test", "occupied@example.test":
			allowTestName(w, check)
		default:
			t.Error("unexpected alias passed to the policy")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	add := func(address string) *httptest.ResponseRecorder {
		return fx.staffCall(staff, "POST", "/api/admin/mail-addresses", fmt.Sprintf(`{"mailbox":%q,"address":%q}`, fx.a.extra, address), orgA)
	}
	move := func(address string) *httptest.ResponseRecorder {
		return fx.staffCall(staff, "POST", "/api/admin/mail-addresses/"+address+"/reassign", fmt.Sprintf(`{"mailbox":%q}`, fx.other.extra), orgA)
	}
	read := func(address string) string {
		t.Helper()
		a, err := srv.ssoLifecycle.NativeAddress(address)
		if err != nil {
			t.Fatal(err)
		}
		return a.State
	}
	for _, address := range []string{"occupied", "retired", "reassigned"} {
		address += "@example.test"
		if _, err := srv.ssoLifecycle.AddNativeAlias(t.Context(), srv.stateDir, fx.a.extra, address); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(address, "occupied") {
			if _, err := srv.ssoLifecycle.ReleaseNativeAlias(t.Context(), srv.stateDir, address); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w := add("Ordinary+tag@EXAMPLE.TEST"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bare ASCII dot-atom") {
		t.Errorf("hosted plus alias must be rejected before calling the checker: %d %s", w.Code, w.Body)
	}
	for _, address := range []string{"Blocked@EXAMPLE.TEST", "occupied@example.test"} {
		w := add(address)
		if w.Code != http.StatusConflict || w.Body.String() != neutralNameError {
			t.Errorf("refused alias: %d %s", w.Code, w.Body)
		}
	}
	if got := read("blocked@example.test"); got != "" {
		t.Errorf("blocked alias was written: %q", got)
	}
	if w := add("Ordinary@EXAMPLE.TEST"); w.Code != http.StatusOK || read("ordinary@example.test") != "active" {
		t.Errorf("allowed alias not active: %d %s", w.Code, w.Body)
	}
	if w := move("retired@example.test"); w.Code != http.StatusConflict || read("retired@example.test") != "reserved" {
		t.Errorf("blocked reassignment changed the route: %d %s", w.Code, w.Body)
	}
	if w := move("reassigned@example.test"); w.Code != http.StatusOK || read("reassigned@example.test") != "active" {
		t.Errorf("allowed reassignment not active: %d %s", w.Code, w.Body)
	}
	mu.Lock()
	if len(checks) != 5 {
		t.Errorf("got %d policy calls, want five", len(checks))
	}
	mu.Unlock()
	idp.Close()
	if w := add("unreachable@example.test"); w.Code != http.StatusServiceUnavailable || w.Body.String() != neutralNameError || read("unreachable@example.test") != "" {
		t.Errorf("outage admitted an alias or leaked the failure: %d %s", w.Code, w.Body)
	}
	if got := read("occupied@example.test"); got != "active" {
		t.Errorf("policy changed an existing alias: %q", got)
	}
}

func TestHostedSendAsNamePolicy(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	srv := f.srv
	srv.pairingSecret = testSyncKey
	settings := srv.ssoStore.Load()
	settings.Enabled, settings.IssuerURL, settings.ClientID, settings.ClientSecret = true, "https://idp.example", "kypost", testSyncKey
	if err := srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	db := makeMultiTenant(t, srv)
	u := provisionMember(t, srv, db, "external-sender", orgA)
	f.useAccount(t, u.ID)
	fx := &orgFixture{t: t, srv: srv}
	member := orgMember{User: u}
	store := must1(srv.userSendAsStore(u.ID))
	var mu sync.Mutex
	var exceptionTarget, checkedTarget string
	idp := namePolicyFixture(t, srv, func(w http.ResponseWriter, check suiteNameRequest) {
		mu.Lock()
		defer mu.Unlock()
		if check.Org != orgA || len(check.Claims) != 2 {
			t.Error("check omitted the authenticated org or the address/label pair")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		email := check.Claims[0].Value
		if !slices.Equal(check.Claims, []tenancy.NameClaim{
			{Field: "send_as_address", Value: email},
			{Field: "sender_label", Address: email, Value: map[string]string{"ordinary@example.net": "Ordinary", "restricted@example.net": "Oracle Nguyen"}[email]},
		}) {
			t.Error("check sent the wrong effective sender identity")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		checkedTarget = check.Target
		if email == "restricted@example.net" && check.Target != exceptionTarget {
			w.WriteHeader(http.StatusConflict)
			return
		}
		allowTestName(w, check)
	})
	create := func(email, label string) *httptest.ResponseRecorder {
		return fx.call(member, "POST", "/api/mail/send-as", fmt.Sprintf(`{"email":%q,"displayName":%q,"org_id":%q}`, email, label, orgB), nil)
	}
	if w := create("restricted@example.net", "Oracle Nguyen"); w.Code != http.StatusConflict || w.Body.String() != neutralNameError {
		t.Errorf("blocked send-as: %d %s", w.Code, w.Body)
	}
	if n, _ := f.smtp.counts(); n != 0 || len(must1(store.List())) != 0 {
		t.Error("a blocked claim persisted or sent proof")
	}
	if w := create("Ordinary@EXAMPLE.NET", " Ordinary "); w.Code != http.StatusOK {
		t.Fatalf("allowed send-as: %d %s", w.Code, w.Body)
	}
	pending := must1(store.List())
	allowIndex := slices.IndexFunc(pending, func(a sendas.Alias) bool { return a.Email == "ordinary@example.net" })
	if allowIndex < 0 {
		t.Fatal("the allowed sender did not leave a pending claim")
	}
	allowed := pending[allowIndex]
	mu.Lock()
	if len(pending) != 1 || allowed.ID != checkedTarget || allowed.Status != "pending" {
		t.Error("the allowed decision was not bound to the persisted pending identity")
	}
	mu.Unlock()
	if _, n := f.smtp.counts(); n != 1 {
		t.Errorf("got %d probes, want exactly one for the allowed sender", n)
	}
	// A pending proof allocated before rollout is still subject to the current policy.
	legacy := must1(store.Create(u.ID, "restricted@example.net", "Oracle Nguyen"))
	confirm := func(id, code string) *httptest.ResponseRecorder {
		return fx.call(member, "POST", "/api/mail/send-as/"+id+"/confirm", fmt.Sprintf(`{"code":%q}`, code), nil)
	}
	if w := confirm(legacy.ID, legacy.VerificationCode); w.Code != http.StatusConflict || w.Body.String() != neutralNameError {
		t.Errorf("blocked activation: %d %s", w.Code, w.Body)
	}
	if a, _ := must2(store.Get(legacy.ID)); a.Status != "pending" {
		t.Error("a denied activation changed the record")
	}
	mu.Lock()
	exceptionTarget = legacy.ID
	mu.Unlock()
	if w := confirm(legacy.ID, legacy.VerificationCode); w.Code != http.StatusOK {
		t.Errorf("KyIdentity allow for exact staff exception was not honored: %d %s", w.Code, w.Body)
	}
	mu.Lock()
	if checkedTarget != legacy.ID {
		t.Error("activation did not use the immutable pending claim UUID")
	}
	mu.Unlock()
	idp.Close()
	if w := confirm(allowed.ID, allowed.VerificationCode); w.Code != http.StatusServiceUnavailable || w.Body.String() != neutralNameError {
		t.Errorf("outage activation: %d %s", w.Code, w.Body)
	}
	if a, _ := must2(store.Get(allowed.ID)); a.Status != "pending" {
		t.Error("outage activated the pending sender")
	}
	if w := create("outage@example.net", "Ordinary"); w.Code != http.StatusServiceUnavailable || w.Body.String() != neutralNameError {
		t.Errorf("outage creation: %d %s", w.Code, w.Body)
	}
	if n, _ := f.smtp.counts(); n != 1 || len(must1(store.List())) != 2 {
		t.Error("outage created a sender or sent another proof")
	}
	if a, _ := must2(store.Get(legacy.ID)); a.Status != "verified" {
		t.Error("an existing verified alias stopped working during an outage")
	}
}
