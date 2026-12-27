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
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

const nameDecision = "40a070fa-81ec-4ef5-bc61-0d0cfbb0dd27"
const neutralNameError = `{"code":"name_unavailable","error":"This name isn’t available. Choose another or contact support."}` + "\n"

const uncheckedNameError = `{"code":"name_unavailable","error":"We couldn’t check this name just now. Try again in a minute."}` + "\n"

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
		case "blocked@example.test", "calm.otter.qabcdef@example.test", "retired@example.test":
			w.WriteHeader(http.StatusConflict)
		case "ordinary@example.test", "reassigned@example.test", "occupied@example.test":
			allowTestName(w, check)
		default:
			t.Error("unexpected alias passed to the policy")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	repeats := 0
	post := func(path, body string) *httptest.ResponseRecorder {
		w := fx.staffCall(staff, "POST", path, body, orgA)
		for try := 0; try < 4 && w.Code == http.StatusServiceUnavailable; try++ { // a busy machine can miss the check's 3 seconds
			repeats++
			w = fx.staffCall(staff, "POST", path, body, orgA)
		}
		return w
	}
	add := func(address string) *httptest.ResponseRecorder {
		return post("/api/admin/mail-addresses", fmt.Sprintf(`{"mailbox":%q,"address":%q}`, fx.a.extra, address))
	}
	move := func(address string) *httptest.ResponseRecorder {
		return post("/api/admin/mail-addresses/"+address+"/reassign", fmt.Sprintf(`{"mailbox":%q}`, fx.other.extra))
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
	// Only generated addresses skip the check: one typed on a masked address domain is asked
	// about as any other, also in their form.
	if domains := must1(srv.maskedDomains()); !slices.Contains(domains, "example.test") {
		t.Fatalf("masked address domains %v, want example.test among them", domains)
	}
	for _, address := range []string{"Blocked@EXAMPLE.TEST", "calm.otter.qabcdef@example.test", "occupied@example.test"} {
		w := add(address)
		if w.Code != http.StatusConflict || w.Body.String() != neutralNameError {
			t.Errorf("refused alias: %d %s", w.Code, w.Body)
		}
	}
	for _, address := range []string{"blocked@example.test", "calm.otter.qabcdef@example.test"} {
		if got := read(address); got != "" {
			t.Errorf("blocked alias %s was written: %q", address, got)
		}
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
	if len(checks) < 6 || len(checks) > 6+repeats { // a check that ran out of time may have been counted
		t.Errorf("got %d policy calls, want six and at most %d repeats", len(checks), repeats)
	}
	mu.Unlock()
	idp.Close()
	if w := add("unreachable@example.test"); w.Code != http.StatusServiceUnavailable || w.Body.String() != uncheckedNameError || read("unreachable@example.test") != "" {
		t.Errorf("outage admitted an alias or leaked the failure: %d %s", w.Code, w.Body)
	}
	if got := read("occupied@example.test"); got != "active" {
		t.Errorf("policy changed an existing alias: %q", got)
	}
}
