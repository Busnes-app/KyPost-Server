//go:build linux

package api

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
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// ownDomains turns customers' domains on until t ends: acme.example is org A's and
// beta.example org B's, with "member-a" and "member-b" as their account holders.
func ownDomains(t *testing.T, fx *orgFixture) {
	t.Helper()
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	t.Setenv("KYPOST_STAFF_ORG_ID", staffOrg)
	t.Setenv("KY_CELLS", testCell)
	t.Setenv(config.CustomDomainsEnv, "true")
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
	srv, listed := fx.srv, []tenancy.MailDomain{}
	for i, o := range []struct{ org, domain, holder string }{{orgA, "acme.example", fx.a.SSOSub}, {orgB, "beta.example", fx.b.SSOSub}} {
		listed = append(listed, tenancy.MailDomain{ID: "00000000-0000-4000-8000-00000000000" + strconv.Itoa(i+1), Org: o.org, HomeRegion: testCell, Domain: o.domain,
			State: tenancy.DomainVerified, Revision: 1, ProofName: "_kcdx." + o.domain, Proof: "kcdx-v1=token"})
		setHolder(t, srv, o.org, o.holder)
	}
	if err := tenancy.ApplyMailDomains(t.Context(), srv.tenancy, sso.HoldDomains(srv.configDir), []string{testCell}, listed, time.Now()); err != nil {
		t.Fatal(err)
	}
	srv.ssoLifecycle.Custom = processor.LedgerDomains(srv.tenancy, srv.ssoStore)
	if srv.ssoLifecycle.Custom == nil {
		t.Fatal("customers' domains are off")
	}
	t.Cleanup(func() { srv.ssoLifecycle.Custom = nil })
}

func setHolder(t *testing.T, srv *Server, org, subject string) {
	t.Helper()
	var revision int64
	if err := srv.tenancy.QueryRow(`SELECT revision FROM orgs WHERE id = $1`, org).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.SetHolder(t.Context(), srv.tenancy, sso.HoldDomains(srv.configDir), org, subject, revision); err != nil {
		t.Fatal(err)
	}
}

// holderCall is a request of m with a step-up for its own organisation.
func (fx *orgFixture) holderCall(m orgMember, method, path, body string) *httptest.ResponseRecorder {
	fx.t.Helper()
	return fx.staffCallGrant(m.User, method, path, body, "", func(g *ssoStepUp) { g.Org = m.OrgID })
}

// domainHolder is ctx for the account holder of address's domain, or ctx where it is not a
// customer's.
func (fx *orgFixture) domainHolder(ctx context.Context, address string) context.Context {
	fx.t.Helper()
	live, err := fx.srv.ssoLifecycle.Custom.Live(ctx, sso.AddressDomain(address))
	check(fx, err)
	for _, d := range live {
		return sso.WithAccountHolder(ctx, sso.AccountHolder{Org: d.Org, Issuer: d.HolderIssuer, Subject: d.HolderSubject})
	}
	return ctx
}

// seedDomainAddress gives m an address on its organisation's own domain, released or active.
func seedDomainAddress(released bool) func(fx *orgFixture, m orgMember) string {
	return func(fx *orgFixture, m orgMember) string {
		address := map[string]string{orgA: "info@acme.example", orgB: "info@beta.example"}[m.OrgID]
		if released {
			address = "sales" + strings.TrimPrefix(address, "info")
		}
		ctx := fx.domainHolder(context.Background(), address)
		_, err := fx.srv.ssoLifecycle.AddNativeAlias(ctx, fx.srv.stateDir, m.extra, address)
		check(fx, err)
		if released {
			_, err = fx.srv.ssoLifecycle.ReleaseNativeAlias(ctx, fx.srv.stateDir, address)
			check(fx, err)
		}
		return address
	}
}

type domainAddressPage struct {
	Domains   []string `json:"domains"`
	Mailboxes []struct {
		Mailbox   string `json:"mailbox"`
		Kind      string `json:"kind"`
		Address   string `json:"address"`
		Addresses []struct {
			Address string `json:"address"`
			State   string `json:"state"`
		} `json:"addresses"`
	} `json:"mailboxes"`
}

func (fx *orgFixture) domainPage(m orgMember) (domainAddressPage, string) {
	fx.t.Helper()
	w := fx.holderCall(m, "GET", "/api/domain-addresses", "")
	var page domainAddressPage
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || w.Header().Get("Cache-Control") != "no-store" {
		fx.t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	return page, w.Body.String()
}

// Only the account holder of an organisation manages the addresses on its domains, and only
// where customers' domains are on.
func TestDomainAddressesAreTheHolders(t *testing.T) {
	fx, _, staff := staffFixture(t)
	calls := []struct{ method, path, body string }{
		{"GET", "/api/domain-addresses", ""},
		{"POST", "/api/domain-addresses", `{"mailbox":"` + fx.a.extra + `","address":"info@acme.example"}`},
		{"POST", "/api/domain-addresses/info@acme.example/release", `{"mailbox":"` + fx.a.extra + `","generation":1}`},
		{"POST", "/api/domain-addresses/info@acme.example/reassign", `{"mailbox":"` + fx.other.extra + `"}`},
	}
	every := func(what string, m orgMember, want int, text string) {
		t.Helper()
		for _, c := range calls {
			if w := fx.holderCall(m, c.method, c.path, c.body); w.Code != want || !strings.Contains(w.Body.String(), text) {
				t.Errorf("%s: %s %s: %d %s, want %d", what, c.method, c.path, w.Code, w.Body, want)
			}
		}
	}
	every("off", fx.a, http.StatusNotFound, "")
	ownDomains(t, fx)
	namePolicyFixture(t, fx.srv, allowTestName)
	every("a colleague", fx.other, http.StatusForbidden, "account_holder_only")
	every("staff", orgMember{User: staff}, http.StatusForbidden, "account_holder_only")
	setHolder(t, fx.srv, orgA, "")
	every("no holder known", fx.a, http.StatusForbidden, "account_holder_only")
	setHolder(t, fx.srv, orgA, fx.b.SSOSub)
	for _, c := range calls[1:] { // B's holder in B, whoever A names
		if w := fx.holderCall(fx.b, c.method, c.path, c.body); w.Code != http.StatusNotFound {
			t.Errorf("the holder of another organisation: %s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	setHolder(t, fx.srv, orgA, fx.other.SSOSub)
	every("the former holder", fx.a, http.StatusForbidden, "account_holder_only")
	if page, _ := fx.domainPage(fx.other); !slices.Equal(page.Domains, []string{"acme.example"}) {
		t.Errorf("the new holder sees %v", page.Domains)
	}
}

func TestDomainAddressesLifecycle(t *testing.T) {
	fx, logs, staff := staffFixture(t)
	ownDomains(t, fx)
	var asked []suiteNameRequest
	namePolicyFixture(t, fx.srv, func(w http.ResponseWriter, check suiteNameRequest) {
		asked = append(asked, check)
		if check.Claims[0].Value == "gone@acme.example" { // no longer this organisation's domain, or a reserved name
			w.WriteHeader(http.StatusConflict)
			return
		}
		allowTestName(w, check)
	})
	add := func(m orgMember, box, address string) *httptest.ResponseRecorder {
		t.Helper()
		return fx.holderCall(m, "POST", "/api/domain-addresses", `{"mailbox":"`+box+`","address":"`+address+`"}`)
	}
	refused := func(what string, w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Errorf("%s: %d %s, want %d", what, w.Code, w.Body, want)
		}
	}
	logs.take()
	if w := add(fx.a, fx.a.extra, "Info@ACME.example"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"info@acme.example"`) || strings.Contains(w.Body.String(), ".invalid") {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if lines := logs.take(); strings.Contains(lines, "acme") {
		t.Errorf("a log line names the address: %s", lines)
	}
	if len(asked) != 1 || asked[0].Org != orgA || asked[0].Claims[0].Field != "native_address" || !strings.EqualFold(asked[0].Claims[0].Value, "info@acme.example") {
		t.Errorf("KyIdentity was asked %+v", asked)
	}
	// Role names are the holder's to give away on their own domain.
	refused("a role name", add(fx.a, fx.a.extra, "admin@acme.example"), http.StatusOK)

	refused("the same address again", add(fx.a, fx.other.extra, "info@acme.example"), http.StatusConflict)
	refused("KyIdentity's no", add(fx.a, fx.a.extra, "gone@acme.example"), http.StatusConflict)
	n := len(asked)
	refused("another organisation's domain", add(fx.a, fx.a.extra, "info@beta.example"), http.StatusConflict)
	refused("a platform address", add(fx.a, fx.a.extra, "extra@example.test"), http.StatusConflict)
	refused("nobody's domain", add(fx.a, fx.a.extra, "info@nobody.example"), http.StatusConflict)
	refused("a subdomain", add(fx.a, fx.a.extra, "info@sub.acme.example"), http.StatusConflict)
	refused("a plus tag", add(fx.a, fx.a.extra, "info+x@acme.example"), http.StatusBadRequest)
	refused("another organisation's mailbox", add(fx.a, fx.b.extra, "b@acme.example"), http.StatusNotFound)
	if len(asked) != n {
		t.Error("KyIdentity was asked about an address that was refused here")
	}
	// Without a step-up, or with one for another organisation, it asks for one.
	body := `{"mailbox":"` + fx.a.extra + `","address":"late@acme.example"}`
	for _, org := range []string{"", orgB} {
		w := fx.staffCallGrant(fx.a.User, "POST", "/api/domain-addresses", body, "", func(g *ssoStepUp) { g.Org = org })
		refused("a step-up for "+org, w, http.StatusForbidden)
	}
	refused("an unverified step-up", fx.staffCallGrant(fx.a.User, "POST", "/api/domain-addresses", body, "", func(g *ssoStepUp) { g.Org, g.Verified = orgA, false }), http.StatusForbidden)

	// The page: the organisation's mailboxes with their addresses on its own domains only.
	if _, err := fx.srv.ssoLifecycle.AddNativeAlias(t.Context(), fx.srv.stateDir, fx.other.extra, "quiet@example.test"); err != nil {
		t.Fatal(err)
	}
	refused("an address of B", add(fx.b, fx.b.extra, "info@beta.example"), http.StatusOK)
	page, raw := fx.domainPage(fx.a)
	held := map[string][]string{}
	for _, m := range page.Mailboxes {
		held[m.Mailbox] = []string{}
		for _, x := range m.Addresses {
			held[m.Mailbox] = append(held[m.Mailbox], x.Address+" "+x.State)
		}
	}
	if !slices.Equal(page.Domains, []string{"acme.example"}) || !slices.Equal(held[fx.a.extra], []string{"admin@acme.example active", "info@acme.example active"}) || held[fx.other.extra] == nil || len(held[fx.other.extra]) != 0 || held[fx.b.extra] != nil {
		t.Errorf("page: %v %v", page.Domains, held)
	}
	for _, hidden := range []string{"quiet@", "beta.example", fx.b.ID, ".invalid", staff.ID} {
		if strings.Contains(raw, hidden) {
			t.Errorf("the page shows %q: %s", hidden, raw)
		}
	}

	// Release and reassign.
	const info = "/api/domain-addresses/info@acme.example"
	release := func(address, mailbox string, generation int) *httptest.ResponseRecorder {
		return fx.holderCall(fx.a, "POST", "/api/domain-addresses/"+address+"/release", fmt.Sprintf(`{"mailbox":%q,"generation":%d}`, mailbox, generation))
	}
	refused("reassign to another organisation", fx.holderCall(fx.a, "POST", info+"/reassign", `{"mailbox":"`+fx.b.extra+`"}`), http.StatusNotFound)
	refused("a platform alias", release("quiet@example.test", fx.other.extra, 1), http.StatusNotFound)
	x, err := fx.srv.ssoLifecycle.NativeAddress("info@acme.example")
	if err != nil || x.Scope() == "" {
		t.Fatal(x, err)
	}
	refused("the ledger's key", release(x.Key(), fx.a.extra, 1), http.StatusBadRequest)
	for _, body := range []string{`{}`, `{"mailbox":"` + fx.a.extra + `"}`, `{"generation":1}`} {
		refused("a release that names too little: "+body, fx.holderCall(fx.a, "POST", info+"/release", body), http.StatusBadRequest)
	}
	refused("the route without either", fx.holderCall(fx.a, "DELETE", info, `{}`), http.StatusNotFound)
	refused("release", release("info@acme.example", fx.a.extra, 1), http.StatusOK)
	refused("reassign", fx.holderCall(fx.a, "POST", info+"/reassign", `{"mailbox":"`+fx.other.extra+`"}`), http.StatusOK)
	if x, err = fx.srv.ssoLifecycle.NativeAddress("info@acme.example"); err != nil || x.Mailbox != fx.other.extra || x.State != "active" || x.Generation != 3 {
		t.Errorf("reassigned: %+v %v", x, err)
	}
	// A page that still shows the former mailbox releases nothing.
	refused("release at an earlier generation", release("info@acme.example", fx.a.extra, 1), http.StatusConflict)
	if now, err := fx.srv.ssoLifecycle.NativeAddress("info@acme.example"); err != nil || now != x {
		t.Errorf("after a refused release: %+v %v", now, err)
	}
	refused("release from another mailbox", release("info@acme.example", fx.a.extra, 3), http.StatusConflict)
	refused("release at the present generation", release("info@acme.example", fx.other.extra, 3), http.StatusOK)
	refused("reassign after it", fx.holderCall(fx.a, "POST", info+"/reassign", `{"mailbox":"`+fx.other.extra+`"}`), http.StatusOK)

	// Staff neither see nor change these addresses; their own routes serve every other one.
	const admin = "/api/admin/mail-addresses"
	for _, domain := range []string{"acme.example", "beta.example"} {
		refused("staff add on "+domain, fx.staffCall(staff, "POST", admin, `{"mailbox":"`+fx.a.extra+`","address":"desk@`+domain+`"}`, orgA), http.StatusConflict)
	}
	refused("staff release", fx.staffCall(staff, "DELETE", admin+"/info@acme.example", `{}`, orgA), http.StatusNotFound)
	refused("release for staff", release("admin@acme.example", fx.a.extra, 1), http.StatusOK)
	refused("staff reassign", fx.staffCall(staff, "POST", admin+"/admin@acme.example/reassign", `{"mailbox":"`+fx.other.extra+`"}`, orgA), http.StatusNotFound)
	w := fx.staffCall(staff, "GET", admin, "", orgA)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "quiet@example.test") || strings.Contains(w.Body.String(), "acme.example") {
		t.Errorf("staff list: %d %s", w.Code, w.Body)
	}
	refused("staff on a platform alias", fx.staffCall(staff, "DELETE", admin+"/quiet@example.test", `{}`, orgA), http.StatusOK)
}

// lateHolder names another account holder as soon as the request was admitted.
type lateHolder struct {
	sso.CustomDomains
	admitted bool
}

func (d *lateHolder) Live(ctx context.Context, domain string) (map[string]sso.CustomDomain, error) {
	live, err := d.CustomDomains.Live(ctx, domain)
	if d.admitted {
		for name, x := range live {
			x.HolderSubject = "somebody-else"
			live[name] = x
		}
	}
	d.admitted = true
	return live, err
}

// The account holder changes between the request's check and the ledger's write.
func TestDomainAddressesOfAFormerHolder(t *testing.T) {
	fx, _ := newOrgFixture(t)
	ownDomains(t, fx)
	namePolicyFixture(t, fx.srv, allowTestName)
	real := fx.srv.ssoLifecycle.Custom
	for _, late := range []bool{true, false} {
		if late {
			fx.srv.ssoLifecycle.Custom = &lateHolder{CustomDomains: real}
		} else {
			fx.srv.ssoLifecycle.Custom = real
		}
		w := fx.holderCall(fx.a, "POST", "/api/domain-addresses", `{"mailbox":"`+fx.a.extra+`","address":"info@acme.example"}`)
		if late && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "account_holder_only")) || !late && w.Code != http.StatusOK {
			t.Errorf("late %t: %d %s", late, w.Code, w.Body)
		}
	}
}

// An address on the organisation's own domain is a From like the mailbox's others. What only
// reaches the account holder because nobody has it is not, nor is the ledger's key, nor any of
// it where customers' domains are off.
func TestDomainAddressesAreFromChoices(t *testing.T) {
	fx, _ := newOrgFixture(t)
	ownDomains(t, fx)
	a, err := fx.srv.ssoLifecycle.AdmitNativeMailbox(t.Context(), fx.srv.stateDir, fx.srv.ssoStore.Load().IssuerURL, fx.a.ID, fx.a.ID, fx.srv.users)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"info@acme.example", "second@example.test"} {
		if _, err := fx.srv.ssoLifecycle.AddNativeAlias(fx.domainHolder(t.Context(), address), fx.srv.stateDir, fx.a.ID, address); err != nil {
			t.Fatal(err)
		}
	}
	x, err := fx.srv.ssoLifecycle.NativeAddress("info@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if held, _, err := fx.srv.ssoLifecycle.NativeAddressFor("abuse@acme.example"); err != nil || held.Mailbox != fx.a.ID {
		t.Fatalf("abuse@ does not reach the holder: %+v %v", held, err)
	}
	check := func(what string, want map[string]bool) {
		t.Helper()
		for from, want := range want {
			if got, ok, err := fx.srv.nativeFrom(a, from); ok != want || ok && (err != nil || got != from) {
				t.Errorf("%s: From %s: %q %t, %v", what, from, got, ok, err)
			}
		}
		w := fx.call(fx.a, "GET", "/api/mailboxes", "", nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "second@example.test") || strings.Contains(w.Body.String(), `"info@acme.example"`) != want["info@acme.example"] ||
			strings.Contains(w.Body.String(), ".invalid") || strings.Contains(w.Body.String(), "abuse@") {
			t.Errorf("%s: mailboxes: %d %s", what, w.Code, w.Body)
		}
	}
	check("on", map[string]bool{"info@acme.example": true, "info+tag@acme.example": true, "second@example.test": true,
		"abuse@acme.example": false, "postmaster@acme.example": false, "abuse+x@acme.example": false, "nobody@acme.example": false, "info@beta.example": false, x.Key(): false})
	fx.srv.ssoLifecycle.Custom = nil
	check("off", map[string]bool{"info@acme.example": false, "info+tag@acme.example": false, "second@example.test": true, x.Key(): false})
}

// A domain the organisation let go is no longer on the page, and its addresses are out of
// the holder's reach.
func TestDomainAddressesOfARemovedDomain(t *testing.T) {
	fx, _ := newOrgFixture(t)
	ownDomains(t, fx)
	address := seedDomainAddress(false)(fx, fx.a)
	if _, err := fx.srv.tenancy.Exec(`UPDATE mail_domains SET state = 'removed', removed_at = $1 WHERE domain = 'acme.example'`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	page, raw := fx.domainPage(fx.a)
	if page.Domains == nil || len(page.Domains) != 0 || strings.Contains(raw, "acme.example") {
		t.Errorf("page: %s", raw)
	}
	if w := fx.holderCall(fx.a, "POST", "/api/domain-addresses/"+address+"/release", `{"mailbox":"`+fx.a.extra+`","generation":1}`); w.Code != http.StatusNotFound {
		t.Errorf("release: %d %s", w.Code, w.Body)
	}
}

// The feed names the holder, also when it takes the name back.
func TestAccountHolderFromTheFeed(t *testing.T) {
	fx, _ := newOrgFixture(t)
	for i, want := range []string{"member-a", "member-a2", ""} {
		o := tenancy.ListedOrg{Org: suitedir.Org{ID: orgA, Status: suitedir.OrgActive, Revision: int64(1000 + i), Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: testCell}, AccountHolder: want}
		if err := fx.srv.applyListedOrgs(t.Context(), []tenancy.ListedOrg{o}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got, err := tenancy.AccountHolder(t.Context(), fx.srv.tenancy, orgA); err != nil || got != want {
			t.Errorf("holder %q, want %q, %v", got, want, err)
		}
	}
}
