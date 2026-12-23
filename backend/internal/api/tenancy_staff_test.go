//go:build linux

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sesfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The staff console's tests (tenancy design "Admin surface", build plan PR 4): the cross-org
// matrix's staff variant, every administrator route as a customer member, X-Ky-Org from a
// customer, an unknown org and a malformed value, the K6 refusals, and single mode.

const staffToken = "staff-session-token"

// staffFixture is newOrgFixture plus a staff administrator and an audit log; makeMultiTenant
// puts orgs A and B in the entitlement cache.
func staffFixture(t *testing.T) (*orgFixture, *syncBuffer, users.User) {
	t.Helper()
	fx, logs := newOrgFixture(t)
	withAuditLog(t, fx.srv)
	directoryStatus(t, postDirectory(t, fx.srv, testSyncKey, "user.created", "ev-staff", 1, orgUser("staff-1", staffOrg, true, "kypost.admin")))
	staff, err := fx.srv.users.GetBySSOSub("staff-1")
	if err != nil || staff.Role != users.RoleAdmin {
		t.Fatalf("staff: %+v %v", staff, err)
	}
	if _, err := fx.srv.users.ClearMustChangePassword(staff.ID); err != nil {
		t.Fatal(err)
	}
	return fx, logs, staff
}

// staffCall sends one request as the staff administrator on a KySignOn session, with org in
// X-Ky-Org when it is set. A write carries a verified step-up grant for its exact action.
func (fx *orgFixture) staffCall(staff users.User, method, path, body, org string) *httptest.ResponseRecorder {
	fx.t.Helper()
	return fx.staffCallGrant(staff, method, path, body, org, func(g *ssoStepUp) { g.Org = org })
}

// staffCallGrant is staffCall with the write's grant shaped by grant first.
func (fx *orgFixture) staffCallGrant(staff users.User, method, path, body, org string, grant func(*ssoStepUp)) *httptest.ResponseRecorder {
	fx.t.Helper()
	sess := Session{UserID: staff.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "staff-csrf", SSOKySignOn: true, SSOAppAdmin: true}
	settings := fx.srv.ssoStore.Load()
	sess.SSO = sso.SessionIdentity{Issuer: settings.IssuerURL, ClientID: settings.ClientID, Subject: staff.SSOSub, IssuedAt: sess.IssuedAt}
	if fx.srv.shared != nil {
		ctx := context.Background()
		_ = fx.srv.dropSession(ctx, staffToken)
		check(fx, fx.srv.putSharedSession(ctx, staffToken, sess))
	} else {
		fx.srv.sessMu.Lock()
		fx.srv.sessions[staffToken] = sess
		fx.srv.sessMu.Unlock()
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "kypost_session", Value: staffToken})
	req.Header.Set("X-CSRF-Token", "staff-csrf")
	req.Header.Set("Origin", fx.srv.ownOrigin(req))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if org != "" {
		req.Header.Set(orgHeader, org)
	}
	if method != http.MethodGet {
		h := sha256.New()
		h.Write([]byte(method + "\x00" + req.URL.RequestURI() + "\x00" + req.Header.Get("Content-Type") + "\x00" + body))
		id := newID(fx)
		g := ssoStepUp{Session: sessionHash(staffToken), Action: hex.EncodeToString(h.Sum(nil)), Verified: true, Created: time.Now(), Expires: time.Now().Add(5 * time.Minute), Proof: testSessionProof(fx.srv, staffToken)}
		grant(&g)
		check(fx, fx.srv.putStepUp(id, g))
		req.Header.Set(stepUpHeader, id)
	}
	w := httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(w, req)
	return w
}

// auditSince returns the audit rows written after the row with ID after.
func (fx *orgFixture) auditSince(after int64) []state.BackupAudit {
	fx.t.Helper()
	rows, err := fx.srv.globalStore.RecentBackupAudit(1000)
	check(fx, err)
	var out []state.BackupAudit
	for _, a := range rows {
		if a.ID > after {
			out = append(out, a)
		}
	}
	return out
}

func (fx *orgFixture) lastAudit() int64 {
	var last int64
	for _, a := range fx.auditSince(0) {
		last = max(last, a.ID)
	}
	return last
}

func userOf(_ *orgFixture, m orgMember) string { return m.ID }

// pausedUserOf turns SES feedback on and pauses m's sending (3 hard bounces in 100).
func pausedUserOf(fx *orgFixture, m orgMember) string {
	suppressedUserOf(fx, m)
	ctx, now := context.Background(), time.Now().Unix()
	check(fx, fx.srv.globalStore.RecordSESMessage(ctx, "ses-"+m.ID, m.ID, "", 100, now))
	for i := range 3 {
		_, err := fx.srv.globalStore.RecordSESEvent(ctx, "sns-"+m.ID+":"+strconv.Itoa(i), m.ID, "ses-"+m.ID, state.SESHard, "r"+strconv.Itoa(i)+"@example.org", now)
		check(fx, err)
	}
	_, _, err := fx.srv.globalStore.EvaluateSESPause(ctx, m.ID, "", now)
	check(fx, err)
	return m.ID
}

// suppressedUserOf turns SES feedback on and puts a complaint on m's suppression list.
func suppressedUserOf(fx *orgFixture, m orgMember) string {
	if fx.srv.sesVerifier == nil {
		v, err := sesfeedback.NewVerifier("arn:aws:sns:eu-central-1:123456789012:ses-feedback", "kypost-cell-a")
		check(fx, err)
		fx.srv.sesVerifier = v
	}
	_, err := fx.srv.globalStore.RecordSESEvent(context.Background(), "sns-c-"+m.ID, m.ID, "", state.SESComplaint, "angry@example.org", time.Now().Unix())
	check(fx, err)
	return m.ID
}

func aliasOf(fx *orgFixture, m orgMember) string {
	x, err := fx.srv.ssoLifecycle.AddNativeAlias(context.Background(), fx.srv.stateDir, m.extra, "alias-"+newID(fx)[:8]+"@example.test")
	check(fx, err)
	return x.Address
}

// reservedAliasOf is a released alias of m's, which only a reassign can give out again.
func reservedAliasOf(fx *orgFixture, m orgMember) string {
	address := aliasOf(fx, m)
	_, err := fx.srv.ssoLifecycle.ReleaseNativeAlias(context.Background(), fx.srv.stateDir, address)
	check(fx, err)
	return address
}

// disabledExtraOf is m's extra mailbox, disabled, so that enabling it can succeed.
func disabledExtraOf(fx *orgFixture, m orgMember) string {
	_, err := fx.srv.ssoLifecycle.SetNativeMailboxState(context.Background(), fx.srv.stateDir, m.extra, false)
	check(fx, err)
	return m.extra
}

// staffCases has one case per org-bound administrator route (withOrgAdmin). The body may
// name {id}, the object, and {other}, A's second member's extra mailbox. A query case
// names the object in ?user=.
var staffCases = map[string]struct {
	seed    func(*orgFixture, orgMember) string
	missing string
	body    string
	query   bool
}{
	"GET /api/users":                                    {seed: userOf, missing: missingUUID, query: true},
	"GET /api/admin/mailboxes":                          {seed: userOf, missing: missingUUID, query: true},
	"GET /api/admin/mail-addresses":                     {seed: userOf, missing: missingUUID, query: true},
	"PUT /api/users/{id}":                               {seed: userOf, missing: missingUUID, body: `{"role":"user"}`},
	"POST /api/users/{id}/deactivate":                   {seed: userOf, missing: missingUUID},
	"POST /api/users/{id}/reactivate":                   {seed: userOf, missing: missingUUID},
	"POST /api/users/{id}/clear-mfa":                    {seed: userOf, missing: missingUUID},
	"PUT /api/users/{id}/key-setup":                     {seed: userOf, missing: missingUUID, body: `{"required":false}`},
	"PUT /api/users/{id}/send-quota":                    {seed: userOf, missing: missingUUID, body: `{"sendQuota":null}`},
	"POST /api/users/{id}/send-pause/lift":              {seed: pausedUserOf, missing: missingUUID, body: `{}`},
	"POST /api/users/{id}/suppressions/remove":          {seed: suppressedUserOf, missing: missingUUID, body: `{"address":"angry@example.org"}`},
	"POST /api/admin/mailboxes":                         {seed: userOf, missing: missingUUID, body: `{"user":"{id}","address":"staff-made-{n}@example.test"}`},
	"POST /api/admin/mailboxes/{id}/disable":            {seed: extraOf, missing: mailboxHeaderCase.missing, body: `{}`},
	"POST /api/admin/mailboxes/{id}/enable":             {seed: disabledExtraOf, missing: mailboxHeaderCase.missing, body: `{}`},
	"GET /api/admin/mailboxes/{id}/members":             {seed: extraOf, missing: mailboxHeaderCase.missing},
	"POST /api/admin/mailboxes/{id}/members":            {seed: extraOf, missing: mailboxHeaderCase.missing, body: `{"members":[]}`},
	"POST /api/admin/mail-addresses":                    {seed: extraOf, missing: mailboxHeaderCase.missing, body: `{"mailbox":"{id}","address":"staff-alias-{n}@example.test"}`},
	"DELETE /api/admin/mail-addresses/{address}":        {seed: aliasOf, missing: "never-issued@example.test", body: `{}`},
	"POST /api/admin/mail-addresses/{address}/reassign": {seed: reservedAliasOf, missing: "never-issued@example.test", body: `{"mailbox":"{other}"}`},
}

// TestCrossOrgMatrixStaff is the matrix's staff variant: as a staff administrator with org A
// selected, every org-bound route given B's object answers byte for byte as for a missing
// one, changes nothing of B's, and writes audit rows naming A only.
func TestCrossOrgMatrixStaff(t *testing.T) {
	fx, logs, staff := staffFixture(t)
	namePolicyFixture(t, fx.srv, allowTestName)
	covered := 0
	for _, r := range crossOrgRoutes(t) {
		if r.class != "org-bound" {
			continue
		}
		c, ok := staffCases[r.key()]
		if !ok {
			t.Errorf("org-bound admin route %q has no case in staffCases", r.key())
			continue
		}
		covered++
		t.Run(r.key(), func(t *testing.T) {
			fx.t = t
			n := 0
			call := func(id string) *httptest.ResponseRecorder {
				n++
				path := r.pattern
				if c.query {
					path += "?user=" + id
				} else if i := strings.Index(path, "{"); i >= 0 {
					path = path[:i] + id + path[i+strings.Index(path[i:], "}")+1:]
				}
				body := strings.NewReplacer("{id}", id, "{other}", fx.other.extra, "{n}", strconv.Itoa(n)).Replace(c.body)
				return fx.staffCall(staff, r.method, path, body, orgA)
			}
			defer func() {
				// The controls deactivate and disable A's objects; later cases need them live.
				_, _ = fx.srv.users.Reactivate(fx.a.ID)
				_, _ = fx.srv.ssoLifecycle.SetNativeMailboxState(context.Background(), fx.srv.stateDir, fx.a.extra, true)
			}()
			own, foreign := c.seed(fx, fx.a), c.seed(fx, fx.b)
			if w := call(own); w.Code >= 300 {
				t.Errorf("control with A's own object: %d %s", w.Code, w.Body)
			}
			before, mark := fx.orgDigest(fx.b), fx.lastAudit()
			logs.take()
			gotB := normalized(call(foreign), foreign)
			lines, rows := logs.take(), fx.auditSince(mark)
			gotMissing := normalized(call(c.missing), c.missing)
			if gotB != gotMissing {
				t.Errorf("B's object answered unlike a missing one:\nB:       %q\nmissing: %q", gotB, gotMissing)
			}
			if after := fx.orgDigest(fx.b); after != before {
				t.Errorf("the call with B's object changed B's stores: %s", orgDigestDiff(before, after))
			}
			if len(rows) == 0 {
				t.Error("the call with B's object wrote no audit row")
			}
			for _, a := range rows {
				if a.Target != "org:"+orgA || a.Actor != staff.ID || a.Details != `{"route":"`+r.key()+`"}` {
					t.Errorf("audit row %+v, want target org:%s and the route only", a, orgA)
				}
			}
			for _, name := range []string{fx.b.ID, fx.b.SSOSub, fx.b.extra, fx.b.Username, foreign, orgB} {
				if strings.Contains(lines, name) {
					t.Errorf("a log line names B (%q): %s", name, lines)
				}
			}
		})
	}
	if covered == 0 {
		t.Fatal("no org-bound admin route found")
	}
}

// The lists name only the selected org's accounts and mailboxes.
func TestStaffListsKeepTheSelectedOrg(t *testing.T) {
	fx, _, staff := staffFixture(t)
	for _, path := range []string{"/api/users", "/api/admin/mailboxes", "/api/admin/mail-addresses"} {
		w := fx.staffCall(staff, http.MethodGet, path, "", orgA)
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, fx.a.ID) || !strings.Contains(body, fx.other.ID) {
			t.Fatalf("%s with org A: %d %s", path, w.Code, body)
		}
		for _, name := range []string{fx.b.ID, fx.b.extra, fx.b.Username, staff.ID} {
			if strings.Contains(body, name) {
				t.Errorf("%s with org A names %q: %s", path, name, body)
			}
		}
	}
	if w := fx.staffCall(staff, http.MethodGet, "/api/users", "", staffOrg); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), staff.ID) || strings.Contains(w.Body.String(), fx.a.ID) {
		t.Fatalf("the staff org: %d %s", w.Code, w.Body)
	}
}

// X-Ky-Org: missing, malformed, repeated or unknown is refused before the handler and
// before any audit row; a customer member's header changes nothing.
func TestStaffOrgSelection(t *testing.T) {
	fx, _, staff := staffFixture(t)
	send := func(values ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: staffToken})
		for _, v := range values {
			req.Header.Add(orgHeader, v)
		}
		w := httptest.NewRecorder()
		fx.srv.routes().ServeHTTP(w, req)
		return w
	}
	fx.staffCall(staff, http.MethodGet, "/api/users", "", orgA) // mints the session
	mark := fx.lastAudit()
	for _, c := range []struct {
		values []string
		code   int
		want   string
	}{
		{nil, 400, "org_required"},
		{[]string{""}, 400, "org_required"},
		{[]string{"not-an-org"}, 400, "org_invalid"},
		{[]string{strings.ToUpper(orgA)}, 400, "org_invalid"},
		{[]string{orgA + " "}, 400, "org_invalid"},
		{[]string{strings.Repeat("a", 1<<12)}, 400, "org_invalid"},
		{[]string{orgA, orgA}, 400, "org_invalid"},
		{[]string{orgA, orgB}, 400, "org_invalid"},
		{[]string{"11111111-1111-4111-8111-111111111111"}, 404, "org_unknown"},
	} {
		w := send(c.values...)
		var got struct{ Error string }
		if w.Code != c.code || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Error != c.want {
			t.Errorf("X-Ky-Org %q: %d %s, want %d %s", c.values, w.Code, w.Body, c.code, c.want)
		}
	}
	if rows := fx.auditSince(mark); len(rows) != 0 {
		t.Errorf("refused selections wrote audit rows: %+v", rows)
	}

	// A customer member: every admin route stays 403 with any header, and a member route
	// ignores it.
	me := func(header map[string]string) string {
		return normalized(fx.call(fx.a, http.MethodGet, "/api/auth/me", "", header), "\x00")
	}
	if me(map[string]string{orgHeader: orgB}) != me(nil) {
		t.Error("a member's X-Ky-Org changed /api/auth/me")
	}

	// The audit log is required: without it nothing runs.
	fx.srv.backup = nil
	if w := fx.staffCall(staff, http.MethodPost, "/api/users/"+fx.a.ID+"/deactivate", "", orgA); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no audit log: %d %s", w.Code, w.Body)
	}
	if u, _ := fx.srv.users.Get(fx.a.ID); !u.Active {
		t.Fatal("a staff write ran without an audit row")
	}
}

// Every administrator route, called as a customer member, gets today's non-administrator
// refusal, with or without X-Ky-Org, and changes nothing.
func TestEveryAdminRouteRefusesACustomerMember(t *testing.T) {
	fx, _, _ := staffFixture(t)
	beforeA, beforeB, mark := fx.orgDigest(fx.a), fx.orgDigest(fx.b), fx.lastAudit()
	admin := 0
	for _, r := range crossOrgRoutes(t) {
		if !r.admin {
			continue
		}
		admin++
		path := strings.NewReplacer("{id}", fx.b.ID, "{domain}", "example.test", "{address}", "a@example.test", "{gateway}", "g", "{token}", "t").Replace(r.pattern)
		for _, h := range []map[string]string{nil, {orgHeader: orgA}, {orgHeader: orgB}, {orgHeader: staffOrg}} {
			w := fx.call(fx.a, r.method, path, `{}`, h)
			if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != `{"error":"admin access required"}` {
				t.Errorf("%s as a customer member with %v: %d %s", r.key(), h, w.Code, w.Body)
			}
		}
	}
	if admin < 70 {
		t.Fatalf("found only %d administrator routes", admin)
	}
	if fx.orgDigest(fx.a) != beforeA || fx.orgDigest(fx.b) != beforeB {
		t.Error("a refused administrator call changed a member's stores")
	}
	if rows := fx.auditSince(mark); len(rows) != 0 {
		t.Errorf("a customer member's calls wrote audit rows: %+v", rows)
	}
}

// K6: the refused administrator routes and the member settings multi mode has no place for
// answer 404, as an unknown route does.
func TestTenancyK6RefusalsAnswer404(t *testing.T) {
	fx, _, staff := staffFixture(t)
	refused := 0
	for _, r := range crossOrgRoutes(t) {
		if r.class != "refused" {
			continue
		}
		refused++
		path := strings.ReplaceAll(r.pattern, "{id}", fx.a.ID)
		if w := fx.staffCall(staff, r.method, path, `{}`, orgA); w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
			t.Errorf("%s as staff: %d %s", r.key(), w.Code, w.Body)
		}
	}
	if refused != 7 {
		t.Errorf("found %d refused routes, want 7", refused)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/auth/login"}, {"GET", "/api/auth/login-params?username=x"},
		{"POST", "/api/notifications/review-pairing"},
		{"GET", "/api/mail-defaults"},
		{"GET", "/api/imap/config"}, {"POST", "/api/imap/config"}, {"DELETE", "/api/imap/config"}, {"POST", "/api/imap/test"},
	} {
		if w := fx.call(fx.a, c.method, c.path, `{}`, nil); w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != "404 page not found" {
			t.Errorf("%s %s in multi mode: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	sso := fx.srv.ssoStore.Load()
	for _, on := range []bool{true, false} {
		sso.AutoProvision = on
		raw, _ := json.Marshal(sso)
		w := fx.staffCall(staff, http.MethodPut, "/api/admin/sso", string(raw), "")
		if on && w.Code != http.StatusNotFound || !on && w.Code != http.StatusOK {
			t.Errorf("AutoProvision %v in multi mode: %d %s", on, w.Code, w.Body)
		}
	}
	if fx.srv.ssoStore.Load().AutoProvision {
		t.Error("AutoProvision was stored in multi mode")
	}
}

// A multi-tenant server makes no capsules: every backup route but the status refuses with the
// reason, before a credential is asked for or an intent is recorded, and the status names it.
func TestMultiTenantRefusesCapsules(t *testing.T) {
	fx, _, staff := staffFixture(t)
	last, refused := fx.lastAudit(), 0
	for _, r := range crossOrgRoutes(t) {
		if !strings.HasPrefix(r.pattern, "/api/admin/backup/") {
			continue
		}
		w := fx.staffCall(staff, r.method, r.pattern, `{}`, "")
		var got struct{ Code, Error, Off string }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(r.key(), err, w.Body)
		}
		if r.pattern == "/api/admin/backup/status" {
			if w.Code != http.StatusOK || got.Off != capsulesOff {
				t.Errorf("%s: %d %s", r.key(), w.Code, w.Body)
			}
			continue
		}
		refused++
		if w.Code != http.StatusConflict || got.Code != "capsules_off" || got.Error != capsulesOff {
			t.Errorf("%s: %d %s", r.key(), w.Code, w.Body)
		}
	}
	if refused != 7 {
		t.Errorf("found %d capsule routes, want 7", refused)
	}
	if rows := fx.auditSince(last); len(rows) != 0 {
		t.Errorf("a refused capsule route wrote %+v", rows)
	}
	if w := fx.call(fx.a, http.MethodPost, "/api/admin/backup/run", `{}`, nil); w.Code != http.StatusForbidden {
		t.Errorf("a member: %d %s", w.Code, w.Body)
	}
}

// K2/K6: multi mode reports nativeOnly=true on /api/auth/me (absent in single mode),
// refuses direct IMAP/mail-defaults handler calls with 404, and never falls back to
// imap-config.json in PGP bootstrap or outbound mail config.
func TestMultiTenantNativeOnlyAndNoIMAPFallback(t *testing.T) {
	fx, _, staff := staffFixture(t)
	fx.srv.imapConfigKeyPath = filepath.Join(t.TempDir(), "imap-config.key")
	// Even if a leftover imap-config.json exists on disk for a non-native account (staff has no
	// native mailbox), multi mode must ignore it completely.
	if err := writeIMAPConfigPayload(fx.srv.userIMAPConfigPath(staff.ID), fx.srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.outside.test", Port: 993, Username: "alice@outside.test", Password: "secret", Mailbox: "INBOX",
	}); err != nil {
		t.Fatal(err)
	}
	if w := fx.call(fx.a, http.MethodGet, "/api/auth/me", "", nil); w.Code != http.StatusOK {
		t.Fatalf("multi /api/auth/me: %d %s", w.Code, w.Body)
	} else {
		var me map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
			t.Fatal(err)
		}
		if me["nativeOnly"] != true {
			t.Errorf("multi /api/auth/me nativeOnly = %v, want true", me["nativeOnly"])
		}
	}
	if w := fx.staffCall(staff, http.MethodGet, "/api/pgp/bootstrap", "", ""); w.Code != http.StatusOK {
		t.Fatalf("multi /api/pgp/bootstrap: %d %s", w.Code, w.Body)
	} else {
		var boot struct {
			SuggestedUserIDs []string `json:"suggestedUserIDs"`
			AccountAddresses []string `json:"accountAddresses"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &boot); err != nil {
			t.Fatal(err)
		}
		if len(boot.SuggestedUserIDs) != 0 || len(boot.AccountAddresses) != 0 {
			t.Errorf("multi /api/pgp/bootstrap leaked IMAP config: %+v", boot)
		}
	}
	if _, _, err := fx.srv.outboundMailConfig(fx.a.ID); !errors.Is(err, errNativeRelayUnavailable) {
		t.Errorf("multi native outboundMailConfig: got %v, want errNativeRelayUnavailable", err)
	}
	// Defense in depth: handlers refuse directly even if invoked without offInMulti.
	for _, fn := range []struct {
		name string
		h    http.HandlerFunc
	}{
		{"handleIMAPConfig", fx.srv.handleIMAPConfig},
		{"handleIMAPTest", fx.srv.handleIMAPTest},
		{"handleMailDefaults", fx.srv.handleMailDefaults},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		fn.h(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s direct in multi mode: %d, want 404", fn.name, w.Code)
		}
	}
	// Single-tenant /api/auth/me omits nativeOnly completely.
	single, _, member := adminAndMember(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	authRequestAs(single, req, member.ID)
	w := httptest.NewRecorder()
	single.routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("single /api/auth/me: %d %s", w.Code, w.Body)
	}
	var singleMe map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &singleMe); err != nil {
		t.Fatal(err)
	}
	if _, present := singleMe["nativeOnly"]; present {
		t.Errorf("single /api/auth/me must omit nativeOnly, got %v", singleMe["nativeOnly"])
	}
}

// K7 is checked where admin routes are admitted, not only in the users store.
func TestIsStaff(t *testing.T) {
	single, multi := &Server{}, newTestServer(t)
	makeMultiTenant(t, multi)
	if !single.isStaff(AuthContext{}) {
		t.Error("single mode refused an administrator")
	}
	for org, want := range map[string]bool{staffOrg: true, orgA: false, "": false} {
		if got := multi.isStaff(AuthContext{OrgID: org}); got != want {
			t.Errorf("isStaff(%q) = %v, want %v", org, got, want)
		}
	}
}

var updatedAt = regexp.MustCompile(`"updatedAt":"[^"]*"`)

// Single mode: X-Ky-Org is ignored and no staff audit row is written.
func TestSingleTenantIgnoresTheOrgHeader(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	withAuditLog(t, srv)
	get := func(header string) string {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		authRequestAs(srv, req, admin.ID)
		if header != "" {
			req.Header.Set(orgHeader, header)
		}
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), member.ID) {
			t.Fatalf("GET /api/users with %q: %d %s", header, w.Code, w.Body)
		}
		// authRequestAs moves updatedAt; a slow run can cross a second between calls.
		return updatedAt.ReplaceAllString(normalized(w, "\x00"), "")
	}
	if want := get(""); get(orgA) != want || get("not-an-org") != want {
		t.Error("X-Ky-Org changed a single-tenant answer")
	}
	if rows, err := srv.globalStore.RecentBackupAudit(10); err != nil || len(rows) != 0 {
		t.Errorf("single mode wrote audit rows: %+v %v", rows, err)
	}
}

// A staff step-up holds for the org selected when it was made (owner decision 2026-11-22):
// replayed with another org selected, or made with none, it is refused with a fresh
// sso_step_up_required for the org now selected, and nothing runs.
func TestStaffStepUpIsPerOrg(t *testing.T) {
	fx, _, staff := staffFixture(t)
	deactivate := func(m orgMember, org string, grant func(*ssoStepUp)) *httptest.ResponseRecorder {
		return fx.staffCallGrant(staff, http.MethodPost, "/api/users/"+m.ID+"/deactivate", "", org, grant)
	}
	active := func(m orgMember) bool {
		u, err := fx.srv.users.Get(m.ID)
		check(fx, err)
		return u.Active
	}
	refusedForOrg := func(name string, w *httptest.ResponseRecorder, m orgMember, org string) {
		t.Helper()
		var got struct{ Error, Challenge string }
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		if w.Code != http.StatusForbidden || got.Error != "sso_step_up_required" || got.Challenge == "" {
			t.Fatalf("%s: %d %s, want 403 sso_step_up_required", name, w.Code, w.Body)
		}
		if !active(m) {
			t.Fatalf("%s: the action ran", name)
		}
		var c ssoStepUp
		if !fx.srv.editStepUp(got.Challenge, func(x *ssoStepUp, found bool) (rowEdit, bool) { c = *x; return rowKeep, found }) || c.Org != org || c.Verified {
			t.Fatalf("%s: new challenge %+v, want unverified for org %q", name, c, org)
		}
	}
	forOrg := func(org string) func(*ssoStepUp) { return func(g *ssoStepUp) { g.Org = org } }

	// Made for B, spent on B: allowed (the control).
	if w := deactivate(fx.b, orgB, forOrg(orgB)); w.Code != http.StatusOK || active(fx.b) {
		t.Fatalf("step-up for B, action on B: %d %s", w.Code, w.Body)
	}
	_, _ = fx.srv.users.Reactivate(fx.b.ID)

	// Made with A selected, the same action with B selected: refused.
	refusedForOrg("step-up for A, action on B", deactivate(fx.b, orgB, forOrg(orgA)), fx.b, orgB)
	// Made with no org selected: refused on an org-bound action.
	refusedForOrg("step-up with no org, action on A", deactivate(fx.a, orgA, forOrg("")), fx.a, orgA)

	// Expiry is unchanged: an expired grant for the right org gets today's answer.
	w := deactivate(fx.a, orgA, func(g *ssoStepUp) { g.Org = orgA; g.Expires = time.Now().Add(-time.Second) })
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "expired, spent or for a different action") || !active(fx.a) {
		t.Fatalf("expired grant for A: %d %s", w.Code, w.Body)
	}
	// A customer member on a KySignOn session, holding a live grant for this exact action and
	// its own org, is still not an administrator: refused before the step-up, grant unspent.
	const memberToken = "member-kysignon-token"
	msess := Session{UserID: fx.a.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "member-csrf", SSOKySignOn: true}
	if fx.srv.shared != nil {
		check(fx, fx.srv.putSharedSession(context.Background(), memberToken, msess))
	} else {
		fx.srv.sessMu.Lock()
		fx.srv.sessions[memberToken] = msess
		fx.srv.sessMu.Unlock()
	}
	path := "/api/users/" + fx.a.ID + "/deactivate"
	digest := sha256.Sum256([]byte(http.MethodPost + "\x00" + path + "\x00\x00"))
	id := "rea_member-" + newID(fx)
	check(fx, fx.srv.putStepUp(id, ssoStepUp{Session: sessionHash(memberToken), Action: hex.EncodeToString(digest[:]), Org: orgA, Verified: true, Created: time.Now(), Expires: time.Now().Add(time.Minute)}))
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.AddCookie(&http.Cookie{Name: "kypost_session", Value: memberToken})
	req.Header.Set("X-CSRF-Token", "member-csrf")
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set(orgHeader, orgA)
	req.Header.Set(stepUpHeader, id)
	w = httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != `{"error":"admin access required"}` || !active(fx.a) {
		t.Fatalf("a customer member with a grant: %d %s", w.Code, w.Body)
	}
	if !fx.srv.editStepUp(id, func(_ *ssoStepUp, found bool) (rowEdit, bool) { return rowKeep, found }) {
		t.Fatal("a customer member's refused call spent its grant")
	}
}

// Single mode and platform routes mint grants with no org; their stored bytes keep no org key.
func TestStepUpGrantWithoutOrgKeepsItsBytes(t *testing.T) {
	b, err := json.Marshal(ssoStepUp{Session: "s", Action: "a"})
	if err != nil || strings.Contains(string(b), `"org"`) {
		t.Fatalf("%s %v", b, err)
	}
}

// Hosted accounts must not mint a long-lived CardDAV credential, even with a valid
// step-up body; hiding the tab is not access control.
func TestMultiTenantRefusesCardDAVPasswordMint(t *testing.T) {
	fx, _, _ := staffFixture(t)
	w := fx.call(fx.a, http.MethodPost, "/api/contacts/dav-password", `{"authSecret":"x"}`, nil)
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), `"password"`) {
		t.Fatalf("multi-tenant dav-password POST: %d %s, want 404 and no password", w.Code, w.Body)
	}
	if _, exists, _ := fx.srv.readDAVPassword(fx.a.ID); exists {
		t.Fatal("multi-tenant request stored a CardDAV password")
	}
}

// Hosted native mail has no user SMTP to verify an alias against, so send-as
// create and confirm are refused and only the account address may send.
func TestMultiTenantRefusesSendAs(t *testing.T) {
	fx, _, _ := staffFixture(t)
	for _, c := range []struct{ path, body string }{
		{"/api/mail/send-as", `{"email":"bob@example.com"}`},
		{"/api/mail/send-as/00000000-0000-4000-8000-000000000000/confirm", `{"code":"000000"}`},
	} {
		w := fx.call(fx.a, http.MethodPost, c.path, c.body, nil)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "not available on hosted") {
			t.Fatalf("multi-tenant POST %s: %d %s, want 403 hosted refusal", c.path, w.Code, w.Body)
		}
	}
}

func TestResolveSendFromHostedAcceptsOnlyAccountAddress(t *testing.T) {
	fx, _, _ := staffFixture(t)
	store, err := sendas.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fn := func() (*sendas.Store, error) { return store, nil }
	hosted := fx.srv
	if h, _, st, _ := hosted.resolveSendFrom("alice@example.com", "ALICE@example.com", fn); st != 0 || h != "alice@example.com" {
		t.Fatalf("hosted own address: %q %d", h, st)
	}
	if _, _, st, msg := hosted.resolveSendFrom("alice@example.com", "bob@example.com", fn); st != http.StatusForbidden || !strings.Contains(msg, "hosted") {
		t.Fatalf("hosted alias: %d %q, want 403 hosted refusal", st, msg)
	}
	single := newTestServer(t)
	if _, _, st, _ := single.resolveSendFrom("alice@example.com", "bob@example.com", fn); st != http.StatusForbidden {
		t.Fatalf("single-tenant unverified alias: %d, want the normal 403", st)
	}
}
