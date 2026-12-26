//go:build linux

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// pausable is alice with one of everything that signs her in.
type pausable struct {
	srv      *Server
	idp      *ssotest.IdP
	user     users.User
	browser  *http.Cookie
	phone    phone
	agent    string
	revision int
}

func newPausable(t *testing.T) (*pausable, func(status string)) {
	t.Helper()
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := &pausable{srv: srv, idp: idp, user: alice, revision: 1}
	p.browser = hostedBrowser(t, srv, idp, "alice", "sid-browser", orgA)
	storeSubscription(t, srv, p.browser, "https://93.184.216.34/browser")
	p.phone = signedInPhone(t, srv, idp, "sid-phone")
	_, p.agent = seedAgentToken(t, srv, alice.ID, state.AgentScopeRead, time.Now())
	return p, func(status string) { t.Helper(); setOrg(t, db, orgA, status, true, `{}`) }
}

// update delivers KyIdentity's next word on alice. With the app off she has no role here and
// no addresses in it, as for somebody who lost their access.
func (p *pausable) update(t *testing.T, active bool, reason string) {
	t.Helper()
	p.revision++
	u := orgUser("alice", orgA, active)
	if !active {
		u["emails"] = []map[string]any{}
	}
	if reason != "" {
		u["ky_reason"] = reason
	}
	if got := directoryStatus(t, postDirectory(t, p.srv, testSyncKey, "user.updated", fmt.Sprint("ev-alice-", p.revision), p.revision, u)); got != "applied" {
		t.Fatalf("update %d: %q", p.revision, got)
	}
}

type appOffAnswer struct {
	code   int
	reason string
}

func (p *pausable) want(t *testing.T, when string, phoneWant, browserWant, agentWant appOffAnswer) {
	t.Helper()
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != phoneWant.code || reason != phoneWant.reason {
		t.Errorf("%s: phone %d %q, want %v", when, code, reason, phoneWant)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/notifications/preferences", nil)
	r.AddCookie(p.browser)
	rec := httptest.NewRecorder()
	p.srv.routes().ServeHTTP(rec, r)
	if rec.Code != browserWant.code || browserWant.reason != "" && nativeErrorCode(rec) != browserWant.reason {
		t.Errorf("%s: browser %d %s, want %v", when, rec.Code, rec.Body, browserWant)
	}
	// Without its mailbox the token's owner is challenged after everything asked here.
	agent := rawMCP(t, p.srv, listToolsRPC, bearerHeader(p.agent))
	if agentWant.reason != "" && (agent.Code != agentWant.code || nativeErrorCode(agent) != agentWant.reason) {
		t.Errorf("%s: agent %d %s, want %v", when, agent.Code, agent.Body, agentWant)
	}
	if held, err := p.srv.globalStore.AgentTokens(t.Context(), p.user.ID); err != nil || (len(held) == 1) != (phoneWant.reason != "device_revoked") {
		t.Errorf("%s: %d agent tokens held (%v)", when, len(held), err)
	}
}

var (
	appOffOK      = appOffAnswer{code: http.StatusOK}
	appOffPaused  = appOffAnswer{http.StatusForbidden, "org_not_active"}
	appOffRevoked = appOffAnswer{http.StatusUnauthorized, "device_revoked"}
	appOffGone    = appOffAnswer{code: http.StatusUnauthorized}
)

// The app turned off for an organisation or for everyone refuses the person everywhere and
// ends nothing: turned on again, the same browser, phone, agent and subscription go on.
func TestAppOffPausesThePerson(t *testing.T) {
	p, _ := newPausable(t)
	p.want(t, "before", appOffOK, appOffOK, appOffOK)
	for range 2 { // said twice, at two revisions
		p.update(t, false, "org_not_active")
		p.want(t, "app off", appOffPaused, appOffPaused, appOffPaused)
	}
	subscriptionsLeft(t, p.srv, p.user.ID, "browser")
	me := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	me.AddCookie(p.browser)
	rec := httptest.NewRecorder()
	p.srv.routes().ServeHTTP(rec, me)
	var named struct {
		UserID string `json:"userId"`
		Mark   string `json:"sessionMark"`
	}
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &named) != nil || named.UserID != p.user.ID || named.Mark != sessionMark(p.browser.Value) || nativeErrorCode(rec) != "org_not_active" {
		t.Errorf("/api/auth/me: %d %s", rec.Code, rec.Body)
	}
	claims := hostedClaims(true)
	claims["sid"] = "sid-again"
	p.idp.SetClaims(claims)
	if rec := runSSOFlow(t, p.srv, p.idp, nil, false); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Errorf("sign-in while off: %d %s", rec.Code, rec.Body)
	}
	p.update(t, true, "")
	p.want(t, "on again", appOffOK, appOffOK, appOffOK)
	subscriptionsLeft(t, p.srv, p.user.ID, "browser")
	if u, _ := p.srv.users.Get(p.user.ID); u.CredentialGeneration != p.user.CredentialGeneration || u.Role != p.user.Role {
		t.Errorf("account changed: %+v", u)
	}
}

// phoneOfSignIn pairs a phone with the sign-in sid, as a QR code shown by that browser does.
func phoneOfSignIn(t *testing.T, srv *Server, u users.User, sid string) phone {
	t.Helper()
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	p := phone{id: "phone-of-" + sid, secret: "secret of " + sid}
	set, now := srv.ssoStore.Load(), time.Now().UTC()
	if err := store.UpsertNativeDeviceByID(state.NativeDevice{
		DeviceID: p.id, Platform: "android", PushToken: "push-" + sid, UserID: u.ID, SecretHash: users.HashDeviceSecret(p.secret),
		SSOIssuer: set.IssuerURL, SSOClientID: set.ClientID, SSOSubject: u.SSOSub, SSOSID: sid, SSOIssuedAt: now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(), HardExpiresAt: now.Add(time.Hour).Unix(), RegisteredAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	return p
}

// The app is off for everyone, or for the staff organisation. No organisation's status says
// so, and the update that pauses the person is withheld: the sign-in ends at once, as expired,
// and no phone erases. The update then pauses them as ever.
func TestAppOffWithoutItsUpdate(t *testing.T) {
	for name, org := range map[string]string{"for everyone": orgA, "for the staff organisation": staffOrg} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			var roles []any
			if org == staffOrg { // its people are administrators here
				roles = []any{"kypost.admin"}
			}
			alice := provisionMember(t, srv, db, "alice", org, roles...)
			feed := suiteFeed(t, idp)
			if org != staffOrg {
				feed.set(0, listed(org, "active", orgRow(t, db, org).Revision))
			}
			browser, other := hostedBrowser(t, srv, idp, "alice", "sid-1", org), hostedBrowser(t, srv, idp, "alice", "sid-2", org)
			p, otherPhone := phoneOfSignIn(t, srv, alice, "sid-1"), phoneOfSignIn(t, srv, alice, "sid-2")
			hears := func(when string, p phone, code int, reason string) {
				t.Helper()
				if got, why := phoneAnswer(t, srv, p); got != code || why != reason {
					t.Errorf("%s: %s hears %d %q, want %d %q", when, p.id, got, why, code, reason)
				}
			}
			hears("before", p, http.StatusOK, "")
			if code := backchannelLogout(t, srv, idp, "alice", "sid-1", org, "org_not_active"); code != http.StatusOK {
				t.Fatalf("logout: %d", code)
			}
			hears("no update yet", p, http.StatusUnauthorized, "session_expired")
			hears("no update yet", otherPhone, http.StatusOK, "") // its own logout does that
			if sessionAlive(srv, browser) || !sessionAlive(srv, other) {
				t.Error("not exactly the sign-in named by the logout ended")
			}
			revision := 1
			update := func(active bool, reason string) {
				t.Helper()
				revision++
				u := orgUser("alice", org, active, roles...)
				if reason != "" {
					u["ky_reason"] = reason
				}
				directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprint("ev-late-", revision), revision, u))
			}
			update(false, "org_not_active")
			if u, _ := srv.users.Get(alice.ID); !u.Active || !u.Paused {
				t.Fatalf("active %v paused %v, want a pause", u.Active, u.Paused)
			}
			hears("paused", p, http.StatusForbidden, "org_not_active")
			hears("paused", otherPhone, http.StatusForbidden, "org_not_active")
			// Known as paused now, so a later logout ends nothing.
			if code := backchannelLogout(t, srv, idp, "alice", "sid-2", org, "org_not_active"); code != http.StatusOK {
				t.Fatalf("logout while paused: %d", code)
			}
			update(true, "")
			hears("on again", p, http.StatusUnauthorized, "session_expired")
			hears("on again", otherPhone, http.StatusOK, "")
			if !sessionAlive(srv, other) || !sessionAlive(srv, hostedBrowser(t, srv, idp, "alice", "sid-3", org)) {
				t.Error("on again: a kept or a new sign-in doesn't work")
			}
			update(false, "access_ended")
			hears("access ended", p, http.StatusUnauthorized, "device_revoked")
		})
	}
}

// Self-hosted, a logout ends the web session it names and no phone, whatever its reason. The
// phone has no sign-in, so it goes on until the update pauses the person.
func TestAppOffSelfHosted(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	srv.pairingSecret = testSyncKey
	update := func(revision int, active bool, reason string) {
		t.Helper()
		u := scimUser("alice", "u_alice", active)
		if reason != "" {
			u["ky_reason"] = reason
		}
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprint("ev-own-", revision), revision, u))
	}
	update(1, true, "")
	first, second := ssoSignIn(t, srv, idp, "alice", "sid-1"), ssoSignIn(t, srv, idp, "alice", "sid-2")
	u, err := srv.users.GetBySSOSub("alice")
	if err != nil {
		t.Fatal(err)
	}
	var p phone
	p.id, p.secret = pairNativeDevice(t, srv, u.ID, "phone")
	hears := func(when string, code int, reason string) {
		t.Helper()
		if got, why := phoneAnswer(t, srv, p); got != code || why != reason {
			t.Errorf("%s: phone hears %d %q, want %d %q", when, got, why, code, reason)
		}
	}
	logout := func(sid string) {
		t.Helper()
		if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", sid, func(c map[string]any) { c["ky_reason"] = "org_not_active" }))); rec.Code != http.StatusOK {
			t.Fatalf("logout of %s: %d %s", sid, rec.Code, rec.Body)
		}
	}
	logout("sid-1")
	hears("logout first", http.StatusOK, "")
	if sessionAlive(srv, first) || !sessionAlive(srv, second) {
		t.Error("not exactly the session named by the logout ended")
	}
	update(2, false, "org_not_active")
	hears("paused", http.StatusForbidden, "org_not_active")
	logout("sid-2")
	update(3, true, "")
	hears("on again", http.StatusOK, "")
	if !sessionAlive(srv, second) {
		t.Error("the session kept by the pause ended")
	}
}

// A paused person can still sign out, and only with the session's own token.
func TestAppOffStillLetsPeopleSignOut(t *testing.T) {
	p, _ := newPausable(t)
	csrf := sessionOfCookie(t, p.srv, p.browser).CSRFToken
	p.update(t, false, "org_not_active")
	ask := httptest.NewRequest(http.MethodGet, "/api/auth/csrf", nil)
	ask.AddCookie(p.browser)
	token := httptest.NewRecorder()
	p.srv.routes().ServeHTTP(token, ask)
	if token.Code != http.StatusOK || !strings.Contains(token.Body.String(), csrf) {
		t.Fatalf("the sign-out token: %d %s", token.Code, token.Body)
	}
	signOut := func(token string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		r.AddCookie(p.browser)
		r.Header.Set("X-CSRF-Token", token)
		rec := httptest.NewRecorder()
		p.srv.routes().ServeHTTP(rec, r)
		return rec.Code
	}
	if code := signOut("wrong"); code != http.StatusForbidden {
		t.Fatalf("sign-out without its token: %d", code)
	}
	subscriptionsLeft(t, p.srv, p.user.ID, "browser")
	if code := signOut(csrf); code != http.StatusOK {
		t.Fatalf("sign-out: %d", code)
	}
	subscriptionsLeft(t, p.srv, p.user.ID)
	p.update(t, true, "")
	if sessionAlive(p.srv, p.browser) {
		t.Fatal("the session came back with the app")
	}
}

// Somebody's own access ending is final at once, also when they were only paused; and a pause
// never brings back somebody who lost it.
func TestAccessEndedOutranksAPause(t *testing.T) {
	for _, reason := range []string{"access_ended", "", "something_new"} {
		t.Run("reason "+reason, func(t *testing.T) {
			p, _ := newPausable(t)
			p.update(t, false, "org_not_active")
			p.update(t, false, reason)
			p.want(t, "access ended", appOffRevoked, appOffGone, appOffAnswer{})
			subscriptionsLeft(t, p.srv, p.user.ID)
			p.update(t, false, "org_not_active")
			p.want(t, "paused afterwards", appOffRevoked, appOffGone, appOffAnswer{})
			if u, _ := p.srv.users.Get(p.user.ID); u.Active || u.Paused {
				t.Fatalf("active %v paused %v, want neither", u.Active, u.Paused)
			}
			p.update(t, true, "")
			p.want(t, "access given back", appOffRevoked, appOffGone, appOffAnswer{})
		})
	}
}

// With the organisation suspended and the app off, both have to be lifted. A deleted
// organisation is final, and one whose status cannot be read changes nothing for a paused
// person.
func TestAppOffAndTheOrganisation(t *testing.T) {
	p, org := newPausable(t)
	p.update(t, false, "org_not_active")
	org("suspended")
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 403 || reason != "org_not_active" {
		t.Fatalf("both: %d %q", code, reason)
	}
	org("active")
	p.want(t, "app still off", appOffPaused, appOffPaused, appOffPaused)
	org("suspended")
	p.update(t, true, "")
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 403 || reason != "org_not_active" {
		t.Fatalf("still suspended: %d %q", code, reason)
	}
	org("active")
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 200 {
		t.Fatalf("both lifted: %d %q", code, reason)
	}
	p.update(t, false, "org_not_active")
	if _, err := p.srv.tenancy.Exec(`UPDATE orgs SET polled_at = polled_at - ?`, int64((tenancy.StaleAfter+time.Hour)/time.Second)); err != nil {
		t.Fatal(err)
	}
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 403 || reason != "org_not_active" {
		t.Fatalf("paused, organisation list out of date: %d %q", code, reason)
	}
	org("deleted")
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 401 || reason != "device_revoked" {
		t.Fatalf("organisation deleted: %d %q", code, reason)
	}
}

// Deactivated here by an administrator, then the app is turned off: the person is not
// brought back as merely paused, and the mail stays refused.
func TestAppOffNeverRevivesADeactivatedPerson(t *testing.T) {
	p, _ := newPausable(t)
	if _, err := p.srv.users.Deactivate(p.user.ID); err != nil {
		t.Fatal(err)
	}
	p.update(t, false, "org_not_active")
	if u, _ := p.srv.users.Get(p.user.ID); u.Active || u.Paused {
		t.Fatalf("active %v paused %v, want neither", u.Active, u.Paused)
	}
	if d, _, err := p.srv.ssoLifecycle.Directory(p.idp.URL(), "alice"); err != nil || d.Active {
		t.Fatalf("directory still active (%v)", err)
	}
	if code, reason := phoneAnswer(t, p.srv, p.phone); code != 401 || reason != "device_revoked" {
		t.Fatalf("phone: %d %q", code, reason)
	}
}

// An administrator's edit neither lifts nor ends a pause; deactivating on purpose does end
// the person's access.
func TestAdministratorCannotEditAPausedPerson(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(t.Context(), "quinn", "quinn-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.users.SetPaused(u.ID, true); err != nil {
		t.Fatal(err)
	}
	before, _ := srv.users.Get(u.ID)
	act := func(handler http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		authRequestAs(srv, r, admin)
		r.SetPathValue("id", u.ID)
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"role":       act(srv.handleUsersUpdate, http.MethodPut, `{"role":"admin"}`),
		"password":   act(srv.handleUsersResetPassword, http.MethodPost, `{"password":"another-long-password"}`),
		"second":     act(srv.handleUsersClearMFA, http.MethodPost, ``),
		"reactivate": act(srv.handleUsersReactivate, http.MethodPost, ``),
	} {
		if rec.Code != http.StatusConflict || nativeErrorCode(rec) != "paused" {
			t.Errorf("%s: %d %s, want 409", name, rec.Code, rec.Body)
		}
	}
	if after, _ := srv.users.Get(u.ID); !after.Paused || after.CredentialGeneration != before.CredentialGeneration || after.PasswordHash != before.PasswordHash || after.Role != before.Role {
		t.Fatalf("changed: %+v", after)
	}
	// The right password is told why; a wrong one learns nothing.
	login := func(secret string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": "quinn", "authSecret": secret})
		rec := httptest.NewRecorder()
		srv.handleLogin(rec, httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body)))
		return rec
	}
	if rec := login(testAuthSecret(srv, "quinn", "quinn-password-long")); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" {
		t.Errorf("password sign-in: %d %s", rec.Code, rec.Body)
	}
	if rec := login(testAuthSecret(srv, "quinn", "wrong-password-long")); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d %s", rec.Code, rec.Body)
	}
	if rec := act(srv.handleUsersDeactivate, http.MethodPost, ``); rec.Code != http.StatusOK {
		t.Fatalf("deactivate: %d %s", rec.Code, rec.Body)
	}
	if after, _ := srv.users.Get(u.ID); after.Active || after.Paused {
		t.Fatalf("deactivated: %+v", after)
	}
}

// A paused person keeps their mailbox and address, so receiving can answer "later" and store
// what it accepted already; somebody whose access ended does not.
func TestAppOffKeepsTheAddress(t *testing.T) {
	s := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "create", 1, runtimeDirectoryUser(true)))
	at := func(when, want string) {
		t.Helper()
		if x, err := s.ssoLifecycle.NativeAddress("one@example.test"); err != nil || x.State != want || want == "active" && x.Generation != 1 {
			t.Fatalf("%s: address %+v (%v), want %s", when, x, err, want)
		}
	}
	at("before", "active")
	for i, step := range []struct {
		active bool
		reason string
		want   string
	}{{false, "org_not_active", "active"}, {true, "", "active"}, {false, "org_not_active", "active"}, {false, "access_ended", "disabled"}} {
		u := runtimeDirectoryUser(step.active)
		if step.reason != "" {
			u["ky_reason"], u["emails"] = step.reason, []map[string]any{}
		}
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.updated", fmt.Sprint("step-", i), i+2, u))
		at(fmt.Sprint("step ", i), step.want)
		// What the directory last said about them stays: role and address, which such an
		// update does not carry. Accepted mail is stored under it.
		d, _, err := s.ssoLifecycle.Directory("https://idp.example", "native-runtime-one")
		if err != nil || d.Revision != int64(i+2) || step.want == "active" && (!d.Active || len(d.Resource.Emails) != 1) {
			t.Fatalf("step %d: directory %+v (%v)", i, d, err)
		}
		u2, err := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.nativeMailAssignment(t.Context(), u2.ID); (err == nil) != (step.want == "active") {
			t.Fatalf("step %d: mailbox admission %v", i, err)
		}
	}
}

// The update that pauses somebody also says what changed about them: that is kept, and the
// stored value only for what it leaves out.
func TestAppOffUsesWhatTheUpdateCarries(t *testing.T) {
	srv := newDirectoryTestServer(t)
	revision := 1
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-carry", revision, scimUser("carry", "carry", true)))
	send := func(active bool, name, mail string, roles []any) (users.User, sso.DirectoryState) {
		t.Helper()
		revision++
		u := scimUser("carry", name, active, roles...)
		if roles == nil {
			delete(u, "roles")
		}
		if name == "" {
			delete(u, "userName")
		}
		if mail != "" {
			u["emails"] = []map[string]any{{"value": mail, "primary": true}}
		}
		if !active {
			u["ky_reason"] = "org_not_active"
		}
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprint("ev-carry-", revision), revision, u))
		got, err := srv.users.GetBySSOSub("carry")
		if err != nil {
			t.Fatal(err)
		}
		d, _, err := srv.ssoLifecycle.Directory("https://idp.example", "carry")
		if err != nil {
			t.Fatal(err)
		}
		return got, d
	}
	none, admin := []any{}, []any{"kypost.admin"}
	before, _ := send(true, "carry", "carry@example.test", none)
	var p phone
	p.id, p.secret = pairNativeDevice(t, srv, before.ID, "carry-phone")
	for _, step := range []struct {
		name, user, mail string
		roles            []any // nil: left out
		role             users.Role
		wantUser, addr   string
	}{
		{"nothing changed", "carry", "carry@example.test", none, users.RoleUser, "carry", "carry@example.test"},
		{"promoted", "carry", "carry@example.test", admin, users.RoleAdmin, "carry", "carry@example.test"},
		{"left out", "", "", nil, users.RoleAdmin, "carry", "carry@example.test"},
		{"demoted, new name and address", "carry2", "new@example.test", none, users.RoleUser, "carry2", "new@example.test"},
		{"addresses left out", "carry2", "", none, users.RoleUser, "carry2", "new@example.test"},
	} {
		u, d := send(false, step.user, step.mail, step.roles)
		if !u.Active || !u.Paused || u.Role != step.role {
			t.Fatalf("%s: active %v paused %v role %s, want paused as %s", step.name, u.Active, u.Paused, u.Role, step.role)
		}
		if !d.Active || d.Revision != int64(revision) || d.Resource.UserName != step.wantUser || d.Resource.Email() != step.addr || sso.HasAdminRole(d.Resource.Roles) != (step.role == users.RoleAdmin) {
			t.Fatalf("%s: directory %+v %+v", step.name, d, d.Resource)
		}
		// The phone stays paired through it: told to erase nothing, it waits.
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
			t.Fatalf("%s: phone %d %q, want 403 org_not_active", step.name, code, reason)
		}
		if same := u.CredentialGeneration == before.CredentialGeneration; same != (step.name == "nothing changed") {
			t.Fatalf("%s: sign-ins kept %v", step.name, same) // a changed role ends them, as in any other update
		}
	}
	if u, _ := send(true, "carry2", "new@example.test", none); u.Paused || u.Role != users.RoleUser {
		t.Fatalf("on again: %+v", u)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Fatalf("phone, on again: %d %q", code, reason)
	}
}

// The last administrator is kept out with everybody else; the role is decided when the app is
// on again, where taking it is refused as ever.
func TestAppOffPausesTheLastAdministrator(t *testing.T) {
	srv := newDirectoryTestServer(t)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-boss", 1, scimUser("boss", "boss", true, "kypost.admin")))
	boss, err := srv.users.GetBySSOSub("boss")
	if err != nil {
		t.Fatal(err)
	}
	all, err := srv.users.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		if u.ID != boss.ID && u.Role == users.RoleAdmin && u.Active {
			if _, err := srv.users.Deactivate(u.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	off := scimUser("boss", "boss", false)
	off["ky_reason"] = "org_not_active"
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-boss-off", 2, off))
	if got, _ := srv.users.Get(boss.ID); !got.Paused || got.Role != users.RoleAdmin {
		t.Fatalf("paused %v role %s", got.Paused, got.Role)
	}
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-boss-on", 3, scimUser("boss", "boss", true)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("demoting the last administrator: %d %s", rec.Code, rec.Body)
	}
}

// A QR code from before the pause doesn't pair a phone during it, and isn't used up either.
func TestAppOffKeepsAPairingCodeForLater(t *testing.T) {
	srv, u := newPendingServer(t)
	mint := deviceGrantCall(t, srv, u.ID, http.MethodPost, "/api/notifications/pairing", pairingStepUpBody(t, srv, u.ID))
	var pairing struct {
		SubscriberID string `json:"subscriberId"`
		Token        string `json:"pairingToken"`
	}
	if mint.Code != http.StatusOK || json.Unmarshal(mint.Body.Bytes(), &pairing) != nil {
		t.Fatalf("mint: %d %s", mint.Code, mint.Body)
	}
	pause := func(on bool) {
		t.Helper()
		if _, err := srv.users.SetPaused(u.ID, on); err != nil {
			t.Fatal(err)
		}
	}
	pause(true)
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token, "phone-off"); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" {
		t.Fatalf("while off: %d %s", rec.Code, rec.Body)
	}
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token+"x", "phone-off"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong code learns nothing: %d %s", rec.Code, rec.Body)
	}
	pause(false)
	if ids := pendingIDs(t, srv, u.ID); len(ids) != 0 {
		t.Fatalf("a phone was registered while off: %v", ids)
	}
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token, "phone-on"); rec.Code != http.StatusAccepted {
		t.Fatalf("on again: %d %s", rec.Code, rec.Body)
	}
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token, "phone-twice"); rec.Code != http.StatusConflict {
		t.Fatalf("used twice: %d %s", rec.Code, rec.Body)
	}
}

// Somebody whose account a sign-in made or linked has no directory state until their first
// update. When that one turns the app off, they are paused like everybody else.
func TestAppOffAsTheFirstUpdate(t *testing.T) {
	for _, role := range []users.Role{users.RoleUser, users.RoleAdmin} {
		t.Run(string(role), func(t *testing.T) {
			srv := newDirectoryTestServer(t)
			u, err := srv.users.CreateSSOUserIssuer("https://idp.example", "first", role, "first-sub", "first.name", "first@example.test", "")
			if err != nil {
				t.Fatal(err)
			}
			var p phone
			p.id, p.secret = pairNativeDevice(t, srv, u.ID, "first-phone")
			// Nothing but the reason, then with what KyIdentity states.
			off := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "id": "first-sub", "externalId": "first-sub", "active": false, "ky_reason": "org_not_active"}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-first", 7, off))
			got, err := srv.users.Get(u.ID)
			if err != nil || !got.Active || !got.Paused || got.Role != role || got.CredentialGeneration != u.CredentialGeneration {
				t.Fatalf("paused: %+v (%v)", got, err)
			}
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
				t.Fatalf("phone: %d %q", code, reason)
			}
			d, known, err := srv.ssoLifecycle.Directory("https://idp.example", "first-sub")
			if err != nil || !known || !d.Active || d.Revision != 7 || d.Resource.UserName != "first.name" || d.Resource.Email() != "first@example.test" || sso.HasAdminRole(d.Resource.Roles) != (role == users.RoleAdmin) {
				t.Fatalf("directory %+v %+v (%v)", d, d.Resource, err)
			}
			on := scimUser("first-sub", "first.name", true)
			if role == users.RoleAdmin {
				on = scimUser("first-sub", "first.name", true, "kypost.admin")
			}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-first-on", 8, on))
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
				t.Fatalf("on again: %d %q", code, reason)
			}
			// Somebody whose own access ended before any update stays out.
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-first-end", 9, scimUser("first-sub", "first.name", false)))
			if got, _ := srv.users.Get(u.ID); got.Active && role == users.RoleUser {
				t.Fatal("an update without the reason only paused")
			}
		})
	}
}
