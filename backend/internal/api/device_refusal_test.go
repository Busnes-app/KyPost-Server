package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// suiteFeed makes idp answer /api/suite/orgs, as KyIdentity does.
func suiteFeed(t *testing.T, idp *ssotest.IdP) *orgsIdP {
	t.Helper()
	feed := newOrgsIdP(t)
	idp.Suite = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetBasicAuth("kypost", "suite-secret") // newOrgsIdP checks for its own client
		feed.Config.Handler.ServeHTTP(w, r)
	})
	previous := http.DefaultTransport
	http.DefaultTransport = idp.Transport() // trusts idp's certificate
	t.Cleanup(func() { http.DefaultTransport = previous })
	return feed
}

// backchannelLogout delivers a logout token, with KyIdentity's reason if any, and returns the answer's status.
func backchannelLogout(t *testing.T, srv *Server, idp *ssotest.IdP, sub, sid, org, reason string) int {
	t.Helper()
	token := idp.LogoutToken(t, sub, sid, func(c map[string]any) {
		c["org_id"] = org
		if reason != "" {
			c["ky_reason"] = reason
		}
	})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec.Code
}

type phone struct{ id, secret string }

// eraseCheckRoutes are what the apps ask before they erase an account's data, two of them each:
// mail routes and device routes, which refuse in code of their own.
var eraseCheckRoutes = []string{"/api/pgp/bootstrap", "/api/client/version", "/api/settings/mail", "/api/notifications/native/pull"}

// phoneAnswer is what a phone gets on every one of eraseCheckRoutes: the same.
func phoneAnswer(t *testing.T, srv *Server, p phone) (int, string) {
	t.Helper()
	var first *httptest.ResponseRecorder
	for _, path := range eraseCheckRoutes {
		rec := nativeDeviceRequest(srv, http.MethodGet, path, p.id, p.secret, nil)
		if first == nil {
			first = rec
		} else if rec.Code != first.Code || rec.Code != http.StatusOK && nativeErrorCode(rec) != nativeErrorCode(first) {
			t.Fatalf("%s: %d %s, %s: %d %s", eraseCheckRoutes[0], first.Code, first.Body, path, rec.Code, rec.Body)
		}
	}
	if first.Code == http.StatusOK {
		return first.Code, ""
	}
	return first.Code, nativeErrorCode(first)
}

func signedInPhone(t *testing.T, srv *Server, idp *ssotest.IdP, sid string) phone {
	t.Helper()
	claims := hostedClaims(true)
	claims["sid"] = sid
	ex, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.80:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	return phone{ex.DeviceID, ex.DeviceSecret}
}

// KyIdentity suspends an organisation and, in the same step, logs out its members. A phone
// hears that the organisation is not active, never that it was removed, keeps its
// credential, and goes on once the organisation is active again.
func TestSuspendedOrgKeepsItsPhones(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	p := signedInPhone(t, srv, idp, "sid-phone")
	pairedID, pairedSecret := pairNativeDevice(t, srv, alice.ID, "paired-phone")
	paired := phone{pairedID, pairedSecret}
	revision := orgRow(t, db, orgA).Revision

	// The cache still says active; only KyIdentity's list knows.
	feed.set(0, listed(orgA, "suspended", revision+1))
	// Unreadable list: KyIdentity must deliver again, and nothing has ended.
	feed.set(http.StatusBadGateway)
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "org_not_active"); code != http.StatusServiceUnavailable {
		t.Fatalf("logout while the organisation list is unreadable: %d, want 503", code)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Fatalf("phone after a logout that was not applied: %d %q", code, reason)
	}
	feed.set(0, listed(orgA, "suspended", revision+1))
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "org_not_active"); code != http.StatusOK {
		t.Fatalf("logout for the suspension: %d", code)
	}
	for name, p := range map[string]phone{"signed in": p, "paired": paired} {
		for range deviceMaxFailures + 2 { // no lockout either
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
				t.Fatalf("%s phone of a suspended organisation: %d %q, want 403 org_not_active", name, code, reason)
			}
		}
	}
	if _, gone, err := srv.nativeFlowStore().GetRevokedNativeDevice(t.Context(), p.id, time.Now()); err != nil || gone {
		t.Fatalf("the suspension left a tombstone (%v)", err)
	}
	// The suspension stays known however old the last poll is.
	agePoll(t, db, orgA, tenancy.StaleAfter+time.Hour)
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
		t.Fatalf("suspended, old cache: %d %q", code, reason)
	}

	feed.set(0, listed(orgA, "active", revision+2))
	if err := srv.pollOrgs(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]phone{"signed in": p, "paired": paired} {
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
			t.Fatalf("the same %s phone once active again: %d %q", name, code, reason)
		}
	}

	// Deleted is final.
	setOrg(t, db, orgA, "deleted", true, `{}`)
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("deleted organisation: %d %q, want 401 device_revoked", code, reason)
	}
}

// An organisation suspended and resumed before its members' logouts arrive looks like an app
// turned off for everyone (TestAppOffWithoutItsUpdate): the sign-ins end as expired.
func TestLogoutForAnOrgResumedSince(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	p := signedInPhone(t, srv, idp, "sid-phone")
	claims := hostedClaims(true)
	claims["sid"] = "sid-browser"
	idp.SetClaims(claims)
	rec := runSSOFlow(t, srv, idp, nil, false)
	browser := sessionCookieFrom(rec)
	if browser == nil {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	feed.set(0, listed(orgA, "active", orgRow(t, db, orgA).Revision+2)) // suspended at +1
	for _, sid := range []string{"sid-phone", "sid-browser"} {
		if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, "org_not_active"); code != http.StatusOK {
			t.Fatalf("logout of %s: %d, want 200", sid, code)
		}
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
		t.Fatalf("phone: %d %q, want 401 session_expired", code, reason)
	}
	if sessionAlive(srv, browser) {
		t.Fatal("the web session goes on")
	}
}

// A person disabled or removed is device_revoked whatever else is true: in a suspended
// organisation, and after the sign-in settings changed.
func TestDeactivatedPersonsPhoneIsRevoked(t *testing.T) {
	for name, before := range map[string]func(*testing.T, *Server, *ssotest.IdP, *orgsIdP, int64){
		"active organisation": func(*testing.T, *Server, *ssotest.IdP, *orgsIdP, int64) {},
		"suspended organisation": func(t *testing.T, srv *Server, idp *ssotest.IdP, feed *orgsIdP, revision int64) {
			feed.set(0, listed(orgA, "suspended", revision+1))
			if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "org_not_active"); code != http.StatusOK {
				t.Fatalf("logout: %d", code)
			}
		},
		"sign-in settings changed": func(t *testing.T, srv *Server, _ *ssotest.IdP, _ *orgsIdP, _ int64) {
			if err := srv.endSSOSessions(); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			feed := suiteFeed(t, idp)
			p := signedInPhone(t, srv, idp, "sid-phone")
			before(t, srv, idp, feed, orgRow(t, db, orgA).Revision)
			if _, reason := phoneAnswer(t, srv, p); reason == "device_revoked" {
				t.Fatal("revoked before the person was")
			}
			if _, err := srv.users.Deactivate(alice.ID); err != nil {
				t.Fatal(err)
			}
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
				t.Fatalf("deactivated person's phone: %d %q, want 401 device_revoked", code, reason)
			}
		})
	}
}

// KyIdentity disables a member while their organisation is suspended: their phone is
// revoked at once and stays so once the organisation is active again; the other member's
// phone goes on.
func TestMemberDisabledWhileOrgIsSuspended(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	provisionMember(t, srv, db, "bob", orgA)
	feed := suiteFeed(t, idp)
	alice := signedInPhone(t, srv, idp, "sid-alice")
	claims := hostedClaims(true)
	claims["sub"], claims["preferred_username"], claims["email"], claims["sid"] = "bob", "u_bob", "bob@example.com", "sid-bob"
	ex, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.81:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
	}
	bob := phone{ex.DeviceID, ex.DeviceSecret}
	revision := orgRow(t, db, orgA).Revision
	feed.set(0, listed(orgA, "suspended", revision+1))
	for _, who := range []string{"alice", "bob"} {
		if code := backchannelLogout(t, srv, idp, who, "sid-"+who, orgA, "org_not_active"); code != http.StatusOK {
			t.Fatalf("logout of %s: %d", who, code)
		}
	}

	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-alice-off", 2, orgUser("alice", orgA, false))); got != "applied" {
		t.Fatalf("disable: %q", got)
	}
	revoked := func(when string) {
		t.Helper()
		if code, reason := phoneAnswer(t, srv, alice); code != http.StatusUnauthorized || reason != "device_revoked" {
			t.Fatalf("%s, the disabled member's phone: %d %q, want 401 device_revoked", when, code, reason)
		}
	}
	revoked("suspended")
	if code, reason := phoneAnswer(t, srv, bob); code != http.StatusForbidden || reason != "org_not_active" {
		t.Fatalf("suspended, the other member's phone: %d %q", code, reason)
	}
	feed.set(0, listed(orgA, "active", revision+2))
	if err := srv.pollOrgs(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	revoked("active again")
	if code, reason := phoneAnswer(t, srv, bob); code != http.StatusOK {
		t.Fatalf("active again, the other member's phone: %d %q", code, reason)
	}
}

// A logout without the reason is somebody's: it revokes that phone, whatever the
// organisation's state, and only that one.
func TestOrdinaryLogoutRevokesThePhone(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	p, other := signedInPhone(t, srv, idp, "sid-phone"), signedInPhone(t, srv, idp, "sid-other")
	setOrg(t, db, orgA, "suspended", true, `{}`)
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, ""); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("logged-out phone: %d %q, want 401 device_revoked", code, reason)
	}
	setOrg(t, db, orgA, "active", true, `{}`)
	if code, reason := phoneAnswer(t, srv, other); code != http.StatusOK {
		t.Fatalf("the person's other phone: %d %q", code, reason)
	}
}

// The provider delivers a logout to any one replica. One that never opened the account ends
// its phone all the same, everywhere.
func TestLogoutOnAnotherReplicaEndsThePhone(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, idp, db := nativeMultiSSOServer(t)
	a.configPath = filepath.Join(a.configDir, "config.yaml")
	if err := config.Save(a.configPath, a.cfg); err != nil {
		t.Fatal(err)
	}
	a.UseSharedState(a.globalStore)
	alice := provisionMember(t, a, db, "alice", orgA)
	p, other := signedInPhone(t, a, idp, "sid-phone"), signedInPhone(t, a, idp, "sid-other")
	b := erasureReplica(t, a)
	b.serverBaseURL = a.serverBaseURL
	b.UseSharedState(b.globalStore)
	if code := backchannelLogout(t, b, idp, "alice", "sid-phone", orgA, ""); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	// The recorded logout alone already refuses the phone, so look at its row first.
	store, err := a.userStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if devices, err := store.ListNativeDevicesStrict(); err != nil || len(devices) != 1 || devices[0].DeviceID != other.id {
		t.Errorf("devices after the logout: %+v, %v; want only the other phone", devices, err)
	}
	for name, srv := range map[string]*Server{"A": a, "B": b} {
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
			t.Errorf("logged-out phone on %s: %d %q, want 401 device_revoked", name, code, reason)
		}
		if code, reason := phoneAnswer(t, srv, other); code != http.StatusOK {
			t.Errorf("the person's other phone on %s: %d %q", name, code, reason)
		}
	}
}

// A phone kept while its organisation is stopped is still revoked by a later logout without
// the reason: KyIdentity sends one when the person is disabled or signs out meanwhile.
func TestSecondLogoutRevokesAKeptPhone(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	p, other := signedInPhone(t, srv, idp, "sid-phone"), signedInPhone(t, srv, idp, "sid-other")
	revision := orgRow(t, db, orgA).Revision
	feed.set(0, listed(orgA, "suspended", revision+1))
	for _, sid := range []string{"sid-phone", "sid-other"} {
		if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, "org_not_active"); code != http.StatusOK {
			t.Fatalf("logout for the suspension: %d", code)
		}
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
		t.Fatalf("suspended: %d %q", code, reason)
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, ""); code != http.StatusOK {
		t.Fatalf("second logout: %d", code)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("after the second logout: %d %q, want 401 device_revoked", code, reason)
	}
	feed.set(0, listed(orgA, "active", revision+2))
	if err := srv.pollOrgs(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("active again: %d %q, want 401 device_revoked", code, reason)
	}
	if code, reason := phoneAnswer(t, srv, other); code != http.StatusOK {
		t.Fatalf("the phone that was not logged out again: %d %q", code, reason)
	}
}

// After KyIdentity was restored from a backup every sign-in is over but nobody is gone: the
// phone is session_expired and keeps its data. A reason this version doesn't know is none.
func TestSignInAgainLogoutExpiresThePhone(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p, other := signedInPhone(t, srv, idp, "sid-phone"), signedInPhone(t, srv, idp, "sid-other")
	for sid, reason := range map[string]string{"sid-phone": "sign_in_again", "sid-other": "something_new"} {
		if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, reason); code != http.StatusOK {
			t.Fatalf("logout %q: %d", reason, code)
		}
	}
	for range deviceMaxFailures + 2 {
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
			t.Fatalf("after the restore: %d %q, want 401 session_expired", code, reason)
		}
	}
	if code, reason := phoneAnswer(t, srv, other); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("unknown reason: %d %q, want 401 device_revoked", code, reason)
	}
	again := signedInPhone(t, srv, idp, "sid-new")
	if code, reason := phoneAnswer(t, srv, again); code != http.StatusOK {
		t.Fatalf("signed in again: %d %q", code, reason)
	}
	if _, err := srv.users.Deactivate(alice.ID); err != nil {
		t.Fatal(err)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("deactivated afterwards: %d %q, want 401 device_revoked", code, reason)
	}
}

// Suspending an organisation delivers one logout per sign-in of its members. They share the
// reads of the organisation list: none joins a read that began before it, which may still
// say active, and none reads again once the organisation is known as stopped.
func TestStoppedOrgLogoutsShareOneRead(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	p := signedInPhone(t, srv, idp, "sid-phone")
	reads := func() int {
		feed.mu.Lock()
		defer feed.mu.Unlock()
		return len(feed.sinces)
	}
	before, revision := reads(), orgRow(t, db, orgA).Revision

	answer := idp.Suite
	var first sync.Once
	began, release := make(chan struct{}), make(chan struct{})
	idp.Suite = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/suite/orgs" {
			answer.ServeHTTP(w, r)
			return
		}
		old := httptest.NewRecorder()
		answer.ServeHTTP(old, r) // what the list says when the read begins
		first.Do(func() { close(began); <-release })
		w.WriteHeader(old.Code)
		_, _ = w.Write(old.Body.Bytes())
	})
	var wg sync.WaitGroup
	deliver := func() {
		wg.Go(func() {
			if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "org_not_active"); code != http.StatusOK {
				t.Errorf("logout: %d", code)
			}
		})
	}
	deliver()
	<-began
	feed.set(0, listed(orgA, "suspended", revision+1))
	for range 20 {
		deliver()
	}
	// All 20 wait for the second read before the first ends. One still between its status check
	// and joining could otherwise come after the second began, and rightly ask for another.
	for deadline := time.Now().Add(time.Minute); waitingForOrgsRead() < 21; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d logouts wait for a read, want 21", waitingForOrgsRead())
		}
	}
	close(release)
	wg.Wait()
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
		t.Fatalf("after the logouts: %d %q, want 403 org_not_active", code, reason)
	}
	deliver()
	wg.Wait()
	if n := reads() - before; n != 2 {
		t.Fatalf("22 logouts read the organisation list %d times, want 2", n)
	}
}

// waitingForOrgsRead counts the goroutines blocked in pollOrgsShared's select: callers that
// have joined a read which has not ended.
func waitingForOrgsRead() int {
	buf := make([]byte, 1<<20)
	for n := runtime.Stack(buf, true); ; n = runtime.Stack(buf, true) {
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	waiting := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		state, _, _ := strings.Cut(g, "\n")
		if strings.Contains(state, "[select") && strings.Contains(g, ".pollOrgsShared(") {
			waiting++
		}
	}
	return waiting
}

// A sign-in that lands between a restore's logout and its second pass is covered by the
// recorded logout. When that pass fails, the phone hears what the logout said, not that it
// was revoked. An ordinary logout for the same sign-in still revokes it.
func TestSignInAgainIsKeptWithTheLogout(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	kept := signedInPhone(t, srv, idp, "sid-phone")
	store, err := srv.userStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := store.GetNativeDevice(kept.id)
	if err != nil {
		t.Fatal(err)
	}
	late := phone{"late-phone", kept.secret}
	// Paired with a QR code: on a hosted server it carries the web session's sign-in, so it is
	// told the same. One stored without a provider is named by no logout.
	paired, plain := phone{"paired-phone", kept.secret}, phone{"plain-phone", kept.secret}
	add := func(p phone, dev state.NativeDevice) {
		dev.DeviceID, dev.PushToken = p.id, ""
		if err := store.UpsertNativeDeviceByID(dev); err != nil {
			t.Error(err)
		}
		srv.userMu.Lock()
		srv.deviceIndex[p.id] = alice.ID
		srv.userMu.Unlock()
	}
	web := state.NativeDevice{Platform: "android", UserID: alice.ID, SecretHash: dev.SecretHash}
	add(plain, state.NativeDevice{Platform: "android", UserID: alice.ID, SecretHash: dev.SecretHash, SSOSubject: "alice", SSOIssuedAt: time.Now().Unix()})
	signIn := deviceSSOIdentity(dev)
	applyDeviceSSOIdentity(&web, &signIn)
	passes := 0
	srv.ssoSessionsEndFault = func() error {
		if passes++; passes != 2 {
			return nil
		}
		add(late, dev)
		add(paired, web)
		return errors.New("second pass fails")
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "sign_in_again"); code != http.StatusServiceUnavailable || passes != 2 {
		t.Fatalf("logout: %d after %d passes, want 503 after 2", code, passes)
	}
	for name, p := range map[string]phone{"ended": kept, "late": late, "QR-paired": paired} {
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
			t.Fatalf("%s phone: %d %q, want 401 session_expired", name, code, reason)
		}
	}
	if code, reason := phoneAnswer(t, srv, plain); code != http.StatusOK {
		t.Fatalf("phone without a provider: %d %q, want it left alone", code, reason)
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, ""); code != http.StatusOK {
		t.Fatalf("ordinary logout: %d", code)
	}
	if code, reason := phoneAnswer(t, srv, late); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("after an ordinary logout: %d %q, want 401 device_revoked", code, reason)
	}
}

// A phone whose sign-in ended (its tombstone answers) and one still signed in are asked the
// same about their person: whatever took their access away comes first, then what cannot be
// read. Only when nothing is known against the person do the two differ.
func TestEndedSignInFollowsThePersonLikeALivePhone(t *testing.T) {
	exec := func(query string) func(*testing.T, *Server, *sql.DB, string) {
		return func(t *testing.T, _ *Server, db *sql.DB, _ string) {
			t.Helper()
			if _, err := db.Exec(query); err != nil {
				t.Fatal(err)
			}
		}
	}
	status := func(status string) func(*testing.T, *Server, *sql.DB, string) {
		return func(t *testing.T, _ *Server, db *sql.DB, _ string) {
			t.Helper()
			setOrg(t, db, orgA, status, true, `{}`)
		}
	}
	type answer struct {
		code   int
		reason string
	}
	revoked := answer{http.StatusUnauthorized, "device_revoked"}
	expired := answer{http.StatusUnauthorized, "session_expired"}
	later := answer{code: http.StatusServiceUnavailable}
	for _, c := range []struct {
		name        string
		change      func(t *testing.T, srv *Server, db *sql.DB, user string)
		live, ended answer
	}{
		{"nothing changed", func(*testing.T, *Server, *sql.DB, string) {}, answer{code: http.StatusOK}, expired},
		{"person deactivated", func(t *testing.T, srv *Server, _ *sql.DB, user string) {
			if _, err := srv.users.Deactivate(user); err != nil {
				t.Fatal(err)
			}
		}, revoked, revoked},
		{"link revoked", func(t *testing.T, srv *Server, _ *sql.DB, user string) {
			if err := srv.users.RevokeSSOLink(user); err != nil {
				t.Fatal(err)
			}
		}, revoked, revoked},
		{"organisation deleted, its member not purged yet", status("deleted"), revoked, revoked},
		{"organisation suspended", status("suspended"), answer{http.StatusForbidden, "org_not_active"}, answer{http.StatusForbidden, "org_not_active"}},
		{"organisations unreadable", exec(`ALTER TABLE orgs RENAME TO orgs_away`), later, later},
		// Its last known state is active: the ended sign-in is over either way.
		{"organisation list out of date", func(t *testing.T, _ *Server, db *sql.DB, _ string) {
			agePoll(t, db, orgA, tenancy.StaleAfter+time.Hour)
		}, later, expired},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			ended := signedInPhone(t, srv, idp, "sid-ended")
			if err := srv.endSSOSessions(); err != nil {
				t.Fatal(err)
			}
			live := signedInPhone(t, srv, idp, "sid-live")
			c.change(t, srv, db, alice.ID)
			for name, p := range map[string]struct {
				phone
				want answer
			}{"live": {live, c.live}, "ended": {ended, c.ended}} {
				code, reason := phoneAnswer(t, srv, p.phone)
				if code != p.want.code || p.want.reason != "" && reason != p.want.reason {
					t.Errorf("%s phone: %d %q, want %d %q", name, code, reason, p.want.code, p.want.reason)
				}
			}
		})
	}
}

// A hosted phone ends 30 days after its sign-in, also one stored with a later end, and use
// never moves that. One without a sign-in is over: no logout could name it. Both keep their
// data and ask for a sign-in.
func TestHostedPhoneEndsThirtyDaysAfterItsSignIn(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := signedInPhone(t, srv, idp, "sid-phone")
	rows := openTestStateDB(t, filepath.Join(srv.userStateDir(alice.ID), "state.db"))
	const day = 24 * 60 * 60
	set := func(issuedAt, expires, hard int64) {
		t.Helper()
		if _, err := rows.Exec(`UPDATE native_devices SET sso_issued_at = ?, expires_at = ?, hard_expires_at = ? WHERE device_id = ?`, issuedAt, expires, hard, p.id); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()

	set(now-28*day, now+day, now+3*day)
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Fatalf("28 days after the sign-in: %d %q", code, reason)
	}
	store, err := srv.userStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dev, _, err := store.GetNativeDevice(p.id); err != nil || dev.ExpiresAt != now+2*day || dev.HardExpiresAt != now+2*day {
		t.Fatalf("renewed to %d/%d (%v), want both %d", dev.ExpiresAt, dev.HardExpiresAt, err, now+2*day)
	}

	expired := func(when string) {
		t.Helper()
		for range deviceMaxFailures + 2 { // no lockout either
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
				t.Fatalf("%s: %d %q, want 401 session_expired", when, code, reason)
			}
		}
	}
	set(now-30*day, now+day, now+3*day)
	expired("30 days after the sign-in")

	set(now, now+day, now+3*day)
	if _, err := rows.Exec(`UPDATE native_devices SET sso_issuer = '', sso_client_id = '', sso_subject = '', sso_sid = '', sso_issued_at = 0 WHERE device_id = ?`, p.id); err != nil {
		t.Fatal(err)
	}
	expired("no sign-in")
}

// plainAnswer is a refusal that says nothing: an unknown phone or a wrong secret. No app
// erases on it.
func plainAnswer(t *testing.T, srv *Server, p phone) {
	t.Helper()
	for _, path := range eraseCheckRoutes {
		rec := nativeDeviceRequest(srv, http.MethodGet, path, p.id, p.secret, nil)
		if code := nativeErrorCode(rec); rec.Code != http.StatusUnauthorized || code == "device_revoked" || code == "session_expired" {
			t.Fatalf("%s: %d %s, want a plain 401", path, rec.Code, rec.Body)
		}
	}
}

// A self-hosted phone, paired with a QR code, hears device_revoked when its account is
// disabled or the phone is removed on the server, and only then: ending every pairing for a
// new password or a lost second factor leaves the person, so it has to sign in again.
func TestQRPairedPhoneIsToldWhy(t *testing.T) {
	as := func(srv *Server, t *testing.T, actor string, handler http.HandlerFunc, method, target, body string) {
		t.Helper()
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, r, actor)
		r.SetPathValue("id", target)
		rec := httptest.NewRecorder()
		handler(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
	type fixture struct {
		srv         *Server
		admin, user string
		p, other    phone
	}
	for _, c := range []struct {
		name         string
		end          func(*testing.T, fixture)
		revoked      bool
		otherRemains bool
	}{
		{"removed on the web", func(t *testing.T, f fixture) {
			as(f.srv, t, f.user, f.srv.withAuth(f.srv.handleNotificationNativeDevices), http.MethodDelete, "", `{"deviceId":"`+f.p.id+`"}`)
		}, true, true},
		{"every phone removed on the web", func(t *testing.T, f fixture) {
			as(f.srv, t, f.user, f.srv.withAuth(f.srv.handleNotificationNativeUnpair), http.MethodPost, "", `{}`)
		}, true, false},
		{"account disabled", func(t *testing.T, f fixture) {
			as(f.srv, t, f.admin, f.srv.handleUsersDeactivate, http.MethodPost, f.user, ``)
		}, true, false},
		{"disabled, clean-up not run yet", func(t *testing.T, f fixture) {
			if _, err := f.srv.users.Deactivate(f.user); err != nil {
				t.Fatal(err)
			}
		}, true, false},
		{"password reset", func(t *testing.T, f fixture) {
			as(f.srv, t, f.admin, f.srv.handleUsersResetPassword, http.MethodPost, f.user, `{"password":"another-long-password"}`)
		}, false, false},
		{"second factor cleared", func(t *testing.T, f fixture) {
			as(f.srv, t, f.admin, f.srv.handleUsersClearMFA, http.MethodPost, f.user, ``)
		}, false, false},
		{"password changed by the person", func(t *testing.T, f fixture) {
			as(f.srv, t, f.user, f.srv.withAuth(f.srv.handleChangePassword), http.MethodPost, "", `{"oldAuthSecret":"`+testAuthSecret(f.srv, "quinn", "quinn-password-long")+
				`","newAuthSecret":"aa`+strings0(62)+`","newLoginSalt":"bmV3LXNhbHQtc2l4dGVlbg==","newIterations":600000}`)
		}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newTestServer(t)
			f := fixture{srv: srv, admin: srv.mustBootstrapUserID(t)}
			u, err := srv.users.Create(t.Context(), "quinn", "quinn-password-long", users.RoleUser)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := srv.users.ClearMustChangePassword(u.ID); err != nil {
				t.Fatal(err)
			}
			f.user = u.ID
			for i, p := range []*phone{&f.p, &f.other} {
				p.id, p.secret = pairNativeDevice(t, srv, u.ID, []string{"phone", "tablet"}[i])
				if code, reason := phoneAnswer(t, srv, *p); code != http.StatusOK {
					t.Fatalf("test setup: %d %q", code, reason)
				}
			}
			c.end(t, f)
			if !c.revoked {
				for range deviceMaxFailures + 2 {
					expectPhone(t, srv, c.name, f.p, http.StatusUnauthorized, "session_expired")
				}
				as(srv, t, f.admin, srv.handleUsersDeactivate, http.MethodPost, f.user, ``)
				expectPhone(t, srv, "disabled afterwards", f.p, http.StatusUnauthorized, "device_revoked")
				expectPhone(t, srv, "disabled afterwards, first asked now", f.other, http.StatusUnauthorized, "device_revoked")
				return
			}
			for range deviceMaxFailures + 2 { // never a lockout
				if code, reason := phoneAnswer(t, srv, f.p); code != http.StatusUnauthorized || reason != "device_revoked" {
					t.Fatalf("%d %q, want 401 device_revoked", code, reason)
				}
			}
			plainAnswer(t, srv, phone{f.p.id, "wrong-secret"})
			plainAnswer(t, srv, phone{"unknown-phone", f.p.secret})
			code, reason := phoneAnswer(t, srv, f.other)
			if c.otherRemains && code != http.StatusOK || !c.otherRemains && reason != "device_revoked" {
				t.Fatalf("the person's other phone: %d %q", code, reason)
			}
		})
	}
}

// After 100 days nothing is known any more. A phone paired again under the same ID works,
// whatever its old tombstone says.
func TestQRPairedPhoneTombstoneLimits(t *testing.T) {
	srv := newTestServer(t)
	user := srv.mustBootstrapUserID(t)
	remove := func(id string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodDelete, "/", strings.NewReader(`{"deviceId":"`+id+`"}`))
		authRequestAs(srv, r, user)
		rec := httptest.NewRecorder()
		srv.withAuth(srv.handleNotificationNativeDevices)(rec, r)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"removed":true`) {
			t.Fatalf("remove: %d %s", rec.Code, rec.Body)
		}
	}
	var p phone
	p.id, p.secret = pairNativeDevice(t, srv, user, "phone")
	remove(p.id)
	db := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	if _, err := db.Exec(`UPDATE revoked_native_devices SET expires_at = ?`, time.Now().Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	plainAnswer(t, srv, p)

	again := phone{id: "phone"}
	_, again.secret = pairNativeDevice(t, srv, user, "phone")
	if code, reason := phoneAnswer(t, srv, again); code != http.StatusOK {
		t.Fatalf("paired again: %d %q", code, reason)
	}
}

// breakTombstoneWrites lets root state.db refuse new tombstones, reads going on, until the
// returned call.
func breakTombstoneWrites(t *testing.T, srv *Server) (repair func()) {
	t.Helper()
	db := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	broken, repaired := `CREATE TRIGGER no_tombstones BEFORE INSERT ON revoked_native_devices BEGIN SELECT RAISE(ABORT, 'disk full'); END`, `DROP TRIGGER no_tombstones`
	if dbbackend.Postgres() {
		broken, repaired = `ALTER TABLE revoked_native_devices ADD CONSTRAINT no_tombstones CHECK (false) NOT VALID`, `ALTER TABLE revoked_native_devices DROP CONSTRAINT no_tombstones`
	}
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec(broken)
	return func() { t.Helper(); exec(repaired) }
}

// No phone is removed before why can be stored: the removal is refused whole, the phone stays
// as it was, and once the store works again it hears that it was removed.
func TestPhoneIsNotRemovedWithoutAReason(t *testing.T) {
	hears := func(t *testing.T, srv *Server, when string, p phone, code int, reason string) {
		t.Helper()
		if got, why := phoneAnswer(t, srv, p); got != code || why != reason {
			t.Fatalf("%s: %s hears %d %q, want %d %q", when, p.id, got, why, code, reason)
		}
	}
	rows := func(t *testing.T, srv *Server, user string, want int) {
		t.Helper()
		store, err := srv.userStore(user)
		if err != nil {
			t.Fatal(err)
		}
		if devices := mustNativeDevices(t, store); len(devices) != want {
			t.Fatalf("%d phones paired, want %d", len(devices), want)
		}
	}
	for name, c := range map[string]struct {
		remove  func(*testing.T, *Server, string, phone) int
		removed []string
	}{
		"one in the web app": {func(t *testing.T, srv *Server, user string, _ phone) int {
			return deviceGrantCall(t, srv, user, http.MethodDelete, "/api/notifications/native/devices", `{"deviceId":"one"}`).Code
		}, []string{"one"}},
		"all in the web app": {func(t *testing.T, srv *Server, user string, _ phone) int {
			return deviceGrantCall(t, srv, user, http.MethodPost, "/api/notifications/native/unpair", "").Code
		}, []string{"one", "two"}},
		"by the phone itself": {func(_ *testing.T, srv *Server, _ string, p phone) int {
			return nativeDeviceRequest(srv, http.MethodPost, "/api/notifications/native/deregister", p.id, p.secret, nil).Code
		}, []string{"one"}},
	} {
		t.Run(name, func(t *testing.T) {
			srv, u := newPendingServer(t)
			phones := map[string]phone{}
			for _, id := range []string{"one", "two"} {
				var p phone
				p.id, p.secret = pairNativeDevice(t, srv, u.ID, id)
				phones[id] = p
			}
			repair := breakTombstoneWrites(t, srv)
			if code := c.remove(t, srv, u.ID, phones["one"]); code != http.StatusServiceUnavailable {
				t.Fatalf("while why cannot be stored: %d, want 503", code)
			}
			rows(t, srv, u.ID, 2)
			for _, p := range phones {
				hears(t, srv, "nothing removed", p, http.StatusOK, "")
			}
			repair()
			if code := c.remove(t, srv, u.ID, phones["one"]); code != http.StatusOK {
				t.Fatalf("again: %d", code)
			}
			rows(t, srv, u.ID, 2-len(c.removed))
			for id, p := range phones {
				if slices.Contains(c.removed, id) {
					hears(t, srv, "removed", p, http.StatusUnauthorized, "device_revoked")
				} else {
					hears(t, srv, "the other", p, http.StatusOK, "")
				}
			}
		})
	}
	t.Run("account disabled", func(t *testing.T) {
		srv := newTestServer(t)
		admin := srv.mustBootstrapUserID(t)
		u, err := srv.users.Create(t.Context(), "quinn", "quinn-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		var p phone
		p.id, p.secret = pairNativeDevice(t, srv, u.ID, "phone")
		disable := func() int {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			authRequestAs(srv, r, admin)
			r.SetPathValue("id", u.ID)
			rec := httptest.NewRecorder()
			srv.handleUsersDeactivate(rec, r)
			return rec.Code
		}
		repair := breakTombstoneWrites(t, srv)
		if code := disable(); code != http.StatusInternalServerError {
			t.Fatalf("disable: %d, want the failure reported", code)
		}
		rows(t, srv, u.ID, 1)
		hears(t, srv, "disabled, not recorded", p, http.StatusUnauthorized, "device_revoked") // at once
		repair()
		if code := disable(); code != http.StatusOK {
			t.Fatalf("disable again: %d", code)
		}
		rows(t, srv, u.ID, 0)
		hears(t, srv, "recorded", p, http.StatusUnauthorized, "device_revoked")
	})
	t.Run("password changed", func(t *testing.T) { // nobody has to erase, so nothing keeps the phone in
		srv := newTestServer(t)
		user := srv.mustBootstrapUserID(t)
		var p phone
		p.id, p.secret = pairNativeDevice(t, srv, user, "phone")
		breakTombstoneWrites(t, srv)
		if err := srv.revokeUserDevices(t.Context(), user, credentialsChanged, nil); err != nil {
			t.Fatal(err)
		}
		rows(t, srv, user, 0)
		plainAnswer(t, srv, p)
	})
}

// What the clean-up tells a phone comes from why it runs, not from the account's state at
// that moment. A pairing an earlier deactivation left behind is cleared while the account is
// still inactive, but its person is just getting their access back.
func TestDeviceEndingComesFromItsCause(t *testing.T) {
	const newPassword = `{"password":"another-long-password"}`
	for _, c := range []struct {
		name    string
		end     func(t *testing.T, srv *Server, act func(http.HandlerFunc, string), u users.User)
		revoked bool
	}{
		{"activation clears what was left", func(t *testing.T, srv *Server, _ func(http.HandlerFunc, string), u users.User) {
			if _, err := srv.activateAccount(t.Context(), u); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"reactivated by an administrator", func(_ *testing.T, srv *Server, act func(http.HandlerFunc, string), _ users.User) {
			act(srv.handleUsersReactivate, ``)
		}, false},
		{"password reset while deactivated", func(_ *testing.T, srv *Server, act func(http.HandlerFunc, string), _ users.User) {
			act(srv.handleUsersResetPassword, newPassword)
		}, true},
		{"second factor cleared while deactivated", func(_ *testing.T, srv *Server, act func(http.HandlerFunc, string), _ users.User) {
			act(srv.handleUsersClearMFA, ``)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newTestServer(t)
			admin := srv.mustBootstrapUserID(t)
			u, err := srv.users.Create(t.Context(), "quinn", "quinn-password-long", users.RoleUser)
			if err != nil {
				t.Fatal(err)
			}
			var p phone
			p.id, p.secret = pairNativeDevice(t, srv, u.ID, "left-behind")
			if u, err = srv.users.Deactivate(u.ID); err != nil { // its clean-up never ran
				t.Fatal(err)
			}
			c.end(t, srv, func(handler http.HandlerFunc, body string) {
				r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
				authRequestAs(srv, r, admin)
				r.SetPathValue("id", u.ID)
				rec := httptest.NewRecorder()
				if handler(rec, r); rec.Code != http.StatusOK {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
			}, u)
			if !c.revoked {
				expectPhone(t, srv, c.name, p, http.StatusUnauthorized, "session_expired")
			} else if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
				t.Fatalf("%d %q, want 401 device_revoked", code, reason)
			}
		})
	}
}

// The same clean-up at activation asks a signed-in phone to sign in again.
func TestActivationAsksASignedInPhoneToSignIn(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := signedInPhone(t, srv, idp, "sid-phone")
	inactive, err := srv.users.Deactivate(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.activateAccount(t.Context(), inactive); err != nil {
		t.Fatal(err)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
		t.Fatalf("%d %q, want 401 session_expired", code, reason)
	}
}

// Paired again under its ID, a phone answers for its present secret. A late request with the
// earlier one learns nothing: it is usually the same phone, and must not erase.
func TestSupersededSecretIsAPlainRefusal(t *testing.T) {
	srv := newTestServer(t)
	user := srv.mustBootstrapUserID(t)
	var old, present phone
	old.id, old.secret = pairNativeDevice(t, srv, user, "phone")
	r := httptest.NewRequest(http.MethodDelete, "/", strings.NewReader(`{"deviceId":"phone"}`))
	authRequestAs(srv, r, user)
	rec := httptest.NewRecorder()
	srv.withAuth(srv.handleNotificationNativeDevices)(rec, r)
	if code, reason := phoneAnswer(t, srv, old); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("removed: %d %q", code, reason)
	}
	present.id, present.secret = pairNativeDevice(t, srv, user, "phone")
	plainAnswer(t, srv, old)
	if code, reason := phoneAnswer(t, srv, present); code != http.StatusOK {
		t.Fatalf("paired again: %d %q", code, reason)
	}
}

// Removing a phone writes why before it deletes the row. When the delete fails, the phone is
// refused all the same. Paired again under that ID it has another secret and works. When the
// reasons cannot be read, every phone waits: a row that is there may be a removed phone's.
func TestQRPairedPhoneIsRefusedThoughItsRowStayed(t *testing.T) {
	srv := newTestServer(t)
	user := srv.mustBootstrapUserID(t)
	var p, other phone
	p.id, p.secret = pairNativeDevice(t, srv, user, "phone")
	other.id, other.secret = pairNativeDevice(t, srv, user, "tablet")
	store, err := srv.userStore(user)
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := store.GetNativeDevice(p.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.recordRevokedNativeDevice(t.Context(), dev); err != nil { // and no delete
		t.Fatal(err)
	}
	for range deviceMaxFailures + 2 {
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
			t.Fatalf("row still there: %d %q, want 401 device_revoked", code, reason)
		}
	}
	plainAnswer(t, srv, phone{p.id, "wrong-secret"})
	works := func(when string, p phone) {
		t.Helper()
		if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
			t.Fatalf("%s: %d %q", when, code, reason)
		}
	}
	works("the other phone", other)

	var again phone
	again.id, again.secret = pairNativeDevice(t, srv, user, "phone")
	works("paired again", again)
	plainAnswer(t, srv, p)

	broken, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Close(); err != nil {
		t.Fatal(err)
	}
	var removed phone // its row stayed as well
	removed.id, removed.secret = pairNativeDevice(t, srv, user, "removed")
	if dev, _, err = store.GetNativeDevice(removed.id); err != nil {
		t.Fatal(err)
	}
	if err := srv.recordRevokedNativeDevice(t.Context(), dev); err != nil {
		t.Fatal(err)
	}
	global := srv.globalStore
	for _, unreadable := range []*state.Store{broken, nil} {
		srv.globalStore = unreadable
		for _, p := range []phone{removed, other} {
			if code, reason := phoneAnswer(t, srv, p); code != http.StatusServiceUnavailable {
				t.Fatalf("%s, reasons unreadable: %d %q, want 503", p.id, code, reason)
			}
		}
	}
	srv.globalStore = global
	works("reasons readable again", other)
	if code, reason := phoneAnswer(t, srv, removed); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("removed phone: %d %q, want 401 device_revoked", code, reason)
	}
}

// A phone whose row could not be deleted stays refused after the 100 days, and its next
// request deletes the row. Only then does the reason lapse. A phone paired again meanwhile
// keeps its new row.
func TestFailedRemovalIsFinishedLater(t *testing.T) {
	srv := newTestServer(t)
	user := srv.mustBootstrapUserID(t)
	store, err := srv.userStore(user)
	if err != nil {
		t.Fatal(err)
	}
	tombstones := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	rows := openTestStateDB(t, filepath.Join(srv.userStateDir(user), "state.db"))
	exec := func(db *sql.DB, query string) {
		t.Helper()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	paired := func(want bool) {
		t.Helper()
		if _, ok, err := store.GetNativeDevice("phone"); err != nil || ok != want {
			t.Fatalf("row there %v (%v), want %v", ok, err, want)
		}
	}
	var p phone
	p.id, p.secret = pairNativeDevice(t, srv, user, "phone")
	dev, _, err := store.GetNativeDevice(p.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.recordRevokedNativeDevice(t.Context(), dev); err != nil { // and no delete
		t.Fatal(err)
	}
	exec(tombstones, `UPDATE revoked_native_devices SET expires_at = 1`)
	if removed, err := store.RemoveNativeDeviceWithSecret("phone", "another secret's hash"); err != nil || removed {
		t.Fatal(removed, err)
	}
	paired(true)
	rec := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", p.id, p.secret, nil)
	if rec.Code != http.StatusUnauthorized || nativeErrorCode(rec) != "device_revoked" {
		t.Fatalf("after 100 days: %d %s", rec.Code, rec.Body)
	}
	paired(false)
	plainAnswer(t, srv, p)
	var n int
	if err := rows.QueryRow(`SELECT COUNT(*) FROM native_devices`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows left (%v)", n, err)
	}

	// A late request of that phone, which read the row before it went, meets the same ID paired
	// and removed again. The newer removal couldn't delete its row either, and stays in force.
	p.id, p.secret = pairNativeDevice(t, srv, user, "phone")
	newer, _, err := store.GetNativeDevice(p.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.recordRevokedNativeDevice(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	srv.finishDeviceRemoval(t.Context(), store, dev)
	if err := srv.globalStore.ReleaseRevokedNativeDevice(t.Context(), dev.DeviceID, dev.SecretHash); err != nil {
		t.Fatal(err)
	}
	paired(true)
	exec(tombstones, `UPDATE revoked_native_devices SET expires_at = 1`)
	if err := srv.globalStore.PruneExpiredRevokedNativeDevices(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", p.id, p.secret, nil); rec.Code != http.StatusUnauthorized || nativeErrorCode(rec) != "device_revoked" {
		t.Fatalf("the newer one after 100 days: %d %s", rec.Code, rec.Body)
	}
}

// One person's store that can't be read holds up nobody else's tombstones, and its own stay.
func TestTombstoneCleanUpGoesOnPastABrokenStore(t *testing.T) {
	srv := newTestServer(t)
	var ids []string
	for _, name := range []string{"ann", "ben", "cat"} {
		u, err := srv.users.Create(t.Context(), name, name+"-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		pairNativeDevice(t, srv, u.ID, name)
		store, err := srv.userStore(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		dev, _, err := store.GetNativeDevice(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.recordRevokedNativeDevice(t.Context(), dev); err != nil {
			t.Fatal(err)
		}
		if name == "ann" { // the first one listed
			if _, err := openTestStateDB(t, filepath.Join(srv.userStateDir(u.ID), "state.db")).Exec(`ALTER TABLE native_devices RENAME TO away`); err != nil {
				t.Fatal(err)
			}
		} else if _, err := store.RemoveNativeDevice(name); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, name)
	}
	srv.releaseGoneDevices(t.Context(), srv.globalStore)
	kept, err := srv.globalStore.RowLiveRevokedNativeDevices(t.Context())
	if err != nil || len(kept) != 1 || kept[0].DeviceID != "ann" {
		t.Fatalf("still protected %+v (%v), want ann's only of %v", kept, err, ids)
	}
}

// A removal that stopped between writing its tombstone and deleting the row: while the row is
// there, the clean-up leaves the tombstone however old it is. Once the row went another way,
// the tombstone lapses after its 100 days like any other.
func TestTombstoneLapsesOnceItsRowIsGone(t *testing.T) {
	srv := newTestServer(t)
	user := srv.mustBootstrapUserID(t)
	store, err := srv.userStore(user)
	if err != nil {
		t.Fatal(err)
	}
	tombstones := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	phones := map[string]phone{}
	for _, id := range []string{"gone", "stays", "again"} {
		var p phone
		p.id, p.secret = pairNativeDevice(t, srv, user, id)
		phones[id] = p
		dev, _, err := store.GetNativeDevice(p.id)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.recordRevokedNativeDevice(t.Context(), dev); err != nil { // and no delete
			t.Fatal(err)
		}
	}
	sweep := func(want ...string) {
		t.Helper()
		srv.releaseGoneDevices(t.Context(), srv.globalStore)
		if err := srv.globalStore.PruneExpiredRevokedNativeDevices(t.Context(), time.Now()); err != nil {
			t.Fatal(err)
		}
		rows, err := tombstones.Query(`SELECT device_id FROM revoked_native_devices ORDER BY device_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			got = append(got, id)
		}
		if err := rows.Err(); err != nil || !slices.Equal(got, want) {
			t.Fatalf("tombstones %v (%v), want %v", got, err, want)
		}
	}
	// "gone" as idle expiry removes it, "again" paired anew under its ID.
	if _, err := store.RemoveNativeDevice("gone"); err != nil {
		t.Fatal(err)
	}
	pairNativeDevice(t, srv, user, "again")
	sweep("again", "gone", "stays") // within the 100 days all are kept
	if code, reason := phoneAnswer(t, srv, phones["gone"]); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("within the 100 days: %d %q", code, reason)
	}
	if _, err := tombstones.Exec(`UPDATE revoked_native_devices SET expires_at = 1`); err != nil {
		t.Fatal(err)
	}
	sweep("stays")
	plainAnswer(t, srv, phones["gone"])
	stays := phones["stays"]
	if rec := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", stays.id, stays.secret, nil); rec.Code != http.StatusUnauthorized || nativeErrorCode(rec) != "device_revoked" {
		t.Fatalf("its row is still there: %d %s, want 401 device_revoked", rec.Code, rec.Body)
	}
	// The refusal finished that removal; the next clean-up ends its tombstone too.
	sweep()
}
