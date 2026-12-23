package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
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

// phoneAnswer is what a phone gets on a mail route and on a device route: both the same.
func phoneAnswer(t *testing.T, srv *Server, p phone) (int, string) {
	t.Helper()
	mail := nativeDeviceRequest(srv, http.MethodGet, "/api/pgp/bootstrap", p.id, p.secret, nil)
	device := nativeDeviceRequest(srv, http.MethodGet, "/api/client/version", p.id, p.secret, nil)
	if mail.Code != device.Code || nativeErrorCode(mail) != nativeErrorCode(device) {
		t.Fatalf("mail route %d %s, device route %d %s", mail.Code, mail.Body, device.Code, device.Body)
	}
	if mail.Code == http.StatusOK {
		return mail.Code, ""
	}
	return mail.Code, nativeErrorCode(mail)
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

// An organisation suspended and resumed before its members' logouts arrive: they are done,
// nothing has ended and the members are served.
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
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Fatalf("phone: %d %q", code, reason)
	}
	if !sessionAlive(srv, browser) {
		t.Fatal("the web session ended")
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
