package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func hostedBrowser(t *testing.T, srv *Server, idp *ssotest.IdP, sub, sid, org string) *http.Cookie {
	t.Helper()
	claims := hostedClaims(true)
	claims["sub"], claims["preferred_username"], claims["sid"], claims["org_id"] = sub, "u_"+sub, sid, org
	claims["keyring_handoff"].(map[string]any)["org_id"] = org
	idp.SetClaims(claims)
	rec := runSSOFlow(t, srv, idp, nil, false)
	c := sessionCookieFrom(rec)
	if c == nil {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	return c
}

// storeSubscription stores endpoint as the page of c's session does.
func storeSubscription(t *testing.T, srv *Server, c *http.Cookie, endpoint string) {
	t.Helper()
	if rec := postSubscription(t, srv, c, endpoint); rec.Code != http.StatusOK {
		t.Fatalf("store %s: %d %s", endpoint, rec.Code, rec.Body)
	}
}

func postSubscription(t *testing.T, srv *Server, c *http.Cookie, endpoint string) *httptest.ResponseRecorder {
	t.Helper()
	p256dh, auth := validWebPushKeys(t)
	body, _ := json.Marshal(map[string]any{"endpoint": endpoint, "keys": map[string]string{"p256dh": p256dh, "auth": auth}})
	r := httptest.NewRequest(http.MethodPost, "/api/notifications/subscriptions", bytes.NewReader(body))
	r.AddCookie(c)
	r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, c).CSRFToken)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, r)
	return rec
}

func subscriptionsLeft(t *testing.T, srv *Server, user string, want ...string) {
	t.Helper()
	var got []string
	if err := srv.withUserStoreForRevocation(user, func(store *state.Store) error {
		subs, err := store.ListNotificationSubscriptionsStrict()
		for _, s := range subs {
			got = append(got, s.Endpoint[strings.LastIndex(s.Endpoint, "/")+1:])
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("subscriptions left %q, want %q", got, want)
	}
}

// A browser's push subscription belongs to the sign-in it was stored in: that sign-in's
// logout ends it, whatever the reason except a stopped organisation, and no other does.
func TestLogoutEndsItsPushSubscription(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	const at = "https://93.184.216.34/"
	for _, name := range []string{"home", "office", "spare"} {
		storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-"+name, orgA), at+name)
	}
	logout := func(sid, reason string) {
		t.Helper()
		if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, reason); code != http.StatusOK {
			t.Fatalf("logout %s %q: %d", sid, reason, code)
		}
	}
	logout("sid-elsewhere", "")
	logout("agents.4000000000."+strings.Repeat("5f", 32), "")
	subscriptionsLeft(t, srv, alice.ID, "home", "office", "spare")
	logout("sid-home", "")
	subscriptionsLeft(t, srv, alice.ID, "office", "spare")
	logout("sid-office", "sign_in_again")
	subscriptionsLeft(t, srv, alice.ID, "spare")
	feed.set(0, listed(orgA, "suspended", orgRow(t, db, orgA).Revision+1))
	logout("sid-spare", "org_not_active")
	subscriptionsLeft(t, srv, alice.ID, "spare")
	// The end of every credential, as for a deactivation, a password reset or a revoke.
	u, err := srv.users.Get(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil); err != nil {
		t.Fatal(err)
	}
	subscriptionsLeft(t, srv, alice.ID)
}

// Each visit stores a browser's subscription again, under the present sign-in. Removing one
// says whether this account had it, also when another account in that browser stored the same.
func TestPushSubscriptionRenewal(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice, bob, carol := provisionMember(t, srv, db, "alice", orgA), provisionMember(t, srv, db, "bob", orgB), provisionMember(t, srv, db, "carol", orgB)
	const endpoint = "https://93.184.216.34/shared"
	storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), endpoint)
	bobs := hostedBrowser(t, srv, idp, "bob", "sid-bob", orgB)
	storeSubscription(t, srv, bobs, endpoint)
	remove := func(c *http.Cookie, want bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodDelete, "/api/notifications/subscriptions", strings.NewReader(`{"endpoint":"`+endpoint+`"}`))
		r.AddCookie(c)
		r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, c).CSRFToken)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, r)
		var out struct{ Removed bool }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || out.Removed != want {
			t.Fatalf("remove: %d %s, want %v", rec.Code, rec.Body, want)
		}
	}
	remove(hostedBrowser(t, srv, idp, "carol", "sid-carol", orgB), false)
	remove(bobs, true)
	subscriptionsLeft(t, srv, bob.ID)
	subscriptionsLeft(t, srv, carol.ID)
	storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-2", orgA), endpoint)
	// It moved to the later sign-in.
	if code := backchannelLogout(t, srv, idp, "alice", "sid-1", orgA, ""); code != http.StatusOK {
		t.Fatal(code)
	}
	subscriptionsLeft(t, srv, alice.ID, "shared")
	if code := backchannelLogout(t, srv, idp, "alice", "sid-2", orgA, ""); code != http.StatusOK {
		t.Fatal(code)
	}
	subscriptionsLeft(t, srv, alice.ID)
}

// A request whose session ends while it stores its subscription takes back what it wrote, and
// only that: not what a newer sign-in, or the same one a moment later, stored since.
func TestEndedSessionTakesBackOnlyItsOwnSubscription(t *testing.T) {
	const endpoint = "https://93.184.216.34/shared"
	for _, c := range []struct {
		name, laterSID string
		left           []string
	}{
		{"nothing stored since", "", nil},
		{"a newer sign-in stored it", "sid-new", []string{"shared"}},
		{"the same sign-in stored it again", "sid-old", []string{"shared"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			old := hostedBrowser(t, srv, idp, "alice", "sid-old", orgA)
			var later *http.Cookie
			if c.laterSID != "" {
				later = hostedBrowser(t, srv, idp, "alice", c.laterSID, orgA)
			}
			srv.pushStoredHook = func() {
				srv.pushStoredHook = nil
				if later != nil {
					storeSubscription(t, srv, later, endpoint)
				}
				if err := srv.dropSession(t.Context(), old.Value); err != nil {
					t.Error(err)
				}
			}
			if rec := postSubscription(t, srv, old, endpoint); rec.Code != http.StatusUnauthorized {
				t.Fatalf("ended session: %d %s", rec.Code, rec.Body)
			}
			subscriptionsLeft(t, srv, alice.ID, c.left...)
		})
	}
}

// Signing out ends the subscription that session stored, whatever the page managed to do, on
// a self-hosted server too. Another browser's stays, one a later session took over stays, and
// a session that merely ran out ends nothing.
func TestSignOutEndsItsOwnPushSubscription(t *testing.T) {
	for _, mode := range []string{"self-hosted", "hosted"} {
		t.Run(mode, func(t *testing.T) {
			var srv *Server
			var signIn func(sid string) *http.Cookie
			if mode == "hosted" {
				s, idp, db := nativeMultiSSOServer(t)
				provisionMember(t, s, db, "alice", orgA)
				srv, signIn = s, func(sid string) *http.Cookie { return hostedBrowser(t, s, idp, "alice", sid, orgA) }
			} else {
				s, idp := setupSSOTestServer(t)
				srv, signIn = s, func(sid string) *http.Cookie { return ssoSignIn(t, s, idp, "alice", sid) }
			}
			signOut := func(c *http.Cookie) {
				t.Helper()
				if code := signOutOf(t, srv, c); code != http.StatusOK {
					t.Fatalf("sign-out: %d", code)
				}
			}
			const at = "https://93.184.216.34/"
			first, other := signIn("sid-first"), signIn("sid-other")
			u, err := srv.users.GetBySSOSub("alice")
			if err != nil {
				t.Fatal(err)
			}
			storeSubscription(t, srv, first, at+"shared")
			storeSubscription(t, srv, other, at+"other")
			later := signIn("sid-later")
			storeSubscription(t, srv, later, at+"shared") // the same browser's next visit
			signOut(first)
			subscriptionsLeft(t, srv, u.ID, "other", "shared")
			signOut(later)
			subscriptionsLeft(t, srv, u.ID, "other")

			// Ran out: the sweeper forgets the session, the subscription goes on.
			if err := srv.dropSession(t.Context(), other.Value); err != nil {
				t.Fatal(err)
			}
			signOut(signIn("sid-last"))
			subscriptionsLeft(t, srv, u.ID, "other")
			if err := srv.withUserStoreForRevocation(u.ID, func(store *state.Store) error {
				subs, err := store.ListNotificationSubscriptionsStrict()
				if err == nil && (subs[0].SessionMark != sessionMark(other.Value) || strings.Contains(subs[0].SessionMark, other.Value)) {
					t.Errorf("mark %q", subs[0].SessionMark)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func signOutOf(t *testing.T, srv *Server, c *http.Cookie) int {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	r.AddCookie(c)
	r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, c).CSRFToken)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, r)
	return rec.Code
}

// A sign-out that cannot remove the browser's subscription says so and signs nobody out, so
// that it can be repeated.
func TestSignOutIsRefusedWhileItsSubscriptionStays(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	c := hostedBrowser(t, srv, idp, "alice", "sid-1", orgA)
	storeSubscription(t, srv, c, "https://93.184.216.34/browser")
	repair := breakSubscriptions(t, srv, alice.ID)
	if code := signOutOf(t, srv, c); code != http.StatusServiceUnavailable {
		t.Fatalf("sign-out with an unreadable store: %d", code)
	}
	if _, alive := cookieAlive(srv, c.Value); !alive {
		t.Fatal("a refused sign-out ended the session")
	}
	repair()
	subscriptionsLeft(t, srv, alice.ID, "browser")
	if code := signOutOf(t, srv, c); code != http.StatusOK {
		t.Fatalf("repeated: %d", code)
	}
	if _, alive := cookieAlive(srv, c.Value); alive {
		t.Fatal("still signed in")
	}
	subscriptionsLeft(t, srv, alice.ID)
}

// Signing out and storing a subscription take turns: whichever is first, none is left.
func TestSubscriptionStoredDuringSignOut(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	for range 5 {
		c := hostedBrowser(t, srv, idp, "alice", "sid-1", orgA)
		stored, out := make(chan int, 1), make(chan int, 1)
		release, err := srv.holdUserPairing(t.Context(), alice.ID)
		if err != nil {
			t.Fatal(err)
		}
		go func() { stored <- postSubscription(t, srv, c, "https://93.184.216.34/browser").Code }()
		select {
		case code := <-stored:
			t.Errorf("stored without waiting: %d", code)
			stored <- code
		case <-time.After(100 * time.Millisecond):
		}
		go func() { out <- signOutOf(t, srv, c) }()
		select {
		case code := <-out:
			t.Errorf("signed out without waiting: %d", code)
			out <- code
		case <-time.After(100 * time.Millisecond):
		}
		release()
		if code := <-out; code != http.StatusOK {
			t.Fatalf("sign-out: %d", code)
		}
		if code := <-stored; code != http.StatusOK && code != http.StatusUnauthorized {
			t.Fatalf("store: %d", code)
		}
		subscriptionsLeft(t, srv, alice.ID)
	}
}

// One person's store that doesn't answer holds up nobody else: others store subscriptions,
// sign out and pair phones meanwhile.
func TestBlockedStoreHoldsUpNobodyElse(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice, bob := provisionMember(t, srv, db, "alice", orgA), provisionMember(t, srv, db, "bob", orgB)
	slow, quick := hostedBrowser(t, srv, idp, "alice", "sid-a", orgA), hostedBrowser(t, srv, idp, "bob", "sid-b", orgB)
	storeSubscription(t, srv, slow, "https://93.184.216.34/alice")
	block, err := openTestStateDB(t, filepath.Join(srv.userStateDir(alice.ID), "state.db")).BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback() }()
	if _, err := block.Exec(`UPDATE notifications SET endpoint = endpoint`); err != nil {
		t.Fatal(err)
	}
	out := make(chan int, 1)
	go func() { out <- signOutOf(t, srv, slow) }()
	time.Sleep(200 * time.Millisecond) // until it waits for the store
	start := time.Now()
	storeSubscription(t, srv, quick, "https://93.184.216.34/bob")
	if err := srv.persistNativeSSODevice(t.Context(), bob.ID, state.NativeDevice{DeviceID: "bobs-phone", Platform: "android", PushToken: "push-bob", UserID: bob.ID, SecretHash: users.HashDeviceSecret("s")}, start); err != nil {
		t.Fatal(err)
	}
	if code := signOutOf(t, srv, quick); code != http.StatusOK {
		t.Fatalf("the other sign-out: %d", code)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("it took %s", took)
	}
	select {
	case code := <-out:
		t.Fatalf("the blocked sign-out answered: %d", code)
	default:
	}
	if err := block.Rollback(); err != nil {
		t.Fatal(err)
	}
	if code := <-out; code != http.StatusOK {
		t.Fatalf("the blocked sign-out in the end: %d", code)
	}
	subscriptionsLeft(t, srv, alice.ID)
}

// Whatever a hosted session came from, what it stores has a sign-in time: it ends 30 days
// after that, and never at once with the subscriptions from before there was one.
func TestHostedSubscriptionAlwaysHasASignInTime(t *testing.T) {
	srv, _, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	identity := sso.SessionIdentity{Issuer: "https://id.test", ClientID: "kypost", Subject: alice.SSOSub}
	for name, sess := range map[string]Session{"no provider": {UserID: alice.ID}, "no time": {UserID: alice.ID, SSO: identity}} {
		c := signInSession(t, srv, sess)
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.AddCookie(c)
		store, err := srv.userStore(alice.ID)
		if err != nil {
			t.Fatal(err)
		}
		sub := state.NotificationSubscription{Endpoint: "https://93.184.216.34/x", UpdatedAt: name}
		r = r.WithContext(context.WithValue(r.Context(), authContextKey{}, AuthContext{UserID: alice.ID}))
		if live, err := srv.storeSessionSubscription(r, store, &sub); err != nil || !live {
			t.Fatalf("%s: %v %v", name, live, err)
		}
		signedIn := time.Unix(sub.SSOIssuedAt, 0)
		if time.Since(signedIn) > time.Minute {
			t.Errorf("%s: signed in at %s", name, signedIn)
		}
		for _, at := range []struct{ days, left int }{{29, 1}, {30, 0}} {
			subs, err := store.LiveNotificationSubscriptions(true, signedIn.Add(time.Duration(at.days)*24*time.Hour))
			if err != nil || len(subs) != at.left {
				t.Errorf("%s: %d after %d days (%v), want %d", name, len(subs), at.days, err, at.left)
			}
		}
	}
}

// Turning two-factor sign-in off, or new recovery codes, signs the other browsers out: their
// notifications end too, and a failure to end them is reported and can be repeated.
func TestTwoFactorChangeEndsOtherBrowsersSubscriptions(t *testing.T) {
	for name, handler := range map[string]func(*Server) http.HandlerFunc{
		"off":       func(s *Server) http.HandlerFunc { return s.handleMFADisable },
		"new codes": func(s *Server) http.HandlerFunc { return s.handleMFARecoveryCodesRegenerate },
	} {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t)
			srv.mustBootstrapUserID(t)
			const password = "pw-quinn-testpassword"
			u, err := srv.users.Create(t.Context(), "quinn", password, users.RoleUser)
			if err != nil {
				t.Fatal(err)
			}
			enrollTOTP(t, srv, u.ID)
			secret := userAuthSecret(srv, u.ID, password)
			sess := Session{UserID: u.ID}
			own, other := signInSession(t, srv, sess), signInSession(t, srv, sess)
			storeSubscription(t, srv, own, "https://93.184.216.34/own")
			storeSubscription(t, srv, other, "https://93.184.216.34/other")
			change := func(want int) {
				t.Helper()
				r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"authSecret":"`+secret+`"}`))
				r.AddCookie(own)
				r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, own).CSRFToken)
				rec := httptest.NewRecorder()
				if srv.withAuth(handler(srv))(rec, r); rec.Code != want {
					t.Fatalf("%d %s, want %d", rec.Code, rec.Body, want)
				}
			}
			repair := breakSubscriptions(t, srv, u.ID)
			change(http.StatusServiceUnavailable)
			if _, alive := cookieAlive(srv, other.Value); alive {
				t.Error("the other browser is still signed in")
			}
			repair()
			subscriptionsLeft(t, srv, u.ID, "other", "own")
			change(http.StatusOK)
			subscriptionsLeft(t, srv, u.ID, "own")
		})
	}
}

// Browser subscriptions that cannot be removed are reported, but never keep a phone paired.
func TestPhonesEndWhenSubscriptionsCannot(t *testing.T) {
	srv := newTestServer(t)
	srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(t.Context(), "quinn", "quinn-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	pairNativeDevice(t, srv, u.ID, "phone")
	db := openTestStateDB(t, filepath.Join(srv.userStateDir(u.ID), "state.db"))
	if _, err := db.Exec(`ALTER TABLE notifications RENAME TO notifications_away`); err != nil {
		t.Fatal(err)
	}
	if err := srv.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil); err == nil {
		t.Error("the failure was not reported")
	}
	if err := srv.withUserStoreForRevocation(u.ID, func(store *state.Store) error {
		devices, err := store.ListNativeDevicesStrict()
		if len(devices) != 0 {
			t.Errorf("%d phones still paired", len(devices))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// breakSubscriptions makes user's push subscriptions unreadable until the returned call.
func breakSubscriptions(t *testing.T, srv *Server, user string) (repair func()) {
	t.Helper()
	db := openTestStateDB(t, filepath.Join(srv.userStateDir(user), "state.db"))
	rename := func(from, to string) {
		t.Helper()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("notifications", "notifications_away")
	return func() { t.Helper(); rename("notifications_away", "notifications") }
}

// A KyIdentity logout ends the phone even when the browser subscription cannot be removed. It
// is refused then and not recorded: the very same delivery finishes it.
func TestLogoutEndsThePhoneBeforeTheSubscription(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := signedInPhone(t, srv, idp, "sid-1")
	storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), "https://93.184.216.34/browser")
	repair := breakSubscriptions(t, srv, alice.ID)
	token := idp.LogoutToken(t, "alice", "sid-1", func(c map[string]any) { c["org_id"] = orgA })
	deliver := func(when string, want int) {
		t.Helper()
		if rec := postLogout(srv, logoutForm(token)); rec.Code != want {
			t.Fatalf("%s: %d %s, want %d", when, rec.Code, rec.Body, want)
		}
	}
	deliver("subscriptions unreadable", http.StatusServiceUnavailable)
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "device_revoked" {
		t.Fatalf("phone after the failed delivery: %d %q", code, reason)
	}
	if out, err := srv.ssoLifecycle.LoggedOut(sso.SessionIdentity{Issuer: idp.URL(), ClientID: idp.ClientID, Subject: "alice", SessionID: "sid-1"}); err != nil || out {
		t.Fatalf("a delivery that failed was recorded: %v %v", out, err)
	}
	repair()
	subscriptionsLeft(t, srv, alice.ID, "browser")
	deliver("delivered again", http.StatusOK)
	subscriptionsLeft(t, srv, alice.ID)
	deliver("a real replay", http.StatusBadRequest)
}

// Changed sign-in settings end everybody's phones, whichever account's subscriptions fail.
func TestSettingsChangeEndsEveryPhoneDespiteAFailure(t *testing.T) {
	for _, broken := range []string{"alice", "bob"} {
		t.Run(broken, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			phones, ids := map[string]phone{}, map[string]string{}
			for sub, org := range map[string]string{"alice": orgA, "bob": orgB} {
				ids[sub] = provisionMember(t, srv, db, sub, org).ID
				storeSubscription(t, srv, hostedBrowser(t, srv, idp, sub, "sid-"+sub, org), "https://93.184.216.34/"+sub)
				claims := hostedClaims(true)
				claims["sub"], claims["preferred_username"], claims["sid"], claims["org_id"] = sub, "u_"+sub, "sid-phone-"+sub, org
				claims["keyring_handoff"].(map[string]any)["org_id"] = org
				ex, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.82:1")
				if rec.Code != http.StatusOK {
					t.Fatalf("exchange %s: %d %s", sub, rec.Code, rec.Body)
				}
				phones[sub] = phone{ex.DeviceID, ex.DeviceSecret}
			}
			repair := breakSubscriptions(t, srv, ids[broken])
			if err := srv.endSSOSessions(); err == nil {
				t.Error("the failure was not reported")
			}
			for sub, p := range phones {
				if code, reason := phoneAnswer(t, srv, p); code != http.StatusUnauthorized || reason != "session_expired" {
					t.Errorf("%s's phone: %d %q", sub, code, reason)
				}
			}
			repair()
			for sub, id := range ids {
				if sub == broken {
					subscriptionsLeft(t, srv, id, sub)
				} else {
					subscriptionsLeft(t, srv, id)
				}
			}
		})
	}
}
