package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

// storeSubscription posts endpoint as the page of c's session does and returns the answer.
func storeSubscription(t *testing.T, srv *Server, c *http.Cookie, endpoint string, renew bool) map[string]any {
	t.Helper()
	rec := postSubscription(t, srv, c, endpoint, renew)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("store %s: %d %s", endpoint, rec.Code, rec.Body)
	}
	return out
}

func postSubscription(t *testing.T, srv *Server, c *http.Cookie, endpoint string, renew bool) *httptest.ResponseRecorder {
	t.Helper()
	p256dh, auth := validWebPushKeys(t)
	body, _ := json.Marshal(map[string]any{"endpoint": endpoint, "keys": map[string]string{"p256dh": p256dh, "auth": auth}})
	path := "/api/notifications/subscriptions"
	if renew {
		path += "/renew"
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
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
		storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-"+name, orgA), at+name, false)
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
	if err := srv.revokeUserDevices(u.ID, credentialsChanged); err != nil {
		t.Fatal(err)
	}
	subscriptionsLeft(t, srv, alice.ID)
}

// A browser keeps one subscription whoever is signed in. The page asks to renew it: only
// the account that has it gets it renewed, under the present sign-in; for anybody else
// nothing is stored and the page is told to drop it.
func TestPushSubscriptionRenewal(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice, bob := provisionMember(t, srv, db, "alice", orgA), provisionMember(t, srv, db, "bob", orgB)
	const endpoint = "https://93.184.216.34/shared"
	if out := storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), endpoint, false); out["known"] != true {
		t.Fatalf("stored: %v", out)
	}
	if out := storeSubscription(t, srv, hostedBrowser(t, srv, idp, "bob", "sid-bob", orgB), endpoint, true); out["known"] != false {
		t.Fatalf("somebody else's: %v", out)
	}
	subscriptionsLeft(t, srv, bob.ID)
	if out := storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-2", orgA), endpoint, true); out["known"] != true {
		t.Fatalf("own: %v", out)
	}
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
					storeSubscription(t, srv, later, endpoint, false)
				}
				if err := srv.dropSession(t.Context(), old.Value); err != nil {
					t.Error(err)
				}
			}
			if rec := postSubscription(t, srv, old, endpoint, false); rec.Code != http.StatusUnauthorized {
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
				r := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
				r.AddCookie(c)
				r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, c).CSRFToken)
				rec := httptest.NewRecorder()
				if srv.routes().ServeHTTP(rec, r); rec.Code != http.StatusOK {
					t.Fatalf("sign-out: %d %s", rec.Code, rec.Body)
				}
			}
			const at = "https://93.184.216.34/"
			first, other := signIn("sid-first"), signIn("sid-other")
			u, err := srv.users.GetBySSOSub("alice")
			if err != nil {
				t.Fatal(err)
			}
			storeSubscription(t, srv, first, at+"shared", false)
			storeSubscription(t, srv, other, at+"other", false)
			later := signIn("sid-later")
			storeSubscription(t, srv, later, at+"shared", false) // the same browser's next visit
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
	if err := srv.revokeUserDevices(u.ID, credentialsChanged); err == nil {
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
	storeSubscription(t, srv, hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), "https://93.184.216.34/browser", false)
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
				storeSubscription(t, srv, hostedBrowser(t, srv, idp, sub, "sid-"+sub, org), "https://93.184.216.34/"+sub, false)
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
