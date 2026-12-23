package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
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
	if err := srv.revokeUserDevices(u.ID); err != nil {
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
