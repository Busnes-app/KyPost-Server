package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// ssoSignIn completes a provider login for sub under session id sid and
// returns the session cookie it minted.
func ssoSignIn(t *testing.T, srv *Server, idp *ssotest.IdP, sub, sid string) *http.Cookie {
	t.Helper()
	idp.SetClaims(map[string]any{"sub": sub, "preferred_username": "u_" + sub, "sid": sid, "roles": []string{}})
	rec := runSSOFlow(t, srv, idp, nil, false)
	if rec.Code != http.StatusFound {
		t.Fatalf("sign-in for %s/%s: status = %d (%s)", sub, sid, rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	c := sessionCookieFrom(rec)
	if c == nil {
		t.Fatalf("sign-in for %s/%s minted no session", sub, sid)
	}
	return c
}

func postLogout(srv *Server, form url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.handleSSOBackchannelLogout(rec, req)
	return rec
}

func logoutForm(token string) url.Values { return url.Values{"logout_token": {token}} }

func sessionAlive(srv *Server, c *http.Cookie) bool {
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(c)
	_, ok, _ := srv.currentUser(req)
	return ok
}

func TestBackchannelLogoutEndsOnlyTheAddressedSession(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	a := ssoSignIn(t, srv, idp, "alice", "sid-a1")
	a2 := ssoSignIn(t, srv, idp, "alice", "sid-a2")
	b := ssoSignIn(t, srv, idp, "bob", "sid-b")

	rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-a1", nil)))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("logout: status = %d, Cache-Control = %q: %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	if sessionAlive(srv, a) {
		t.Error("the session the token named is still alive")
	}
	if !sessionAlive(srv, a2) || !sessionAlive(srv, b) {
		t.Error("a session the token did not name was ended")
	}

	// A session id nobody here has seen is a success, and never widens into
	// a subject-wide logout.
	if rec = postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-unknown", nil))); rec.Code != http.StatusOK {
		t.Fatalf("logout for an unknown sid: status = %d: %s", rec.Code, rec.Body.String())
	}
	if !sessionAlive(srv, a2) {
		t.Error("an unknown sid ended alice's other session")
	}
}

func TestBackchannelLogoutBySubjectEndsEarlierSessionsOnly(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	a := ssoSignIn(t, srv, idp, "alice", "sid-a1")
	a2 := ssoSignIn(t, srv, idp, "alice", "sid-a2")
	b := ssoSignIn(t, srv, idp, "bob", "sid-b")
	localUser, err := srv.users.Create(context.Background(), "local-user-2", "local-user-2-testpassword", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	localToken, _ := mintSessionForTest(srv, localUser.ID)
	local := &http.Cookie{Name: "kypost_session", Value: localToken}

	// Token times are whole seconds. Step past the boundary on both sides so
	// the sessions above are older than the token and the login below newer.
	time.Sleep(1100 * time.Millisecond)
	token := idp.LogoutToken(t, "alice", "", nil)
	time.Sleep(1100 * time.Millisecond)
	if rec := postLogout(srv, logoutForm(token)); rec.Code != http.StatusOK {
		t.Fatalf("subject logout: status = %d: %s", rec.Code, rec.Body.String())
	}
	if sessionAlive(srv, a) || sessionAlive(srv, a2) {
		t.Error("a subject-wide logout left one of alice's sessions alive")
	}
	if !sessionAlive(srv, b) || !sessionAlive(srv, local) {
		t.Error("a subject-wide logout for alice ended somebody else's session")
	}

	// A login after the token is a new login and stays.
	later := ssoSignIn(t, srv, idp, "alice", "sid-a3")
	if rec := postLogout(srv, logoutForm(token)); rec.Code != http.StatusBadRequest {
		t.Fatalf("replayed token: status = %d, want 400", rec.Code)
	}
	if !sessionAlive(srv, later) {
		t.Error("a replayed subject logout ended a session minted after it")
	}
}

func TestBackchannelLogoutFencesTheLoginInFlight(t *testing.T) {
	srv, idp := setupSSOTestServer(t)

	// The provider ends session sid-c before the browser completes the login
	// for it, as happens when the user closes the tab mid-redirect.
	if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "carol", "sid-c", nil))); rec.Code != http.StatusOK {
		t.Fatalf("logout ahead of login: status = %d: %s", rec.Code, rec.Body.String())
	}
	idp.SetClaims(map[string]any{"sub": "carol", "preferred_username": "carol", "sid": "sid-c"})
	rec := runSSOFlow(t, srv, idp, nil, false)
	if rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Fatalf("login for an ended session: status = %d, cookie = %v, want 403 and none", rec.Code, sessionCookieFrom(rec))
	}

	// A fresh session id for the same subject is a different login.
	ssoSignIn(t, srv, idp, "carol", "sid-c2")
}

func TestBackchannelLogoutMetersDiscoveryFailures(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	idp.Server.Close() // discovery now fails on every request
	for range loginParamsBurst + 5 {
		if postLogout(srv, logoutForm("a.b.c")).Code == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("route performs an unmetered outbound discovery per request")
}

func TestBackchannelLogoutNeverThrottlesAcceptedDeliveries(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	for i := range loginParamsBurst + 5 {
		rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-"+strconv.Itoa(i), nil)))
		if rec.Code != http.StatusOK {
			t.Fatalf("delivery %d: status = %d, want 200: %s", i, rec.Code, rec.Body.String())
		}
	}
}

func TestBackchannelLogoutRefusesUnverifiableTokens(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	alive := ssoSignIn(t, srv, idp, "alice", "sid-a1")

	cases := []struct {
		name string
		form func() url.Values
	}{
		{"no token", func() url.Values { return url.Values{} }},
		{"two tokens", func() url.Values {
			tok := idp.LogoutToken(t, "alice", "sid-a1", nil)
			return url.Values{"logout_token": {tok, tok}}
		}},
		{"foreign key", func() url.Values {
			idp.ForeignKey = true
			defer func() { idp.ForeignKey = false }()
			return logoutForm(idp.LogoutToken(t, "alice", "sid-a1", nil))
		}},
		{"wrong audience", func() url.Values {
			return logoutForm(idp.LogoutToken(t, "alice", "sid-a1", func(c map[string]any) { c["aud"] = "someone-else" }))
		}},
		{"no events claim", func() url.Values {
			return logoutForm(idp.LogoutToken(t, "alice", "sid-a1", func(c map[string]any) { delete(c, "events") }))
		}},
		{"nonce present", func() url.Values {
			return logoutForm(idp.LogoutToken(t, "alice", "sid-a1", func(c map[string]any) { c["nonce"] = "n" }))
		}},
		{"expired", func() url.Values {
			return logoutForm(idp.LogoutToken(t, "alice", "sid-a1", func(c map[string]any) { c["exp"] = 1; c["iat"] = 0 }))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rec := postLogout(srv, tc.form()); rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if !sessionAlive(srv, alive) {
				t.Fatal("a refused token ended a session")
			}
		})
	}

	if err := srv.ssoStore.Save(sso.SSOSettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-a1", nil))); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("logout with SSO disabled: status = %d, want 503", rec.Code)
	}
}

// Signing out everywhere at KyIdentity sends KyPost a logout whose sid names no session but a
// time. It ends the person's agent tokens created by then, and nothing else they have.
func TestSignOutEverywhereEndsAgentTokens(t *testing.T) {
	for _, mode := range []string{"self-hosted", "hosted"} {
		t.Run(mode, func(t *testing.T) {
			var srv *Server
			var idp *ssotest.IdP
			var alice, bob users.User
			var browser *http.Cookie
			inOrg := func(org string) func(map[string]any) { return func(map[string]any) {} }
			if mode == "hosted" {
				var db *sql.DB
				srv, idp, db = nativeMultiSSOServer(t)
				alice, bob = provisionMember(t, srv, db, "alice", orgA), provisionMember(t, srv, db, "bob", orgB)
				inOrg = func(org string) func(map[string]any) { return func(c map[string]any) { c["org_id"] = org } }
				claims := hostedClaims(true)
				claims["sid"] = "sid-browser"
				idp.SetClaims(claims)
				rec := runSSOFlow(t, srv, idp, nil, false)
				if browser = sessionCookieFrom(rec); browser == nil {
					t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
				}
			} else {
				srv, idp = setupSSOTestServer(t)
				browser = ssoSignIn(t, srv, idp, "alice", "sid-browser")
				ssoSignIn(t, srv, idp, "bob", "sid-bob")
				for sub, u := range map[string]*users.User{"alice": &alice, "bob": &bob} {
					var err error
					if *u, err = srv.users.GetBySSOSub(sub); err != nil {
						t.Fatal(err)
					}
				}
			}
			if srv.globalStore == nil {
				st, err := state.New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				srv.globalStore = st
			}
			var p phone
			p.id, p.secret = pairNativeDevice(t, srv, alice.ID, "phone")
			now := time.Now()
			waiting := pendingDevice{OwnerID: alice.ID, Device: state.NativeDevice{DeviceID: "waiting-phone"}, RequestedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
			if err := srv.pendingPut(waiting); err != nil {
				t.Fatal(err)
			}
			at := now.Unix()
			create := func(id, user string, created int64) {
				t.Helper()
				if err := srv.globalStore.CreateAgentToken(t.Context(), state.AgentToken{ID: id, UserID: user, Label: id, Hash: "h", Scope: state.AgentScopeRead, CreatedAt: created}, 20); err != nil {
					t.Fatal(err)
				}
			}
			left := func(when string, want ...string) {
				t.Helper()
				var got []string
				for _, user := range []string{alice.ID, bob.ID} {
					list, err := srv.globalStore.AgentTokens(t.Context(), user)
					if err != nil {
						t.Fatal(err)
					}
					for _, tok := range list {
						got = append(got, tok.ID)
					}
				}
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Fatalf("%s: tokens left %q, want %q", when, got, want)
				}
				if !sessionAlive(srv, browser) {
					t.Fatalf("%s: the browser was signed out", when)
				}
				if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
					t.Fatalf("%s: phone %d %q", when, code, reason)
				}
				if _, ok := srv.pendingGet("waiting-phone", now); !ok {
					t.Fatalf("%s: the pending pairing ended", when)
				}
			}
			marker := func(seconds int64) string { return fmt.Sprintf("agents.%d.%s", seconds, strings.Repeat("5f", 32)) }
			deliver := func(sub, sid string, want int, change ...func(map[string]any)) {
				t.Helper()
				org := orgA
				if sub == "bob" {
					org = orgB
				}
				token := idp.LogoutToken(t, sub, sid, func(c map[string]any) {
					inOrg(org)(c)
					for _, f := range change {
						f(c)
					}
				})
				if rec := postLogout(srv, logoutForm(token)); rec.Code != want {
					t.Fatalf("%s %s: %d %s, want %d", sub, sid, rec.Code, rec.Body, want)
				}
			}
			create("a-before", alice.ID, at-1)
			create("b-same", alice.ID, at)
			create("c-after", alice.ID, at+1)
			create("d-bobs", bob.ID, at-1)

			for _, bad := range []string{"agents.", "agents.x." + strings.Repeat("5f", 32), "agents.0." + strings.Repeat("5f", 32), "agents.-5." + strings.Repeat("5f", 32), fmt.Sprintf("agents.%d", at), fmt.Sprintf("agents.%d.", at), fmt.Sprintf("agents.%d.5f", at)} {
				deliver("alice", bad, http.StatusBadRequest)
			}
			deliver("alice", "devices.1787520000."+strings.Repeat("5f", 32), http.StatusOK)
			deliver("alice", "sid-elsewhere", http.StatusOK)
			deliver("nobody", marker(at), http.StatusOK)
			if mode == "hosted" {
				deliver("alice", marker(at), http.StatusBadRequest, inOrg(orgB))
			}
			left("nothing for alice yet", "a-before", "b-same", "c-after", "d-bobs")

			// The token's own time bounds a later one in the marker.
			deliver("alice", marker(at+1000), http.StatusOK, func(c map[string]any) { c["iat"] = at - 1 })
			left("marker later than the token", "b-same", "c-after", "d-bobs")
			// A reason has no meaning here.
			deliver("alice", marker(at), http.StatusOK, func(c map[string]any) { c["ky_reason"] = "org_not_active" })
			left("signed out everywhere", "c-after", "d-bobs")
			create("e-new", alice.ID, at+2)
			deliver("alice", marker(at), http.StatusOK)
			left("delivered again", "c-after", "d-bobs", "e-new")
			// An ordinary sign-out is about that browser only.
			deliver("alice", "sid-browser", http.StatusOK)
			if list, err := srv.globalStore.AgentTokens(t.Context(), alice.ID); err != nil || len(list) != 2 || sessionAlive(srv, browser) {
				t.Fatalf("ordinary sign-out: %d tokens left (%v), browser alive %v", len(list), err, sessionAlive(srv, browser))
			}
		})
	}
}
