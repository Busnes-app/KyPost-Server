package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// rotateOnly is a revocation whose stamp was lost: only the pairing ID says that it happened.
func rotateOnly(t *testing.T, s *Server, userID string) {
	t.Helper()
	if err := s.revokeUserDevices(t.Context(), userID, credentialsChanged); err != nil {
		t.Error(err)
	}
}

// TestSignOnFenceIsOlderThanTheProvidersAnswer: a revocation after the token was checked, and
// before the account is looked at, is not mistaken for what was always so.
func TestSignOnFenceIsOlderThanTheProvidersAnswer(t *testing.T) {
	for _, account := range []string{"existing", "created by the sign-on"} {
		t.Run(account, func(t *testing.T) {
			srv, idp := nativeSignOnServer(t)
			if dbbackend.Postgres() {
				srv.UseSharedState(srv.globalStore)
			}
			run := func() {
				u, err := srv.users.GetByUsername("alice")
				if err != nil {
					t.Error(err)
					return
				}
				rotateOnly(t, srv, u.ID)
			}
			if account == "existing" {
				linkedPasswordAccount(t, srv)
				srv.nativeSignOnBeforeAdmit = run
			} else {
				srv.nativeSignOnBeforeIssue = run
			}
			idp.SetClaims(deviceClaims(nil))
			rec := httptest.NewRecorder()
			srv.handleNativeSignOn(rec, signOnRequest(idp.IDToken()))
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "native-pair") {
				t.Fatalf("%d %s, want to sign in again", rec.Code, rec.Body)
			}
		})
	}
}

// TestSignOnTokenFromBeforeARevocation: the token says when the person signed in.
func TestSignOnTokenFromBeforeARevocation(t *testing.T) {
	srv, idp := nativeSignOnServer(t)
	u := linkedPasswordAccount(t, srv)
	rotateOnly(t, srv, u.ID)
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, rotated, err := store.Subscriber()
	if err != nil || rotated == 0 {
		t.Fatalf("rotated at %d: %v", rotated, err)
	}
	// Three seconds ago, so that this sign-on's own fence is later.
	setMetaRow(t, srv, u.ID, "subscriber_rotated_at", strconv.FormatInt(rotated-3000, 10))
	for jti, tc := range map[string]struct {
		signedIn time.Time
		want     int
	}{
		"before": {time.UnixMilli(rotated).Add(-time.Minute), http.StatusForbidden},
		"after":  {time.UnixMilli(rotated), http.StatusOK},
	} {
		idp.SetClaims(deviceClaims(map[string]any{"iat": tc.signedIn.Unix(), "jti": jti}))
		rec := httptest.NewRecorder()
		srv.handleNativeSignOn(rec, signOnRequest(idp.IDToken()))
		if rec.Code != tc.want {
			t.Errorf("signed in %s the revocation: %d %s, want %d", jti, rec.Code, rec.Body, tc.want)
		}
	}
}

func setMetaRow(t *testing.T, s *Server, userID, key, value string) {
	t.Helper()
	db := openTestStateDB(t, filepath.Join(s.userStateDir(userID), "state.db"))
	if _, err := db.Exec(dbbackend.SQL(`UPDATE meta SET value=? WHERE key=?`, `UPDATE meta SET value=$1 WHERE key=$2`), value, key); err != nil {
		t.Fatal(err)
	}
}

// TestExchangeFenceIsOlderThanTheSignIn: the app's flow carries the fence from its start, so
// a revocation while the person is at the provider ends it, whichever half was written.
func TestExchangeFenceIsOlderThanTheSignIn(t *testing.T) {
	for name, revoke := range map[string]func(*testing.T, *Server, users.User){
		"no revocation": func(*testing.T, *Server, users.User) {},
		"only the ID rotation": func(t *testing.T, s *Server, u users.User) {
			rotateOnly(t, s, u.ID)
			time.Sleep(fenceMargin) // so that the exchange's own fence is later: the one from the start counts
		},
		"only the stamp": func(t *testing.T, s *Server, u users.User) {
			if err := s.revokeUserSessions(u.ID, ""); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			u := provisionMember(t, srv, db, "fenced", orgA)
			verifier, challenge, err := sso.GeneratePKCE()
			if err != nil {
				t.Fatal(err)
			}
			pk, ip := testKeyringPK(t), "198.51.100.90:1234"
			var started nativeStartResult
			if rec := nativePostJSON(srv, "/api/auth/native/oidc/start", ip, map[string]any{"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "S256"}); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &started) != nil {
				t.Fatalf("start: %d %s", rec.Code, rec.Body)
			}
			idp.SetClaims(map[string]any{"sub": u.SSOSub, "preferred_username": u.Username, "email": u.Username + "@example.com", "org_id": orgA, "sid": "sid-fence",
				"keyring_handoff": map[string]any{"org_id": orgA, "delivered": true}})
			code, flow := idp.Authorize(t, started.AuthorizeURL)
			revoke(t, srv, u)
			rec := nativePostJSON(srv, "/api/auth/native/oidc/exchange", ip, map[string]any{"code": code, "state": flow, "code_verifier": verifier, "device_name": "Phone", "keyring_pk": pk})
			if name == "no revocation" {
				if rec.Code != http.StatusOK {
					t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
				}
				return
			}
			if rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "session_revoked" {
				t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
			}
			devicesLeft(t, srv, u.ID, 0)
		})
	}
}

// TestWebSignInDuringARevocation: the browser's sign-in through the provider is refused when
// the revocation came while the person was there, or while the answer was being checked.
func TestWebSignInDuringARevocation(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	next := srv
	if dbbackend.Postgres() {
		next = replicaOf(t, srv)
		next.serverBaseURL = srv.serverBaseURL
		srv.UseSharedState(srv.globalStore)
		next.UseSharedState(next.globalStore)
	}
	u := linkedPasswordAccount(t, srv)
	revoke := func() {
		if err := srv.revokeUserSessions(u.ID, ""); err != nil {
			t.Error(err)
		}
	}
	signIn := func(meanwhile func()) *httptest.ResponseRecorder {
		t.Helper()
		start := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/api/auth/sso/login", nil)
		r.Host = ssoTestHost
		srv.handleSSOLogin(start, r)
		if start.Code != http.StatusFound {
			t.Fatalf("start: %d %s", start.Code, start.Body)
		}
		code, flow := idp.AuthorizeFor(t, start.Header().Get("Location"), map[string]any{"sub": u.SSOSub, "preferred_username": "alice", "sid": "sid-web"})
		meanwhile()
		r = httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(flow), nil)
		r.Host = ssoTestHost
		for _, c := range start.Result().Cookies() {
			r.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		next.handleSSOCallback(rec, r)
		return rec
	}
	refused := func(when string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
			t.Fatalf("revoked %s: %d %s", when, rec.Code, rec.Body)
		}
	}
	refused("at the provider", signIn(revoke))
	next.ssoCallbackAfterResolve = revoke
	refused("during the callback", signIn(func() {}))
	next.ssoCallbackAfterResolve = nil
	if rec := signIn(func() {}); rec.Code != http.StatusFound || sessionCookieFrom(rec) == nil {
		t.Fatalf("signed in again: %d %s", rec.Code, rec.Body)
	}
}

// refuseDeletes makes every DELETE from table fail in the store at path.
func refuseDeletes(t *testing.T, path, table string) {
	t.Helper()
	db := openTestStateDB(t, path)
	queries := []string{`CREATE TRIGGER kept BEFORE DELETE ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'disk full'); END`}
	if dbbackend.Postgres() {
		queries = []string{`CREATE FUNCTION kept() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$`,
			`CREATE TRIGGER kept BEFORE DELETE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION kept()`}
	}
	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func mcpWorks(t *testing.T, s *Server, token string) bool {
	t.Helper()
	switch rec := rawMCP(t, s, listToolsRPC, bearerHeader(token)); rec.Code {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		return false
	default:
		t.Fatalf("/mcp: %d %s", rec.Code, rec.Body)
		return false
	}
}

// TestAgentTokenThatCouldNotBeDeleted: the revocation reports it, and the token is over.
func TestAgentTokenThatCouldNotBeDeleted(t *testing.T) {
	for _, op := range []string{"create", "renew"} {
		t.Run(op, func(t *testing.T) {
			srv, _, user, call := linkedAgentOwner(t)
			path := "/api/agent-tokens"
			if op == "renew" {
				id, _ := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now())
				path += "/" + id + "/renew"
			}
			rec := call(http.MethodPost, path)
			var made struct{ Token string }
			if json.Unmarshal(rec.Body.Bytes(), &made) != nil || made.Token == "" {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if !mcpWorks(t, srv, made.Token) {
				t.Fatal("a new token is refused")
			}
			// Only the other sessions end, which leaves the tokens alone.
			if err := srv.revokeUserSessions(user, ""); err != nil {
				t.Fatal(err)
			}
			if !mcpWorks(t, srv, made.Token) {
				t.Fatal("ending sessions ended the token")
			}
			refuseDeletes(t, filepath.Join(srv.stateDir, "state.db"), "agent_tokens")
			u, err := srv.users.Get(user)
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.revokeUserCredentials(u, "", true); err == nil {
				t.Error("the failure was not reported")
			}
			agentTokensLeft(t, srv, user, 1)
			if mcpWorks(t, srv, made.Token) {
				t.Fatal("the token goes on working")
			}
		})
	}
}

// TestAgentTokenFromBeforePairingIDs: one without it works until a later rotation.
func TestAgentTokenFromBeforePairingIDs(t *testing.T) {
	srv, _, user, _ := linkedAgentOwner(t)
	_, old := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now().Add(-time.Hour))
	_, recent := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now())
	if !mcpWorks(t, srv, old) {
		t.Fatal("refused although nothing was revoked")
	}
	rotateOnly(t, srv, user)
	if mcpWorks(t, srv, old) {
		t.Error("an hour older than the revocation, and it works")
	}
	if !mcpWorks(t, srv, recent) {
		t.Error("made at the time of the revocation, by another clock: refused")
	}
}

// TestAgentTokenAccessLevelEndsWithItsProof: more access needs a confirmation that still counts.
func TestAgentTokenAccessLevelEndsWithItsProof(t *testing.T) {
	srv, _, user, call := linkedAgentOwner(t)
	id, _ := seedAgentToken(t, srv, user, state.AgentScopeOrganize, time.Now())
	level := func(want string) {
		t.Helper()
		if tok, err := srv.globalStore.AgentToken(t.Context(), id); err != nil || tok.Scope != want {
			t.Fatalf("access level %q %v, want %q", tok.Scope, err, want)
		}
	}
	srv.agentTokenHook = func(string) {
		if err := srv.revokeUserSessions(user, "session-token-"+user); err != nil {
			t.Error(err)
		}
	}
	wantConfirmAgain(t, "changed during a revocation", call(http.MethodPut, "/api/agent-tokens/"+id))
	level(state.AgentScopeOrganize)
	srv.agentTokenHook = nil
	if rec := call(http.MethodPut, "/api/agent-tokens/"+id); rec.Code >= 300 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	level(state.AgentScopeRead)
}

// TestConfirmationFromAnotherVersion: an older version doesn't compare Proof, so neither side
// takes the other's confirmed challenge.
func TestConfirmationFromAnotherVersion(t *testing.T) {
	ours, err := json.Marshal(ssoStepUp{Session: "s", Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	var older struct {
		Session  string `json:"session"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(ours, &older); err != nil || older.Session != "s" || older.Verified {
		t.Fatalf("an older version reads %+v %v", older, err)
	}
	var theirs ssoStepUp
	if err := json.Unmarshal([]byte(`{"session":"s","started":true,"verified":true}`), &theirs); err != nil || theirs.Verified || !theirs.Started {
		t.Fatalf("read from an older version: %+v %v", theirs, err)
	}
}

// TestSecondFactorEndsConfirmationsWithoutIt: every other session confirms again, with the new
// factor. The one that turned it on has just proven more than that and isn't asked twice.
func TestSecondFactorEndsConfirmationsWithoutIt(t *testing.T) {
	srv, next, u := proofServers(t)
	pairNativeDevice(t, srv, u.ID, "phone")
	secret := userAuthSecret(srv, u.ID, deviceGrantPassword)
	own, other := "session-token-"+u.ID, ""
	fresh := func(token string) bool {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		return stepUpIsFresh(t, next, r, securityPageStepUpWindow)
	}
	confirmBoth := func() {
		t.Helper()
		stampSessionStepUp(srv, u.ID, time.Now())
		if other == "" {
			other, _ = mintSessionForTest(srv, u.ID)
		}
		proof := testProof(srv, u.ID)
		if _, err := srv.changeSession(t.Context(), other, func(cur *Session) bool {
			cur.SteppedUpAt, cur.StepUpProof = time.Now(), proof
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if !fresh(own) || !fresh(other) {
			t.Fatal("not confirmed to begin with")
		}
	}
	want := func(what string) {
		t.Helper()
		if !fresh(own) {
			t.Errorf("%s: this session has to confirm twice", what)
		}
		if fresh(other) {
			t.Errorf("%s: a confirmation without the factor still counts", what)
		}
	}
	confirmBoth()
	var setup struct{ Secret string }
	if rec := deviceGrantCall(t, srv, u.ID, http.MethodPost, "/api/mfa/totp/setup", ""); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &setup) != nil {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	if !fresh(own) || !fresh(other) {
		t.Error("beginning the setup ended a confirmation")
	}
	if rec := deviceGrantCall(t, srv, u.ID, http.MethodPost, "/api/mfa/totp/confirm", `{"code":"`+totpCodeForTest(t, setup.Secret, time.Now())+`","authSecret":"`+secret+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("codes: %d %s", rec.Code, rec.Body)
	}
	want("codes")
	confirmBoth()
	if rec := deviceGrantCall(t, srv, u.ID, http.MethodPut, "/api/mfa/push/enabled", `{"enabled":true,"authSecret":"`+secret+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("push: %d %s", rec.Code, rec.Body)
	}
	want("push")

	// Turning it on is no way to revive a confirmation that a revocation ended.
	stampSessionStepUp(srv, u.ID, time.Now())
	rotateOnly(t, srv, u.ID)
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.AddCookie(&http.Cookie{Name: "kypost_session", Value: own})
	now, err := srv.users.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	srv.carryStepUp(r, now, now)
	if fresh(own) {
		t.Error("carried over a revocation")
	}
}

// TestReviewPairingWritesNothingBeforeTheProof: a wrong password creates no pairing ID.
func TestReviewPairingWritesNothingBeforeTheProof(t *testing.T) {
	srv := newTestServer(t)
	srv.serverBaseURL = "http://review.example"
	const password = "review-password-123"
	u, err := srv.users.Create(t.Context(), "play-review", password, users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	clearMustChangePassword(t, srv, u.ID)
	t.Setenv("REVIEW_PAIRING_USERNAME", "play-review")
	pairingID := func() string {
		t.Helper()
		id, _, err := srv.subscriberOf(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if rec := reviewPairing(srv, map[string]string{"username": "play-review", "authSecret": strings.Repeat("0", 64)}, "203.0.113.90:1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if id := pairingID(); id != "" {
		t.Fatalf("a wrong password created the pairing ID %q", id)
	}
	if rec := reviewPairing(srv, map[string]string{"username": "play-review", "authSecret": testAuthSecret(srv, "play-review", password)}, "203.0.113.91:1"); rec.Code != http.StatusOK || pairingID() == "" {
		t.Fatalf("%d %s, pairing ID %q", rec.Code, rec.Body, pairingID())
	}
}

// TestUnreadableProofIsUnavailable: not knowing is 503, not "confirm again" to somebody who did.
func TestUnreadableProofIsUnavailable(t *testing.T) {
	s, _, u := proofServers(t)
	_, waiting := webPairAndRegister(t, s, u.ID, "phone")
	rotateOnly(t, s, u.ID)
	stampSessionStepUp(s, u.ID, time.Now())
	setMetaRow(t, s, u.ID, "subscriber_rotated_at", "unreadable")
	for path, body := range map[string]string{
		"/api/notifications/pairing":                                         `{"pageStepUp":true}`,
		"/api/notifications/native/pending/" + waiting.DeviceID + "/approve": `{"pageStepUp":true}`,
		"/api/auth/step-up":                                                  `{"authSecret":"any"}`,
	} {
		if rec := deviceGrantCall(t, s, u.ID, http.MethodPost, path, body); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s, want 503", path, rec.Code, rec.Body)
		}
	}
}

// TestUnreadableSessionIsUnavailable: the same when the session that holds the confirmation
// can't be read any more, once the request itself was let in.
func TestUnreadableSessionIsUnavailable(t *testing.T) {
	s, _, u := proofServers(t)
	s.UseSharedState(s.globalStore) // sessions in the database, on SQLite too
	stampSessionStepUp(s, u.ID, time.Now())
	if _, err := openTestStateDB(t, filepath.Join(s.stateDir, "state.db")).Exec(`ALTER TABLE sessions RENAME TO sessions_away`); err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"pairing link": s.handleNotificationPairing, "approval": s.handleNativePendingApprove, "confirmation": s.handleAuthStepUp, "agent token": s.handleCreateAgentToken,
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"pageStepUp":true,"label":"Hermes","scope":"mcp:read"}`))
		r.SetPathValue("id", "phone")
		r.AddCookie(&http.Cookie{Name: "kypost_session", Value: "session-token-" + u.ID})
		r = r.WithContext(context.WithValue(r.Context(), authContextKey{}, AuthContext{UserID: u.ID, Role: users.RoleUser}))
		rec := httptest.NewRecorder()
		handler(rec, r)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s, want 503", name, rec.Code, rec.Body)
		}
	}
}
