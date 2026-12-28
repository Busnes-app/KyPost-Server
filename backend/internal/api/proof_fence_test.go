package api

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// rotateOnly is a revocation whose stamp was lost: only the pairing ID says that it happened.
func rotateOnly(t *testing.T, s *Server, userID string) {
	t.Helper()
	if err := s.revokeUserDevices(t.Context(), userID, credentialsChanged, nil); err != nil {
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
	// A minute ago, so that this sign-on's own fence is later.
	revoked := time.UnixMilli(rotated).Add(-time.Minute)
	setMetaRow(t, srv, u.ID, "subscriber_rotated_at", strconv.FormatInt(revoked.UnixMilli(), 10))
	for jti, tc := range map[string]struct {
		signedIn time.Time
		want     int
	}{
		"a minute before": {revoked.Add(-time.Minute), http.StatusForbidden},
		// The provider's clock may be 30 seconds ahead: this can still be from before.
		"20 seconds after": {revoked.Add(20 * time.Second), http.StatusForbidden},
		"40 seconds after": {revoked.Add(40 * time.Second), http.StatusOK},
	} {
		idp.SetClaims(deviceClaims(map[string]any{"iat": tc.signedIn.Unix(), "jti": jti}))
		rec := httptest.NewRecorder()
		srv.handleNativeSignOn(rec, signOnRequest(idp.IDToken()))
		if rec.Code != tc.want {
			t.Errorf("token made %s the revocation: %d %s, want %d", jti, rec.Code, rec.Body, tc.want)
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
			afterFence() // so that the exchange's own fence is later: the one from the start counts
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

// webSignIn is the browser's sign-in through the provider, which starts on one server and ends
// on another when there is a shared store.
type webSignIn struct {
	start, end *Server
	idp        *ssotest.IdP
	user       users.User
	// returnTo is where a browser is sent; "" is a client without one.
	returnTo string
}

func newWebSignIn(t *testing.T) webSignIn {
	t.Helper()
	srv, idp := setupSSOTestServer(t)
	next := srv
	if dbbackend.Postgres() {
		next = replicaOf(t, srv)
		next.serverBaseURL = srv.serverBaseURL
		srv.UseSharedState(srv.globalStore)
		next.UseSharedState(next.globalStore)
	}
	return webSignIn{start: srv, end: next, idp: idp, user: linkedPasswordAccount(t, srv)}
}

func (f webSignIn) begin() *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	path := "/api/auth/sso/login"
	if f.returnTo != "" {
		path += "?returnTo=" + url.QueryEscape(f.returnTo)
	}
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = ssoTestHost
	f.start.handleSSOLogin(rec, r)
	return rec
}

func (f webSignIn) run(t *testing.T, meanwhile func()) *httptest.ResponseRecorder {
	t.Helper()
	start := f.begin()
	if start.Code != http.StatusFound {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	code, flow := f.idp.AuthorizeFor(t, start.Header().Get("Location"), map[string]any{"sub": f.user.SSOSub, "preferred_username": "alice", "sid": "sid-web"})
	meanwhile()
	r := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(flow), nil)
	r.Host = ssoTestHost
	for _, c := range start.Result().Cookies() {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.end.handleSSOCallback(rec, r)
	return rec
}

// afterFence waits until a sign-in that begins now is clearly later than a revocation written
// before: at exactly fenceMargin the two times can still be the same millisecond.
func afterFence() { time.Sleep(fenceMargin + 50*time.Millisecond) }

// halves are the ways a revocation can be written when one half is lost.
var halves = map[string]func(*testing.T, *Server, string){
	"without the mark": rotateOnly,
	"without the new pairing ID": func(t *testing.T, s *Server, userID string) {
		if err := s.revokeUserSessions(userID, ""); err != nil {
			t.Error(err)
		}
	},
}

// TestWebSignInDuringARevocation: the browser's sign-in through the provider is refused when
// the revocation came while the person was there, or while the answer was being checked,
// whichever half of it was written.
func TestWebSignInDuringARevocation(t *testing.T) {
	for half, revoke := range halves {
		t.Run(half, func(t *testing.T) {
			f := newWebSignIn(t)
			now := func() { revoke(t, f.start, f.user.ID) }
			refused := func(when string, rec *httptest.ResponseRecorder) {
				t.Helper()
				if rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
					t.Fatalf("revoked %s: %d %s", when, rec.Code, rec.Body)
				}
			}
			refused("at the provider", f.run(t, now))
			f.end.ssoCallbackAfterResolve = now
			refused("before the account was read", f.run(t, func() {}))
			f.end.ssoCallbackAfterResolve = nil
			f.end.sessionBeforeCheck = now
			refused("while the session was written", f.run(t, func() {}))
			f.end.sessionBeforeCheck = nil
			afterFence()
			if rec := f.run(t, func() {}); rec.Code != http.StatusFound || sessionCookieFrom(rec) == nil {
				t.Fatalf("signed in again: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// TestWebSignInNeedsItsStart: the browser writes the state cookie, so only the server's own
// record says when a sign-in began. Without all of it the person starts again.
func TestWebSignInNeedsItsStart(t *testing.T) {
	f := newWebSignIn(t)
	f.returnTo = "/read"
	change := func(edit func(*issuedState) bool) func() {
		return func() {
			if s := &f.start.ssoStates; s.shared == nil {
				for state, e := range s.at {
					if edit(&e.issuedState) {
						s.at[state] = e
					} else {
						delete(s.at, state)
					}
				}
				return
			}
			db := openTestStateDB(t, filepath.Join(f.start.stateDir, "state.db"))
			var data []byte
			if err := db.QueryRow(`SELECT data FROM auth_challenges WHERE key LIKE 'sso-state:%'`).Scan(&data); err != nil {
				t.Fatal(err)
			}
			var issued issuedState
			if err := json.Unmarshal(data, &issued); err != nil {
				t.Fatal(err)
			}
			query, args := `DELETE FROM auth_challenges WHERE key LIKE 'sso-state:%'`, []any(nil)
			if edit(&issued) {
				data, _ = json.Marshal(issued)
				query, args = `UPDATE auth_challenges SET data=$1 WHERE key LIKE 'sso-state:%'`, []any{data}
			}
			if _, err := db.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, edit := range map[string]func(*issuedState) bool{
		"no record":                              func(*issuedState) bool { return false },
		"a record without the time":              func(i *issuedState) bool { i.Since = 0; return true },
		"a record from a version without either": func(i *issuedState) bool { *i = issuedState{}; return true },
	} {
		rec := f.run(t, change(edit))
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?") || sessionCookieFrom(rec) != nil {
			t.Errorf("%s: %d %s, want the sign-in page", name, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := f.run(t, func() {}); rec.Code != http.StatusFound || sessionCookieFrom(rec) == nil {
		t.Fatalf("with its record: %d %s", rec.Code, rec.Body)
	}
}

// failingRows can't record anything.
type failingRows struct{ recordingRows }

func (*failingRows) PutChallenge(context.Context, string, string, []byte, int64) error {
	return errors.New("no database")
}

// TestWebSignInWithoutARecordIsNotStarted: nobody is sent to the provider for a sign-in that
// could not be finished, and the address keeps its place.
func TestWebSignInWithoutARecordIsNotStarted(t *testing.T) {
	f := newWebSignIn(t)
	f.start.ssoStates.shared, f.start.ssoStates.perClient = &failingRows{}, 1
	for range 2 {
		rec := f.begin()
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Location") != "" || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%d, to %q", rec.Code, rec.Header().Get("Location"))
		}
		cookies := rec.Result().Cookies()
		if len(cookies) == 0 || cookies[len(cookies)-1].MaxAge >= 0 {
			t.Fatalf("a sign-in's cookie was left: %v", cookies)
		}
	}
}

// TestPasswordSignInDuringARevocation: the same for a sign-in with the password alone, and with
// each second factor, whose challenge carries what the password was checked against.
func TestPasswordSignInDuringARevocation(t *testing.T) {
	login := func(t *testing.T, s *Server, u users.User) *httptest.ResponseRecorder {
		return doJSON(s, s.handleLogin, http.MethodPost, "/api/auth/login", map[string]string{"username": u.Username, "authSecret": userAuthSecret(s, u.ID, deviceGrantPassword)})
	}
	second := map[string]func(*testing.T, *Server, *Server, users.User) func(meanwhile func()) *httptest.ResponseRecorder{
		"password": func(t *testing.T, s, _ *Server, u users.User) func(func()) *httptest.ResponseRecorder {
			return func(meanwhile func()) *httptest.ResponseRecorder {
				s.sessionBeforeCheck = meanwhile
				defer func() { s.sessionBeforeCheck = nil }()
				return login(t, s, u)
			}
		},
	}
	withCode := func(finish func(*testing.T, *Server, string, string, string) *httptest.ResponseRecorder) func(*testing.T, *Server, *Server, users.User) func(func()) *httptest.ResponseRecorder {
		return func(t *testing.T, s, next *Server, u users.User) func(func()) *httptest.ResponseRecorder {
			secret, codes := enrollTOTP(t, s, u.ID)
			return func(meanwhile func()) *httptest.ResponseRecorder {
				var ch struct{ ChallengeID string }
				if rec := login(t, s, u); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &ch) != nil || ch.ChallengeID == "" {
					t.Fatalf("login: %d %s", rec.Code, rec.Body)
				}
				// A revocation also deletes the challenge; this one was already being finished.
				kept, err := s.mfaChallenges.Get(ch.ChallengeID)
				if err != nil {
					t.Fatal("no challenge")
				}
				meanwhile()
				again, err := s.mfaChallenges.CreateProven(u.ID, kept.Fence, kept.Proof)
				if err != nil {
					t.Fatal(err)
				}
				used := codes[0]
				codes = codes[1:]
				return finish(t, next, again.ID, secret, used)
			}
		}
	}
	second["code"] = withCode(func(t *testing.T, s *Server, id, secret, _ string) *httptest.ResponseRecorder {
		return doJSON(s, s.handleMFATOTP, http.MethodPost, "/api/auth/mfa/totp", map[string]string{"challengeId": id, "code": totpCodeForTest(t, secret, time.Now())})
	})
	second["recovery code"] = withCode(func(t *testing.T, s *Server, id, _, code string) *httptest.ResponseRecorder {
		return doJSON(s, s.handleMFARecoveryCode, http.MethodPost, "/api/auth/mfa/recovery", map[string]string{"challengeId": id, "code": code})
	})
	for half, revoke := range halves {
		for name, set := range second {
			t.Run(name+" "+half, func(t *testing.T) {
				s, next, u := proofServers(t)
				signIn := set(t, s, next, u)
				if rec := signIn(func() { revoke(t, s, u.ID) }); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
					t.Fatalf("%d %s, want to sign in again", rec.Code, rec.Body)
				}
				if name == "code" {
					return // the code is used up for its half minute
				}
				if rec := signIn(func() {}); rec.Code != http.StatusOK || sessionCookieFrom(rec) == nil {
					t.Fatalf("again: %d %s", rec.Code, rec.Body)
				}
			})
		}
	}
}

// TestChallengeWithoutAProof: one that an older version made says nothing of the account.
func TestChallengeWithoutAProof(t *testing.T) {
	s, _, u := proofServers(t)
	secret, _ := enrollTOTP(t, s, u.ID)
	ch, err := s.mfaChallenges.CreateProven(u.ID, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(s, s.handleMFATOTP, http.MethodPost, "/api/auth/mfa/totp", map[string]string{"challengeId": ch.ID, "code": totpCodeForTest(t, secret, time.Now())}); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Fatalf("%d %s, want to sign in again", rec.Code, rec.Body)
	}
}

// TestSignInWhoseHashIsUpgraded: the upgrade changes the stored hash, and the sign-in that
// caused it goes on.
func TestSignInWhoseHashIsUpgraded(t *testing.T) {
	s, _, u := proofServers(t)
	stale := staleArgon2Hash(t, "any")
	_ = stale // raises the cost for this test, so u's hash is stale too
	before := u.PasswordHash
	rec := doJSON(s, s.handleLogin, http.MethodPost, "/api/auth/login", map[string]string{"username": u.Username, "authSecret": userAuthSecret(s, u.ID, deviceGrantPassword)})
	if now, err := s.users.Get(u.ID); err != nil || now.PasswordHash == before {
		t.Fatalf("the hash was not upgraded: %v", err)
	}
	if rec.Code != http.StatusOK || sessionCookieFrom(rec) == nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// TestSignInWithoutAMailboxYet: the pairing ID lives beside the mail, and signing in must not
// wait for that.
func TestSignInWithoutAMailboxYet(t *testing.T) {
	s, _, _ := proofServers(t)
	if store, err := s.signInStore(users.User{ID: "being-set-up", NativeMailboxIssuer: "https://id.example"}); store != nil || err != nil {
		t.Fatalf("%v %v", store, err)
	}
}

// TestRevocationWhileAProofIsStamped: one that loses its mark between the reads is seen.
func TestRevocationWhileAProofIsStamped(t *testing.T) {
	s, _, u := proofServers(t)
	for half, revoke := range map[string]func(*testing.T, *Server, string){"nothing": func(*testing.T, *Server, string) {}, "without the mark": rotateOnly} {
		s.stampAfterSubscriber = func() { revoke(t, s, u.ID) }
		proof, err := s.stampProof(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		stands, err := s.proofStands(t.Context(), u.ID, proof)
		if want := half == "nothing"; err != nil || stands != want {
			t.Errorf("%s: stands %v %v, want %v", half, stands, err, want)
		}
	}
}

// TestLinkAskedForWhileAProofIsStamped: the same at the request, for each half that can be lost
// between stampProof's reads. Without the rotation it is the account's new password, or the
// end of the session, that refuses the link.
func TestLinkAskedForWhileAProofIsStamped(t *testing.T) {
	const password = "proof-old-testpassword"
	s, _, u := proofServers(t)
	setPassword := func(to string) {
		t.Helper()
		if _, err := s.users.SetPassword(t.Context(), u.ID, to, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		between func()
		want    int
	}{
		"nothing happens":                     {func() {}, http.StatusOK},
		"without the mark":                    {func() { rotateOnly(t, s, u.ID) }, http.StatusForbidden},
		"without the rotation, session ended": {func() { halves["without the new pairing ID"](t, s, u.ID) }, http.StatusUnauthorized},
		"without the rotation, new password instead": {func() {
			setPassword("proof-new-testpassword")
			if err := s.revokeUserSessions(u.ID, "session-token-"+u.ID); err != nil {
				t.Error(err)
			}
		}, http.StatusForbidden},
	} {
		setPassword(password)
		body := `{"authSecret":"` + userAuthSecret(s, u.ID, password) + `"}`
		s.stampAfterSubscriber = c.between
		rec := deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/pairing", body)
		s.stampAfterSubscriber = nil
		if rec.Code != c.want || (rec.Code != http.StatusOK && strings.Contains(rec.Body.String(), "pairingToken")) {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}

// TestPairingLinkAfterARevocation: a link on screen ends with either half, and one from a
// version that did not record the mark isn't accepted.
func TestPairingLinkAfterARevocation(t *testing.T) {
	s, _, u := proofServers(t)
	mint := func() (id, token string) {
		t.Helper()
		store, err := s.userStore(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if id, err = store.GetOrCreateSubscriberID(); err != nil {
			t.Fatal(err)
		}
		if token, _, err = s.mintTestPairing("", id, true, nil); err != nil {
			t.Fatal(err)
		}
		return id, token
	}
	id, token := mint()
	if rec, _ := registerToken(t, s, id, token, "phone"); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for half, revoke := range halves {
		id, token = mint()
		revoke(t, s, u.ID)
		if rec, _ := registerToken(t, s, id, token, "phone-2"); rec.Code != http.StatusUnauthorized {
			t.Errorf("revoked %s: %d %s", half, rec.Code, rec.Body)
		}
	}
	id, _ = mint()
	token, _, err := s.createPairingToken(id, pairingPurposeNativeDevice, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := registerToken(t, s, id, token, "phone-3"); rec.Code != http.StatusUnauthorized {
		t.Errorf("from an older version: %d %s", rec.Code, rec.Body)
	}
}

// TestAppFlowWithoutItsStart: a flow that doesn't say when it began is over; the app starts again.
func TestAppFlowWithoutItsStart(t *testing.T) {
	srv, _, _ := nativeMultiSSOServer(t)
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	pk, now := testKeyringPK(t), time.Now()
	flow, err := sealNativeFlow(srv.nativeFlowAEAD(), nativeFlowToken{Nonce: "n", CodeChallenge: challenge, KeyringPKHash: sha256Hex(pk),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(state.NativeFlowTTL).Unix()}, nativeFlowAD(srv.nativeRedirectURI("android"), srv.ssoStore.Load()))
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]string{"sealed": flow, "stored by an older version": strings.Repeat("ab", 32)} {
		rec := nativePostJSON(srv, "/api/auth/native/oidc/exchange", "198.51.100.92:1", map[string]any{"code": "c", "state": st, "code_verifier": verifier, "keyring_pk": pk})
		if rec.Code != http.StatusNotFound || nativeErrorCode(rec) != "flow_not_found" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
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

// TestAgentTokenFromBeforePairingIDs: one without it works only when it is clearly younger than
// the last rotation.
func TestAgentTokenFromBeforePairingIDs(t *testing.T) {
	srv, _, user, _ := linkedAgentOwner(t)
	_, old := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now().Add(-time.Hour))
	_, recent := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now().Add(10*time.Second)) // by a clock that is ahead
	if !mcpWorks(t, srv, old) {
		t.Fatal("refused although nothing was revoked")
	}
	rotateOnly(t, srv, user)
	if mcpWorks(t, srv, old) {
		t.Error("an hour older than the revocation, and it works")
	}
	if mcpWorks(t, srv, recent) {
		t.Error("made just before the revocation, by a clock that is ahead, and it works")
	}
	_, later := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now().Add((agentTokenClockSkew+2)*time.Second))
	if !mcpWorks(t, srv, later) {
		t.Error("made after the revocation: refused")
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
