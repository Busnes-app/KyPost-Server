package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// proofServers is a server with a member, and the server that answers next: on PostgreSQL
// another replica, started afterwards, else the same one.
func proofServers(t *testing.T) (s, next *Server, u users.User) {
	t.Helper()
	s, u = newPendingServer(t)
	s.pairingSecret = "test-pairing-secret-at-least-32-bytes-long"
	next = s
	if dbbackend.Postgres() {
		s.configPath = filepath.Join(s.configDir, "config.yaml")
		if err := config.Save(s.configPath, s.cfg); err != nil {
			t.Fatal(err)
		}
		next = replicaOf(t, s)
		next.serverBaseURL = s.serverBaseURL
		next.pinProbeHost, next.pinProbeFailedAt = s.serverBaseURL, time.Now()
		s.UseSharedState(s.globalStore)
		next.UseSharedState(next.globalStore)
	}
	return s, next, u
}

func stepUpNow(t *testing.T, s *Server, userID, password string) {
	t.Helper()
	if rec := deviceGrantCall(t, s, userID, http.MethodPost, "/api/auth/step-up", `{"authSecret":"`+userAuthSecret(s, userID, password)+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("step-up: %d %s", rec.Code, rec.Body)
	}
}

func stepUpIsFresh(t *testing.T, s *Server, r *http.Request, d time.Duration) bool {
	t.Helper()
	fresh, err := s.stepUpFresh(r, d)
	if err != nil {
		t.Fatal(err)
	}
	return fresh
}

func wantConfirmAgain(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	var answer struct{ Error, Message string }
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || answer.Error != "step_up_required" || answer.Message != "Confirm it's you again" {
		t.Fatalf("%s: %d %s, want to confirm again", what, rec.Code, rec.Body)
	}
}

// TestStepUpEndsWithThePassword: changing the password keeps the person's own session, but not
// the step-up it made before, neither for a pairing link nor for approving a waiting device.
func TestStepUpEndsWithThePassword(t *testing.T) {
	s, next, u := proofServers(t)
	const oldPassword = "proof-old-testpassword"
	_, waiting := webPairAndRegister(t, s, u.ID, "phone")
	if _, err := s.users.SetPassword(t.Context(), u.ID, oldPassword, false, nil); err != nil {
		t.Fatal(err)
	}
	const page = `{"pageStepUp":true}`
	pair := func(body string) *httptest.ResponseRecorder {
		return deviceGrantCall(t, next, u.ID, http.MethodPost, "/api/notifications/pairing", body)
	}
	approve := func(id, body string) *httptest.ResponseRecorder {
		return deviceGrantCall(t, next, u.ID, http.MethodPost, "/api/notifications/native/pending/"+id+"/approve", body)
	}
	stepUpNow(t, s, u.ID, oldPassword)
	if rec := pair(page); rec.Code != http.StatusOK {
		t.Fatalf("a step-up before the change: %d %s", rec.Code, rec.Body)
	}

	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	secret := strings.Repeat("a", 64)
	body, _ := json.Marshal(map[string]any{"oldAuthSecret": userAuthSecret(s, u.ID, oldPassword), "newAuthSecret": secret, "newLoginSalt": salt, "newIterations": 600000})
	if rec := deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/auth/password", string(body)); rec.Code != http.StatusOK {
		t.Fatalf("password change: %d %s", rec.Code, rec.Body)
	}
	if _, live, err := next.lookupSession(t.Context(), "session-token-"+u.ID); err != nil || !live {
		t.Fatalf("the person's own session ended: %v %v", live, err)
	}
	wantConfirmAgain(t, "a pairing link right after the change", pair(page))
	wantConfirmAgain(t, "approval right after the change", approve(waiting.DeviceID, page))

	confirm := `{"authSecret":"` + secret + `"}`
	rec := pair(confirm)
	var link struct{ SubscriberID, PairingToken string }
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &link) != nil || link.PairingToken == "" {
		t.Fatalf("confirmed with the new password: %d %s", rec.Code, rec.Body)
	}
	_, fresh := registerToken(t, next, link.SubscriberID, link.PairingToken, "phone-2")
	wantConfirmAgain(t, "approval with the old step-up", approve(fresh.DeviceID, page))
	if ids := pendingIDs(t, next, u.ID); len(ids) != 1 {
		t.Fatalf("the refusal dropped the waiting device: %v", ids)
	}
	if rec := approve(fresh.DeviceID, confirm); rec.Code != http.StatusOK {
		t.Fatalf("approval confirmed with the new password: %d %s", rec.Code, rec.Body)
	}
}

// TestApprovalWaitsForARevocation: the proof is checked again once the approval has its turn,
// the page's as well as one given for this approval alone.
func TestApprovalWaitsForARevocation(t *testing.T) {
	const password = "proof-testpassword-1"
	revocations := map[string]func(s *Server, u users.User) error{
		"only the stamp": func(s *Server, u users.User) error { return s.revokeUserSessions(u.ID, "session-token-"+u.ID) },
		"only the ID rotation": func(s *Server, u users.User) error {
			return s.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil)
		},
	}
	for name, revoke := range revocations {
		for _, way := range []string{"page", "password"} {
			t.Run(name+"/"+way, func(t *testing.T) {
				s, next, u := proofServers(t)
				_, waiting := webPairAndRegister(t, s, u.ID, "phone")
				body := `{"pageStepUp":true}`
				if way == "password" {
					if _, err := s.users.SetPassword(t.Context(), u.ID, password, false, nil); err != nil {
						t.Fatal(err)
					}
					body = `{"pageStepUp":false,"authSecret":"` + userAuthSecret(s, u.ID, password) + `"}`
				} else {
					stampSessionStepUp(s, u.ID, time.Now())
				}
				release, err := next.holdUserPairing(t.Context(), u.ID)
				if err != nil {
					t.Fatal(err)
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer release()
					// The approval takes pairingMu once it has checked the proof.
					for end := time.Now().Add(8 * time.Second); s.pairingMu.TryLock(); time.Sleep(time.Millisecond) {
						s.pairingMu.Unlock()
						if time.Now().After(end) {
							t.Error("the approval never waited for the lock")
							return
						}
					}
					if err := revoke(next, u); err != nil {
						t.Error(err)
					}
				}()
				rec := deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/native/pending/"+waiting.DeviceID+"/approve", body)
				<-done
				wantConfirmAgain(t, "approval", rec)
				if got := deviceCall(s, "/api/notifications/native/pull", waiting.DeviceID, waiting.DeviceSecret); got.Code == http.StatusOK {
					t.Fatal("the device got in")
				}
			})
		}
	}
}

// TestDeviceWrittenDuringARevocationIsTakenBack: a revocation that gave up waiting for the
// pairing lock runs while a device is being written, and its list may miss that device.
func TestDeviceWrittenDuringARevocationIsTakenBack(t *testing.T) {
	s, _, u := proofServers(t)
	_, waiting := webPairAndRegister(t, s, u.ID, "phone")
	stampSessionStepUp(s, u.ID, time.Now())
	s.nativeApproveBeforePersist = func() {
		if err := s.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil); err != nil {
			t.Error(err)
		}
	}
	if rec := deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/native/pending/"+waiting.DeviceID+"/approve", `{"pageStepUp":true}`); rec.Code != http.StatusGone {
		t.Fatalf("approval: %d %s", rec.Code, rec.Body)
	}
	devicesLeft(t, s, u.ID, 0)
}

func devicesLeft(t *testing.T, s *Server, userID string, want int) {
	t.Helper()
	store, err := s.userStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	if devices, err := store.ListNativeDevicesStrict(); err != nil || len(devices) != want {
		t.Fatalf("%d devices (%v), want %d", len(devices), err, want)
	}
}

// refuseWrites makes every write of a row matching where fail in the store at path.
func refuseWrites(t *testing.T, path, table, where string) (repair func()) {
	t.Helper()
	db := openTestStateDB(t, path)
	exec := func(queries ...string) {
		t.Helper()
		for _, q := range queries {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if dbbackend.Postgres() {
		exec(`ALTER TABLE ` + table + ` ADD CONSTRAINT refused CHECK (NOT (` + where + `)) NOT VALID`)
		return func() { t.Helper(); exec(`ALTER TABLE ` + table + ` DROP CONSTRAINT refused`) }
	}
	for _, on := range []string{"INSERT", "UPDATE"} {
		exec(`CREATE TRIGGER refused_` + on + ` BEFORE ` + on + ` ON ` + table + ` WHEN NEW.` + where + ` BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	}
	return func() { t.Helper(); exec(`DROP TRIGGER refused_INSERT`, `DROP TRIGGER refused_UPDATE`) }
}

// TestRevocationThatWritesHalfStillEndsProofs: neither a sign-out that doesn't touch the
// password nor a deactivation leaves an old proof behind when its stamp or its new pairing ID
// cannot be written. The failure is reported, and the devices end all the same.
func TestRevocationThatWritesHalfStillEndsProofs(t *testing.T) {
	for _, half := range []string{"stamp", "rotation"} {
		for _, deactivated := range []bool{false, true} {
			name := half + " fails, signed out"
			if deactivated {
				name = half + " fails, deactivated"
			}
			t.Run(name, func(t *testing.T) {
				if half == "stamp" && !dbbackend.Postgres() {
					t.Skip("in memory the stamp cannot fail")
				}
				s, next, u := proofServers(t)
				store, err := s.userStore(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				pairNativeDevice(t, s, u.ID, "phone")
				old := testProof(s, u.ID)
				path, table, where := filepath.Join(s.stateDir, "state.db"), "session_revocations", "gen > 0"
				if half == "rotation" {
					path, table, where = filepath.Join(s.userStateDir(u.ID), "state.db"), "meta", "key = 'subscriber_id'"
				}
				repair := refuseWrites(t, path, table, where)
				if deactivated {
					if u, err = s.users.Deactivate(u.ID); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.revokeUserCredentials(u, "session-token-"+u.ID, true); err == nil {
					t.Error("the failure was not reported")
				}
				devicesLeft(t, s, u.ID, 0)
				if rotated := store.SubscriberID() != old.Subscriber; rotated != (half == "stamp") {
					t.Errorf("pairing ID rotated: %v", rotated)
				}
				if deactivated { // and let back in before anybody retried
					if u, err = s.users.Reactivate(u.ID); err != nil {
						t.Fatal(err)
					}
				}
				for who, srv := range map[string]*Server{"here": s, "elsewhere": next} {
					if stands, err := srv.proofStands(t.Context(), u.ID, old); err != nil || stands {
						t.Errorf("%s: an old proof stands: %v %v", who, stands, err)
					}
				}
				repair()
				if err := s.revokeUserCredentials(u, "", true); err != nil {
					t.Error("retry:", err)
				}
			})
		}
	}
}

// TestStepUpFromAnotherVersion: an older replica's step-up or SSO link grant has no proofStamp
// and counts as none here; ours is invisible to it.
func TestStepUpFromAnotherVersion(t *testing.T) {
	s, next, u := proofServers(t)
	token := "session-token-" + u.ID
	fresh := func() bool {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		return stepUpIsFresh(t, next, r, securityPageStepUpWindow)
	}
	stampSessionStepUp(s, u.ID, time.Now())
	sess, _, err := s.lookupSession(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	if !fresh() {
		t.Fatal("a step-up is not seen by the server that answers next")
	}
	sess.SSOLinkGrantedAt, sess.SSOLinkState = time.Now(), "flow"
	row, err := encodeSession(sess)
	if err != nil {
		t.Fatal(err)
	}
	var older struct{ SteppedUpAt, SSOLinkGrantedAt time.Time } // as it was before
	if err := json.Unmarshal([]byte(row), &older); err != nil || !older.SteppedUpAt.IsZero() || !older.SSOLinkGrantedAt.IsZero() {
		t.Fatalf("an older version reads %+v %v", older, err)
	}

	var fields map[string]any
	if err := json.Unmarshal([]byte(row), &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"StepUpAt", "StepUpProof", "SSOLinkAt", "SSOLinkProof"} {
		delete(fields, name)
	}
	fields["SteppedUpAt"], fields["SSOLinkGrantedAt"] = time.Now(), time.Now()
	raw, _ := json.Marshal(fields)
	var theirs Session
	if err := json.Unmarshal(raw, &theirs); err != nil {
		t.Fatal(err)
	}
	if !theirs.SteppedUpAt.IsZero() || !theirs.SSOLinkGrantedAt.IsZero() || theirs.UserID != u.ID {
		t.Fatalf("read from an older version: %+v", theirs)
	}
	// Even a time without the proof counts for nothing.
	if _, err := s.changeSession(t.Context(), token, func(cur *Session) bool { cur.StepUpProof = proofStamp{}; return true }); err != nil {
		t.Fatal(err)
	}
	if fresh() {
		t.Fatal("a step-up without its proof counts")
	}
}

// TestStepUpCheckedDuringARevocation: recorded after the revocation, proven before it.
func TestStepUpCheckedDuringARevocation(t *testing.T) {
	s, _, u := proofServers(t)
	token := "session-token-" + u.ID
	authRequestAs(s, httptest.NewRequest(http.MethodGet, "/", nil), u.ID)
	proof := testProof(s, u.ID)
	if err := s.revokeUserSessions(u.ID, token); err != nil {
		t.Fatal(err)
	}
	s.finishStepUp(httptest.NewRecorder(), token, proof)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
	if sess, _, live := s.sessionOf(r); !live || sess.SteppedUpAt.IsZero() || stepUpIsFresh(t, s, r, time.Hour) {
		t.Fatal("a step-up proven before a revocation counts after it")
	}
}

// TestKySignOnConfirmationEndsWithARevocation: earned before it, it is asked for again.
func TestKySignOnConfirmationEndsWithARevocation(t *testing.T) {
	s, next, u := proofServers(t)
	token := "session-token-" + u.ID
	authRequestAs(s, httptest.NewRequest(http.MethodGet, "/", nil), u.ID)
	if _, err := s.changeSession(t.Context(), token, func(cur *Session) bool { cur.SSOKySignOn = true; return true }); err != nil {
		t.Fatal(err)
	}
	ask := func(srv *Server, grant string) (challenge string, code int) {
		r := httptest.NewRequest(http.MethodPost, "/api/notifications/pairing", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		r.Header.Set("X-CSRF-Token", "csrf-token-"+u.ID)
		if grant != "" {
			r.Header.Set(stepUpHeader, grant)
		}
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, r)
		var answer struct{ Challenge string }
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		return answer.Challenge, rec.Code
	}
	verified := func(c *ssoStepUp, found bool) (rowEdit, bool) { c.Verified = true; return rowWrite, found }
	first, _ := ask(s, "")
	if !next.editStepUp(first, verified) {
		t.Fatal("no confirmation was asked for")
	}
	if _, code := ask(next, first); code != http.StatusOK {
		t.Fatalf("confirmed: %d", code)
	}
	second, _ := ask(s, "")
	s.editStepUp(second, verified)
	if err := s.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil); err != nil { // the part an older confirmation would survive
		t.Fatal(err)
	}
	third, code := ask(next, second)
	if code != http.StatusForbidden || third == "" || third == second {
		t.Fatalf("an old confirmation: %d, new challenge %q", code, third)
	}
	next.editStepUp(third, verified)
	if _, code := ask(s, third); code != http.StatusOK {
		t.Fatalf("confirmed again: %d", code)
	}
	if s.shared == nil {
		return
	}
	// An older replica doesn't compare: a revocation takes the spared session's confirmations away.
	fourth, _ := ask(s, "")
	if err := s.revokeUserSessions(u.ID, token); err != nil {
		t.Fatal(err)
	}
	if next.editStepUp(fourth, func(_ *ssoStepUp, found bool) (rowEdit, bool) { return rowKeep, found }) {
		t.Fatal("the spared session kept its confirmation")
	}
}

// TestSSOLinkGrantEndsWithARevocation: the grant is given for one link by one proof.
func TestSSOLinkGrantEndsWithARevocation(t *testing.T) {
	for _, when := range []string{"never", "before the callback"} {
		t.Run(when, func(t *testing.T) {
			srv, idp := setupSSOTestServer(t)
			u, err := srv.users.Create(t.Context(), "linker", linkTestPassword, users.RoleUser)
			if err != nil {
				t.Fatal(err)
			}
			clearMustChangePassword(t, srv, u.ID)
			token, _ := mintSessionForTest(srv, u.ID)
			cookie := &http.Cookie{Name: "kypost_session", Value: token}
			start := startSSOLink(t, srv, cookie, linkTestPassword, "")
			var out struct{ AuthorizeURL string }
			if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &out) != nil {
				t.Fatalf("start: %d %s", start.Code, start.Body)
			}
			if when != "never" {
				if err := srv.revokeAllUserCredentialsExcept(u, token); err != nil {
					t.Fatal(err)
				}
			}
			code, flow := idp.Authorize(t, out.AuthorizeURL)
			req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code="+code+"&state="+flow, nil)
			req.Host = ssoTestHost
			req.AddCookie(cookie)
			for _, c := range start.Result().Cookies() {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			srv.handleSSOCallback(rec, req)
			u, err = srv.users.Get(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			if when == "never" {
				if u.SSOSub == "" {
					t.Fatalf("not linked: %d %s", rec.Code, rec.Body)
				}
				return
			}
			if rec.Code != http.StatusForbidden || u.SSOSub != "" || !strings.Contains(rec.Body.String(), "Confirm it's you again") {
				t.Fatalf("%d %s, linked to %q", rec.Code, rec.Body, u.SSOSub)
			}
		})
	}
}

// TestAgentTokenEndsWithItsProof: a revocation that spares the session deletes the tokens it
// finds; one written after that by an earlier proof is withdrawn.
func TestAgentTokenEndsWithItsProof(t *testing.T) {
	for _, op := range []string{"create", "renew"} {
		t.Run(op, func(t *testing.T) {
			srv, _, user, call := linkedAgentOwner(t)
			path := "/api/agent-tokens"
			if op == "renew" {
				id, _ := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now())
				path += "/" + id + "/renew"
			}
			srv.agentTokenHook = func(point string) {
				if point == "write" {
					if err := srv.revokeUserSessions(user, "session-token-"+user); err != nil { // the delete ran before this write
						t.Error(err)
					}
				}
			}
			rec := call(http.MethodPost, path)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Confirm it's you again") || strings.Contains(rec.Body.String(), agentTokenPrefix) {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			agentTokensLeft(t, srv, user, 0)
		})
	}
}
