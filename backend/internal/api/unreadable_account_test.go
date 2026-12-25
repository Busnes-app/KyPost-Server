package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mfa"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// damage makes the file at path unreadable until the returned function is called.
func damage(t *testing.T, path string) (repair func()) {
	t.Helper()
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// An account that can't be read now ends nothing: sessions, a second factor, phones and agent
// tokens are asked to come back. Only one that is gone ends them.
func TestUnreadableAccountEndsNothing(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("the test damages the accounts file")
	}
	w := newMCPWorld(t)
	srv := w.srv
	id := w.user.ID
	token, _ := mintSessionForTest(srv, id)
	_, agent := seedAgentToken(t, srv, id, state.AgentScopeOrganize, time.Now())
	me := func(token string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := me(token); code != 200 {
		t.Fatal(code)
	}
	repair := damage(t, filepath.Join(srv.configDir, "users.json"))
	if code := me(token); code != 503 || !sessionStored(srv, token) {
		t.Errorf("unreadable: %d, still signed in %v", code, sessionStored(srv, token))
	}
	params := httptest.NewRequest(http.MethodGet, "/api/auth/login-params", nil)
	params.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
	rec := httptest.NewRecorder()
	srv.handleLoginParams(rec, params)
	if rec.Code != 503 {
		t.Errorf("the parameters of nobody: %d %s", rec.Code, rec.Body)
	}
	if _, temporary, err := srv.secondFactorStanding(context.Background(), id); !temporary || err == nil {
		t.Errorf("second factor: temporary %v, %v", temporary, err)
	}
	if rec := rawMCP(t, srv, listToolsRPC, bearerHeader(agent)); rec.Code != 503 {
		t.Errorf("agent token: %d %s", rec.Code, rec.Body)
	}
	srv.tenancy = new(sql.DB) // a hosted server; it is not asked
	if _, _, err := srv.deviceOrg(id); err == nil {
		t.Error("a phone's organisation: no error")
	}
	srv.tenancy = nil
	repair()
	if code := me(token); code != 200 {
		t.Errorf("readable again: %d", code)
	}
	if !agentTokenWorks(t, srv, agent) {
		t.Error("the agent token ended")
	}
	if _, temporary, err := srv.secondFactorStanding(context.Background(), "gone"); temporary || err == nil {
		t.Errorf("an account that is gone: temporary %v, %v", temporary, err)
	}
	gone, _ := mintSessionForTest(srv, "gone")
	if code := me(gone); code == 503 || sessionStored(srv, gone) {
		t.Errorf("an account that is gone: %d, still signed in %v", code, sessionStored(srv, gone))
	}
}

// hideTable makes a table of the database at path missing until the returned function is called.
func hideTable(t *testing.T, path, kind, table string) (repair func()) {
	t.Helper()
	rename := func(from, to string) {
		t.Helper()
		var db *sql.DB
		var err error
		if dbbackend.Postgres() {
			db, err = dbbackend.Open(path, dbbackend.Options{Kind: kind})
		} else {
			db, err = dbbackend.OpenSQLiteFile(path, "_pragma=busy_timeout(5000)")
		}
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename(table, "away")
	return func() { t.Helper(); rename("away", table) }
}

// A phone that scans the code during a fault is asked to come back, and its code still works.
func TestPairingByCodeOutlastsAFault(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("the test damages the accounts file")
	}
	srv, u := newPendingServer(t)
	mint := deviceGrantCall(t, srv, u.ID, http.MethodPost, "/api/notifications/pairing", pairingStepUpBody(t, srv, u.ID))
	var pairing struct {
		SubscriberID string `json:"subscriberId"`
		Token        string `json:"pairingToken"`
	}
	if err := json.Unmarshal(mint.Body.Bytes(), &pairing); err != nil || pairing.Token == "" {
		t.Fatal(mint.Code, mint.Body, err)
	}
	repair := damage(t, filepath.Join(srv.configDir, "users.json"))
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token, "phone"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("during the fault: %d %s", rec.Code, rec.Body)
	}
	repair()
	if rec, _ := registerToken(t, srv, pairing.SubscriberID, pairing.Token, "phone"); rec.Code != http.StatusAccepted {
		t.Errorf("after it: %d %s", rec.Code, rec.Body)
	}
}

// A waiting phone goes on waiting when its approval meets a fault, and can be approved at once
// afterwards.
func TestApprovalOutlastsAFault(t *testing.T) {
	outlasts := func(t *testing.T, srv *Server, u users.User, deviceID string, fault func() (repair func())) {
		t.Helper()
		userID := u.ID
		// The handler alone: the session check in front of it reads the account too.
		stampSessionStepUp(srv, userID, time.Now())
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: "session-token-" + userID})
		req.SetPathValue("deviceId", deviceID)
		repair := fault()
		rec := httptest.NewRecorder()
		srv.handleNativePendingApprove(rec, req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: userID})))
		if rec.Code < 500 {
			t.Errorf("during the fault: %d %s", rec.Code, rec.Body)
		}
		repair()
		if ids := pendingIDs(t, srv, u.ID); len(ids) != 1 {
			t.Errorf("waiting after it: %v", ids)
		}
		if rec := decide(t, srv, u.ID, deviceID, "approve"); rec.Code != http.StatusOK {
			t.Errorf("after it: %d %s", rec.Code, rec.Body)
		}
	}
	t.Run("the account", func(t *testing.T) {
		if dbbackend.Postgres() {
			t.Skip("the test damages the accounts file")
		}
		srv, u := newPendingServer(t)
		_, reg := webPairAndRegister(t, srv, u.ID, "phone")
		outlasts(t, srv, u, reg.DeviceID, func() func() { return damage(t, filepath.Join(srv.configDir, "users.json")) })
	})
	t.Run("the phone's row", func(t *testing.T) {
		srv, u := newPendingServer(t)
		_, reg := webPairAndRegister(t, srv, u.ID, "phone")
		outlasts(t, srv, u, reg.DeviceID, func() func() {
			return hideTable(t, filepath.Join(srv.userStateDir(u.ID), "state.db"), state.Kind, "native_devices")
		})
	})
}

// During a fault nobody is told a made-up salt or a wrong password, and nothing is held against
// them: the same password, code and approval work afterwards.
func TestSignInOutlastsAFault(t *testing.T) {
	if dbbackend.Postgres() {
		t.Skip("the test damages the accounts file")
	}
	srv := newTestServer(t)
	u, err := srv.users.Create(context.Background(), "faye", "pw-faye-testpassword", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := enrollTOTP(t, srv, u.ID)
	pairApproverDevice(t, srv, u.ID, "phone")
	if rec := doJSONAuth(srv, srv.withAuth(srv.handleMFAPushEnabled), http.MethodPut, "/api/mfa/push/enabled",
		map[string]any{"enabled": true, "authSecret": userAuthSecret(srv, u.ID, "pw-faye-testpassword")}, u.ID); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	authSecret := testAuthSecret(srv, "faye", "pw-faye-testpassword")
	login := func() int {
		return doJSON(srv, srv.handleLogin, http.MethodPost, "/api/auth/login", map[string]string{"username": "faye", "authSecret": authSecret}).Code
	}
	push, _ := loginChallenge(t, srv, "faye", "pw-faye-testpassword")
	ch, err := srv.mfaChallenges.Get(push)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.mfaChallenges.ResolvePushWithMatch(push, "phone", true, ch.MatchDigits); err != nil {
		t.Fatal(err)
	}
	typed, _ := loginChallenge(t, srv, "faye", "pw-faye-testpassword")
	code := func() int {
		return doJSON(srv, srv.handleMFATOTP, http.MethodPost, "/api/auth/mfa/totp",
			map[string]string{"challengeId": typed, "code": totpCodeForTest(t, secret, time.Now())}).Code
	}
	steps := map[string]func() int{
		"login parameters": func() int {
			rec := httptest.NewRecorder()
			srv.handleLoginParams(rec, httptest.NewRequest(http.MethodGet, "/api/auth/login-params?username=faye", nil))
			return rec.Code
		},
		"password": login,
		"code":     code,
		"approval": func() int { return finishPush(srv, push).Code },
	}
	repair := damage(t, filepath.Join(srv.configDir, "users.json"))
	for range 12 { // more often than a wrong password or code may be tried
		for name, step := range steps {
			if got := step(); got != http.StatusServiceUnavailable {
				t.Fatalf("%s during the fault: %d", name, got)
			}
		}
	}
	repair()
	for _, name := range []string{"login parameters", "approval", "code", "password"} {
		if got := steps[name](); got != http.StatusOK {
			t.Errorf("%s after it: %d", name, got)
		}
	}
}

// brokenRows is a shared store that does not answer.
type brokenRows struct{ mfa.Rows }

func (brokenRows) Challenge(context.Context, string) ([]byte, bool, error) {
	return nil, false, context.DeadlineExceeded
}

// A shared store that does not answer has not ended the sign-in either.
func TestUnreadableChallengeIsNotExpired(t *testing.T) {
	srv := newTestServer(t)
	srv.mfaChallenges.Share(brokenRows{})
	for path, h := range map[string]http.HandlerFunc{
		"totp": srv.handleMFATOTP, "recovery": srv.handleMFARecoveryCode, "poll": srv.handlePushPoll, "finish": srv.handlePushFinish,
	} {
		if rec := doJSON(srv, h, http.MethodPost, "/", map[string]string{"challengeId": "c", "code": "123456", "finishSecret": "s"}); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
}

// Mail that can't be admitted because of a fault answers 503 to a browser, a phone and an agent:
// a 401 would end the session's page, unpair the phone and drop the token.
func TestMailAdmissionFaultIsNoRefusal(t *testing.T) {
	w := newMCPWorld(t)
	srv := w.srv
	_, secret := pairNativeDevice(t, srv, w.user.ID, "phone")
	_, agent := seedAgentToken(t, srv, w.user.ID, state.AgentScopeOrganize, time.Now())
	asks := map[string]func() *httptest.ResponseRecorder{
		"browser": func() *httptest.ResponseRecorder {
			return deviceGrantCall(t, srv, w.user.ID, http.MethodGet, "/api/inbox?mailbox=INBOX", "")
		},
		"phone": func() *httptest.ResponseRecorder {
			return deviceCall(srv, "/api/inbox?mailbox=INBOX", "phone", secret)
		},
		"agent": func() *httptest.ResponseRecorder { return rawMCP(t, srv, listToolsRPC, bearerHeader(agent)) },
	}
	all := func(when string, want int) {
		t.Helper()
		for name, ask := range asks {
			if rec := ask(); rec.Code != want {
				t.Errorf("%s, %s: %d %s", name, when, rec.Code, rec.Body)
			}
		}
	}
	all("before", http.StatusOK)
	if !dbbackend.Postgres() {
		repair := damage(t, filepath.Join(srv.configDir, "sso.json"))
		all("without the settings", http.StatusServiceUnavailable)
		repair()
	}
	repair := hideTable(t, filepath.Join(srv.configDir, sso.NativeAuthorityFile), "", "directory")
	all("without the directory", http.StatusServiceUnavailable)
	repair()
	all("after", http.StatusOK)
}
