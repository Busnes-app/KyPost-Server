package api

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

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
	path := filepath.Join(srv.configDir, "users.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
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
