//go:build linux

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// linkedAgentOwner is alice, signed in with a password and linked to the provider's "alice".
func linkedAgentOwner(t *testing.T) (*Server, *ssotest.IdP, string, func(method, path string) *httptest.ResponseRecorder) {
	t.Helper()
	srv, idp := setupSSOTestServer(t)
	u, err := srv.users.Create(t.Context(), "alice", "alice-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.users.LinkSSOIssuer(idp.URL(), u.ID, "alice", "alice", ""); err != nil {
		t.Fatal(err)
	}
	secret := testAuthSecret(srv, "alice", "alice-password-long")
	return srv, idp, u.ID, func(method, path string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"label": "Hermes", "scope": state.AgentScopeRead, "authSecret": secret})
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, r, u.ID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, r)
		return rec
	}
}

func signOutEverywhere(t *testing.T, idp *ssotest.IdP) string {
	t.Helper()
	return idp.LogoutToken(t, "alice", fmt.Sprintf("agents.%d.%s", time.Now().Unix()+1, strings.Repeat("5f", 32)), func(c map[string]any) { c["iat"] = time.Now().Unix() + 1 })
}

func agentTokensLeft(t *testing.T, srv *Server, user string, want int) {
	t.Helper()
	if list, err := srv.globalStore.AgentTokens(t.Context(), user); err != nil || len(list) != want {
		t.Fatalf("%d tokens left (%v), want %d", len(list), err, want)
	}
}

// A token created or renewed while its person signs out everywhere never survives, whichever
// of the two is written first, and its secret is never returned.
func TestAgentTokenWrittenDuringSignOut(t *testing.T) {
	for _, op := range []string{"create", "renew"} {
		write := func(t *testing.T, srv *Server, user string, call func(string, string) *httptest.ResponseRecorder) *httptest.ResponseRecorder {
			t.Helper()
			if op == "create" {
				return call(http.MethodPost, "/api/agent-tokens")
			}
			id, _ := seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now().Add(time.Hour)) // newer than the sign-out until it is renewed
			return call(http.MethodPost, "/api/agent-tokens/"+id+"/renew")
		}
		refused := func(t *testing.T, rec *httptest.ResponseRecorder, want int) {
			t.Helper()
			if rec.Code != want || strings.Contains(rec.Body.String(), agentTokenPrefix) {
				t.Fatalf("%s: %d %s, want %d and no token", op, rec.Code, rec.Body, want)
			}
		}
		t.Run(op+" written after the whole sign-out", func(t *testing.T) {
			srv, idp, user, call := linkedAgentOwner(t)
			srv.agentTokenHook = func(point string) {
				if point == "write" {
					if rec := postLogout(srv, logoutForm(signOutEverywhere(t, idp))); rec.Code != http.StatusOK {
						t.Errorf("sign-out: %d %s", rec.Code, rec.Body)
					}
				}
			}
			refused(t, write(t, srv, user, call), http.StatusConflict)
			agentTokensLeft(t, srv, user, 0)
		})
		t.Run(op+" written between the first delete and the record", func(t *testing.T) {
			srv, idp, user, call := linkedAgentOwner(t)
			srv.agentTokenHook = func(point string) {
				if point == "record" {
					// Written and checked before the record exists: only the second delete sees it.
					if rec := write(t, srv, user, call); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
						t.Errorf("%s: %d %s", op, rec.Code, rec.Body)
					}
					agentTokensLeft(t, srv, user, 1)
				}
			}
			if rec := postLogout(srv, logoutForm(signOutEverywhere(t, idp))); rec.Code != http.StatusOK {
				t.Fatalf("sign-out: %d %s", rec.Code, rec.Body)
			}
			agentTokensLeft(t, srv, user, 0)
		})
		t.Run(op+" when the records cannot be read", func(t *testing.T) {
			if dbbackend.Postgres() {
				t.Skip("the records are made unreadable in their SQLite file; the refusal does not depend on the database")
			}
			srv, idp, user, call := linkedAgentOwner(t)
			if rec := postLogout(srv, logoutForm(idp.LogoutToken(t, "alice", "sid-elsewhere", nil))); rec.Code != http.StatusOK {
				t.Fatalf("logout: %d %s", rec.Code, rec.Body) // the records exist
			}
			srv.agentTokenHook = func(string) {
				if _, err := openTestStateDB(t, filepath.Join(srv.configDir, sso.NativeAuthorityFile)).Exec(`ALTER TABLE logouts RENAME TO logouts_away`); err != nil {
					t.Error(err)
				}
			}
			refused(t, write(t, srv, user, call), http.StatusServiceUnavailable)
			agentTokensLeft(t, srv, user, 0)
		})
		t.Run(op+" after an earlier sign-out", func(t *testing.T) {
			srv, idp, user, call := linkedAgentOwner(t)
			past := idp.LogoutToken(t, "alice", fmt.Sprintf("agents.%d.%s", time.Now().Unix()-5, strings.Repeat("5f", 32)), nil)
			if rec := postLogout(srv, logoutForm(past)); rec.Code != http.StatusOK {
				t.Fatalf("sign-out: %d %s", rec.Code, rec.Body)
			}
			if rec := write(t, srv, user, call); rec.Code >= 300 || !strings.Contains(rec.Body.String(), agentTokenPrefix) {
				t.Fatalf("%s: %d %s", op, rec.Code, rec.Body)
			}
			agentTokensLeft(t, srv, user, 1)
		})
	}
}

// While the tokens cannot be ended, or it is unclear whose they are, the sign-out is refused
// and not recorded: the very same delivery works once that is settled.
func TestSignOutEverywhereIsDeliveredAgain(t *testing.T) {
	srv, idp, user, _ := linkedAgentOwner(t)
	seedAgentToken(t, srv, user, state.AgentScopeRead, time.Now())
	token := signOutEverywhere(t, idp)
	deliver := func(when string, want int) {
		t.Helper()
		if rec := postLogout(srv, logoutForm(token)); rec.Code != want {
			t.Fatalf("%s: %d %s, want %d", when, rec.Code, rec.Body, want)
		}
	}
	db := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	rename := func(from, to string) {
		t.Helper()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("agent_tokens", "agent_tokens_away")
	deliver("database error", http.StatusServiceUnavailable)
	rename("agent_tokens_away", "agent_tokens")

	deliver("settled", http.StatusOK)
	agentTokensLeft(t, srv, user, 0)
	deliver("replayed", http.StatusBadRequest)

	bob, err := srv.users.Create(t.Context(), "bob", "bob-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.users.LinkSSOIssuer("https://another.example", bob.ID, "bob", "bob", ""); err != nil {
		t.Fatal(err)
	}
	seedAgentToken(t, srv, bob.ID, state.AgentScopeRead, time.Now())
	token = idp.LogoutToken(t, "bob", fmt.Sprintf("agents.%d.%s", time.Now().Unix(), strings.Repeat("5f", 32)), nil)
	deliver("unclear owner", http.StatusServiceUnavailable)
	deliver("unclear owner, again: not a replay", http.StatusServiceUnavailable)
	agentTokensLeft(t, srv, bob.ID, 1)
}
