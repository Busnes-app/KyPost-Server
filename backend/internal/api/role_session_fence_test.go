package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// failSessionFenceOnce makes the next clean-up fail before it ends anything,
// as a store outage or a stop between the two writes would.
func failSessionFenceOnce(t *testing.T) {
	t.Helper()
	failed := false
	sessionFenceHook = func() error {
		if failed {
			return nil
		}
		failed = true
		return errors.New("injected clean-up failure")
	}
	t.Cleanup(func() { sessionFenceHook = nil })
}

func cookieAlive(srv *Server, token string) (AuthContext, bool) {
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
	ac, ok, _ := srv.currentUser(req)
	return ac, ok
}

func sessionStored(srv *Server, token string) bool {
	_, ok, _ := srv.lookupSession(context.Background(), token)
	return ok
}

// A directory promotion whose clean-up fails never hands the old session admin
// rights; the sender is told to retry, and the redelivery ends the session.
func TestDirectoryPromotionInterruptedNeverGrantsOldSessionAdmin(t *testing.T) {
	srv := newDirectoryTestServer(t)
	const sub = "fence-sub"
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "fence_user", true))); got != "applied" {
		t.Fatalf("create: %q", got)
	}
	u, err := srv.users.GetBySSOSub(sub)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := mintSessionForTest(srv, u.ID)
	tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now().Add(-time.Minute))
	if ac, ok := cookieAlive(srv, old); !ok || ac.Role != users.RoleUser {
		t.Fatalf("before: ok=%v role=%q", ok, ac.Role)
	}

	failSessionFenceOnce(t)
	promote := scimUser(sub, "fence_user", true, "kypost.admin")
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, promote); rec.Code < 500 {
		t.Fatalf("interrupted promotion answered %d, want a retryable error: %s", rec.Code, rec.Body.String())
	}
	after, _ := srv.users.Get(u.ID)
	if after.Role != users.RoleAdmin || after.SessionFence == 0 {
		t.Fatalf("role %q fence %d: the role must be written with its fence", after.Role, after.SessionFence)
	}
	if ac, ok := cookieAlive(srv, old); ok {
		t.Fatalf("the old session survived an interrupted promotion with role %q", ac.Role)
	}

	// The redelivery finds the role already equal and still finishes the clean-up.
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "fence_user", true, "kypost.admin"))); got != "applied" {
		t.Fatalf("redelivery: %q", got)
	}
	after, _ = srv.users.Get(u.ID)
	if after.SessionFence != 0 {
		t.Fatal("the redelivery left the fence set")
	}
	if sessionStored(srv, old) {
		t.Fatal("the redelivery did not end the old session")
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); !errors.Is(err, state.ErrAgentTokenNotFound) {
		t.Fatalf("agent token after the redelivery: %v", err)
	}
	// A repeat of the applied event changes nothing; a new session is unaffected.
	fresh, _ := mintSessionForTest(srv, u.ID)
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "fence_user", true, "kypost.admin")); rec.Code != http.StatusOK {
		t.Fatalf("repeat: %d %s", rec.Code, rec.Body.String())
	}
	// An out-of-order event is refused as stale and changes nothing.
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-old", 1, scimUser(sub, "fence_user", true)); rec.Code != http.StatusOK && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stale event: %d %s", rec.Code, rec.Body.String())
	}
	if after, _ = srv.users.Get(u.ID); after.Role != users.RoleAdmin {
		t.Fatalf("a stale event changed the role to %q", after.Role)
	}
	if _, ok := cookieAlive(srv, fresh); !ok {
		t.Fatal("a repeated or stale event ended a session issued after the change")
	}
}

// A name-only directory change keeps the account's sessions and agent tokens.
func TestDirectoryNameOnlyChangeKeepsSessions(t *testing.T) {
	srv := newDirectoryTestServer(t)
	const sub = "rename-sub"
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "before_name", true))); got != "applied" {
		t.Fatalf("create: %q", got)
	}
	u, _ := srv.users.GetBySSOSub(sub)
	sess, _ := mintSessionForTest(srv, u.ID)
	tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "after_name", true))); got != "applied" {
		t.Fatalf("rename: %q", got)
	}
	if _, ok := cookieAlive(srv, sess); !ok {
		t.Fatal("a name-only change ended the session")
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); err != nil {
		t.Fatalf("a name-only change ended an agent token: %v", err)
	}
}

// Disable then enable never revives a session from before the disable, even
// when the disable's clean-up never ran.
func TestDisableThenEnableDoesNotReviveOldSession(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		srv := newDirectoryTestServer(t)
		const sub = "cycle-sub"
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "cycle_user", true))); got != "applied" {
			t.Fatalf("create: %q", got)
		}
		u, _ := srv.users.GetBySSOSub(sub)
		old, _ := mintSessionForTest(srv, u.ID)
		// The disable wrote the account and stopped before its clean-up.
		if _, err := srv.users.Deactivate(u.ID); err != nil {
			t.Fatal(err)
		}
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-3", 3, scimUser(sub, "cycle_user", true))); got != "applied" {
			t.Fatalf("enable: %q", got)
		}
		if _, ok := cookieAlive(srv, old); ok || sessionStored(srv, old) {
			t.Fatal("enable revived a session from before the disable")
		}
		if after, _ := srv.users.Get(u.ID); !after.Active || after.SessionFence != 0 {
			t.Fatalf("active=%v fence=%d", after.Active, after.SessionFence)
		}
	})
	t.Run("admin route", func(t *testing.T) {
		srv := newTestServer(t)
		admin := srv.mustBootstrapUserID(t)
		u, err := srv.users.Create(context.Background(), "cycle", "cycle-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		old, _ := mintSessionForTest(srv, u.ID)
		if _, err := srv.users.Deactivate(u.ID); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/users/"+u.ID+"/reactivate", nil)
		authRequestAs(srv, r, admin)
		r.SetPathValue("id", u.ID)
		rec := httptest.NewRecorder()
		srv.handleUsersReactivate(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("reactivate: %d %s", rec.Code, rec.Body.String())
		}
		if _, ok := cookieAlive(srv, old); ok || sessionStored(srv, old) {
			t.Fatal("reactivation revived a session from before the deactivation")
		}
	})
}

func putRole(srv *Server, actor, target, role string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/users/"+target, strings.NewReader(`{"role":"`+role+`"}`))
	r.Header.Set("Content-Type", "application/json")
	authRequestAs(srv, r, actor)
	r.SetPathValue("id", target)
	rec := httptest.NewRecorder()
	srv.handleUsersUpdate(rec, r)
	return rec
}

// The admin role route ends the account's sessions and agent tokens; an
// interrupted change refuses them anyway and the same request finishes it.
func TestAdminRoleChangeEndsSessionsAndSurvivesFailure(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(context.Background(), "ivy", "ivy-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := mintSessionForTest(srv, u.ID)
	tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now().Add(-time.Minute))

	failSessionFenceOnce(t)
	if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("interrupted role change: %d %s", rec.Code, rec.Body.String())
	}
	if ac, ok := cookieAlive(srv, old); ok {
		t.Fatalf("the old session survived an interrupted promotion with role %q", ac.Role)
	}
	if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body.String())
	}
	if after, _ := srv.users.Get(u.ID); after.Role != users.RoleAdmin || after.SessionFence != 0 {
		t.Fatalf("role %q fence %d after the retry", after.Role, after.SessionFence)
	}
	if sessionStored(srv, old) {
		t.Fatal("the retry did not end the old session")
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); !errors.Is(err, state.ErrAgentTokenNotFound) {
		t.Fatalf("agent token after the retry: %v", err)
	}

	// Demotion ends sessions too.
	again, _ := mintSessionForTest(srv, u.ID)
	if rec := putRole(srv, admin, u.ID, "user"); rec.Code != http.StatusOK {
		t.Fatalf("demotion: %d %s", rec.Code, rec.Body.String())
	}
	if sessionStored(srv, again) {
		t.Fatal("a demotion left the session alive")
	}

	// An administrator changing their own role keeps the session they use, and
	// only that one.
	other, _ := mintSessionForTest(srv, admin)
	if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("second admin: %d %s", rec.Code, rec.Body.String())
	}
	if rec := putRole(srv, admin, admin, "user"); rec.Code != http.StatusOK {
		t.Fatalf("self demotion: %d %s", rec.Code, rec.Body.String())
	}
	if ac, ok := cookieAlive(srv, "session-token-"+admin); !ok || ac.Role != users.RoleUser {
		t.Fatalf("own session after self demotion: ok=%v role=%q", ok, ac.Role)
	}
	if sessionStored(srv, other) {
		t.Fatal("self demotion left the administrator's other session alive")
	}
}

// An agent token created before an unfinished role change is refused.
func TestFencedAgentTokenIsRefused(t *testing.T) {
	w := newMCPWorld(t)
	_, token := seedAgentToken(t, w.srv, w.user.ID, state.AgentScopeRead, time.Now().Add(-time.Minute))
	if rec := rawMCP(t, w.srv, listToolsRPC, bearerHeader(token)); rec.Code != http.StatusOK {
		t.Fatalf("before: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := w.srv.users.SetRole(w.user.ID, users.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.users.SetRole(w.user.ID, users.RoleUser); err != nil {
		t.Fatal(err)
	}
	if rec := rawMCP(t, w.srv, listToolsRPC, bearerHeader(token)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a token from before an unfinished role change: %d %s", rec.Code, rec.Body.String())
	}
}
