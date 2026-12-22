package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// failCredentialCleanup makes every delete a role change attempts fail, as a
// store outage or a stop right after the role write would.
func failCredentialCleanup(t *testing.T) {
	t.Helper()
	credentialCleanupHook = func() error { return errors.New("injected clean-up failure") }
	t.Cleanup(func() { credentialCleanupHook = nil })
}

// signInBeforeRoleWrite runs signIn once in the gap between changeRole ending the
// credentials and writing the role, where another replica's sign-in can fall.
func signInBeforeRoleWrite(t *testing.T, signIn func()) {
	t.Helper()
	beforeRoleWriteHook = func() {
		beforeRoleWriteHook = nil
		signIn()
	}
	t.Cleanup(func() { beforeRoleWriteHook = nil })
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

func agentTokenWorks(t *testing.T, srv *Server, token string) bool {
	t.Helper()
	return rawMCP(t, srv, listToolsRPC, bearerHeader(token)).Code == http.StatusOK
}

// A directory promotion ends the sessions first. One signed in between that and the
// role write, whose clean-up then fails, never gets admin rights: the generation
// refuses it, deleted or not. Repeated and stale events change nothing.
func TestDirectoryPromotionNeverGrantsOldSessionAdmin(t *testing.T) {
	srv := newDirectoryTestServer(t)
	const sub = "gen-sub"
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "gen_user", true))); got != "applied" {
		t.Fatalf("create: %q", got)
	}
	u, err := srv.users.GetBySSOSub(sub)
	if err != nil {
		t.Fatal(err)
	}
	var old string
	signInBeforeRoleWrite(t, func() {
		old, _ = mintSessionForTest(srv, u.ID)
		if ac, ok := cookieAlive(srv, old); !ok || ac.Role != users.RoleUser {
			t.Errorf("before the role write: ok=%v role=%q", ok, ac.Role)
		}
	})
	failCredentialCleanup(t)
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "gen_user", true, "kypost.admin"))); got != "applied" {
		t.Fatalf("promotion: %q", got)
	}
	after, _ := srv.users.Get(u.ID)
	if after.Role != users.RoleAdmin || after.CredentialGeneration != u.CredentialGeneration+1 {
		t.Fatalf("role %q generation %d: the role must be written with a new generation", after.Role, after.CredentialGeneration)
	}
	if !sessionStored(srv, old) {
		t.Fatal("test setup: the injected failure should have left the old session stored")
	}
	if ac, ok := cookieAlive(srv, old); ok {
		t.Fatalf("the old session survived a promotion with role %q", ac.Role)
	}

	// A new session after the change works; a repeat and a stale event change nothing.
	fresh, _ := mintSessionForTest(srv, u.ID)
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "gen_user", true, "kypost.admin")); rec.Code != http.StatusOK {
		t.Fatalf("repeat: %d %s", rec.Code, rec.Body.String())
	}
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-old", 1, scimUser(sub, "gen_user", true)); rec.Code != http.StatusOK && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stale event: %d %s", rec.Code, rec.Body.String())
	}
	if after, _ = srv.users.Get(u.ID); after.Role != users.RoleAdmin || after.CredentialGeneration != u.CredentialGeneration+1 {
		t.Fatalf("a repeated or stale event changed the account: role %q generation %d", after.Role, after.CredentialGeneration)
	}
	if ac, ok := cookieAlive(srv, fresh); !ok || ac.Role != users.RoleAdmin {
		t.Fatalf("a session issued after the change: ok=%v role=%q", ok, ac.Role)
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
	if after, _ := srv.users.Get(u.ID); after.CredentialGeneration != u.CredentialGeneration {
		t.Fatal("a name-only change raised the generation")
	}
}

// Deactivate, fail the clean-up, change the role, reactivate: nothing from
// before the deactivation works again, through the directory or the admin route.
func TestReactivationEndsEveryEarlierCredential(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		srv := newDirectoryTestServer(t)
		const sub = "cycle-sub"
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "cycle_user", true))); got != "applied" {
			t.Fatalf("create: %q", got)
		}
		u, _ := srv.users.GetBySSOSub(sub)
		old, _ := mintSessionForTest(srv, u.ID)
		tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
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
		if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); !errors.Is(err, state.ErrAgentTokenNotFound) {
			t.Fatalf("an agent token survived the enable: %v", err)
		}
		if after, _ := srv.users.Get(u.ID); !after.Active {
			t.Fatal("not reactivated")
		}
	})
	t.Run("admin route after a role edit", func(t *testing.T) {
		srv := newTestServer(t)
		admin := srv.mustBootstrapUserID(t)
		u, err := srv.users.Create(context.Background(), "cycle", "cycle-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.users.Deactivate(u.ID); err != nil {
			t.Fatal(err)
		}
		var old string
		signInBeforeRoleWrite(t, func() { old, _ = mintSessionForTest(srv, u.ID) })
		failCredentialCleanup(t)
		if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
			t.Fatalf("role edit while inactive: %d %s", rec.Code, rec.Body.String())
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

// The admin role route raises the generation: old sessions and agent tokens are
// refused even when deleting them fails, up or down. An administrator who
// changes their own role keeps the session in use, and only that one.
func TestAdminRoleChangeEndsSessionsEvenWhenCleanupFails(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(context.Background(), "ivy", "ivy-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	var old, tokenID, token string
	signInBeforeRoleWrite(t, func() {
		old, _ = mintSessionForTest(srv, u.ID)
		tokenID, token = seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
	})

	func() {
		failCredentialCleanup(t)
		defer func() { credentialCleanupHook = nil }()
		if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
			t.Fatalf("role change: %d %s", rec.Code, rec.Body.String())
		}
	}()
	if !sessionStored(srv, old) {
		t.Fatal("test setup: the injected failure should have left the old session stored")
	}
	if ac, ok := cookieAlive(srv, old); ok {
		t.Fatalf("the old session survived a promotion with role %q", ac.Role)
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); err != nil {
		t.Fatalf("test setup: the agent token should still be stored: %v", err)
	}

	// Back to user: written straight to the store, as an earlier delete would end
	// the token first. The generation alone must keep refusing it.
	if _, err := srv.users.SetRole(u.ID, users.RoleUser); err != nil {
		t.Fatal(err)
	}
	if agentTokenWorks(t, srv, token) {
		t.Fatal("an agent token from before two role changes works again")
	}

	// Self demotion keeps only the session in use.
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
	if _, ok := cookieAlive(srv, other); ok {
		t.Fatal("self demotion left the administrator's other session working")
	}

	// Promoted again by somebody else: the cookie kept through the demotion ends,
	// so it never carries the administrator role a second time.
	if rec := putRole(srv, u.ID, admin, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("promotion by another administrator: %d %s", rec.Code, rec.Body.String())
	}
	if ac, ok := cookieAlive(srv, "session-token-"+admin); ok {
		t.Fatalf("the cookie from before the promotion works with role %q", ac.Role)
	}
}

// A session or agent token without a generation (from before generations) and
// an account without one both count as 0: an upgrade signs nobody out.
func TestCredentialsWithoutGenerationSurviveUpgrade(t *testing.T) {
	w := newMCPWorld(t)
	_, token := seedAgentToken(t, w.srv, w.user.ID, state.AgentScopeRead, time.Now())
	sess, _ := mintSessionForTest(w.srv, w.user.ID)
	if w.user.CredentialGeneration != 0 {
		t.Fatalf("a new account starts at generation %d", w.user.CredentialGeneration)
	}
	if _, ok := cookieAlive(w.srv, sess); !ok {
		t.Fatal("a generation-0 session was refused")
	}
	if !agentTokenWorks(t, w.srv, token) {
		t.Fatal("a generation-0 agent token was refused")
	}
}

// A session minted with the generation it read is refused once a role change
// lands after that read (the sign-in race).
func TestSessionMintedBeforeRoleChangeIsRefused(t *testing.T) {
	srv := newTestServer(t)
	u, err := srv.users.Create(context.Background(), "race", "race-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := srv.users.Get(u.ID) // what mintSession read
	if _, err := srv.users.SetRole(u.ID, users.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := "session-race"
	srv.sessMu.Lock()
	srv.sessions[token] = Session{UserID: u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "c", CredentialGeneration: read.CredentialGeneration}
	srv.sessMu.Unlock()
	_, _ = srv.users.ClearMustChangePassword(u.ID)
	if ac, ok := cookieAlive(srv, token); ok {
		t.Fatalf("a session minted under the old generation acts with role %q", ac.Role)
	}
}

// Two replicas on PostgreSQL shared state: a real sign-in on b, a role change
// on a whose clean-up fails, and b refuses the session from its stored
// generation alone.
func TestRoleChangeRefusesSessionAcrossReplicas(t *testing.T) {
	a, b := sharedPair(t)
	const password = "replica-password-long"
	u, err := a.users.Create(context.Background(), "replica-user", password, users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.users.ClearMustChangePassword(u.ID); err != nil {
		t.Fatal(err)
	}
	var token string
	signInBeforeRoleWrite(t, func() {
		token = cookieValue(loginCookies(t, b, "replica-user", password), "kypost_session")
		if ac, ok := cookieAlive(b, token); !ok || ac.Role != users.RoleUser {
			t.Errorf("signed in on b: ok=%v role=%q", ok, ac.Role)
		}
	})
	failCredentialCleanup(t)
	if rec := putRole(a, a.mustBootstrapUserID(t), u.ID, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("role change on a: %d %s", rec.Code, rec.Body.String())
	}
	if !sessionStored(b, token) {
		t.Fatal("test setup: the injected failure should have left the session stored")
	}
	if ac, ok := cookieAlive(b, token); ok {
		t.Fatalf("b accepted a session from before the role change with role %q", ac.Role)
	}
}

// A deactivation left a paired device behind. The enable delivery's clean-up
// fails: the account stays inactive and the event is not applied. The repeated
// delivery ends the device before activating. The old device never signs in.
func TestEnableDeliveryNeverRevivesOldDevice(t *testing.T) {
	srv := newDirectoryTestServer(t)
	const sub = "device-sub"
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "device_user", true))); got != "applied" {
		t.Fatalf("create: %q", got)
	}
	u, _ := srv.users.GetBySSOSub(sub)
	deviceID, deviceSecret := pairNativeDevice(t, srv, u.ID, "left-behind")
	deviceWorks := func() bool {
		_, _, ok, _ := srv.deviceAuthFromRequest(deviceRequest(deviceID, deviceSecret))
		return ok
	}
	if !deviceWorks() {
		t.Fatal("test setup: the device should work while active")
	}
	// The disable wrote the account and stopped before its clean-up.
	if _, err := srv.users.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	failed := false
	activationCleanupHook = func() error {
		if failed {
			return nil
		}
		failed = true
		return errors.New("injected device revocation failure")
	}
	t.Cleanup(func() { activationCleanupHook = nil })
	enable := func() *httptest.ResponseRecorder {
		return postDirectory(t, srv, testSyncKey, "user.updated", "ev-3", 3, scimUser(sub, "device_user", true))
	}
	if rec := enable(); rec.Code < 500 {
		t.Fatalf("interrupted enable answered %d, want a retryable error: %s", rec.Code, rec.Body.String())
	}
	if after, _ := srv.users.Get(u.ID); after.Active {
		t.Fatal("the account became active before its old credentials were ended")
	}
	if deviceWorks() {
		t.Fatal("the old device signed in after the interrupted enable")
	}
	if got := directoryStatus(t, enable()); got != "applied" {
		t.Fatalf("repeated enable: %q", got)
	}
	if after, _ := srv.users.Get(u.ID); !after.Active {
		t.Fatal("the repeated enable did not activate")
	}
	if deviceWorks() {
		t.Fatal("the old device signs in on the reactivated account")
	}
}

// A failed clean-up is owed in the account record and retried by the sweeper on
// another process: it deletes the old session there and leaves a newer one.
func TestCredentialCleanupRetriedAfterRestart(t *testing.T) {
	a, b := sharedPair(t)
	const password = "retry-password-long"
	u, err := a.users.Create(context.Background(), "retry-user", password, users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.users.ClearMustChangePassword(u.ID); err != nil {
		t.Fatal(err)
	}
	var old string
	signInBeforeRoleWrite(t, func() {
		old = cookieValue(loginCookies(t, a, "retry-user", password), "kypost_session")
	})
	func() {
		failCredentialCleanup(t)
		defer func() { credentialCleanupHook = nil }()
		if rec := putRole(a, a.mustBootstrapUserID(t), u.ID, "admin"); rec.Code != http.StatusOK {
			t.Fatalf("role change: %d %s", rec.Code, rec.Body.String())
		}
	}()
	if owed, _ := a.users.Get(u.ID); !owed.CredentialCleanupPending || !sessionStored(a, old) {
		t.Fatalf("test setup: pending %v, old session stored %v", owed.CredentialCleanupPending, sessionStored(a, old))
	}
	fresh := cookieValue(loginCookies(t, b, "retry-user", password), "kypost_session")
	if err := b.sweepCredentialCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sessionStored(b, old) {
		t.Fatal("the sweeper on the other process did not delete the old session")
	}
	if _, ok := cookieAlive(b, fresh); !ok {
		t.Fatal("the sweeper deleted a session issued after the change")
	}
	if after, _ := b.users.Get(u.ID); after.CredentialCleanupPending {
		t.Fatal("the sweeper left the clean-up owed")
	}
}

// Setting the role an account already has changes nothing: its other sessions
// and agent tokens stay, and the generation does not rise.
func TestSameRoleAgainKeepsSessions(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(context.Background(), "same-role", "same-role-password", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := mintSessionForTest(srv, u.ID)
	tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
	other, _ := mintSessionForTest(srv, admin)
	for range 2 {
		if rec := putRole(srv, admin, u.ID, "user"); rec.Code != http.StatusOK {
			t.Fatalf("same role: %d %s", rec.Code, rec.Body.String())
		}
		if rec := putRole(srv, admin, admin, "admin"); rec.Code != http.StatusOK {
			t.Fatalf("own same role: %d %s", rec.Code, rec.Body.String())
		}
	}
	if _, ok := cookieAlive(srv, sess); !ok {
		t.Fatal("setting the same role ended the account's session")
	}
	if _, ok := cookieAlive(srv, other); !ok {
		t.Fatal("setting one's own role again ended one's other session")
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); err != nil {
		t.Fatalf("setting the same role ended an agent token: %v", err)
	}
	if after, _ := srv.users.Get(u.ID); after.CredentialGeneration != 0 {
		t.Fatalf("generation rose to %d without a change", after.CredentialGeneration)
	}
}

// Reactivating an account that is already active ends nothing: a double click or
// a retry keeps the session made in between. Two activations at once clean up
// once, before the account is active.
func TestReactivateTwiceKeepsNewSessions(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.Create(context.Background(), "twice", "twice-password-long", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.users.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	reactivate := func() int {
		r := httptest.NewRequest(http.MethodPost, "/api/users/"+u.ID+"/reactivate", nil)
		authRequestAs(srv, r, admin)
		r.SetPathValue("id", u.ID)
		rec := httptest.NewRecorder()
		srv.handleUsersReactivate(rec, r)
		return rec.Code
	}
	if code := reactivate(); code != http.StatusOK {
		t.Fatalf("first reactivate: %d", code)
	}
	between, _ := mintSessionForTest(srv, u.ID)
	tokenID, _ := seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
	if code := reactivate(); code != http.StatusOK {
		t.Fatalf("second reactivate: %d", code)
	}
	if _, ok := cookieAlive(srv, between); !ok {
		t.Fatal("reactivating an active account ended the session made in between")
	}
	if _, err := srv.globalStore.AgentToken(context.Background(), tokenID); err != nil {
		t.Fatalf("reactivating an active account ended an agent token: %v", err)
	}

	// Two at once: each either activates or finds it active; neither cleans up after.
	if _, err := srv.users.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	current, _ := srv.users.Get(u.ID)
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := srv.activateAccount(context.Background(), current)
			done <- err
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	after, _ := mintSessionForTest(srv, u.ID)
	if _, err := srv.activateAccount(context.Background(), current); err != nil {
		t.Fatal(err)
	}
	if _, ok := cookieAlive(srv, after); !ok {
		t.Fatal("an activation of an active account ended a new session")
	}
}

// Between a sweep reading an account at one generation and deleting, the role can
// change again and the person sign in. The late sweep deletes only what is older
// than what it read, so the new session and agent token stay, on both layouts.
func TestLateSweepKeepsNewerCredentials(t *testing.T) {
	check := func(t *testing.T, srv *Server) {
		ctx := context.Background()
		u, err := srv.users.Create(ctx, "late-sweep", "late-sweep-password", users.RoleAdmin)
		if err != nil {
			t.Fatal(err)
		}
		admin := srv.mustBootstrapUserID(t)
		var leftover string
		signInBeforeRoleWrite(t, func() {
			leftover, _ = mintSessionForTest(srv, u.ID)
			leftover = renameSession(t, srv, leftover, "leftover")
		})
		func() {
			failCredentialCleanup(t)
			defer func() { credentialCleanupHook = nil }()
			if rec := putRole(srv, admin, u.ID, "user"); rec.Code != http.StatusOK {
				t.Fatalf("first change: %d %s", rec.Code, rec.Body.String())
			}
		}()
		var fresh, tokenID string
		credentialCleanupHook = func() error {
			credentialCleanupHook = nil // the sweep holds generation 1 from here on
			for _, role := range []string{"admin", "user"} {
				if rec := putRole(srv, admin, u.ID, role); rec.Code != http.StatusOK {
					t.Errorf("change to %s: %d %s", role, rec.Code, rec.Body.String())
				}
			}
			fresh, _ = mintSessionForTest(srv, u.ID)
			tokenID, _ = seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
			return nil
		}
		t.Cleanup(func() { credentialCleanupHook = nil })
		if err := srv.sweepCredentialCleanup(ctx); err != nil {
			t.Fatal(err)
		}
		if fresh == "" {
			t.Fatal("test setup: the sweep did not reach the account")
		}
		if ac, ok := cookieAlive(srv, fresh); !ok || ac.Role != users.RoleUser {
			t.Fatal("a late sweep ended a session signed in after a newer role change")
		}
		if _, err := srv.globalStore.AgentToken(ctx, tokenID); err != nil {
			t.Fatalf("a late sweep ended a newer agent token: %v", err)
		}
		if sessionStored(srv, leftover) {
			t.Fatal("the older session is still stored")
		}
	}
	t.Run("in memory", func(t *testing.T) { check(t, newTestServer(t)) })
	t.Run("shared", func(t *testing.T) { a, _ := sharedPair(t); check(t, a) })
}

// renameSession stores token's session under another cookie value.
func renameSession(t *testing.T, srv *Server, token, to string) string {
	t.Helper()
	ctx := context.Background()
	sess, ok, err := srv.lookupSession(ctx, token)
	if err != nil || !ok {
		t.Fatalf("session to rename: %v %v", ok, err)
	}
	if srv.shared != nil {
		err = srv.putSharedSession(ctx, to, sess)
	} else {
		err = srv.putSession(to, sess)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.dropSession(ctx, token); err != nil {
		t.Fatal(err)
	}
	return to
}

// A role change ends the account's sessions and agent tokens before it writes the
// role. When it cannot, it reports the failure and the role stays as it was,
// through the admin route and the directory; once it can, a repeat goes through.
func TestRoleUnchangedWhenCredentialsCannotBeEnded(t *testing.T) {
	closed := func(t *testing.T) *state.Store {
		st, err := state.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		return st
	}
	unchanged := func(t *testing.T, srv *Server, before users.User) {
		t.Helper()
		after, err := srv.users.Get(before.ID)
		if err != nil || after.Role != before.Role || after.CredentialGeneration != before.CredentialGeneration {
			t.Fatalf("role %q generation %d after a refused change, want %q %d (%v)", after.Role, after.CredentialGeneration, before.Role, before.CredentialGeneration, err)
		}
	}
	t.Run("admin route, agent tokens", func(t *testing.T) {
		srv := newTestServer(t)
		u, err := srv.users.Create(context.Background(), "stuck", "stuck-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		admin, working := srv.mustBootstrapUserID(t), srv.globalStore
		srv.globalStore = closed(t)
		if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "role was not changed") {
			t.Fatalf("refusal: %d %s", rec.Code, rec.Body.String())
		}
		unchanged(t, srv, u)
		srv.globalStore = working
		if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
			t.Fatalf("repeat: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("directory", func(t *testing.T) {
		srv := newDirectoryTestServer(t)
		const sub = "stuck-sub"
		if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "stuck_user", true))); got != "applied" {
			t.Fatalf("create: %q", got)
		}
		u, _ := srv.users.GetBySSOSub(sub)
		promote := func() *httptest.ResponseRecorder {
			return postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "stuck_user", true, "kypost.admin"))
		}
		working := srv.globalStore
		srv.globalStore = closed(t)
		if rec := promote(); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("refusal: %d %s", rec.Code, rec.Body.String())
		}
		unchanged(t, srv, u)
		srv.globalStore = working
		if got := directoryStatus(t, promote()); got != "applied" {
			t.Fatalf("redelivery: %q", got)
		}
		if after, _ := srv.users.Get(u.ID); after.Role != users.RoleAdmin {
			t.Fatalf("role after the redelivery: %q", after.Role)
		}
	})
	t.Run("shared sessions", func(t *testing.T) {
		a, _ := sharedPair(t)
		u, err := a.users.Create(context.Background(), "stuck", "stuck-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		working := a.shared
		a.shared = closed(t)
		_, err = a.changeRole(context.Background(), u, users.RoleAdmin, "")
		a.shared = working
		if !errors.Is(err, errCredentialsNotEnded) {
			t.Fatalf("refusal: %v", err)
		}
		unchanged(t, a, u)
	})
}

// A directory event that would demote the last administrator is refused before it
// ends anything, so redelivering it does not keep signing them out.
func TestRefusedLastAdminDemotionKeepsSessions(t *testing.T) {
	srv := newDirectoryTestServer(t)
	const sub = "last-admin"
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-1", 1, scimUser(sub, "last_admin", true, "kypost.admin"))); got != "applied" {
		t.Fatalf("create: %q", got)
	}
	u, _ := srv.users.GetBySSOSub(sub)
	if _, err := srv.users.SetRole(srv.mustBootstrapUserID(t), users.RoleUser); err != nil {
		t.Fatal(err)
	}
	sess, _ := mintSessionForTest(srv, u.ID)
	if rec := postDirectory(t, srv, testSyncKey, "user.updated", "ev-2", 2, scimUser(sub, "last_admin", true)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("demotion of the last administrator: %d %s", rec.Code, rec.Body.String())
	}
	if ac, ok := cookieAlive(srv, sess); !ok || ac.Role != users.RoleAdmin {
		t.Fatalf("the refused demotion ended the session: ok=%v role=%q", ok, ac.Role)
	}
}

// Table mode, end to end: after a promotion whose clean-up failed, a replica on
// the previous version rewrites the account without the new fields. The left-over
// session stays refused, and the sweep still finds and finishes the clean-up. With
// nothing owed the sweep then reads no account record: it succeeds although every
// record is unreadable.
func TestTableModeSweepAfterOlderReplicaWrite(t *testing.T) {
	dbbackend.RequirePostgres(t)
	srv := newTestServer(t)
	mountServerDocuments(t, srv)
	admin := srv.mustBootstrapUserID(t)
	u, err := srv.users.CreateSSOUser("table-role", users.RoleUser, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var old string
	signInBeforeRoleWrite(t, func() { old, _ = mintSessionForTest(srv, u.ID) })
	failCredentialCleanup(t)
	if rec := putRole(srv, admin, u.ID, "admin"); rec.Code != http.StatusOK {
		t.Fatalf("promotion: %d %s", rec.Code, rec.Body.String())
	}
	credentialCleanupHook = nil
	accounts, err := volumes.OpenAccounts(srv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	if _, err := accounts.Exec(`UPDATE accounts SET record=convert_to((convert_from(record,'UTF8')::jsonb - 'credentialGeneration' - 'credentialCleanupPending')::text,'UTF8') WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if !sessionStored(srv, old) {
		t.Fatal("test setup: the failed clean-up should have left the session stored")
	}
	if ac, ok := cookieAlive(srv, old); ok {
		t.Fatalf("after an older replica's write the old session works with role %q", ac.Role)
	}
	// currentUser may drop a refused session itself; put it back for the sweep.
	srv.sessMu.Lock()
	srv.sessions[old] = Session{UserID: u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	srv.sessMu.Unlock()
	if err := srv.sweepCredentialCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sessionStored(srv, old) {
		t.Fatal("the sweep did not find the clean-up an older replica's write hid")
	}

	if _, err := accounts.Exec(`UPDATE accounts SET record='x'::bytea`); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.users.List(); err == nil {
		t.Fatal("test setup: the records should be unreadable")
	}
	if err := srv.sweepCredentialCleanup(context.Background()); err != nil {
		t.Fatalf("with nothing owed the sweep reads account records: %v", err)
	}
}

// Between an administrator's own role change and the move of the session they use,
// a parallel request on that cookie is told to try again and ends nothing, and a
// sweep leaves the session and the debt. The session never acts meanwhile, every
// other session of the account is over, and a move that never comes ends this one.
func TestOwnSessionSurvivesTheGapInARoleChange(t *testing.T) {
	check := func(t *testing.T, srv *Server) {
		ctx := context.Background()
		change := func(name string) (own, other string, u users.User) {
			t.Helper()
			before, err := srv.users.Create(ctx, name, "own-gap-password", users.RoleAdmin)
			if err != nil {
				t.Fatal(err)
			}
			minted, _ := mintSessionForTest(srv, before.ID)
			own = renameSession(t, srv, minted, name+"-own")
			signInBeforeRoleWrite(t, func() {
				minted, _ := mintSessionForTest(srv, before.ID)
				other = renameSession(t, srv, minted, name+"-other")
			})
			// The gap: the role is written, moveOwnSession has not run.
			if u, err = srv.changeRole(ctx, before, users.RoleUser, own); err != nil {
				t.Fatal(err)
			}
			return own, other, u
		}
		me := func(token string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
			r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
			rec := httptest.NewRecorder()
			srv.handleMe(rec, r)
			return rec
		}

		own, other, u := change("gap")
		if rec := me(own); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "not been signed out") {
			t.Fatalf("a parallel request in the gap: %d %s", rec.Code, rec.Body.String())
		}
		if _, ok := cookieAlive(srv, other); ok || sessionStored(srv, other) {
			t.Fatal("another session of the account outlived the role change")
		}
		if err := srv.sweepCredentialCleanup(ctx); err != nil {
			t.Fatal(err)
		}
		if owed, _ := srv.users.Get(u.ID); !owed.CredentialCleanupPending || !sessionStored(srv, own) {
			t.Fatalf("a sweep in the gap: still owed %v, session stored %v", owed.CredentialCleanupPending, sessionStored(srv, own))
		}
		srv.moveOwnSession(ctx, own, u)
		if ac, ok := cookieAlive(srv, own); !ok || ac.Role != users.RoleUser {
			t.Fatalf("the session in use after the change: ok=%v role=%q", ok, ac.Role)
		}

		own, _, _ = change("stuck-gap")
		if _, err := srv.changeSession(ctx, own, func(cur *Session) bool {
			cur.MovingUntil = time.Now().Add(-time.Second)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if _, ok := cookieAlive(srv, own); ok || sessionStored(srv, own) {
			t.Fatal("a session that was never moved is still there after the wait")
		}
	}
	t.Run("in memory", func(t *testing.T) { check(t, newTestServer(t)) })
	t.Run("shared", func(t *testing.T) { a, _ := sharedPair(t); check(t, a) })
}

// Reactivating reports an account store failure as what it is, and only a failed
// clean-up as sign-ins that could not be ended.
func TestReactivateReportsStoreErrors(t *testing.T) {
	srv := newTestServer(t)
	admin := srv.mustBootstrapUserID(t)
	t.Cleanup(func() { activationCleanupHook = nil })
	reactivate := func(name string, during func(id string) error) *httptest.ResponseRecorder {
		t.Helper()
		u, err := srv.users.Create(context.Background(), name, "store-error-password", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.users.Deactivate(u.ID); err != nil {
			t.Fatal(err)
		}
		activationCleanupHook = func() error { return during(u.ID) }
		r := httptest.NewRequest(http.MethodPost, "/api/users/"+u.ID+"/reactivate", nil)
		authRequestAs(srv, r, admin)
		r.SetPathValue("id", u.ID)
		rec := httptest.NewRecorder()
		srv.handleUsersReactivate(rec, r)
		return rec
	}
	deleted := reactivate("deleted-meanwhile", func(id string) error {
		_, err := srv.users.RemoveUsers([]string{id})
		return err
	})
	if deleted.Code != http.StatusNotFound || !strings.Contains(deleted.Body.String(), "user not found") {
		t.Fatalf("a user deleted meanwhile: %d %s", deleted.Code, deleted.Body.String())
	}
	stuck := reactivate("stuck-clean-up", func(string) error { return errors.New("injected clean-up failure") })
	if stuck.Code != http.StatusInternalServerError || !strings.Contains(stuck.Body.String(), "could not be ended") {
		t.Fatalf("a failed clean-up: %d %s", stuck.Code, stuck.Body.String())
	}
	u, err := srv.users.Get(admin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.configDir, "users.json"), []byte("unreadable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.activateAccount(context.Background(), u); err == nil || errors.Is(err, errCredentialsNotEnded) {
		t.Fatalf("an unreadable account store: %v", err)
	}
}
