//go:build linux

package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// everyAdmission runs fn once for each way a mailbox is admitted: files, one store each in tables,
// and shared_v2.
func everyAdmission(t *testing.T, fn func(*testing.T, *Server)) {
	inFilesAndTables(t, func(t *testing.T, px *purgeFixture) { fn(t, px.srv) })
	t.Run("shared", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		fn(t, newSharedErasure(t).srv)
	})
}

// Somebody signed in whose mailbox is still being set up is told to ask again: never that something
// is broken, and never a 401, on which the page reloads itself.
func TestRequestsWhileTheMailboxIsBeingSetUp(t *testing.T) {
	everyAdmission(t, requestsWhileTheMailboxIsBeingSetUp)
}

func requestsWhileTheMailboxIsBeingSetUp(t *testing.T, srv *Server) {
	u := unacknowledged(t, srv, "new-person", orgA)
	paths := []string{"/api/status", "/api/mailboxes", "/api/pgp/bootstrap", "/api/rules", "/api/notifications/native/devices"}
	for _, path := range paths {
		w := requestAs(srv, u.ID, http.MethodGet, path)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != mailboxRetryAfter || !strings.Contains(w.Body.String(), `"code":"mailbox_pending"`) {
			t.Errorf("%s while the mailbox is set up: %d %s", path, w.Code, w.Body)
		}
	}
	// A tab of somebody who was signed in before hears that first.
	for _, path := range paths {
		if w := requestAs(srv, u.ID, http.MethodGet, path+"?kypostUser=somebody-else"); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"sessionChanged":true`) {
			t.Errorf("%s from another account's tab: %d %s", path, w.Code, w.Body)
		}
	}
	srv.repairPass(t.Context(), srv.ssoStore.Load().IssuerURL)
	for _, path := range paths {
		if w := requestAs(srv, u.ID, http.MethodGet, path); w.Code != http.StatusOK {
			t.Errorf("%s once ready: %d %s", path, w.Code, w.Body)
		}
	}
	// Signed out is still signed out.
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/mailboxes", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d %s", w.Code, w.Body)
	}
}

// Somebody the directory has switched off, or who became an administrator, gets no mailbox by
// waiting: the page must not be told to.
func TestRefusedMailboxIsNotBeingSetUp(t *testing.T) {
	everyAdmission(t, refusedMailboxIsNotBeingSetUp)
}

func refusedMailboxIsNotBeingSetUp(t *testing.T, srv *Server) {
	for name, change := range map[string]func(*testing.T, *Server, users.User){
		// The directory has said so; the account and its sessions are not changed yet.
		"switched off": func(t *testing.T, srv *Server, u users.User) {
			ev := syncauth.Event{ID: "off-" + u.SSOSub, Type: "user.updated", At: time.Now()}
			if _, err := srv.ssoLifecycle.ApplyDirectory(srv.ssoStore.Load().IssuerURL, ev, u.SSOSub, 2, "d", false, func() (bool, error) { return false, nil }); err != nil {
				t.Fatal(err)
			}
		},
		"administrator": func(t *testing.T, srv *Server, u users.User) {
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "admin", 2, orgUser(u.SSOSub, staffOrg, true, "kypost.admin")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			u := unacknowledged(t, srv, "new-"+strings.ReplaceAll(name, " ", "-"), staffOrg)
			admit := func() error {
				_, err := srv.ssoLifecycle.AdmitOpenMailbox(t.Context(), srv.stateDir, srv.ssoStore.Load().IssuerURL, u.ID, u.ID, srv.users, nil)
				return err
			}
			if err := admit(); !mailboxBeingSetUp(err) {
				t.Fatalf("test setup: %v", err)
			}
			change(t, srv, u)
			if err := admit(); !errors.Is(err, sso.ErrNativeProvisioning) || mailboxBeingSetUp(err) {
				t.Fatalf("refusal: %v", err)
			}
			if w := requestAs(srv, u.ID, http.MethodGet, "/api/mailboxes"); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "mailbox_pending") {
				t.Fatalf("told to wait: %d %s", w.Code, w.Body)
			}
		})
	}
}

// A send whose contacts can't be opened answers why, not "being set up" and not a broken server.
func TestSendWhileContactsCannotBeOpened(t *testing.T) {
	fx, _ := newOrgFixture(t)
	done := make(chan struct{})
	close(done)
	fx.srv.userMu.Lock()
	delete(fx.srv.userContacts, fx.a.ID)
	if fx.srv.userStoreFlight == nil {
		fx.srv.userStoreFlight = map[userStoreFlightKey]*userStoreFlight{}
	}
	fx.srv.userStoreFlight[userStoreFlightKey{kind: "contacts", userID: fx.a.ID}] = &userStoreFlight{done: done, err: vol.ErrLockWait}
	fx.srv.userMu.Unlock()
	w := requestBodyAs(fx.srv, fx.a.ID, http.MethodPost, "/api/mail/send", `{"to":"somebody@outside.test","subject":"s","body":"b","encrypt":true}`)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "contacts store") {
		t.Fatalf("send: %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestStoreOpenErrors(t *testing.T) {
	for name, c := range map[string]struct {
		err        error
		code       int
		retry, has string
	}{
		"being set up":  {fmt.Errorf("x: %w", sso.ErrNativeMailboxPending), 503, mailboxRetryAfter, `"code":"mailbox_pending"`},
		"not decidable": {fmt.Errorf("%w: %w", sso.ErrNativeProvisioning, sso.ErrNativeUnavailable), 503, "", `"code":"unavailable"`},
		"refused":       {sso.ErrNativeProvisioning, 500, "", "failed to open user state"},
		"administrator": {sso.ErrNativeAdministrator, 500, "", "failed to open user state"},
		"switched off":  {sso.ErrNativeMailDisabled, 500, "", "failed to open user state"},
		"locked":        {vol.ErrLockWait, 503, "5", "failed to open user state"},
		"anything else": {errors.New("secret detail"), 500, "", "failed to open user state"},
	} {
		w := httptest.NewRecorder()
		writeOpenError(w, "user state", c.err)
		if w.Code != c.code || c.retry != "" && w.Header().Get("Retry-After") != c.retry || !strings.Contains(w.Body.String(), c.has) || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s: %d %v %s", name, w.Code, w.Header(), w.Body)
		}
	}
}
