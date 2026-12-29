package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Somebody signed in whose mailbox is still being set up is told to ask again: never that something
// is broken, and never a 401, on which the page reloads itself.
func TestRequestsWhileTheMailboxIsBeingSetUp(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv := fx.srv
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

func TestStoreOpenErrors(t *testing.T) {
	for name, c := range map[string]struct {
		err        error
		code       int
		retry, has string
	}{
		"being set up":  {fmt.Errorf("x: %w", sso.ErrNativeProvisioning), 503, mailboxRetryAfter, `"code":"mailbox_pending"`},
		"not decidable": {fmt.Errorf("%w: %w", sso.ErrNativeProvisioning, sso.ErrNativeUnavailable), 503, "", `"code":"unavailable"`},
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
