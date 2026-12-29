package api

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// browserGet is a page load of a browser with cookies.
func browserGet(srv *Server, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "http://"+ssoTestHost+path, nil)
	r.Header.Set("Accept", "text/html")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	srv.routes().ServeHTTP(w, r)
	return w
}

// browserSignIn signs in with idp's claims and returns what the browser gets on its way back.
func browserSignIn(t *testing.T, srv *Server, idp *ssotest.IdP) *httptest.ResponseRecorder {
	t.Helper()
	start := browserGet(srv, "/api/auth/oidc/login?returnTo=%2Fread")
	code, state := idp.Authorize(t, start.Header().Get("Location"))
	return browserGet(srv, "/api/auth/oidc/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), start.Result().Cookies()...)
}

// Somebody whom KyIdentity gave no mailbox signs in there and comes back: the browser gets the
// page that says so and stops, a phone the code. Neither gets an account or a sign-in.
func TestPersonWithoutAMailboxIsToldSo(t *testing.T) {
	srv, idp, _ := nativeMultiSSOServer(t)
	srv.nativeMail = true
	logs := &bytes.Buffer{}
	var err error
	if srv.logger, err = logging.NewWithOutput(logs); err != nil {
		t.Fatal(err)
	}
	person := orgUser("alice", orgA, true)
	person["emails"] = []map[string]any{{"value": "alice@signin.test", "type": "work", "primary": true}}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "created", 1, person))
	claims := hostedClaims(false)
	claims["sid"] = "sid-1"

	idp.SetClaims(claims)
	back := browserSignIn(t, srv, idp)
	if to := back.Header().Get("Location"); back.Code != http.StatusSeeOther || to != "/login?returnTo=%2Fread&ssoError=no_mailbox" || sessionCookieFrom(back) != nil {
		t.Fatalf("browser: %d %q", back.Code, to)
	}

	phone, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.81:1")
	if rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "no_mailbox" || phone.DeviceSecret != "" {
		t.Fatalf("phone: %d %s", rec.Code, rec.Body)
	}
	// One line for each of the two, with the reason and nothing but KyIdentity's ID of the person.
	if n := strings.Count(logs.String(), "no_mailbox"); n != 2 || strings.Count(logs.String(), `"alice"`) != 2 || strings.Contains(logs.String(), "signin.test") || strings.Contains(logs.String(), orgA) {
		t.Fatalf("log: %s", logs)
	}
	if u, err := srv.users.GetBySSOSub("alice"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("an account was made", u, err)
	}
}
