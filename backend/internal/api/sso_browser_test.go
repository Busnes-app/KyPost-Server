package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestHostedBrowserSSOStartAndCallback(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	idp.SetClaims(map[string]any{"sub": "alice", "org_id": orgA, "preferred_username": "u_alice"})
	routes := srv.routes()
	const startPath = "/api/auth/oidc/login"
	const callbackPath = "/api/auth/oidc/callback"
	const returnTo = "/read?folder=Archive&mailbox=second#message"
	startWithReturn := startPath + "?" + url.Values{"returnTo": {returnTo}}.Encode()

	request := func(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+ssoTestHost+path, strings.NewReader(body))
		for _, c := range cookies {
			r.AddCookie(c)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://"+ssoTestHost)
		}
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w
	}
	assertStopped := func(t *testing.T, w *httptest.ResponseRecorder, target string) {
		t.Helper()
		location, err := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusSeeOther || err != nil || location.Path != "/login" || location.Host != "" ||
			location.Query().Get("ssoError") != "1" || location.Query().Get("returnTo") != target || sessionCookieFrom(w) != nil {
			t.Fatalf("expected stopped sign-in for %q, got %d %q (%s)", target, w.Code, w.Header().Get("Location"), w.Body)
		}
	}
	t.Run("browser mode and local password refusal", func(t *testing.T) {
		cfg := request(http.MethodGet, "/api/auth/sso-config", "")
		var got struct{ Hosted bool }
		if err := json.Unmarshal(cfg.Body.Bytes(), &got); err != nil || !got.Hosted {
			t.Fatalf("public config didn't select hosted mode: %d %s", cfg.Code, cfg.Body)
		}
		for _, path := range []string{"/api/auth/login", "/api/auth/login-route"} {
			if resp := request(http.MethodPost, path, `{"email":"alice@example.test"}`); resp.Code != http.StatusNotFound {
				t.Fatalf("hosted %s: got %d, want 404", path, resp.Code)
			}
		}
	})
	t.Run("reject off-site return", func(t *testing.T) {
		for _, target := range []string{"https://example.test/inbox", "//example.test/inbox", "/login", "/api/auth/oidc/login"} {
			rec := request(http.MethodGet, startPath+"?"+url.Values{"returnTo": {target}}.Encode(), "")
			assertStopped(t, rec, "/read")
			if len(rec.Result().Cookies()) != 0 {
				t.Fatalf("invalid return path created an OIDC attempt: %q", target)
			}
		}
	})
	start := request(http.MethodGet, startWithReturn, "")
	if start.Code != http.StatusFound || !strings.HasPrefix(start.Header().Get("Location"), idp.URL()+"/oauth/authorize?") {
		t.Fatalf("hosted start: %d %q (%s)", start.Code, start.Header().Get("Location"), start.Body)
	}
	var stateCookie, recentCookie *http.Cookie
	for _, c := range start.Result().Cookies() {
		switch c.Name {
		case "kypost_sso_state":
			stateCookie = c
		case "kypost_sso_recent":
			recentCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("hosted browser has no OIDC state cookie")
	}
	t.Run("preserve return path through verified callback", func(t *testing.T) {
		code, state := idp.Authorize(t, start.Header().Get("Location"))
		query := url.Values{"code": {code}, "state": {state}, "returnTo": {"/contacts"}}
		w := request(http.MethodGet, callbackPath+"?"+query.Encode(), "", stateCookie)
		if w.Code != http.StatusFound || w.Header().Get("Location") != returnTo || sessionCookieFrom(w) == nil {
			t.Fatalf("callback: %d %q (%s), want a session and exact %q", w.Code, w.Header().Get("Location"), w.Body, returnTo)
		}
	})
	t.Run("stop at a retry screen for provider refusal or missing state", func(t *testing.T) {
		assertStopped(t, request(http.MethodGet, callbackPath+"?error=access_denied", "", stateCookie), returnTo)
		assertStopped(t, request(http.MethodGet, callbackPath+"?error=access_denied", ""), "/read")
	})
	t.Run("throttle auto-redirect, permit an explicit retry", func(t *testing.T) {
		if recentCookie == nil || !recentCookie.HttpOnly || recentCookie.MaxAge < 1 || recentCookie.MaxAge > 60 {
			t.Fatalf("missing or unbounded automatic redirect guard: %+v", recentCookie)
		}
		assertStopped(t, request(http.MethodGet, startWithReturn, "", recentCookie), returnTo)
		w := request(http.MethodPost, startPath, `{"returnTo":"/read"}`, recentCookie)
		var retry struct{ AuthorizeURL string }
		if err := json.Unmarshal(w.Body.Bytes(), &retry); err != nil || w.Code != http.StatusOK || !strings.HasPrefix(retry.AuthorizeURL, idp.URL()+"/oauth/authorize?") {
			t.Fatalf("explicit retry did not restart SSO: %d %s", w.Code, w.Body)
		}
	})
}

func TestSelfHostedBrowserSSODomainRouting(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	if _, err := srv.users.CreateSSOUser("known", users.RoleUser, "known", "known", "known@example.test"); err != nil {
		t.Fatal(err)
	}
	settings := srv.ssoStore.Load()
	settings.KySignOn = true
	if err := srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	domains := ssotest.SuiteEmailDomains(t, idp.URL(), settings.ClientID, settings.ClientSecret, "example.test")
	previous := sso.SetTransport(namePolicyTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/suite/email-domains" {
			return domains.RoundTrip(r)
		}
		return idp.Transport().RoundTrip(r)
	}))
	t.Cleanup(func() { sso.SetTransport(previous) })
	routes := srv.routes()
	post := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://"+ssoTestHost+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://"+ssoTestHost)
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w
	}
	const routePath = "/api/auth/login-route"
	for _, tc := range []struct{ email, method string }{
		{"known@example.test", "sso"},
		{"unknown@EXAMPLE.TEST", "sso"},
		{"unknown@other.test", "password"},
		{"unknown@notexample.test", "password"},
	} {
		w := post(routePath, `{"email":"`+tc.email+`"}`)
		if w.Code != http.StatusOK || w.Body.String() != `{"manualSSO":false,"method":"`+tc.method+`"}`+"\n" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("route %q: %d %s, want only %q", tc.email, w.Code, w.Body, tc.method)
		}
	}
	t.Run("login hint reaches only the configured provider", func(t *testing.T) {
		w := post("/api/auth/oidc/login", `{"returnTo":"/contacts","loginHint":"known+tag@example.test"}`)
		var start struct{ AuthorizeURL string }
		if err := json.Unmarshal(w.Body.Bytes(), &start); err != nil || w.Code != http.StatusOK {
			t.Fatalf("SSO start: %d %s", w.Code, w.Body)
		}
		u, err := url.Parse(start.AuthorizeURL)
		if err != nil || u.Query().Get("login_hint") != "known+tag@example.test" || u.Query().Has("returnTo") {
			t.Fatalf("invalid provider parameters: %q (%v)", start.AuthorizeURL, err)
		}
	})
	t.Run("rate limited by source rather than email", func(t *testing.T) {
		srv.loginParamsLimiter = newKeyedLimiter(1, 0.01)
		if w := post(routePath, `{"email":"known@example.test"}`); w.Code != http.StatusOK {
			t.Fatalf("first route lookup: %d %s", w.Code, w.Body)
		}
		if w := post(routePath, `{"email":"unknown@other.test"}`); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("second route lookup: %d %s", w.Code, w.Body)
		}
	})
}
