package api

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/captcha"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/wkdpublish"
)

// The hosted app shell is served with an enforcing Integrity-Policy, so a script without SRI
// never runs there; assets, API answers and every other build send none.
func TestAppShellIntegrityPolicy(t *testing.T) {
	frontendFixture(t, map[string]string{"index.html": "<!doctype html>", "assets/a.js": "export {}"})
	check := func(policy string, want map[string]string) {
		t.Helper()
		saved := appShellIntegrityPolicy
		appShellIntegrityPolicy = policy
		defer func() { appShellIntegrityPolicy = saved }()
		for path, w := range want {
			rec := httptest.NewRecorder()
			(&Server{}).handleFrontend(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if got := rec.Header().Get("Integrity-Policy"); got != w {
				t.Errorf("policy %q %s: Integrity-Policy %q, want %q", policy, path, got, w)
			}
		}
	}
	const hosted = "blocked-destinations=(script)"
	check(hosted, map[string]string{"/": hosted, "/index.html": hosted, "/read/inbox": hosted, "/assets/a.js": "", "/api/nope": ""})
	if !config.HostedBuild { // self-hosted and test builds send none
		check(appShellIntegrityPolicy, map[string]string{"/": "", "/index.html": "", "/read/inbox": ""})
	}
}

// The client-sealed pickup page runs key-handling code too: the hosted build pins its script to
// the served bytes, sends the policy and the notice; other builds render it as before.
func TestPickupDecryptPageIntegrity(t *testing.T) {
	js := "console.log(1)\n"
	frontendFixture(t, map[string]string{"pickup-decrypt.js": js})
	logger, err := logging.NewWithOutput(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{logger: logger}
	render := func(policy string) *httptest.ResponseRecorder {
		saved := appShellIntegrityPolicy
		appShellIntegrityPolicy = policy
		defer func() { appShellIntegrityPolicy = saved }()
		rec := httptest.NewRecorder()
		s.servePickupDecryptPage(rec, "id", "tok")
		return rec
	}
	const tag = `<script src="/pickup-decrypt.js" data-pickup-id="id" data-pickup-token="tok"></script>`
	if !config.HostedBuild {
		if rec := render(appShellIntegrityPolicy); rec.Header().Get("Integrity-Policy") != "" || !strings.Contains(rec.Body.String(), "</p>\n"+tag) ||
			strings.Contains(rec.Body.String(), "Code not verified") {
			t.Fatalf("self-hosted pickup page changed:\n%s", rec.Body)
		}
	}
	sum := sha512.Sum384([]byte(js))
	rec := render("blocked-destinations=(script)")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Integrity-Policy") != "blocked-destinations=(script)" ||
		!strings.Contains(body, `<script src="/pickup-decrypt.js" integrity="sha384-`+base64.StdEncoding.EncodeToString(sum[:])+`" crossorigin="anonymous" data-pickup-id="id"`) ||
		!strings.Contains(body, `<p class="muted" role="note">Code not verified: you&#39;re trusting `+brand.Suite()+`&#39;s server for this page.</p>`) {
		t.Fatalf("hosted pickup page: %d %v\n%s", rec.Code, rec.Header(), body)
	}
	frontendFixture(t, map[string]string{})
	if rec := render("blocked-destinations=(script)"); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "<script") {
		t.Fatalf("hosted page without its script file: %d\n%s", rec.Code, rec.Body)
	}
}

// The KySignOn step-up success page loads stepup-done.js: pinned, with the policy and the
// notice, in the hosted build; unchanged elsewhere.
func TestStepUpDonePageIntegrity(t *testing.T) {
	if config.HostedBuild {
		t.Skip("the hosted build refuses the test SSO issuer")
	}
	const js = "window.close();\n"
	sum := sha512.Sum384([]byte(js))
	pin := "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
	for _, policy := range []string{"", "blocked-destinations=(script)"} {
		saved := appShellIntegrityPolicy
		appShellIntegrityPolicy = policy
		srv, idp := setupSSOTestServer(t)
		frontendFixture(t, map[string]string{"stepup-done.js": js})
		cookie := ssoSignIn(t, srv, idp, "alice", "sid-1")
		challenge := challengeFrom(t, gatedCall(t, srv, cookie, http.MethodPost, "/api/auth/step-up", "{}", ""))
		rec := proveStepUp(t, srv, idp, cookie, challenge, freshClaims("alice", "sid-2"))
		appShellIntegrityPolicy = saved
		body := rec.Body.String()
		hosted := policy != ""
		if rec.Code != http.StatusOK || rec.Header().Get("Integrity-Policy") != policy ||
			strings.Contains(body, `<script src="/stepup-done.js" integrity="`+pin+`" crossorigin=anonymous></script>`) != hosted ||
			strings.Contains(body, `<script src="/stepup-done.js"></script>`) == hosted ||
			strings.Contains(body, "<p role=note>Code not verified: you&#39;re trusting "+brand.Suite()+"&#39;s server for this page.</p>") != hosted {
			t.Fatalf("policy %q: %d %v\n%s", policy, rec.Code, rec.Header(), body)
		}
	}
}

// Turnstile's loader cannot be pinned, so the hosted build refuses it and login fails closed;
// every other build, and every other provider, is unaffected.
func TestHostedBuildRefusesTurnstile(t *testing.T) {
	saved := appShellIntegrityPolicy
	defer func() { appShellIntegrityPolicy = saved }()
	for _, policy := range []string{"", "blocked-destinations=(script)"} {
		appShellIntegrityPolicy = policy
		for _, p := range []captcha.Provider{captcha.ProviderNone, captcha.ProviderPoW, captcha.ProviderFriendly, captcha.ProviderTurnstile} {
			if err := hostedCaptchaRefusal(p); (err != nil) != (policy != "" && p == captcha.ProviderTurnstile) {
				t.Errorf("policy %q provider %q: %v", policy, p, err)
			}
		}
	}
	// Wired into NewServer: a hosted Turnstile configuration gets the fail-closed verifier.
	appShellIntegrityPolicy = "blocked-destinations=(script)"
	t.Setenv("CAPTCHA_PROVIDER", "turnstile")
	t.Setenv("CAPTCHA_SITE_KEY", "site")
	t.Setenv("CAPTCHA_SECRET_KEY", "secret")
	t.Setenv("SECRET_DIR", t.TempDir())
	stateDir, configDir := t.TempDir(), t.TempDir()
	logger, err := logging.NewWithOutput(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	usersStore, err := users.LoadOrMigrate(context.Background(), configDir, filepath.Join(configDir, "admin.env"))
	if err != nil {
		t.Fatal(err)
	}
	wkdStore, err := wkdpublish.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(config.Default(), logger, health.NewService(), usersStore, nil, wkdStore)
	if _, ok := srv.captchaVerifier.(misconfiguredCaptchaVerifier); !ok {
		t.Fatalf("hosted Turnstile verifier = %T, want the fail-closed one", srv.captchaVerifier)
	}
}
