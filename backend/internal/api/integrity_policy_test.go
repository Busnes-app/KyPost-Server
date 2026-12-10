package api

import (
	"crypto/sha512"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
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
