package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
