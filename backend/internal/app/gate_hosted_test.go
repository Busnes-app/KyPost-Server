//go:build kyhosted

package app

import "testing"

// Run checks the hosted build's mode and command before anything else, so no way in reaches
// a single-tenant default. Each command line is malformed, so without the check it fails fast
// with another error instead of starting.
func TestHostedBuildRun(t *testing.T) {
	for _, k := range []string{"CONFIG_DIR", "STATE_DIR", "SECRET_DIR"} {
		t.Setenv(k, t.TempDir())
	}
	t.Setenv("KYPOST_TENANCY", "")
	for _, args := range [][]string{{"--mode", "server", "-no-such-flag"}, {"--mode", "bootstrap-admin", "-no-such-flag"},
		{"migrate-native", "x"}, {"receiving"}} {
		if err := Run(args); err == nil || err.Error() != "this is a hosted build: KYPOST_TENANCY=multi is required" {
			t.Errorf("%q: %v", args, err)
		}
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	for _, cmd := range []string{"apply-setup", "setup-status", "migrate-to-postgres", "restore"} {
		if err := Run([]string{cmd, "-no-such-flag", "x"}); err == nil || err.Error() != cmd+": not available in this hosted build" {
			t.Errorf("%s: %v", cmd, err)
		}
	}
}
