//go:build kyhosted

package app

import (
	"os"
	"strings"
	"testing"
)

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
	for _, args := range [][]string{{"--mode", "server", "-no-such-flag"}, {"--mode", "daemon", "-no-such-flag"}, {"accept-replica-config"}} {
		if err := Run(args); err == nil || err.Error() != "this is a hosted build: KYPOST_NATIVE_MAIL=true is required" {
			t.Errorf("%q without KYPOST_NATIVE_MAIL: %v", args, err)
		}
	}
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	for _, cmd := range []string{"apply-setup", "setup-status", "migrate-to-postgres", "restore"} {
		if err := Run([]string{cmd, "-no-such-flag", "x"}); err == nil || err.Error() != cmd+": not available in this hosted build" {
			t.Errorf("%s: %v", cmd, err)
		}
	}
	// body-size-histogram runs in the hosted build: past the gate, its bad flag is refused
	// before any database connection.
	if err := Run([]string{"body-size-histogram", "-no-such-flag"}); err == nil || err.Error() != histogramUsage {
		t.Errorf("body-size-histogram: %v", err)
	}
}

// A hosted server mode refuses the Ky web app before anything else runs, and lets the Krotri
// one through to the next check (here the bad flag or the absent database).
func TestHostedBuildRefusesKyWebApp(t *testing.T) {
	for _, k := range []string{"CONFIG_DIR", "STATE_DIR", "SECRET_DIR"} {
		t.Setenv(k, t.TempDir())
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	dir := t.TempDir()
	t.Setenv("FRONTEND_DIR", dir)
	for title, refused := range map[string]bool{"KyPost": true, "Krotri Mail": false} {
		if err := os.WriteFile(dir+"/index.html", []byte("<title>"+title+"</title>"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"-no-such-flag"}, {"--mode", "server", "-no-such-flag"}} {
			err := Run(args)
			if got := err != nil && strings.Contains(err.Error(), "is not the Krotri Mail web app"); got != refused {
				t.Errorf("%s %q: %v", title, args, err)
			}
		}
	}
}

// A hosted server mode refuses a push relay before any store opens: hosted push is direct
// FCM or none. With both relays empty it goes on to the next check (here the bad flag).
func TestHostedBuildRefusesPushRelays(t *testing.T) {
	for _, k := range []string{"CONFIG_DIR", "STATE_DIR", "SECRET_DIR", "FRONTEND_DIR"} {
		t.Setenv(k, t.TempDir())
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	if err := os.WriteFile(os.Getenv("FRONTEND_DIR")+"/index.html", []byte("<title>Krotri Mail</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	const refusal = "this is a hosted build: push never goes through a relay"
	for _, c := range []struct{ relay, apns string }{{"https://fcm.relay.kypost.busnes.app", ""}, {"", "https://apn.relay.kypost.busnes.app"}, {"", ""}} {
		t.Setenv("PUSH_RELAY_URL", c.relay)
		t.Setenv("APNS_RELAY_URL", c.apns)
		for _, args := range [][]string{{"-no-such-flag"}, {"--mode", "daemon", "-no-such-flag"}} {
			err := Run(args)
			if got := err != nil && strings.Contains(err.Error(), refusal); got != (c.relay != "" || c.apns != "") {
				t.Errorf("%+v %q: %v", c, args, err)
			}
		}
	}
}
