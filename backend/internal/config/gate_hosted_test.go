//go:build kyhosted

package config

import (
	"os"
	"testing"
)

// taggedBuild: see gate_release_test.go. The hosted build opens multi mode as kye2e does.
const taggedBuild = true

func TestHostedBuildGate(t *testing.T) {
	if !HostedBuild || !MultiTenantBuild {
		t.Fatalf("HostedBuild %v, MultiTenantBuild %v in a kyhosted build", HostedBuild, MultiTenantBuild)
	}
}

// The hosted build has no single-tenant mode: unset, empty, single or anything else stops
// the server and every command.
func TestHostedBuildMode(t *testing.T) {
	const want = "this is a hosted build: KYPOST_TENANCY=multi is required"
	for _, mode := range []string{"unset", "", "single", "Multi", "multi ", "bogus"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("KYPOST_TENANCY", mode)
			if mode == "unset" {
				os.Unsetenv("KYPOST_TENANCY")
			}
			for _, args := range [][]string{nil, {"--mode", "server"}, {"-mode=bootstrap-admin"}, {"receiving", "serve"},
				{"accept-replica-config"}, {"migrate-native"}} {
				if err := HostedCommand(args); err == nil || err.Error() != want {
					t.Errorf("%q: got %v, want %q", args, err, want)
				}
			}
		})
	}
}

// In multi mode the hosted build runs the server modes and hostedCommands; every command that
// acts on a single-tenant install is refused.
func TestHostedBuildCommands(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "multi")
	for _, args := range [][]string{nil, {"--mode", "server"}, {"--mode", "daemon"}, {"-mode", "bootstrap-admin"},
		{"receiving", "serve", "--tls"}, {"receiving", "gateway"}, {"accept-replica-config", "x"}, {"migrate-native"}} {
		if err := HostedCommand(args); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	for _, cmd := range []string{"setup-status", "apply-setup", "migrate-to-postgres", "backup-drill", "export-capsule",
		"deposit", "restore", "unknown", ""} {
		if err := HostedCommand([]string{cmd}); err == nil || err.Error() != cmd+": not available in this hosted build" {
			t.Errorf("%q: got %v, want the hosted refusal", cmd, err)
		}
	}
}

// The hosted build serves exactly the compiled-in issuer hosts, nothing near them.
func TestHostedBuildIssuer(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.zentri.me":             true,
		"https://id.zentri.me/":            true,
		"https://ID.Zentri.ME":             true,
		"https://id.staging.zentri.me":     true,
		"":                                 false,
		"https://id.e2e.test":              false,
		"https://zentri.me":                false,
		"https://evil.id.zentri.me":        false,
		"https://id.zentri.me.example.com": false,
		"https://id.zentri.me:8443":        false,
		"https://id.zentri.me:443":         false,
		"http://id.zentri.me":              false,
		"https://user@id.zentri.me":        false,
		"https://id.zentri.me/realm":       false,
		"https://id.zentri.me?x=1":         false,
		"https://id.zentri.me#x":           false,
		"://bad":                           false,
	} {
		if err := CheckBuildIssuer(issuer); (err == nil) != ok {
			t.Errorf("%q: %v, want ok=%v", issuer, err, ok)
		}
	}
}
