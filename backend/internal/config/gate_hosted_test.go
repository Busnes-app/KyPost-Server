//go:build kyhosted

package config

import (
	"os"
	"path/filepath"
	"strings"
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
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	for _, args := range [][]string{nil, {"--mode", "server"}, {"--mode", "daemon"}, {"-mode", "bootstrap-admin"},
		{"receiving", "serve", "--tls"}, {"receiving", "gateway"}, {"accept-replica-config", "x"}, {"migrate-native"},
		{"body-size-histogram", "-corpus", "synthetic"}} {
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

// K2: the hosted build refuses server modes and accept-replica-config unless KYPOST_NATIVE_MAIL=true,
// while stateless MX receiving commands and migrate-native remain allowed without it.
func TestHostedBuildRequiresNativeMail(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "multi")
	const want = "this is a hosted build: KYPOST_NATIVE_MAIL=true is required"
	for _, v := range []string{"unset", "", "false"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("KYPOST_NATIVE_MAIL", v)
			if v == "unset" {
				os.Unsetenv("KYPOST_NATIVE_MAIL")
			}
			for _, args := range [][]string{nil, {"--mode", "server"}, {"--mode", "daemon"}, {"accept-replica-config"}} {
				if err := HostedCommand(args); err == nil || err.Error() != want {
					t.Errorf("%q: got %v, want %q", args, err, want)
				}
			}
			for _, args := range [][]string{{"receiving", "serve", "--tls"}, {"receiving", "gateway"}, {"migrate-native"}} {
				if err := HostedCommand(args); err != nil {
					t.Errorf("%q should not require KYPOST_NATIVE_MAIL: %v", args, err)
				}
			}
		})
	}
	t.Setenv("KYPOST_NATIVE_MAIL", "bogus")
	if err := HostedCommand([]string{"--mode", "server"}); err == nil {
		t.Error("bogus KYPOST_NATIVE_MAIL accepted")
	}
}

// The hosted build serves exactly the compiled-in issuer hosts, nothing near them.
func TestHostedBuildIssuer(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.krotri.app":             true,
		"https://id.krotri.app/":            true,
		"https://ID.Krotri.APP":             true,
		"https://id.staging.krotri.app":     true,
		"":                                  false,
		"https://id.e2e.test":               false,
		"https://krotri.app":                false,
		"https://evil.id.krotri.app":        false,
		"https://id.krotri.app.example.com": false,
		"https://id.krotri.app:8443":        false,
		"https://id.krotri.app:443":         false,
		"http://id.krotri.app":              false,
		"https://user@id.krotri.app":        false,
		"https://id.krotri.app/realm":       false,
		"https://id.krotri.app?x=1":         false,
		"https://id.krotri.app#x":           false,
		"://bad":                            false,
	} {
		if err := CheckBuildIssuer(issuer); (err == nil) != ok {
			t.Errorf("%q: %v, want ok=%v", issuer, err, ok)
		}
	}
}

// The suite moved from Zentri to Krotri (2 Dec 2026): the old issuer hosts are refused.
func TestHostedBuildRefusesZentri(t *testing.T) {
	for _, issuer := range []string{"https://id.zentri.me", "https://id.zentri.me/", "https://id.staging.zentri.me"} {
		if err := CheckBuildIssuer(issuer); err == nil {
			t.Errorf("%q accepted", issuer)
		}
	}
}

// A hosted start refuses a bad, missing, empty, or structurally invalid KY_ANDROID_ASSETLINKS_JSON value.
func TestHostedBuildRefusesBadAssetLinks(t *testing.T) {
	for name, raw := range map[string]string{
		"bad":            `{"not":"an array"}`,
		"missing":        filepath.Join(t.TempDir(), "none.json"),
		"empty":          `[]`,
		"missing_target": `[{"relation":["delegate_permission/common.handle_all_urls"]}]`,
		"wrong_ns":       `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"web","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"rogue_package":  `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"com.evil.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"wrong_relation": `[{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"bad_cert":       `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["AA:BB"]}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(AndroidAssetLinksEnv, raw)
			if _, err := AndroidAssetLinks(); err == nil || !strings.Contains(err.Error(), AndroidAssetLinksEnv) {
				t.Fatalf("hosted build accepted %s assetlinks: %v", name, err)
			}
			if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), AndroidAssetLinksEnv) {
				t.Fatalf("CheckEnv accepted %s assetlinks: %v", name, err)
			}
		})
	}
}
