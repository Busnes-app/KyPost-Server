package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testValidAssetLinksJSON = `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`

func TestLoadAndroidAssetLinks(t *testing.T) {
	good := testValidAssetLinksJSON
	file := filepath.Join(t.TempDir(), "assetlinks.json")
	if err := os.WriteFile(file, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		for name, raw := range map[string]string{"inline": good, "file": file} {
			got, err := LoadAndroidAssetLinks(raw, strict)
			if err != nil || got != good {
				t.Fatalf("%s strict=%v: got (%q, %v), want (%q, nil)", name, strict, got, err, good)
			}
		}
		got, err := LoadAndroidAssetLinks("", strict)
		if err != nil || got != "" {
			t.Fatalf("unset strict=%v: got (%q, %v), want (\"\", nil)", strict, got, err)
		}
	}
	if !IsValidAndroidAssetLinks(good) {
		t.Fatal("IsValidAndroidAssetLinks rejected valid statement")
	}
	if IsValidAndroidAssetLinks("") {
		t.Fatal("IsValidAndroidAssetLinks accepted empty string")
	}
	for name, raw := range map[string]string{
		"missing file":     filepath.Join(t.TempDir(), "none.json"),
		"not an array":     `{"a":1}`,
		"truncated":        `[{"a"`,
		"empty array":      `[]`,
		"missing target":   `[{"relation":["delegate_permission/common.handle_all_urls"]}]`,
		"wrong namespace":  `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"web","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"wrong relation":   `[{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"rogue package":    `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"com.evil.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"]}}]`,
		"empty certs":      `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":[]}}]`,
		"short cert":       `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["AA:BB"]}}]`,
		"lowercase cert":   `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.mail","sha256_cert_fingerprints":["00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"]}}]`,
		"trailing garbage": good + `[]`,
	} {
		if got, err := LoadAndroidAssetLinks(raw, true); err == nil || got != "" || !strings.Contains(err.Error(), AndroidAssetLinksEnv) {
			t.Errorf("%s: strict must refuse, got (%q, %v)", name, got, err)
		}
		if got, err := LoadAndroidAssetLinks(raw, false); err != nil || got != "" {
			t.Errorf("%s: non-strict must ignore, got (%q, %v)", name, got, err)
		}
		if IsValidAndroidAssetLinks(raw) {
			t.Errorf("%s: IsValidAndroidAssetLinks accepted invalid value", name)
		}
	}
}

func TestAndroidAssetLinksEnvStrictness(t *testing.T) {
	t.Setenv(AndroidAssetLinksEnv, `{"not":"an array"}`)
	if !HostedBuild {
		t.Setenv("KYPOST_TENANCY", TenancySingle)
		if got, err := AndroidAssetLinks(); err != nil || got != "" {
			t.Fatalf("single mode: got (%q, %v), want (\"\", nil)", got, err)
		}
	}
	t.Setenv("KYPOST_TENANCY", TenancyMulti)
	if _, err := AndroidAssetLinks(); err == nil || !strings.Contains(err.Error(), AndroidAssetLinksEnv) {
		t.Fatalf("multi mode accepted bad value: %v", err)
	}
	t.Setenv(AndroidAssetLinksEnv, testValidAssetLinksJSON)
	if got, err := AndroidAssetLinks(); err != nil || got != testValidAssetLinksJSON {
		t.Fatalf("multi mode good value: got (%q, %v), want (%q, nil)", got, err, testValidAssetLinksJSON)
	}
}

func TestKrotriMailAppLinkPackages(t *testing.T) {
	for _, suffix := range []string{"", ".github", ".krotri.fdroid"} {
		for _, stage := range []string{"", ".staging"} {
			id := "org.kysecurity.mail" + suffix + stage
			if !IsValidAndroidAssetLinks(strings.Replace(testValidAssetLinksJSON, "org.kysecurity.mail", id, 1)) {
				t.Errorf("rejected Krotri Mail package %s", id)
			}
		}
	}
	if IsValidAndroidAssetLinks(strings.Replace(testValidAssetLinksJSON, "org.kysecurity.mail", "org.kysecurity.mail.krotri.fdroid.other", 1)) {
		t.Error("unexpected package suffix accepted")
	}
}
