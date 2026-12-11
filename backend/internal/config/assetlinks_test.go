package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndroidAssetLinks(t *testing.T) {
	good := `[{"relation":["delegate_permission/common.handle_all_urls"]}]`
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
	for name, raw := range map[string]string{
		"missing file": filepath.Join(t.TempDir(), "none.json"),
		"not an array": `{"a":1}`,
		"truncated":    `[{"a"`,
		"empty array":  `[]`,
	} {
		if got, err := LoadAndroidAssetLinks(raw, true); err == nil || got != "" || !strings.Contains(err.Error(), AndroidAssetLinksEnv) {
			t.Errorf("%s: strict must refuse, got (%q, %v)", name, got, err)
		}
		if got, err := LoadAndroidAssetLinks(raw, false); err != nil || got != "" {
			t.Errorf("%s: non-strict must ignore, got (%q, %v)", name, got, err)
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
	good := `[{"relation":["delegate_permission/common.handle_all_urls"]}]`
	t.Setenv(AndroidAssetLinksEnv, good)
	if got, err := AndroidAssetLinks(); err != nil || got != good {
		t.Fatalf("multi mode good value: got (%q, %v), want (%q, nil)", got, err, good)
	}
}
