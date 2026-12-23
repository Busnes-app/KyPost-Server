package config

import (
	"strings"
	"testing"
)

func TestAppleAppSiteAssociation(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", TenancyMulti)
	for raw, want := range map[string]string{
		"":                               "",
		" ":                              "",
		"TATYN4X57D.org.kysecurity.mail": `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail"]}}`,
		" TATYN4X57D.org.kysecurity.mail.staging ": `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail.staging"]}}`,
	} {
		t.Setenv(AppleAppIDEnv, raw)
		if got, err := AppleAppSiteAssociation(); err != nil || got != want {
			t.Errorf("%q: got (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"org.kysecurity.mail",
		"EVILTEAM00.org.kysecurity.mail",
		"TATYN4X57D.org.kysecurity.mail.other",
		"TATYN4X57D.*",
		"tatyn4x57d.org.kysecurity.mail",
		"TATYN4X57D.org.kysecurity.mail,",
		"TATYN4X57D.org.kysecurity.mail,TATYN4X57D.org.kysecurity.mail.staging",
		`{"applinks":{}}`,
	} {
		t.Setenv(AppleAppIDEnv, raw)
		t.Setenv("KYPOST_TENANCY", TenancyMulti)
		if got, err := AppleAppSiteAssociation(); err == nil || got != "" || !strings.Contains(err.Error(), AppleAppIDEnv) {
			t.Errorf("%q: multi mode must refuse, got (%q, %v)", raw, got, err)
		}
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), AppleAppIDEnv) {
			t.Errorf("%q: CheckEnv must refuse, got %v", raw, err)
		}
		if !HostedBuild {
			t.Setenv("KYPOST_TENANCY", TenancySingle)
			if got, err := AppleAppSiteAssociation(); err != nil || got != "" {
				t.Errorf("%q: single mode must ignore, got (%q, %v)", raw, got, err)
			}
		}
	}
}
