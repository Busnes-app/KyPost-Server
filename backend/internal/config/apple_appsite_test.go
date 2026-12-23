package config

import (
	"strings"
	"testing"
)

const (
	testAppleProduction = "TATYN4X57D.org.kysecurity.mail"
	testAppleStaging    = "TATYN4X57D.org.kysecurity.mail.staging"
	testProductionURL   = "https://mail.krotri.app"
	testStagingURL      = "https://mail.staging.krotri.app"
)

func TestAppleAppSiteAssociation(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", TenancyMulti)
	for _, tc := range []struct{ id, base, want string }{
		{"", testProductionURL, ""},
		{" ", "", ""},
		{testAppleProduction, testProductionURL, `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail"]}}`},
		{" " + testAppleStaging + " ", testStagingURL + "/", `{"webcredentials":{"apps":["TATYN4X57D.org.kysecurity.mail.staging"]}}`},
	} {
		t.Setenv(AppleAppIDEnv, tc.id)
		t.Setenv("SERVER_BASE_URL", tc.base)
		if got, err := AppleAppSiteAssociation(); err != nil || got != tc.want {
			t.Errorf("%q on %q: got (%q, %v), want (%q, nil)", tc.id, tc.base, got, err, tc.want)
		}
	}
}

func TestAppleAppSiteAssociationRefusals(t *testing.T) {
	for _, tc := range []struct{ id, base string }{
		// Crossed pairs, and hosts that only look like the right one.
		{testAppleStaging, testProductionURL},
		{testAppleProduction, testStagingURL},
		{testAppleProduction, ""},
		{testAppleProduction, "http://mail.krotri.app"},
		{testAppleProduction, "https://evil-mail.krotri.app"},
		{testAppleProduction, "https://x.mail.krotri.app"},
		{testAppleProduction, "https://mail.krotri.app.evil.test"},
		{testAppleProduction, "https://mail.krotri.app@evil.test"},
		{testAppleProduction, "https://mail.krotri.app:8443"},
		// Unknown app IDs on the right host.
		{"org.kysecurity.mail", testProductionURL},
		{"EVILTEAM00.org.kysecurity.mail", testProductionURL},
		{"TATYN4X57D.org.kysecurity.mail.other", testProductionURL},
		{"TATYN4X57D.*", testProductionURL},
		{"tatyn4x57d.org.kysecurity.mail", testProductionURL},
		{testAppleProduction + ",", testProductionURL},
		{testAppleProduction + "," + testAppleStaging, testProductionURL},
		{`{"applinks":{}}`, testProductionURL},
	} {
		t.Setenv(AppleAppIDEnv, tc.id)
		t.Setenv("SERVER_BASE_URL", tc.base)
		t.Setenv("KYPOST_TENANCY", TenancyMulti)
		if got, err := AppleAppSiteAssociation(); err == nil || got != "" || !strings.Contains(err.Error(), AppleAppIDEnv) {
			t.Errorf("%q on %q: multi mode must refuse, got (%q, %v)", tc.id, tc.base, got, err)
		}
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), AppleAppIDEnv) {
			t.Errorf("%q on %q: CheckEnv must refuse, got %v", tc.id, tc.base, err)
		}
		if !HostedBuild {
			t.Setenv("KYPOST_TENANCY", TenancySingle)
			if got, err := AppleAppSiteAssociation(); err != nil || got != "" {
				t.Errorf("%q on %q: single mode must ignore, got (%q, %v)", tc.id, tc.base, got, err)
			}
		}
	}
}
