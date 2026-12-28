package config

import (
	"strings"
	"testing"
)

func TestTenancy(t *testing.T) {
	const staff = "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d"
	for _, c := range []struct {
		mode, staff, want, wantStaff string
		ok                           bool
	}{
		{"", "", TenancySingle, "", true},
		{"single", "", TenancySingle, "", true},
		{" single ", "", TenancySingle, "", true},
		{"multi", staff, TenancyMulti, staff, true},
		{"single", staff, "", "", false}, // a staff org outside multi mode
		{"", staff, "", "", false},       // the same, mode unset
		{"multi", "", "", "", false},     // multi needs the staff org
		{"multi", strings.ToUpper(staff), "", "", false},
		{"multi", "{" + staff + "}", "", "", false},
		{"multi", staff + "0", "", "", false},
		{"multi", strings.Repeat("a", 1<<16), "", "", false},
		{"Multi", staff, "", "", false},
		{"saas", "", "", "", false},
		{strings.Repeat("m", 1<<16), "", "", "", false},
	} {
		t.Setenv("KYPOST_TENANCY", c.mode)
		t.Setenv("KYPOST_STAFF_ORG_ID", c.staff)
		t.Setenv("KY_CELLS", "")
		if c.mode == "multi" {
			t.Setenv("KY_CELLS", "test-1")
		}
		mode, gotStaff, err := Tenancy()
		if (err == nil) != c.ok || mode != c.want || gotStaff != c.wantStaff {
			t.Errorf("%.20q %.40q: %q %q %v", c.mode, c.staff, mode, gotStaff, err)
		}
		if err != nil && c.staff != "" && strings.Contains(err.Error(), c.staff[:8]) {
			t.Errorf("the refusal echoes the staff org: %v", err)
		}
	}
}

// Until hosted mail lands, every process refuses multi mode at startup in a release build;
// only the end-to-end test build lets it through (taggedBuild, from the build tag).
func TestCheckEnvRefusesMulti(t *testing.T) {
	hostedScannerEnv(t)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	setS3(t)
	t.Setenv(InternalEncryptionEnv, EncryptionEnforce)
	if err := CheckEnv(); taggedBuild && err != nil || !taggedBuild && (err == nil || !strings.Contains(err.Error(), ErrMultiTenancyUnavailable.Error())) {
		t.Fatalf("multi, test build %v: %v", taggedBuild, err)
	}
	t.Setenv("KYPOST_TENANCY", "bogus")
	if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), "KYPOST_TENANCY") {
		t.Fatalf("bogus: %v", err)
	}
	for _, v := range []string{"", "single"} {
		t.Setenv("KYPOST_TENANCY", v)
		t.Setenv("KYPOST_STAFF_ORG_ID", "")
		t.Setenv("KY_CELLS", "")
		t.Setenv("KYPOST_NATIVE_MAIL", "")
		clearS3(t)
		if err := CheckEnv(); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
}

// K2: multi-tenant mode requires KYPOST_NATIVE_MAIL=true; unset, false or invalid values
// are refused at startup, while single-tenant installs keep native mail opt-in.
func TestCheckEnvMultiRequiresNativeMail(t *testing.T) {
	hostedScannerEnv(t)
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
	setS3(t)
	t.Setenv(InternalEncryptionEnv, EncryptionEnforce)
	for _, v := range []string{"", "false", "bogus"} {
		t.Setenv("KYPOST_NATIVE_MAIL", v)
		err := CheckEnv()
		if err == nil {
			t.Fatalf("multi with KYPOST_NATIVE_MAIL=%q accepted", v)
		}
		if taggedBuild && !strings.Contains(err.Error(), "KYPOST_NATIVE_MAIL") {
			t.Fatalf("multi with KYPOST_NATIVE_MAIL=%q: got %v, want KYPOST_NATIVE_MAIL refusal", v, err)
		}
	}
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	if err := CheckEnv(); taggedBuild && err != nil {
		t.Fatalf("multi with KYPOST_NATIVE_MAIL=true: %v", err)
	}
}

// The end-to-end test build takes only an https issuer under the reserved .test domain.
func TestCheckTestIssuer(t *testing.T) {
	for issuer, ok := range map[string]bool{
		"https://id.e2e.test": true, "https://ID.E2E.TEST/": true, "https://id.e2e.test:8443": true,
		"": false, "http://id.e2e.test": false, "https://id.example": false, "https://test": false,
		"https://id.test.example": false, "https://id.e2e.test.": false, "https://idtest": false,
	} {
		if err := CheckTestIssuer(issuer); (err == nil) != ok {
			t.Errorf("%q: %v, want ok=%v", issuer, err, ok)
		}
	}
}

// The gate constant is the build tag's, and nothing else's: an edit to either gate file
// fails here in that build, as well as in every test that expects one build's behaviour.
func TestGateMatchesBuildTag(t *testing.T) {
	if MultiTenantBuild != taggedBuild {
		t.Fatalf("MultiTenantBuild is %v in a build tagged %v", MultiTenantBuild, taggedBuild)
	}
}

// KY_CELLS (MH9): multi mode requires 1 to 32 KyIdentity home region slugs, sorted and
// never repeated; single mode refuses it. A refusal never echoes the value.
func TestCells(t *testing.T) {
	for raw, want := range map[string]string{
		"us-east-1": "us-east-1", " us-east-2 , us-east-1 ": "us-east-1,us-east-2", "e2e-1,e2e-2,": "e2e-1,e2e-2",
		"": "", ",": "", "us-east-1,us-east-1": "", "US-EAST-1": "", "1us": "", "u": "", "us_east": "",
		strings.Repeat("a", 33): "", "us-east-1;eu-1": "",
	} {
		cells, err := Cells(raw)
		if got := strings.Join(cells, ","); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v, want %q", raw, got, err, want)
		}
		if v := strings.TrimSpace(raw); err != nil && len(v) > 3 && strings.Contains(err.Error(), v) {
			t.Errorf("%q: the refusal echoes the value: %v", raw, err)
		}
	}
	many := make([]string, MaxCells+1)
	for i := range many {
		many[i] = "c-" + strings.Repeat("x", i/26+1) + string(rune('a'+i%26))
	}
	if _, err := Cells(strings.Join(many[:MaxCells], ",")); err != nil {
		t.Fatalf("%d cells: %v", MaxCells, err)
	}
	if _, err := Cells(strings.Join(many, ",")); err == nil {
		t.Fatalf("%d cells accepted", MaxCells+1)
	}

	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
	for _, bad := range []string{"", "Bad"} {
		t.Setenv("KY_CELLS", bad)
		if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KY_CELLS") {
			t.Errorf("multi with KY_CELLS=%q: %v", bad, err)
		}
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), "KY_CELLS") {
			t.Errorf("CheckEnv, multi with KY_CELLS=%q: %v", bad, err)
		}
	}
	t.Setenv("KYPOST_TENANCY", "")
	t.Setenv("KYPOST_STAFF_ORG_ID", "")
	t.Setenv("KY_CELLS", "us-east-1")
	if _, _, err := Tenancy(); err == nil || !strings.Contains(err.Error(), "KY_CELLS") {
		t.Fatalf("single with KY_CELLS: %v", err)
	}
}

func TestCustomDomainsEnabled(t *testing.T) {
	for _, c := range []struct {
		value, mode, encryption string
		on, ok                  bool
	}{
		{"", "", "", false, true},
		{"false", "multi", "report", false, true},
		{"true", "multi", "enforce", true, true},
		{"true", "multi", "report", false, false}, // readable mail would reach members there
		{"true", "multi", "", false, false},
		{"true", "", "enforce", false, false}, // a self-hosted install has no such feed
		{"yes", "multi", "enforce", false, false},
	} {
		t.Setenv(InternalEncryptionEnv, c.encryption)
		t.Setenv("KYPOST_TENANCY", c.mode)
		t.Setenv("KYPOST_STAFF_ORG_ID", "")
		t.Setenv("KY_CELLS", "")
		if c.mode == TenancyMulti {
			t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
			t.Setenv("KY_CELLS", "test-1")
		}
		t.Setenv(CustomDomainsEnv, c.value)
		if on, err := CustomDomainsEnabled(); on != c.on || (err == nil) != c.ok {
			t.Errorf("%q in mode %q with %q: %v %v", c.value, c.mode, c.encryption, on, err)
		}
		// Startup says so too.
		if err := CheckEnv(); (err != nil && strings.Contains(err.Error(), CustomDomainsEnv)) == c.ok {
			t.Errorf("startup with %q in mode %q with %q: %v", c.value, c.mode, c.encryption, err)
		}
	}
}

func TestCustomDomainDNS(t *testing.T) {
	const suffix, resolver = "dkim.mail.example", "[2001:db8::53]:53"
	for _, c := range []struct {
		suffix, resolver string
		ok               bool
	}{
		{suffix, resolver, true},
		{suffix, "unbound:53", true},
		{"", resolver, false},
		{suffix + ".", resolver, false},
		{"DKIM.mail.example", resolver, false},
		{"example", resolver, false},
		{strings.Repeat("a.", 95) + "example", resolver, false},
		{suffix, "", false},
		{suffix, "unbound", false},
		{suffix, ":53", false},
		{suffix, "unbound:0", false},
		{suffix, "unbound:dns", false},
	} {
		t.Setenv(DKIMSuffixEnv, c.suffix)
		t.Setenv(DomainResolverEnv, c.resolver)
		if s, r, err := CustomDomainDNS(); (err == nil) != c.ok || c.ok && (s != c.suffix || r != c.resolver) {
			t.Errorf("%q and %q: %q %q %v", c.suffix, c.resolver, s, r, err)
		}
	}
}

func TestSendingGatewayPins(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("0b", 32)
	for _, c := range []struct {
		value, mode string
		n           int
		ok          bool
	}{
		{"", "", 0, true},
		{" ", "", 0, true},
		{a, "multi", 1, true},
		{a + ", " + b, "multi", 2, true},
		{strings.Join([]string{a, a, a, b}, ","), "multi", 4, true},
		{strings.Join([]string{a, a, a, b, b}, ","), "multi", 0, false},
		{a, "", 0, false}, // a self-hosted install has no such gateway
		{strings.ToUpper(a), "multi", 0, false},
		{a[1:], "multi", 0, false},
		{a + "a", "multi", 0, false},
		{a + ",x", "multi", 0, false},
		{",", "multi", 0, false}, // set, so never "no gateway"
		{" , ", "multi", 0, false},
		{a + "\n", "multi", 0, false},
	} {
		t.Setenv("KYPOST_TENANCY", c.mode)
		t.Setenv("KYPOST_STAFF_ORG_ID", "")
		t.Setenv("KY_CELLS", "")
		if c.mode == TenancyMulti {
			t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
			t.Setenv("KY_CELLS", "test-1")
		}
		t.Setenv(SendingGatewayPinsEnv, c.value)
		if pins, err := SendingGatewayPins(); len(pins) != c.n || (err == nil) != c.ok {
			t.Errorf("%q in mode %q: %v %v", c.value, c.mode, pins, err)
		}
		// Startup says so too, without the value.
		err := CheckEnv()
		if (err != nil && strings.Contains(err.Error(), SendingGatewayPinsEnv)) == c.ok || err != nil && strings.Contains(err.Error(), a[1:]) {
			t.Errorf("startup with %q in mode %q: %v", c.value, c.mode, err)
		}
	}
}
