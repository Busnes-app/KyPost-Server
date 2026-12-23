package config

import (
	"cmp"
	"strings"
	"testing"
)

// A hosted start needs a mode, and every refusal still yields enforce.
func TestInternalEncryption(t *testing.T) {
	for mode, want := range map[string]string{"enforce": EncryptionEnforce, " report ": EncryptionReport, "": "", "off": "", "Report": ""} {
		t.Setenv(InternalEncryptionEnv, mode)
		if got, err := InternalEncryption(); got != cmp.Or(want, EncryptionEnforce) || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", mode, got, err)
		}
	}
	// The start check asks for it in multi mode only.
	hostedScannerEnv(t)
	t.Setenv(InternalEncryptionEnv, "")
	if err := CheckEnv(); err != nil {
		t.Errorf("a server for one organisation: %v", err)
	}
	if taggedBuild {
		t.Setenv("KYPOST_TENANCY", "multi")
		t.Setenv("KY_CELLS", "test-1")
		t.Setenv("KYPOST_STAFF_ORG_ID", "6f1c2b9e-3d4a-4f5b-8c7d-0e1f2a3b4c5d")
		t.Setenv("KYPOST_NATIVE_MAIL", "true")
		setS3(t)
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), InternalEncryptionEnv) {
			t.Errorf("multi without the setting: %v", err)
		}
	}
}
