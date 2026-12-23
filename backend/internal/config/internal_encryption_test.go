package config

import (
	"strings"
	"testing"
)

// A hosted start needs enforce; only a staging server may do less. Every refusal still
// yields enforce.
func TestInternalEncryption(t *testing.T) {
	for _, tt := range []struct {
		mode, staging, want string
		ok                  bool
	}{
		{"enforce", "", EncryptionEnforce, true}, {"enforce", "true", EncryptionEnforce, true},
		{"report", "true", EncryptionReport, true}, {"off", "true", EncryptionOff, true},
		{"report", "", EncryptionEnforce, false}, {"off", "false", EncryptionEnforce, false}, {"off", "", EncryptionEnforce, false},
		{"", "", EncryptionEnforce, false}, {"", "true", EncryptionEnforce, false}, {"Off", "true", EncryptionEnforce, false},
		{"off", "yes", EncryptionEnforce, false},
	} {
		t.Setenv(InternalEncryptionEnv, tt.mode)
		t.Setenv(InternalEncryptionStagingEnv, tt.staging)
		if got, err := InternalEncryption(); got != tt.want || (err == nil) != tt.ok {
			t.Errorf("%q, staging %q: %q, %v", tt.mode, tt.staging, got, err)
		}
	}
	// The start check asks for it in multi mode only.
	hostedScannerEnv(t)
	t.Setenv(InternalEncryptionEnv, "")
	t.Setenv(InternalEncryptionStagingEnv, "")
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
