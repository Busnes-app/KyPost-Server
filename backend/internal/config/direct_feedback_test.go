package config

import (
	"strings"
	"testing"
)

func TestDirectFeedbackEnrollmentConfiguration(t *testing.T) {
	for _, raw := range []string{
		`null`, `[]`, `{}`, `[{"signer":"provider.example","recipientDomain":"example.net","kind":"complaint"}]`,
		`[{"signer":"provider.example","from":"reports@provider.example","recipientDomain":"*.example.net","kind":"complaint"}]`,
		`[{"signer":"provider.example","from":"reports@provider.example","recipientDomain":"example.net","kind":"aggregate"}]`,
		`[{"signer":"provider.example","from":"reports@provider.example","recipientDomain":"example.net","kind":"hard","unknown":"value"}]`,
	} {
		t.Setenv(DirectReportersEnv, raw)
		if _, err := DirectReporters(); err == nil || !strings.Contains(err.Error(), DirectReportersEnv) || strings.Contains(err.Error(), raw) {
			t.Fatal("bad enrollment accepted or disclosed", err)
		}
		if err := CheckEnv(); err == nil || !strings.Contains(err.Error(), DirectReportersEnv) {
			t.Fatal("startup ignored malformed enrollment", err)
		}
	}
	t.Setenv(DirectReportersEnv, `[{"signer":"provider.example","from":"reports@reports.provider.example","recipientDomain":"example.net","kind":"complaint"}]`)
	if rules, err := DirectReporters(); err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	t.Setenv(DirectReportersEnv, "")
	if rules, err := DirectReporters(); err != nil || len(rules) != 0 {
		t.Fatal(rules, err)
	}
}
