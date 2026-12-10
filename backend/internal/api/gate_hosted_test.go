//go:build kyhosted

package api

import "testing"

// The hosted build itself turns the app shell's Integrity-Policy on.
func TestHostedBuildEnforcesIntegrityPolicy(t *testing.T) {
	if appShellIntegrityPolicy != "blocked-destinations=(script)" {
		t.Fatalf("hosted Integrity-Policy %q", appShellIntegrityPolicy)
	}
}
