package app

import (
	"io"
	"strings"
	"testing"
)

// An empty name, as from a variable that isn't set, must not become a run without the checks.
func TestProvisionRefusesAnEmptyName(t *testing.T) {
	for _, extra := range [][]string{{"--first-setup", ""}, {"--later-release="}, {"--first-setup", "", "--later-release", "kypost"}, {"--first-setup", "kypost", "--later-release", "kypost"}} {
		err := runSharedV2(append([]string{"provision", "--database-url-file", "none", "--purge-verify-keys", "none", "--scope-keys", "none"}, extra...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "usage: ") {
			t.Errorf("%q: %v", extra, err)
		}
	}
}
