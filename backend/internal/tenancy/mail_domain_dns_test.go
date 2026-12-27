package tenancy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

func TestLoadDKIMPublisher(t *testing.T) {
	const good = "AWS_ACCESS_KEY_ID=AKIDEXAMPLEEXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY=\n"
	dir := t.TempDir()
	file := filepath.Join(dir, DKIMCredentialsFile)
	refused := func(what, names string) {
		t.Helper()
		p, err := LoadDKIMPublisher(dir)
		if err == nil || p != nil || !strings.Contains(err.Error(), names) || strings.Contains(err.Error(), "wJalr") {
			t.Errorf("%s: %v, %v", what, p, err)
		}
	}
	write := func(text string, mode os.FileMode) {
		t.Helper()
		_ = os.Remove(file)
		if err := os.WriteFile(file, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := LoadDKIMPublisher(dir); err != nil || p != nil {
		t.Error("no zone:", p, err)
	}
	for _, zone := range []string{" ", "Z0123456789TEST"} {
		t.Setenv(config.DKIMZoneEnv, zone)
		refused("single tenant", "KYPOST_TENANCY")
	}
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", staffA)
	t.Setenv("KY_CELLS", oneCell)
	refused("no suffix", config.DKIMSuffixEnv)
	t.Setenv(config.DKIMSuffixEnv, testSuffix)
	t.Setenv(config.DomainResolverEnv, "resolver.test:53")
	refused("no file", DKIMCredentialsFile)
	write(good, 0o644)
	refused("a file others can read", DKIMCredentialsFile)
	for _, text := range []string{"", "AWS_ACCESS_KEY_ID=AKIDEXAMPLEEXAMPLE\n", good + good, "AWS_ACCESS_KEY_ID=AKIDEXAMPLEOTHER00\n" + good, good + "AWS_SESSION_TOKEN=x\n", "AWS_ACCESS_KEY_ID=\n" + good, good + "AWS_SECRET_ACCESS_KEY=\n", good + "\n", good + "=\n", strings.ReplaceAll(good, "=A", "= A"), good + strings.Repeat("\n", 1024)} {
		write(text, 0o600)
		refused("text "+text[:min(len(text), 20)], DKIMCredentialsFile)
	}
	write(good, 0o600)
	if p, err := LoadDKIMPublisher(dir); err != nil || p == nil { // customers' domains are off
		t.Error("not loaded:", p, err)
	}
	for _, zone := range []string{"z/1", " ", "Z0123456789TEST "} {
		t.Setenv(config.DKIMZoneEnv, zone)
		refused("malformed zone", config.DKIMZoneEnv)
	}
}
