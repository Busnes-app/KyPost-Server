package brand

import (
	"bytes"
	"os"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// The server and the SPA must not disagree about names (ky-ui brand spec §1.2).
func TestEmbeddedCopyMatchesFrontend(t *testing.T) {
	for name, raw := range map[string][]byte{"brand.json": kyProfile, "brand-krotri.json": hostedProfile} {
		synced, err := os.ReadFile("../../../frontend/src/ky-ui/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, synced) {
			t.Fatalf("backend/internal/brand/%s differs from frontend/src/ky-ui/%s; copy it again", name, name)
		}
	}
}

func TestValues(t *testing.T) {
	ky, hosted := load(false), load(true)
	for _, c := range [][2]string{
		{ky.Products["kypost"].Name, "KyPost"},
		{ky.Strings.EncryptedMailSubject, "[Encrypted] Email Sent by KyPost"},
		{hosted.Products["kypost"].Name, "Krotri Mail"},
		{hosted.Strings.EncryptedMailSubject, "[Encrypted] Email sent by Krotri Mail"},
	} {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[0], c[1])
		}
	}
}

// The build selects the profile: Krotri only in the hosted build, Ky in every other.
func TestBuildSelectsProfile(t *testing.T) {
	name, subject := "KyPost", "[Encrypted] Email Sent by KyPost"
	if config.HostedBuild {
		name, subject = "Krotri Mail", "[Encrypted] Email sent by Krotri Mail"
	}
	if Name() != name || EncryptedMailSubject() != subject {
		t.Fatalf("Name() = %q, EncryptedMailSubject() = %q", Name(), EncryptedMailSubject())
	}
}

// Only a web app titled with the build's name passes; a missing one fails too.
func TestCheckFrontend(t *testing.T) {
	dir := t.TempDir()
	if err := checkFrontend(dir, "Krotri Mail"); err == nil {
		t.Fatal("a missing web app passed")
	}
	if err := os.WriteFile(dir+"/index.html", []byte("<title>KyPost</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkFrontend(dir, "Krotri Mail"); err == nil {
		t.Fatal("the Ky web app passed as Krotri Mail")
	}
	if err := checkFrontend(dir, "KyPost"); err != nil {
		t.Fatal(err)
	}
}
