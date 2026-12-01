package brand

import (
	"bytes"
	"os"
	"testing"
)

// The server and the SPA must not disagree about names (ky-ui brand spec §1.2).
func TestEmbeddedCopyMatchesFrontend(t *testing.T) {
	synced, err := os.ReadFile("../../../frontend/src/ky-ui/brand.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, synced) {
		t.Fatal("backend/internal/brand/brand.json differs from frontend/src/ky-ui/brand.json; copy it again")
	}
}

func TestValues(t *testing.T) {
	for got, want := range map[string]string{
		Name():                 "Zentri.me Mail",
		EncryptedMailSubject(): "[Encrypted] Email sent by Zentri.me Mail",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
