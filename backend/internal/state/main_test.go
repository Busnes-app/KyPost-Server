package state

import (
	"os"
	"testing"
)

// Sealing push secrets needs the master key; give every test a private SECRET_DIR.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kypost-state-secrets")
	if err != nil {
		panic(err)
	}
	os.Setenv("SECRET_DIR", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
