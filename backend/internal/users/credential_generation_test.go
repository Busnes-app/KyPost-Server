package users

import (
	"context"
	"encoding/json"
	"testing"
)

// checkGenerations runs the generation rules on a and reads them back through b
// (the same store in file mode, another replica in table mode).
func checkGenerations(t *testing.T, a, b *Store, id string) {
	t.Helper()
	gen := func() uint64 {
		t.Helper()
		u, err := b.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		return u.CredentialGeneration
	}
	steps := []struct {
		name string
		do   func() error
		want uint64
	}{
		{"same role", func() error { _, err := a.SetRole(id, RoleUser); return err }, 0},
		{"unrelated write", func() error { _, err := a.ClearMustChangePassword(id); return err }, 0},
		{"promotion", func() error { _, err := a.SetRole(id, RoleAdmin); return err }, 1},
		{"demotion", func() error { _, err := a.SetRole(id, RoleUser); return err }, 2},
		{"deactivation", func() error { _, err := a.Deactivate(id); return err }, 3},
		{"repeated deactivation", func() error { _, err := a.Deactivate(id); return err }, 3},
		{"reactivation", func() error { _, err := a.Reactivate(id); return err }, 3},
	}
	for _, step := range steps {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := gen(); got != step.want {
			t.Fatalf("%s: generation %d, want %d", step.name, got, step.want)
		}
	}
}

func TestCredentialGenerationFileMode(t *testing.T) {
	s := newTestStore(t)
	u, err := s.Create(context.Background(), "gen-file", "gen-file-password-long", RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if u.CredentialGeneration != 0 {
		t.Fatalf("a new account starts at %d", u.CredentialGeneration)
	}
	checkGenerations(t, s, s, u.ID)
}

// Table mode: the generation is written in the account row with the role, and
// the other replica reads it; a row without the field reads as 0.
func TestCredentialGenerationTableMode(t *testing.T) {
	a, b, db := accountStores(t)
	// Table mode has no bootstrap administrator; one more keeps the demotion legal.
	if _, err := a.CreateSSOUser("gen-other-admin", RoleAdmin, "", "", ""); err != nil {
		t.Fatal(err)
	}
	u, err := a.CreateSSOUser("gen-table", RoleUser, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	checkGenerations(t, a, b, u.ID)
	var raw string
	if err := db.QueryRow(`SELECT record FROM accounts WHERE id=?`, u.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || stored["credentialGeneration"] != float64(3) {
		t.Fatalf("stored record generation = %v (%v)", stored["credentialGeneration"], err)
	}
}
