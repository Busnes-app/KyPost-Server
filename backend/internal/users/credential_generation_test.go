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

// A replica that predates the generation rewrites the record without the field,
// as its UPDATE of username, issuer, subject and record does: the column keeps
// the generation, so it is never lowered.
func TestCredentialGenerationSurvivesOlderReplicaWrite(t *testing.T) {
	a, b, db := accountStores(t)
	if _, err := a.CreateSSOUser("gen-old-admin", RoleAdmin, "", "", ""); err != nil {
		t.Fatal(err)
	}
	u, err := a.CreateSSOUser("gen-old", RoleUser, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if u, err = a.SetRole(u.ID, RoleAdmin); err != nil || u.CredentialGeneration != 1 || !u.CredentialCleanupPending {
		t.Fatalf("promotion: generation %d pending %v (%v)", u.CredentialGeneration, u.CredentialCleanupPending, err)
	}
	var raw []byte
	if err := db.QueryRow(`SELECT record FROM accounts WHERE id=?`, u.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	delete(record, "credentialGeneration")
	delete(record, "credentialCleanupPending")
	old, _ := json.Marshal(record)
	if _, err := db.Exec(`UPDATE accounts SET record=? WHERE id=?`, old, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := b.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CredentialGeneration != 1 {
		t.Fatalf("after an older replica's write the generation reads %d, want 1", got.CredentialGeneration)
	}
}

// Releasing a restore hold raises the generation of every account it demotes or
// deactivates, in the same write, and owes their clean-up.
func TestRestoreReleaseRaisesGeneration(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	demoted, err := s.Create(ctx, "release-admin", "release-admin-password", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := s.Create(ctx, "release-user", "release-user-password", RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeactivateForRestoreRelease(ctx, func([]User) ([]string, []string, func(), error) {
		return []string{gone.ID}, []string{demoted.ID}, nil, nil
	}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{demoted.ID, gone.ID} {
		u, err := s.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if u.CredentialGeneration != 1 || !u.CredentialCleanupPending {
			t.Fatalf("%s: generation %d pending %v", u.Username, u.CredentialGeneration, u.CredentialCleanupPending)
		}
	}
}
