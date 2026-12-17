package users

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestWithCurrentUsersByIDsFiltersAndDeduplicates(t *testing.T) {
	ctx := context.Background()
	s, path := newCacheTestStore(t)
	var f usersFile
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 5)
	for i := range 5 {
		id := fmt.Sprintf("user-id-%d", i)
		f.Users = append(f.Users, User{
			ID:       id,
			Username: fmt.Sprintf("user-%d", i),
			Role:     RoleUser,
			Active:   true,
		})
		ids = append(ids, id)
	}
	updated, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatal(err)
	}

	// Single ID lookup returns only that account.
	var got []User
	if err := s.WithCurrentUsersByIDs(ctx, []string{ids[2], ids[2], ""}, func(all []User) error {
		got = all
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != ids[2] {
		t.Fatalf("single-ID snapshot: got %+v, want [%s]", got, ids[2])
	}

	// Multi-ID lookup returns only the requested accounts (ignoring unknown IDs).
	if err := s.WithCurrentUsersByIDs(ctx, []string{ids[0], ids[4], "missing"}, func(all []User) error {
		got = all
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("multi-ID snapshot: got %d users, want 2", len(got))
	}
	found := map[string]bool{got[0].ID: true, got[1].ID: true}
	if !found[ids[0]] || !found[ids[4]] {
		t.Fatalf("multi-ID snapshot returned wrong IDs: %+v", got)
	}

	// Empty ID list returns an empty slice cleanly.
	if err := s.WithCurrentUsersByIDs(ctx, nil, func(all []User) error {
		got = all
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("empty-ID snapshot: got %d users, want 0", len(got))
	}
}

func BenchmarkWithCurrentUsersByIDs(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	s, err := LoadOrMigrate(ctx, dir, filepath.Join(dir, "admin.env"))
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(dir, "users.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	var f usersFile
	if err := json.Unmarshal(raw, &f); err != nil {
		b.Fatal(err)
	}
	var target string
	for i := range 500 {
		id := fmt.Sprintf("bench-id-%04d", i)
		f.Users = append(f.Users, User{
			ID:       id,
			Username: fmt.Sprintf("bench-user-%04d", i),
			Role:     RoleUser,
			Active:   true,
		})
		if i == 250 {
			target = id
		}
	}
	updated, err := json.Marshal(f)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		b.Fatal(err)
	}

	b.Run("all", func(b *testing.B) {
		for b.Loop() {
			if err := s.WithCurrentUsers(ctx, func([]User) error { return nil }); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("by-id", func(b *testing.B) {
		ids := []string{target}
		for b.Loop() {
			if err := s.WithCurrentUsersByIDs(ctx, ids, func([]User) error { return nil }); err != nil {
				b.Fatal(err)
			}
		}
	})
}
