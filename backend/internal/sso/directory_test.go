package sso

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHasAdminRole(t *testing.T) {
	cases := map[string]bool{
		`["kypost.admin"]`:                                true,
		`[{"value":"kypost.admin","primary":true}]`:       true,
		`["notes.admin",{"value":"kypost.user"},"admin"]`: false,
		`["KYPOST.ADMIN"]`:                                false,
		`[]`:                                              false,
		`null`:                                            false,
		`"kypost.admin"`:                                  false,
		`[42,{"name":"kypost.admin"}]`:                    false,
	}
	for raw, want := range cases {
		if got := HasAdminRole(json.RawMessage(raw)); got != want {
			t.Errorf("HasAdminRole(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestDirectoryUserRevision(t *testing.T) {
	valid := func() DirectoryUser {
		active := true
		u := DirectoryUser{Schemas: []string{scimUserSchema}, ID: "sub", ExternalID: "sub", UserName: "sub", Active: &active}
		u.Meta.Version = `W/"7"`
		return u
	}
	if n, err := valid().Revision("user.updated"); err != nil || n != 7 {
		t.Fatalf("valid: %d %v", n, err)
	}
	inactive := valid()
	*inactive.Active = false
	inactive.UserName = ""
	if _, err := inactive.Revision("user.deleted"); err != nil {
		t.Errorf("an inactive deletion without a userName is valid: %v", err)
	}

	bad := map[string]func(u *DirectoryUser){
		"strong etag":   func(u *DirectoryUser) { u.Meta.Version = `"7"` },
		"zero":          func(u *DirectoryUser) { u.Meta.Version = `W/"0"` },
		"padded":        func(u *DirectoryUser) { u.Meta.Version = `W/"07"` },
		"no schema":     func(u *DirectoryUser) { u.Schemas = nil },
		"control in id": func(u *DirectoryUser) { u.ID, u.ExternalID = "a\x00b", "a\x00b" },
		"externalId":    func(u *DirectoryUser) { u.ExternalID = "other" },
		"no active":     func(u *DirectoryUser) { u.Active = nil },
		"padded name":   func(u *DirectoryUser) { u.UserName = " x" },
	}
	for name, mutate := range bad {
		u := valid()
		mutate(&u)
		if _, err := u.Revision("user.updated"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := valid().Revision("user.deleted"); err == nil {
		t.Error("an active deletion was accepted")
	}
	if _, err := valid().Revision("group.created"); err == nil {
		t.Error("an unsupported event type was accepted")
	}
}

func TestDirectoryDesiredResourceSurvivesRetryAndFailure(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "opens, replaces or damages the SQLite file itself")
	dir := t.TempDir()
	store := NewLifecycleStore(dir)
	active := true
	resource := DirectoryUser{Schemas: []string{scimUserSchema}, ID: "subject", ExternalID: "subject", UserName: "name", Active: &active}
	resource.Meta.Version = `W/"1"`
	resource.Emails = append(resource.Emails, struct {
		Value   string `json:"value"`
		Type    string `json:"type,omitempty"`
		Primary bool   `json:"primary"`
	}{"primary@example.test", "", true})
	ev := syncauth.Event{ID: "one", Type: "user.created", At: time.Now()}
	applied := 0
	apply := func() (bool, error) { applied++; return false, nil }
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-one", apply); err != nil {
		t.Fatal(err)
	}
	store = NewLifecycleStore(dir)
	verify := func(revision int64, address string) {
		t.Helper()
		st, ok, err := store.Directory("https://idp.example", resource.ID)
		if err != nil || !ok || st.Revision != revision || st.Resource == nil || st.Resource.Email() != address {
			t.Fatalf("desired resource: %+v %v", st, err)
		}
	}
	verify(1, "primary@example.test")
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-one", apply); err != nil || applied != 1 {
		t.Fatal("retry reapplied resource", err)
	}
	resource.Meta.Version = `W/"2"`
	resource.Emails[0].Value = "new@example.test"
	ev.ID = "two"
	ev.Type = "user.updated"
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-two", func() (bool, error) { return false, errors.New("failed account change") }); err == nil {
		t.Fatal("failed callback acknowledged")
	}
	verify(1, "primary@example.test")
	db := filepath.Join(filepath.Dir(store.path), NativeAuthorityFile)
	backup := db + ".saved"
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-two", func() (bool, error) {
		return false, os.Rename(db, backup) // gone before the ledger's write
	}); err == nil {
		t.Fatal("failed persistence acknowledged")
	}
	if err := os.Rename(backup, db); err != nil {
		t.Fatal(err)
	}
	// Replace the database under an open transaction: its commit must refuse
	// (the os.SameFile check).
	if err := store.authority().Update(context.Background(), func(w authorityWriter) error {
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		if err := os.Rename(db, backup); err != nil {
			return err
		}
		if err := os.WriteFile(db, mustRead(t, backup), 0600); err != nil {
			return err
		}
		return w.PutLifecycle(f)
	}); err == nil {
		t.Fatal("a write to a replaced database acknowledged")
	}
	if err := os.Rename(backup, db); err != nil {
		t.Fatal(err)
	}
	verify(1, "primary@example.test")
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-two", apply); err != nil {
		t.Fatal(err)
	}
	verify(2, "new@example.test")
	ev.ID = "stale"
	resource.Meta.Version = `W/"1"`
	if _, err := store.ApplyDirectoryUser("https://idp.example", ev, resource, "digest-one", apply); !errors.Is(err, ErrDirectoryConflict) {
		t.Fatal("stale resource admitted", err)
	}
	verify(2, "new@example.test")
	ev.ID = "three"
	if _, err := store.ApplyDirectory("https://idp.example", ev, resource.ID, 3, "digest-three", false, apply); err != nil {
		t.Fatal(err)
	}
	st, _, err := store.Directory("https://idp.example", resource.ID)
	if err != nil || st.Resource != nil || st.Active {
		t.Fatal("compatibility event retained stale resource", err)
	}
}
