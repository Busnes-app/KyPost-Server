package sso

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

const releaseIssuer = "https://idp.example"

func releaseResource(t *testing.T, revision int64, active bool) (DirectoryUser, string) {
	t.Helper()
	u := DirectoryUser{Schemas: []string{scimUserSchema}, ID: "subject", ExternalID: "subject", UserName: "subject", Active: &active}
	u.Meta.Version = fmt.Sprintf(`W/"%d"`, revision)
	raw, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	return u, EventDigest("user.updated", raw)
}

func TestReleaseFloorsAreMonotonicAndDurable(t *testing.T) {
	dir := t.TempDir()
	s := NewLifecycleStore(dir)
	record := func(rev int64, active bool) {
		t.Helper()
		if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": {Revision: rev, Active: active}}); err != nil {
			t.Fatal(err)
		}
	}
	record(5, true)
	record(5, false) // disagreement at one revision keeps inactive
	record(5, true)
	record(3, true) // lower never replaces
	for _, bad := range []map[string]NativeReleaseFloor{{"subject": {Revision: 0}}, {"bad subject": {Revision: 9}}} {
		if err := s.RecordNativeReleaseFloors(releaseIssuer, bad); !errors.Is(err, ErrNativeRecovery) {
			t.Fatal("invalid floor accepted", bad, err)
		}
	}
	// A fresh store is a restart: the floor lives in sso-lifecycle.json.
	f, err := NewLifecycleStore(dir).load()
	if err != nil {
		t.Fatal(err)
	}
	if got := f.ReleaseFloors[directoryKey(releaseIssuer, "subject")]; got != (NativeReleaseFloor{Revision: 5}) {
		t.Fatalf("floor = %+v", got)
	}
}

// The webhook shares applyDirectory: a stale activation is a conflict even
// though it is newer than the retained row; a queued deactivation applies.
func TestReleaseFloorRefusesStaleDirectoryEvents(t *testing.T) {
	s := NewLifecycleStore(t.TempDir())
	if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": {Revision: 2}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rev    int64
		active bool
		want   error
	}{{2, true, ErrDirectoryConflict}, {2, false, nil}, {3, true, nil}} {
		rev, want := c.rev, c.want
		u, digest := releaseResource(t, rev, c.active)
		applied := false
		ev := syncauth.Event{ID: fmt.Sprintf("event-%d-%v", rev, c.active), Type: "user.updated", At: time.Now()}
		_, err := s.ApplyDirectoryUser(releaseIssuer, ev, u, digest, func() (bool, error) { applied = true; return false, nil })
		if !errors.Is(err, want) || applied != (want == nil) {
			t.Fatalf("revision %d: applied=%v err=%v", rev, applied, err)
		}
	}
}

// Backups seal sso-lifecycle.json; a corrupt floor must not restore as a
// silently ineffective one.
func TestReleaseFloorSnapshotValidation(t *testing.T) {
	dir := t.TempDir()
	s := NewLifecycleStore(dir)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": {Revision: 2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateNativeSnapshot(state, nil); err != nil {
		t.Fatal("valid floor refused:", err)
	}
	for _, floors := range []map[string]NativeReleaseFloor{
		{directoryKey(releaseIssuer, "subject"): {Revision: 0}},
		{"no-separator": {Revision: 2}},
	} {
		if err := s.persistLifecycle(lifecycleFile{ReleaseFloors: floors}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ValidateNativeSnapshot(state, nil); !errors.Is(err, ErrNativeProvisioning) {
			t.Fatal("malformed floor accepted", floors, err)
		}
	}
}

// Only active state that predates the evidence, or contradicts it at the same
// revision, is refused.
func TestReleaseFloorPredicate(t *testing.T) {
	for _, c := range []struct {
		floor  NativeReleaseFloor
		rev    int64
		active bool
		refuse bool
	}{
		{NativeReleaseFloor{5, true}, 4, true, true},
		{NativeReleaseFloor{5, true}, 5, true, false},
		{NativeReleaseFloor{5, true}, 6, true, false},
		{NativeReleaseFloor{5, false}, 5, true, true},
		{NativeReleaseFloor{5, false}, 6, true, false},
		{NativeReleaseFloor{5, false}, 4, false, false},
		{NativeReleaseFloor{5, false}, 5, false, false},
	} {
		s := NewLifecycleStore(t.TempDir())
		if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": c.floor}); err != nil {
			t.Fatal(err)
		}
		err := s.CheckNativeReleaseFloor(releaseIssuer, "subject", DirectoryState{Revision: c.rev, Active: c.active})
		if errors.Is(err, ErrNativeReleaseFloor) != c.refuse || err != nil && !c.refuse {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// The point read answers as the whole-lifecycle read did: in the JSON files, in the
// authority database (SQLite or PostgreSQL) and inside a write that already put a record.
func TestReleaseFloorPointRead(t *testing.T) {
	for name, s := range map[string]*LifecycleStore{
		"json":     NewLifecycleStore(t.TempDir()).staged(),
		"database": NewLifecycleStore(t.TempDir()),
	} {
		t.Run(name, func(t *testing.T) {
			active := DirectoryState{Revision: 5, Active: true}
			check := func(subject string, want error) {
				t.Helper()
				if err := s.CheckNativeReleaseFloor(releaseIssuer, subject, active); !errors.Is(err, want) || want == nil && err != nil {
					t.Fatalf("%s: %v, want %v", subject, err, want)
				}
			}
			check("subject", nil) // nothing recorded yet
			if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": {Revision: 5}, "other": {Revision: 5, Active: true}}); err != nil {
				t.Fatal(err)
			}
			check("subject", ErrNativeReleaseFloor)
			check("other", nil)
			check("absent", nil)
			if err := s.CheckNativeReleaseFloor("https://other.example", "subject", active); err != nil {
				t.Fatal("another issuer's floor applied:", err)
			}
			if err := s.update(func(w authorityWriter) error {
				f, err := w.Lifecycle()
				if err != nil {
					return err
				}
				f.ReleaseFloors[directoryKey(releaseIssuer, "subject")] = NativeReleaseFloor{Revision: 9}
				if err := w.PutLifecycle(f); err != nil {
					return err
				}
				if floor, ok, err := w.ReleaseFloor(releaseIssuer, "subject"); err != nil || !ok || floor.Revision != 9 {
					t.Errorf("floor put in this write read back as %+v %v %v", floor, ok, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An unreadable floor or store is an error, never "no floor".
func TestReleaseFloorDamageRefuses(t *testing.T) {
	for _, c := range []struct {
		damage string
		want   error
	}{
		{"UPDATE release_floors SET value = 'damaged'", ErrNativeProvisioning},
		{"UPDATE meta SET value = '2' WHERE key = 'format'", ErrNativeMigration},
	} {
		dir := t.TempDir()
		s := NewLifecycleStore(dir)
		if err := s.RecordNativeReleaseFloors(releaseIssuer, map[string]NativeReleaseFloor{"subject": {Revision: 5}}); err != nil {
			t.Fatal(err)
		}
		if err := ssotest.DamageAuthority(dir, c.damage); err != nil {
			t.Fatal(err)
		}
		if _, err := s.load(); !errors.Is(err, c.want) {
			t.Fatalf("%s: the whole read answered %v, want %v", c.damage, err, c.want)
		}
		if err := s.CheckNativeReleaseFloor(releaseIssuer, "subject", DirectoryState{Revision: 5, Active: true}); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.damage, err, c.want)
		}
	}
}
