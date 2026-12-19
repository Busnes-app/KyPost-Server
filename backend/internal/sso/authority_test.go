//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

// A lifecycle-only write reads the ledger never, so a broken ledger does not
// stop logouts, as before the seam.
func TestAuthorityLifecycleWriteIgnoresLedger(t *testing.T) {
	f := newAddressFixture(t, "one")
	editLedgerForTest(t, f.life, func(l *nativeLedger) {
		x := l.Addresses["one@example.test"]
		x.History = nil // breaks validHistory
		l.Addresses["one@example.test"] = x
	})
	until := time.Now().Add(time.Hour)
	if _, fresh, err := f.life.RecordLogout("client", oidcverify.LogoutClaims{Issuer: nativeIssuer, Subject: "one", JWTID: "jti", IssuedAt: time.Now()}, until); err != nil || !fresh {
		t.Fatal("logout refused on a broken ledger", fresh, err)
	}
	if _, err := f.life.NativeAddress("one@example.test"); err == nil {
		t.Fatal("broken ledger read as an address")
	}
	// Per-row validation (finding H3): other owners' reads still work, the
	// whole-ledger reads refuse.
	if _, err := f.life.NativeMailboxesOf(""); err != nil {
		t.Fatal("unrelated read refused", err)
	}
	if _, err := f.life.NativeMailboxes(); err == nil {
		t.Fatal("broken ledger read whole")
	}
}

// The point reads answer exactly what the whole-ledger reads answer.
func TestAuthorityPointReadsMatchWholeReads(t *testing.T) {
	ctx := context.Background()
	f := newAddressFixture(t, "one", "two")
	one := f.ids["one"]
	if _, err := f.life.AddNativeAlias(ctx, f.root, one, "sales@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.CreateNativeMailbox(ctx, f.root, one, "box@example.test"); err != nil {
		t.Fatal(err)
	}
	all, err := f.life.NativeAddresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"one@example.test", "sales@example.test", "box@example.test", "absent@example.test"} {
		if x, err := f.life.NativeAddress(address); err != nil || x != all[address] {
			t.Fatal(address, x, all[address], err)
		}
	}
	boxes, err := f.life.NativeMailboxes()
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{one, f.ids["two"], "nobody", ""} {
		want := []NativeMailbox{}
		for _, m := range boxes {
			if m.User == user {
				want = append(want, m)
			}
		}
		if got, err := f.life.NativeMailboxesOf(user); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(user, got, want, err)
		}
	}
}

// The discovery read is NativeMailboxes without addresses, on both backends,
// and a primary mailbox that is not its account's has no storage.
func TestAuthorityMailboxesMatchNativeMailboxes(t *testing.T) {
	f := v3Fixture(t)
	check := func(life *LifecycleStore, n int) {
		t.Helper()
		want, err := life.NativeMailboxes()
		if err != nil || len(want) != n {
			t.Fatal(want, err)
		}
		for i := range want {
			if want[i].Dir == "" {
				t.Fatal("fixture mailbox without storage", want[i])
			}
			want[i].Addresses = nil
		}
		if got, err := life.NativeMailboxesWithoutAddresses(); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%v %v\nwant %v", got, err, want)
		}
	}
	check(f.life, 3)
	if err := ssotest.DamageAuthority(f.config, "UPDATE accounts SET primary_mailbox = 'elsewhere' WHERE subject = 'two'"); err != nil {
		t.Fatal(err)
	}
	got, err := f.life.NativeMailboxesWithoutAddresses()
	if err != nil {
		t.Fatal(err)
	}
	unowned := 0
	for _, m := range got {
		if m.User == "elsewhere" {
			unowned++
			if m.Dir != "" {
				t.Fatal("unowned primary mailbox listed with storage", m)
			}
		}
	}
	if unowned != 1 {
		t.Fatal("damage did not apply", got)
	}
	if err := ssotest.DamageAuthority(f.config, "UPDATE meta SET value = '0' WHERE key = 'initialized'"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.NativeMailboxesWithoutAddresses(); !errors.Is(err, ErrNativeProvisioning) {
		t.Fatal("ledger rows behind an unset flag listed", err)
	}
	g := v3Fixture(t)
	writeV2ForTest(t, g.config)
	check(NewLifecycleStore(g.config).staged(), 3)
}

func TestAuthorityFixturePaths(t *testing.T) {
	s := NewLifecycleStore(t.TempDir())
	dir := filepath.Dir(s.path)
	if ssotest.LifecyclePath(dir) != s.path || ssotest.LedgerPath(dir) != s.nativePath() || ssotest.DirectoryLockPath(dir) != s.path+".lock" {
		t.Fatal("ssotest authority paths drifted from the JSON backend")
	}
}

// A v1 account key without the issuer separator migrates byte for byte as
// persistNative wrote it: writeNative puts the stored key, never a re-join.
func TestAuthorityMigrationKeepsLegacyAccountKey(t *testing.T) {
	ctx := context.Background()
	config, keyPath, _ := v1Fixture(t)
	path := filepath.Join(config, nativeProvisioningFile)
	v1, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(v1), `\u0000one"`) != 1 {
		t.Fatal("fixture key not found")
	}
	v1 = []byte(strings.Replace(string(v1), `\u0000one"`, `one"`, 1))
	if err := os.WriteFile(path, v1, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateNative(ctx, config, keyPath); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The pre-seam write: the whole rendered ledger, persisted as is.
	life := NewLifecycleStore(config).staged()
	f, err := life.migratedNativeLedger(v1)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := life.load()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(t.TempDir(), "want.json")
	if err := fsutil.PersistJSONFile(want, f.ledger(lifecycle.Directory)); err != nil {
		t.Fatal(err)
	}
	wantRaw, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantRaw) || !strings.Contains(string(got), nativeIssuer+`one"`) {
		t.Fatalf("legacy key bytes changed:\n%s\nwant\n%s", got, wantRaw)
	}
}

// SetInitialized after PutLifecycle would write the flag before the put
// lifecycle; it is refused.
func TestAuthoritySetInitializedAfterPutLifecycle(t *testing.T) {
	life := NewLifecycleStore(t.TempDir()).staged() // the JSON backend
	err := life.update(func(w authorityWriter) error {
		life, err := w.Lifecycle()
		if err != nil {
			return err
		}
		if err := w.PutLifecycle(life); err != nil {
			return err
		}
		return w.SetInitialized()
	})
	if !errors.Is(err, errAuthorityOrder) {
		t.Fatal("SetInitialized after PutLifecycle", err)
	}
}

// MarkRoutesPending needs a ledger to find the state root in.
func TestAuthorityMarkRoutesPendingNeedsLedger(t *testing.T) {
	life := NewLifecycleStore(t.TempDir()).staged() // the JSON backend
	err := life.update(func(w authorityWriter) error {
		return w.MarkRoutesPending(map[string]int64{"one@example.test": 1})
	})
	if !errors.Is(err, errAuthorityOrder) {
		t.Fatal("MarkRoutesPending without a ledger", err)
	}
	err = life.update(func(w authorityWriter) error {
		if _, _, err := w.Snapshot(); err != nil {
			return err
		}
		return w.MarkRoutesPending(map[string]int64{})
	})
	if err != nil {
		t.Fatal("MarkRoutesPending after Snapshot", err)
	}
}

// Lifecycle hands out copies: a caller's edit reaches later reads, and the
// file, only through PutLifecycle.
func TestAuthorityLifecycleEditsOnlyByPut(t *testing.T) {
	f := newAddressFixture(t, "one")
	key := directoryKey(nativeIssuer, "one")
	err := f.life.update(func(w authorityWriter) error {
		life, err := w.Lifecycle()
		if err != nil {
			return err
		}
		life.Directory[key] = DirectoryState{Revision: 99}
		life.SignOns["jti"] = 1
		if life.RecoveryFloors == nil {
			life.RecoveryFloors = map[string]int64{}
		}
		life.RecoveryFloors[key] = 7
		if d, _, err := w.Directory(nativeIssuer, "one"); err != nil || d.Revision == 99 {
			t.Fatal("unput edit seen by Directory", d.Revision, err)
		}
		again, err := w.Lifecycle()
		if err != nil || again.Directory[key].Revision == 99 || again.SignOns["jti"] != 0 || again.RecoveryFloors[key] != 0 {
			t.Fatal("unput edit seen by Lifecycle", err)
		}
		if err := w.PutLifecycle(life); err != nil {
			return err
		}
		life.SignOns["late"] = 2 // after the put: not written
		put, err := w.Lifecycle()
		if err != nil || put.Directory[key].Revision != 99 || put.SignOns["late"] != 0 {
			t.Fatal("put not seen, or a post-put edit seen", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := f.life.load()
	if err != nil || after.Directory[key].Revision != 99 || after.SignOns["jti"] != 1 || after.SignOns["late"] != 0 || after.RecoveryFloors[key] != 7 {
		t.Fatal("written lifecycle", err)
	}
}

// TestJSONAuthorityCrashBetweenLedgerAndLifecycleConvergesOnRetry injects a
// failure between persisting native-provisioning.json and sso-lifecycle.json
// on the JSON (files) backend, and proves that the recovery marker converges
// both files atomically on retry so the native ledger entry exists and the
// event is applied exactly once.
func TestJSONAuthorityCrashBetweenLedgerAndLifecycleConvergesOnRetry(t *testing.T) {
	f := v3Fixture(t)
	writeV2ForTest(t, f.config)
	life := NewLifecycleStore(f.config).staged()
	key := directoryKey(nativeIssuer, "one")

	beforeLedger, err := life.loadNative()
	if err != nil {
		t.Fatal(err)
	}
	beforeAcc, ok := beforeLedger.Accounts[key]
	if !ok {
		t.Fatalf("missing initial native account for %s", key)
	}
	beforeAddr, ok := beforeLedger.stored.Addresses[beforeAcc.Address]
	if !ok || beforeAddr.State != "active" {
		t.Fatalf("unexpected initial native address %q: %+v (ok=%v)", beforeAcc.Address, beforeAddr, ok)
	}
	nextRev := beforeAcc.Revision + 1
	inactive := false
	user := DirectoryUser{
		Schemas:    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		ID:         "one",
		ExternalID: "one",
		UserName:   "one",
		Active:     &inactive,
	}
	user.Meta.Version = fmt.Sprintf(`W/"%d"`, nextRev)
	ev := syncauth.Event{ID: "ev-json-atomic-crash", Type: "user.deleted", At: time.Now()}
	digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))

	injected := errors.New("injected crash after ledger write")
	jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
	t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })

	applyCount := 0
	_, err = life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) {
		applyCount++
		return true, nil
	})
	if !errors.Is(err, injected) {
		t.Fatalf("first apply err = %v, want injected error", err)
	}
	if applyCount != 1 {
		t.Fatalf("applyCount after first attempt = %d, want 1", applyCount)
	}
	commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)
	if _, statErr := os.Stat(commitPath); statErr != nil {
		t.Fatalf("expected recovery marker %s after mid-commit failure: %v", commitPath, statErr)
	}

	// Clear fault and retry the exact same event: the recovery marker finishes
	// sso-lifecycle.json before reading, so both files match and the event is
	// applied exactly once.
	jsonAuthorityAfterLedgerWriteHook = nil
	status, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) {
		applyCount++
		return true, nil
	})
	if err != nil {
		t.Fatalf("retry err = %v, want nil", err)
	}
	if status != DirectoryAlreadyApplied {
		t.Fatalf("retry status = %q, want %q", status, DirectoryAlreadyApplied)
	}
	if applyCount != 1 {
		t.Fatalf("applyCount after retry = %d, want 1 (applied exactly once)", applyCount)
	}
	if _, statErr := os.Stat(commitPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("recovery marker not cleaned up: %v", statErr)
	}

	dirState, known, err := life.Directory(nativeIssuer, "one")
	if err != nil || !known || dirState.Revision != nextRev || dirState.Active || dirState.EventID != ev.ID {
		t.Fatalf("post-retry directory state = %+v (known=%v err=%v), want rev=%d active=false event=%s", dirState, known, err, nextRev, ev.ID)
	}
	afterLedger, err := life.loadNative()
	if err != nil {
		t.Fatal(err)
	}
	afterAcc, ok := afterLedger.Accounts[key]
	if !ok || afterAcc.Address != beforeAcc.Address {
		t.Fatalf("post-retry native ledger account missing: %+v (ok=%v)", afterAcc, ok)
	}
	afterAddr, ok := afterLedger.stored.Addresses[beforeAcc.Address]
	if !ok || afterAddr.State != "disabled" || afterAddr.Generation != beforeAddr.Generation+1 {
		t.Fatalf("post-retry native ledger address %q = %+v (ok=%v), want state=disabled gen=%d", beforeAcc.Address, afterAddr, ok, beforeAddr.Generation+1)
	}
}

// TestJSONAuthorityCommitRecoveryRelocatedAndStale verifies that a pending
// commit marker recovers inside a relocated (restored) directory, and that
// stale markers (older than current files, beside v3 authority, or corrupt)
// are cleaned up without rolling back newer state or wedging reads/migrations.
func TestJSONAuthorityCommitRecoveryRelocatedAndStale(t *testing.T) {
	t.Run("relocated-directory-recovers-in-place", func(t *testing.T) {
		f := v3Fixture(t)
		writeV2ForTest(t, f.config)
		life := NewLifecycleStore(f.config).staged()
		key := directoryKey(nativeIssuer, "one")
		beforeLedger, err := life.loadNative()
		if err != nil {
			t.Fatal(err)
		}
		nextRev := beforeLedger.Accounts[key].Revision + 1
		inactive := false
		user := DirectoryUser{
			Schemas:    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
			ID:         "one",
			ExternalID: "one",
			UserName:   "one",
			Active:     &inactive,
		}
		user.Meta.Version = fmt.Sprintf(`W/"%d"`, nextRev)
		ev := syncauth.Event{ID: "ev-relocate-crash", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))

		injected := errors.New("injected crash")
		jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
		t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		jsonAuthorityAfterLedgerWriteHook = nil

		// Copy config files to a completely different directory (simulating restore).
		relocated := filepath.Join(t.TempDir(), "restored-config")
		if err := os.MkdirAll(relocated, 0o700); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(f.config)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(f.config, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(relocated, e.Name()), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		origCommitRaw, err := os.ReadFile(filepath.Join(f.config, JSONAuthorityCommitFile))
		if err != nil {
			t.Fatal(err)
		}

		// Reading the relocated store recovers inside relocated without touching f.config.
		relocatedLife := NewLifecycleStore(relocated).staged()
		dirState, known, err := relocatedLife.Directory(nativeIssuer, "one")
		if err != nil || !known || dirState.Revision != nextRev || dirState.Active || dirState.EventID != ev.ID {
			t.Fatalf("relocated directory state = %+v (known=%v err=%v), want rev=%d active=false", dirState, known, err, nextRev)
		}
		if _, err := os.Stat(filepath.Join(relocated, JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("relocated marker should be removed, err = %v", err)
		}
		if afterOrig, err := os.ReadFile(filepath.Join(f.config, JSONAuthorityCommitFile)); err != nil || !bytes.Equal(afterOrig, origCommitRaw) {
			t.Fatalf("recovery in relocated dir touched original dir: err=%v", err)
		}

		// MigrateAuthority on the original torn dir also recovers cleanly instead of wedging.
		if _, err := MigrateAuthority(context.Background(), f.config); err != nil {
			t.Fatalf("MigrateAuthority with pending commit marker failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(f.config, JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("marker should be removed after MigrateAuthority, err = %v", err)
		}
	})

	t.Run("stale-older-marker-does-not-rollback-newer-state", func(t *testing.T) {
		f := v3Fixture(t)
		writeV2ForTest(t, f.config)
		life := NewLifecycleStore(f.config).staged()
		key := directoryKey(nativeIssuer, "one")
		beforeLedger, err := life.loadNative()
		if err != nil {
			t.Fatal(err)
		}
		rev1 := beforeLedger.Accounts[key].Revision + 1
		inactive := false
		user1 := DirectoryUser{
			Schemas:    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
			ID:         "one",
			ExternalID: "one",
			UserName:   "one",
			Active:     &inactive,
		}
		user1.Meta.Version = fmt.Sprintf(`W/"%d"`, rev1)
		ev1 := syncauth.Event{ID: "ev-stale-1", Type: "user.deleted", At: time.Now()}
		digest1 := EventDigest(ev1.Type, []byte(`{"id":"one","active":false}`))

		injected := errors.New("injected crash rev1")
		jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
		t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev1, user1, digest1, func() (bool, error) { return true, nil }); !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		jsonAuthorityAfterLedgerWriteHook = nil
		staleMarker, err := os.ReadFile(filepath.Join(f.config, JSONAuthorityCommitFile))
		if err != nil {
			t.Fatal(err)
		}

		// Finish rev1 and advance to rev2 (active=true).
		active := true
		user2 := DirectoryUser{
			Schemas:    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
			ID:         "one",
			ExternalID: "one",
			UserName:   "one",
			Active:     &active,
		}
		user2.Meta.Version = fmt.Sprintf(`W/"%d"`, rev1+1)
		ev2 := syncauth.Event{ID: "ev-stale-2", Type: "user.updated", At: time.Now()}
		digest2 := EventDigest(ev2.Type, []byte(`{"id":"one","active":true}`))
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev2, user2, digest2, func() (bool, error) { return true, nil }); err != nil {
			t.Fatalf("rev2 apply: %v", err)
		}

		// Re-plant the stale rev1 marker (simulating a stale marker on a restored volume).
		if err := os.WriteFile(filepath.Join(f.config, JSONAuthorityCommitFile), staleMarker, 0o600); err != nil {
			t.Fatal(err)
		}
		dirState, known, err := life.Directory(nativeIssuer, "one")
		if err != nil || !known || dirState.Revision != rev1+1 || !dirState.Active || dirState.EventID != ev2.ID {
			t.Fatalf("stale marker rolled back newer state: got %+v (known=%v err=%v), want rev=%d active=true", dirState, known, err, rev1+1)
		}
		if _, err := os.Stat(filepath.Join(f.config, JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale marker not removed: %v", err)
		}
	})

	t.Run("stale-marker-beside-v3-or-corrupt-does-not-wedge", func(t *testing.T) {
		// Stale marker beside v3 authority leaves stubs intact and removes marker.
		f := v3Fixture(t)
		lifeStubBefore, err := os.ReadFile(filepath.Join(f.config, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}
		commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)
		staleJSON := []byte(`{"ledger":"eyJ2ZXJzaW9uIjoyfQ==","life":"e30="}`)
		if err := os.WriteFile(commitPath, staleJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, v, err := NewLifecycleStore(f.config).historicalAuthority(); err != nil || v != 3 {
			t.Fatalf("v3 historicalAuthority with stale marker = v%d err=%v, want v3 nil", v, err)
		}
		if _, err := os.Stat(commitPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale marker beside v3 not removed: %v", err)
		}
		if lifeStubAfter, err := os.ReadFile(filepath.Join(f.config, "sso-lifecycle.json")); err != nil || !bytes.Equal(lifeStubBefore, lifeStubAfter) {
			t.Fatalf("v3 lifecycle stub modified by stale marker: err=%v", err)
		}

		// Corrupt marker beside intact v2 files removes marker without wedging.
		f2 := v3Fixture(t)
		writeV2ForTest(t, f2.config)
		corruptPath := filepath.Join(f2.config, JSONAuthorityCommitFile)
		if err := os.WriteFile(corruptPath, []byte(`{corrupt`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, known, err := NewLifecycleStore(f2.config).staged().Directory(nativeIssuer, "one"); err != nil || !known {
			t.Fatalf("corrupt marker wedged intact v2 store: known=%v err=%v", known, err)
		}
		if _, err := os.Stat(corruptPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt marker not removed: %v", err)
		}
	})
}
