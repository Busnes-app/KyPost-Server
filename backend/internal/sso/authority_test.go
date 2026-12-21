//go:build linux

package sso

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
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

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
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

func setupJSONAuthorityCommitSecretForTest(t *testing.T) {
	t.Helper()
	t.Setenv("SECRET_DIR", t.TempDir())
	t.Setenv("TOTP_SECRET_KEY_FILE", "")
	t.Setenv("PAIRING_SECRET", "test-pairing-secret-outside-backup-0123456789abcdef")
	if _, err := cryptutil.LoadOrCreateKey(config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")); err != nil {
		t.Fatal(err)
	}
}

// TestJSONAuthorityCrashBetweenLedgerAndLifecycleConvergesOnRetry injects a
// failure between persisting native-provisioning.json and sso-lifecycle.json
// on the JSON (files) backend, and proves that the authenticated recovery
// marker converges both files atomically on retry so the native ledger entry
// exists and the event is applied exactly once.
func TestJSONAuthorityCrashBetweenLedgerAndLifecycleConvergesOnRetry(t *testing.T) {
	setupJSONAuthorityCommitSecretForTest(t)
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

// TestJSONAuthorityCommitSecurityAndMonotonicity verifies that:
//   - a crafted marker placed on the live volume with matching pre-image hashes
//     but without a valid MAC is dropped without replacing authority files;
//   - a marker relocated to another path fails MAC verification and is dropped;
//   - even an authenticated marker cannot regress security state (lowering
//     RevokedBefore, re-enabling an inactive user, or escalating to admin);
//   - a stale marker beside v3 authority or corrupt JSON is dropped without wedging;
//   - an honest interrupted commit on the live volume recovers cleanly on MigrateAuthority.
func TestJSONAuthorityCommitSecurityAndMonotonicity(t *testing.T) {
	t.Run("crafted-marker-without-valid-mac-dropped", func(t *testing.T) {
		setupJSONAuthorityCommitSecretForTest(t)
		f := v3Fixture(t)
		writeV2ForTest(t, f.config)
		life := NewLifecycleStore(f.config).staged()
		key := directoryKey(nativeIssuer, "one")

		// Capture older (active) files first.
		oldLedgerBytes, err := os.ReadFile(filepath.Join(f.config, nativeProvisioningFile))
		if err != nil {
			t.Fatal(err)
		}
		oldLifeBytes, err := os.ReadFile(filepath.Join(f.config, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}

		// Advance to disabled + high RevokedBefore.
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
		ev := syncauth.Event{ID: "ev-disable-cur", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); err != nil {
			t.Fatal(err)
		}
		curDir, known, err := life.Directory(nativeIssuer, "one")
		if err != nil || !known || curDir.Active || curDir.RevokedBefore == 0 {
			t.Fatalf("expected disabled user with RevokedBefore>0, got %+v (known=%v err=%v)", curDir, known, err)
		}

		// Plant a crafted marker whose pre-image hashes match the current files
		// and whose payloads are the older active files, with a forged MAC.
		curLedgerHash, _, err := fileSHA256Hex(filepath.Join(f.config, nativeProvisioningFile))
		if err != nil {
			t.Fatal(err)
		}
		curLifeHash, _, err := fileSHA256Hex(filepath.Join(f.config, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}
		crafted := jsonAuthorityCommit{
			PrevLedgerSHA256: curLedgerHash,
			PrevLifeSHA256:   curLifeHash,
			Ledger:           oldLedgerBytes,
			Life:             oldLifeBytes,
			MAC:              strings.Repeat("ab", 32),
		}
		commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)
		if err := fsutil.PersistJSONFile(commitPath, crafted); err != nil {
			t.Fatal(err)
		}

		afterDir, known, err := life.Directory(nativeIssuer, "one")
		if err != nil || !known || afterDir.Active || afterDir.Revision != nextRev || afterDir.RevokedBefore != curDir.RevokedBefore {
			t.Fatalf("crafted marker replaced authority: got %+v (known=%v err=%v), want rev=%d active=false revokedBefore=%d", afterDir, known, err, nextRev, curDir.RevokedBefore)
		}
		if _, err := os.Stat(commitPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("crafted marker not deleted: %v", err)
		}
	})

	t.Run("authenticated-non-monotonic-marker-rejected", func(t *testing.T) {
		setupJSONAuthorityCommitSecretForTest(t)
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
		ev := syncauth.Event{ID: "ev-disable-mono", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); err != nil {
			t.Fatal(err)
		}

		curLedgerRaw, err := os.ReadFile(filepath.Join(f.config, nativeProvisioningFile))
		if err != nil {
			t.Fatal(err)
		}
		curLifeRaw, err := os.ReadFile(filepath.Join(f.config, "sso-lifecycle.json"))
		if err != nil {
			t.Fatal(err)
		}
		var curLife lifecycleFile
		if err := decodeLifecycle(curLifeRaw, &curLife); err != nil {
			t.Fatal(err)
		}
		curDir := curLife.Directory[key]

		macKey, err := jsonAuthorityCommitMACKey(false)
		if err != nil {
			t.Fatal(err)
		}
		lifePath := filepath.Join(f.config, "sso-lifecycle.json")
		commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)

		for _, tc := range []struct {
			name   string
			mutate func(*lifecycleFile)
		}{
			{
				name: "lower-revoked-before",
				mutate: func(l *lifecycleFile) {
					d := l.Directory[key]
					d.RevokedBefore = curDir.RevokedBefore - 1
					l.Directory[key] = d
				},
			},
			{
				name: "re-enable-inactive-user",
				mutate: func(l *lifecycleFile) {
					d := l.Directory[key]
					d.Revision = curDir.Revision + 1
					d.Active = true
					l.Directory[key] = d
				},
			},
			{
				name: "escalate-to-admin",
				mutate: func(l *lifecycleFile) {
					d := l.Directory[key]
					d.Revision = curDir.Revision + 1
					res := *d.Resource
					res.Roles = json.RawMessage(`[{"value":"kypost.admin"}]`)
					d.Resource = &res
					l.Directory[key] = d
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				downgraded := curLife.clone()
				tc.mutate(&downgraded)
				badLifeRaw, err := json.MarshalIndent(downgraded, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				rec := jsonAuthorityCommit{
					PrevLedgerSHA256: bytesSHA256Hex(curLedgerRaw),
					PrevLifeSHA256:   bytesSHA256Hex(curLifeRaw),
					Ledger:           curLedgerRaw,
					Life:             badLifeRaw,
				}
				rec.MAC = hex.EncodeToString(computeJSONAuthorityCommitMAC(macKey, lifePath, rec))
				if err := fsutil.PersistJSONFile(commitPath, rec); err != nil {
					t.Fatal(err)
				}

				gotDir, known, err := life.Directory(nativeIssuer, "one")
				if err != nil || !known || gotDir.Active || gotDir.Revision != curDir.Revision || gotDir.RevokedBefore != curDir.RevokedBefore || directoryStateIsAdmin(gotDir) {
					t.Fatalf("%s: non-monotonic marker was applied: got %+v (known=%v err=%v)", tc.name, gotDir, known, err)
				}
				if _, err := os.Stat(commitPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s: non-monotonic marker not deleted: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("relocated-marker-rejected-and-live-migrate-recovers", func(t *testing.T) {
		setupJSONAuthorityCommitSecretForTest(t)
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
		ev := syncauth.Event{ID: "ev-live-crash", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))

		injected := errors.New("injected crash")
		jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
		t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); !errors.Is(err, injected) {
			t.Fatalf("err = %v, want injected", err)
		}
		jsonAuthorityAfterLedgerWriteHook = nil

		// Copying the marker to a different directory invalidates its path-bound MAC.
		relocated := filepath.Join(t.TempDir(), "relocated-config")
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
		relocatedDir, known, err := NewLifecycleStore(relocated).staged().Directory(nativeIssuer, "one")
		if err != nil || !known || !relocatedDir.Active || relocatedDir.Revision == nextRev {
			t.Fatalf("relocated marker should have been dropped without applying: got %+v (known=%v err=%v)", relocatedDir, known, err)
		}
		if _, err := os.Stat(filepath.Join(relocated, JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("relocated marker not deleted: %v", err)
		}

		// On the original live volume, MigrateAuthority verifies the MAC and rolls forward cleanly.
		if _, err := MigrateAuthority(context.Background(), f.config); err != nil {
			t.Fatalf("MigrateAuthority with live commit marker failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(f.config, JSONAuthorityCommitFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("marker should be removed after MigrateAuthority, err = %v", err)
		}
		liveDir, known, err := NewLifecycleStore(f.config).Directory(nativeIssuer, "one")
		if err != nil || !known || liveDir.Active || liveDir.Revision != nextRev {
			t.Fatalf("live volume after MigrateAuthority = %+v (known=%v err=%v), want rev=%d active=false", liveDir, known, err, nextRev)
		}
	})

	t.Run("stale-marker-beside-v3-or-corrupt-does-not-wedge", func(t *testing.T) {
		setupJSONAuthorityCommitSecretForTest(t)
		f := v3Fixture(t)
		writeV2ForTest(t, f.config)
		corruptPath := filepath.Join(f.config, JSONAuthorityCommitFile)
		if err := os.WriteFile(corruptPath, []byte(`{corrupt`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, known, err := NewLifecycleStore(f.config).staged().Directory(nativeIssuer, "one"); err != nil || !known {
			t.Fatalf("corrupt marker wedged intact v2 store: known=%v err=%v", known, err)
		}
		if _, err := os.Stat(corruptPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt marker not removed: %v", err)
		}
	})

	t.Run("transient-key-read-error-preserves-marker", func(t *testing.T) {
		setupJSONAuthorityCommitSecretForTest(t)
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
		ev := syncauth.Event{ID: "ev-key-err", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))

		injected := errors.New("injected crash after ledger write")
		jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
		t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); !errors.Is(err, injected) {
			t.Fatalf("first apply err = %v, want injected", err)
		}
		jsonAuthorityAfterLedgerWriteHook = nil

		commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)
		if _, err := os.Stat(commitPath); err != nil {
			t.Fatalf("expected commit marker after crash: %v", err)
		}

		// Point TOTP_SECRET_KEY_FILE at an absent path (os.ErrNotExist, e.g.
		// unmounted SECRET_DIR). Recovery must fail closed and preserve the marker
		// rather than silently dropping crash-atomicity.
		t.Setenv("TOTP_SECRET_KEY_FILE", filepath.Join(t.TempDir(), "missing-totp-secret.key"))
		if _, _, err := life.Directory(nativeIssuer, "one"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing key err = %v, want os.ErrNotExist", err)
		}
		if _, err := os.Stat(commitPath); err != nil {
			t.Fatalf("missing key error must preserve commit marker: %v", err)
		}

		// Point TOTP_SECRET_KEY_FILE at a directory so LoadKey fails with a
		// non-ErrNotExist I/O error (EISDIR), even under root. Recovery must
		// return the error and keep the marker intact.
		badKeyDir := t.TempDir()
		t.Setenv("TOTP_SECRET_KEY_FILE", badKeyDir)
		if _, _, err := life.Directory(nativeIssuer, "one"); err == nil {
			t.Fatal("expected error when key read fails with non-ErrNotExist error")
		}
		if _, err := os.Stat(commitPath); err != nil {
			t.Fatalf("transient key error must preserve commit marker: %v", err)
		}

		// Once the key is readable again, recovery rolls forward cleanly and removes the marker.
		t.Setenv("TOTP_SECRET_KEY_FILE", "")
		dirState, known, err := life.Directory(nativeIssuer, "one")
		if err != nil || !known || dirState.Active || dirState.Revision != nextRev {
			t.Fatalf("post-recovery directory state = %+v (known=%v err=%v), want rev=%d active=false", dirState, known, err, nextRev)
		}
		if _, err := os.Stat(commitPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("commit marker not removed after recovery: %v", err)
		}
	})

	t.Run("update-creates-missing-mac-key-and-never-falls-back-silently", func(t *testing.T) {
		secretDir := t.TempDir()
		t.Setenv("SECRET_DIR", secretDir)
		t.Setenv("TOTP_SECRET_KEY_FILE", "")
		t.Setenv("PAIRING_SECRET", "")
		keyPath := filepath.Join(secretDir, "totp-secret.key")
		if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected totp-secret.key absent before update: %v", err)
		}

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
		ev := syncauth.Event{ID: "ev-create-key", Type: "user.deleted", At: time.Now()}
		digest := EventDigest(ev.Type, []byte(`{"id":"one","active":false}`))

		injected := errors.New("injected crash after ledger write")
		jsonAuthorityAfterLedgerWriteHook = func() error { return injected }
		t.Cleanup(func() { jsonAuthorityAfterLedgerWriteHook = nil })
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev, user, digest, func() (bool, error) { return true, nil }); !errors.Is(err, injected) {
			t.Fatalf("apply err = %v, want injected", err)
		}
		jsonAuthorityAfterLedgerWriteHook = nil

		if _, err := os.Stat(keyPath); err != nil {
			t.Fatalf("expected Update to create totp-secret.key: %v", err)
		}
		commitPath := filepath.Join(f.config, JSONAuthorityCommitFile)
		if _, err := os.Stat(commitPath); err != nil {
			t.Fatalf("expected commit marker after Update with freshly created key: %v", err)
		}
		dirState, known, err := life.Directory(nativeIssuer, "one")
		if err != nil || !known || dirState.Active || dirState.Revision != nextRev {
			t.Fatalf("recovered directory state = %+v (known=%v err=%v), want rev=%d active=false", dirState, known, err, nextRev)
		}
		if _, err := os.Stat(commitPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("commit marker not removed after recovery: %v", err)
		}

		// When the key path cannot be created (parent is a regular file), Update
		// must fail closed rather than silently writing without a commit marker.
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TOTP_SECRET_KEY_FILE", filepath.Join(blocker, "totp-secret.key"))
		user2 := user
		user2.Meta.Version = fmt.Sprintf(`W/"%d"`, nextRev+1)
		ev2 := syncauth.Event{ID: "ev-uncreatable-key", Type: "user.deleted", At: time.Now()}
		if _, err := life.ApplyDirectoryUser(nativeIssuer, ev2, user2, EventDigest(ev2.Type, []byte(`{"id":"one","active":false,"n":2}`)), func() (bool, error) { return true, nil }); err == nil {
			t.Fatal("expected error when totp-secret.key cannot be created")
		}
	})
}
