//go:build linux

package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// MH7: end-to-end table-mode native account allocation commits the accounts row before
// writing native-mailbox.json into the documents table (so vol.Table locks accounts
// FOR KEY SHARE) and leaves both config and state directories empty on the host's disk.
func TestTableAllocateNativeAccountWritesNothingToHostDisk(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv(dbbackend.EnvPoolSize, strconv.Itoa(dbbackend.NativePoolMinimum))
	configDir, stateDir := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	dbbackend.FreshDatabaseForTest(t)

	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	docDB, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer docDB.Close()
	unmountAccounts, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unmountAccounts()

	accounts, err := users.OpenExisting(context.Background(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{9}, 32)
	orgLookup := func(_ context.Context, owner string) (string, error) {
		u, err := accounts.Get(owner)
		if err != nil {
			return "", err
		}
		return u.OrgID, nil
	}
	var lifecycleFences atomic.Int64
	prevAdmitFence := admitFenceHook
	admitFenceHook = func(released bool) {
		if !released {
			lifecycleFences.Add(1)
		}
	}
	t.Cleanup(func() { admitFenceHook = prevAdmitFence })
	rawFence := state.VolFence(stateDir)
	fence := func(ctx context.Context, name string, shared bool) (context.Context, func(), error) {
		if name == vol.FenceSSOLifecycle {
			lifecycleFences.Add(1)
		}
		return rawFence(ctx, name, shared)
	}
	for _, m := range []struct {
		dir  string
		root string
	}{
		{configDir, "config"},
		{stateDir, "state"},
	} {
		tbl, err := vol.NewTable(docDB, m.root, vol.TableOptions{MasterKey: master, Org: orgLookup})
		if err != nil {
			t.Fatal(err)
		}
		release, err := vol.MountFenced(m.dir, tbl, fence)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	life := NewLifecycleStore(configDir)
	domains := provenNativeDomain(t, configDir)
	nativeDesired(t, life, "one", "one@example.test", 1, true)

	u, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, "one", domains, accounts, nativeLimits, "")
	if err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("AllocateNativeAccount in table mode: user=%+v err=%v", u, err)
	}
	a, ok, err := life.NativeAssignment(nativeIssuer, "one")
	if err != nil || !ok || a.Status != "applied" || a.Owner.Mailbox != u.ID || a.Source != u.NativeMailboxSource {
		t.Fatalf("unexpected assignment: ok=%v a=%+v err=%v", ok, a, err)
	}
	if got, err := mailbox.ValidatePreparedAccount(stateDir, a.Owner, a.Address, nativeLimits); err != nil || got != a.Source {
		t.Fatalf("ValidatePreparedAccount: got=%q want=%q err=%v", got, a.Source, err)
	}
	retry, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, "one", domains, accounts, nativeLimits, "")
	if err != nil || retry.ID != u.ID || retry.NativeMailboxSource != u.NativeMailboxSource {
		t.Fatalf("retry AllocateNativeAccount: got=%+v want=%+v err=%v", retry, u, err)
	}
	// Table-mode AdmitOpenMailbox holds shared fence:sso-lifecycle + per-subject
	// fence through completion so directory offboarding/suspension strictly
	// serializes with it, while still handling concurrent admissions cleanly even
	// at NativePoolMinimum.
	if _, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts); err != nil {
		t.Fatalf("warmup table-mode admission failed: %v", err)
	}
	beforeAdmit := lifecycleFences.Load()
	var admitWG sync.WaitGroup
	for range 12 {
		admitWG.Go(func() {
			if _, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts); err != nil {
				t.Error("concurrent table-mode admission failed:", err)
			}
		})
	}
	admitWG.Wait()
	if got := lifecycleFences.Load() - beforeAdmit; got != 12 {
		t.Fatalf("table-mode AdmitNativeMailbox took fence:sso-lifecycle %d time(s), want 12", got)
	}
	beforeShared := lifecycleFences.Load()
	if err := life.WithNativeSharedAccess(t.Context(), stateDir, nativeIssuer, accounts, []string{u.ID}, func(context.Context, map[string]NativeAssignment) error {
		return nil
	}); err != nil {
		t.Fatalf("WithNativeSharedAccess: %v", err)
	}
	if got := lifecycleFences.Load() - beforeShared; got == 0 {
		t.Fatal("WithNativeSharedAccess did not take fence:sso-lifecycle")
	}
	t.Run("minimum-pool-admission-and-marker-errors", func(t *testing.T) {
		if err := dbbackend.CheckNativePool(true); err != nil {
			t.Fatal(err)
		}
		nativeDesired(t, life, "two", "two@example.test", 1, true)
		other, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, "two", domains, accounts, nativeLimits, "")
		if err != nil {
			t.Fatal(err)
		}
		// The same three retained sessions as liveness plus two elected roles.
		// A *sql.Conn borrows a real pooled server only after its first query.
		hold := func() {
			t.Helper()
			conn, err := docDB.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if err := conn.PingContext(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			hold()
		}
		for _, id := range []string{u.ID, other.ID} {
			if _, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, id, id, accounts); err != nil {
				t.Fatal("minimum pool cannot admit a native mailbox with runtime sessions held", err)
			}
		}
		if err := RequireNativeRestoreReleased(stateDir); err != nil {
			t.Fatal("absent marker was refused", err)
		}
		path := stateDir + "/" + NativeRestoreHoldFile
		marker := vol.OpenDocument(path)
		if err := marker.Replace([]byte("malformed hold still refuses")); err != nil {
			t.Fatal(err)
		}
		if err := RequireNativeRestoreReleased(stateDir); !errors.Is(err, ErrNativeRestoreHold) {
			t.Fatal("existing marker did not retain the restore refusal", err)
		}
		if err := marker.Remove(); err != nil {
			t.Fatal(err)
		}
		for range dbbackend.NativePoolMinimum - 3 {
			hold()
		}
		previous := pgdialect.PoolWait
		pgdialect.PoolWait = 100 * time.Millisecond
		t.Cleanup(func() { pgdialect.PoolWait = previous })
		err = RequireNativeRestoreReleased(stateDir)
		if !errors.Is(err, dbbackend.ErrPoolWait) || errors.Is(err, ErrNativeRestoreHold) || strings.Contains(err.Error(), "held after restore") {
			t.Fatal("marker read must fail closed with the underlying pool error, without claiming a restore", err)
		}
	})
	for name, dir := range map[string]string{"config": configDir, "state": stateDir} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("table-mode AllocateNativeAccount touched host %s disk: entries=%v err=%v", name, entries, err)
		}
	}
}

// TestTableAdmitSerializesWithOffboarding proves that PostgreSQL table-mode
// AdmitOpenMailbox holds shared fence:sso-lifecycle past its authority snapshot
// through completion: a concurrent directory offboarding waits until the
// in-flight admission releases the fence, and any admission arriving after
// offboarding completes is refused.
func TestTableAdmitSerializesWithOffboarding(t *testing.T) {
	dbbackend.RequirePostgres(t)
	configDir, stateDir := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	dbbackend.FreshDatabaseForTest(t)

	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	docDB, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer docDB.Close()
	unmountAccounts, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unmountAccounts()

	accounts, err := users.OpenExisting(context.Background(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{10}, 32)
	orgLookup := func(_ context.Context, owner string) (string, error) {
		u, err := accounts.Get(owner)
		if err != nil {
			return "", err
		}
		return u.OrgID, nil
	}

	var (
		orderMu            sync.Mutex
		order              []string
		watchingOffboard   atomic.Bool
		exclusiveRequested = make(chan struct{}, 1)
	)
	record := func(event string) {
		orderMu.Lock()
		order = append(order, event)
		orderMu.Unlock()
	}

	prevAdmitFence := admitFenceHook
	admitFenceHook = func(released bool) {
		if released && watchingOffboard.Load() {
			record("admit-fence-released")
		}
	}
	t.Cleanup(func() { admitFenceHook = prevAdmitFence })
	rawFence := state.VolFence(stateDir)
	fence := func(ctx context.Context, name string, shared bool) (context.Context, func(), error) {
		if (name == vol.FenceSSOLifecycle || name == vol.FenceSSOSubjectName(nativeIssuer, "one")) && !shared && watchingOffboard.Load() {
			select {
			case exclusiveRequested <- struct{}{}:
			default:
			}
		}
		fctx, release, err := rawFence(ctx, name, shared)
		if err != nil {
			return fctx, release, err
		}
		if name == vol.FenceSSODirectoryRead && shared && watchingOffboard.Load() {
			return fctx, func() {
				record("admit-fence-released")
				release()
			}, nil
		}
		return fctx, release, nil
	}
	for _, m := range []struct {
		dir  string
		root string
	}{
		{configDir, "config"},
		{stateDir, "state"},
	} {
		tbl, err := vol.NewTable(docDB, m.root, vol.TableOptions{MasterKey: master, Org: orgLookup})
		if err != nil {
			t.Fatal(err)
		}
		release, err := vol.MountFenced(m.dir, tbl, fence)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	life := NewLifecycleStore(configDir)
	domains := provenNativeDomain(t, configDir)
	nativeDesired(t, life, "one", "one@example.test", 1, true)
	u, err := life.AllocateNativeAccount(context.Background(), stateDir, nativeIssuer, "one", domains, accounts, nativeLimits, "")
	if err != nil {
		t.Fatalf("AllocateNativeAccount: %v", err)
	}
	// One baseline admission warms the subject-fence hint so the interleaving
	// test below exercises the fast PostgreSQL per-subject transactional path.
	if _, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts); err != nil {
		t.Fatalf("warmup AdmitNativeMailbox: %v", err)
	}

	// Pause admission AFTER full authorization validation (account, directory,
	// domain, and prepared-mailbox checks) and BEFORE transaction ROLLBACK.
	// If the transaction had rolled back early, offboarding would acquire the
	// exclusive subject fence and commit while admission was still validating.
	admitPaused := make(chan struct{})
	releaseAdmit := make(chan struct{})
	var pauseOnce sync.Once
	prevValidatedHook := admitAfterValidationHook
	admitAfterValidationHook = func() {
		record("admit-validated")
		pauseOnce.Do(func() {
			close(admitPaused)
			<-releaseAdmit
		})
	}
	t.Cleanup(func() { admitAfterValidationHook = prevValidatedHook })

	var snapshotHookSeen atomic.Bool
	prevSnapHook := admitAfterSnapshotHook
	admitAfterSnapshotHook = func() {
		snapshotHookSeen.Store(true)
		record("admit-snapshot-loaded")
	}
	t.Cleanup(func() { admitAfterSnapshotHook = prevSnapHook })

	watchingOffboard.Store(true)
	admitDone := make(chan error, 1)
	go func() {
		_, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts)
		admitDone <- err
	}()
	select {
	case <-admitPaused:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AdmitNativeMailbox to pause after authorization validation")
	}

	rawOffboard := fmt.Sprintf(`{"schemas":[%q],"id":"one","externalId":"one","userName":"one","active":false,"emails":[{"value":"one@example.test","primary":true}],"meta":{"version":"W/\"2\""}}`, scimUserSchema)
	var offboardUser DirectoryUser
	if err := json.Unmarshal([]byte(rawOffboard), &offboardUser); err != nil {
		t.Fatal(err)
	}
	offboardEv := syncauth.Event{ID: "one-2", Type: "user.updated", At: time.Now()}
	offboardApplied := make(chan struct{}, 1)
	offboardDone := make(chan error, 1)
	go func() {
		_, err := life.ApplyDirectoryUser(nativeIssuer, offboardEv, offboardUser, EventDigest(offboardEv.Type, []byte(rawOffboard)), func() (bool, error) {
			record("offboard-applied")
			select {
			case offboardApplied <- struct{}{}:
			default:
			}
			if _, derr := accounts.Deactivate(u.ID); derr != nil {
				return false, derr
			}
			return true, nil
		})
		offboardDone <- err
	}()

	select {
	case <-exclusiveRequested:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for offboarding to request exclusive fence")
	}
	select {
	case <-offboardApplied:
		t.Fatal("offboarding committed while admission was still inside fenced validation before ROLLBACK")
	case <-time.After(150 * time.Millisecond):
	}

	close(releaseAdmit)
	if err := <-admitDone; err != nil {
		t.Fatalf("in-flight AdmitNativeMailbox failed: %v", err)
	}
	if err := <-offboardDone; err != nil {
		t.Fatalf("concurrent offboarding failed: %v", err)
	}
	watchingOffboard.Store(false)

	if !snapshotHookSeen.Load() {
		t.Fatal("admitAfterSnapshotHook did not fire during transactional admission")
	}
	orderMu.Lock()
	gotOrder := slices.Clone(order)
	orderMu.Unlock()
	wantOrder := []string{"admit-snapshot-loaded", "admit-validated", "admit-fence-released", "offboard-applied"}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("serialization order = %v, want %v", gotOrder, wantOrder)
	}

	if _, err := life.AdmitNativeMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts); !errors.Is(err, ErrNativeProvisioning) {
		t.Fatalf("post-offboarding AdmitNativeMailbox: err=%v, want ErrNativeProvisioning", err)
	}
}

// TestTableAdmitRefusesMissingReferenceGeneration verifies that PostgreSQL
// table-mode in-transaction AdmitOpenMailbox fails closed with
// mailbox.ErrPreparation when the reference_generation row is absent.
func TestTableAdmitRefusesMissingReferenceGeneration(t *testing.T) {
	dbbackend.RequirePostgres(t)
	configDir, stateDir := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("STATE_DIR", stateDir)
	dbbackend.FreshDatabaseForTest(t)

	st, err := state.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	docDB, err := volumes.Open(stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer docDB.Close()
	unmountAccounts, err := users.MountAccounts(configDir, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unmountAccounts()
	accounts, err := users.OpenExisting(t.Context(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	master := bytes.Repeat([]byte{13}, 32)
	orgLookup := func(_ context.Context, owner string) (string, error) {
		u, err := accounts.Get(owner)
		if err != nil {
			return "", err
		}
		return u.OrgID, nil
	}
	fence := state.VolFence(stateDir)
	for _, m := range []struct {
		dir  string
		root string
	}{
		{configDir, "config"},
		{stateDir, "state"},
	} {
		tbl, err := vol.NewTable(docDB, m.root, vol.TableOptions{MasterKey: master, Org: orgLookup})
		if err != nil {
			t.Fatal(err)
		}
		release, err := vol.MountFenced(m.dir, tbl, fence)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}

	life := NewLifecycleStore(configDir)
	domains := provenNativeDomain(t, configDir)
	nativeDesired(t, life, "one", "one@example.test", 1, true)
	u, err := life.AllocateNativeAccount(t.Context(), stateDir, nativeIssuer, "one", domains, accounts, nativeLimits, "")
	if err != nil {
		t.Fatalf("AllocateNativeAccount: %v", err)
	}

	var fastPathFences atomic.Int64
	prevAdmitFence := admitFenceHook
	admitFenceHook = func(released bool) {
		if !released {
			fastPathFences.Add(1)
		}
	}
	t.Cleanup(func() { admitFenceHook = prevAdmitFence })

	// First call warms the subject-hint cache; second call exercises the PG in-tx fast path.
	if _, err := life.AdmitOpenMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); err != nil {
		t.Fatalf("warmup AdmitOpenMailbox: %v", err)
	}
	if _, err := life.AdmitOpenMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); err != nil {
		t.Fatalf("initial AdmitOpenMailbox: %v", err)
	}
	if fastPathFences.Load() == 0 {
		t.Fatal("initial AdmitOpenMailbox did not use table-mode PG in-tx admission path")
	}

	mbPath := filepath.Join(stateDir, "users", u.ID, "mailbox", "mailbox.db")
	mailRW, err := dbbackend.Open(mbPath, dbbackend.Options{Kind: mailbox.Kind})
	if err != nil {
		t.Fatalf("dbbackend.Open: %v", err)
	}
	defer mailRW.Close()
	var origRef string
	if err := mailRW.QueryRow(`SELECT token FROM reference_generation WHERE id=1`).Scan(&origRef); err != nil {
		t.Fatalf("read reference_generation: %v", err)
	}
	if _, err := mailRW.Exec(`DELETE FROM reference_generation`); err != nil {
		t.Fatalf("DELETE FROM reference_generation: %v", err)
	}

	beforeRefuse := fastPathFences.Load()
	if _, err := life.AdmitOpenMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("AdmitOpenMailbox with missing reference_generation row: err=%v, want mailbox.ErrPreparation", err)
	}
	if fastPathFences.Load() <= beforeRefuse {
		t.Fatal("refusal did not run through table-mode PG in-tx admission path")
	}

	if _, err := mailRW.Exec(`INSERT INTO reference_generation(id, token) VALUES (1, ?)`, origRef); err != nil {
		t.Fatalf("restore reference_generation: %v", err)
	}
	if _, err := life.AdmitOpenMailbox(t.Context(), stateDir, nativeIssuer, u.ID, u.ID, accounts, nil); err != nil {
		t.Fatalf("AdmitOpenMailbox after restoring reference_generation: %v", err)
	}
}
