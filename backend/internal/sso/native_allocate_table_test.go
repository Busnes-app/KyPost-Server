//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	// Pure read-only table-mode AdmitOpenMailbox skips fence:sso-lifecycle
	// (so concurrent reads never starve the poolSize/4 fence slots), while
	// WithNativeSharedAccess still takes it.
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
	if got := lifecycleFences.Load() - beforeAdmit; got != 0 {
		t.Fatalf("table-mode AdmitNativeMailbox took fence:sso-lifecycle %d time(s), want 0", got)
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
