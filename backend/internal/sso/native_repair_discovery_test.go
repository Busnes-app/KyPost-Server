//go:build linux

package sso

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestNativeRepairDiscoveryPendingAndIndependentChanges(t *testing.T) {
	ctx := context.Background()
	f := newAddressFixture(t, "one", "two")
	discover := func(want ...string) {
		t.Helper()
		got, err := f.life.NativeDirectoryRepairSubjects(ctx, nativeIssuer, f.accounts)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("discovery: got %v, %v; want %v", got, err, want)
		}
	}
	discover()
	// A local deactivation must not become work that replays signed activity.
	if _, err := f.accounts.Deactivate(f.ids["one"]); err != nil {
		t.Fatal(err)
	}
	discover()
	other := NewLifecycleStore(f.config)
	nativeDesired(t, other, "one", "one@example.test", 2, false)
	discover("one")
	// A previously returned subject is no grant after an independent update.
	nativeDesired(t, other, "two", "two@example.test", 2, false)
	if _, err := f.life.AdmitNativeMailbox(ctx, f.root, nativeIssuer, f.ids["two"], f.ids["two"], f.accounts); err == nil {
		t.Fatal("discovery bypassed independent offboarding")
	}
	discover("one", "two")
}

func TestNativeRepairDiscoveryRetainsUnfinishedAndFlooredWork(t *testing.T) {
	for _, kind := range []string{"pending", "failed", "revision", "digest", "unpublished", "release-floor"} {
		t.Run(kind, func(t *testing.T) {
			f := newAddressFixture(t, "one")
			issuer := nativeIssuer
			switch kind {
			case "pending", "failed":
				editAssignment(t, f.life, func(a *NativeAssignment) { a.Status = kind })
			case "revision":
				editAssignment(t, f.life, func(a *NativeAssignment) { a.Revision++ })
			case "digest":
				editAssignment(t, f.life, func(a *NativeAssignment) { a.Digest = "different" })
			case "unpublished":
				nativeDesired(t, f.life, "new", "new@example.test", 1, true)
			case "release-floor":
				if err := f.life.RecordNativeReleaseFloors(issuer, map[string]NativeReleaseFloor{"one": {Revision: 1, Active: false}}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := f.life.NativeDirectoryRepairSubjects(context.Background(), issuer, f.accounts)
			want := "one"
			if kind == "unpublished" {
				want = "new"
			}
			if err != nil || !slices.Equal(got, []string{want}) {
				t.Fatalf("lost %s work: %v, %v", kind, got, err)
			}
		})
	}
}

func TestNativeRepairDiscoveryErrorsAndCancellation(t *testing.T) {
	for _, damage := range []string{"ledger-missing", "ledger-corrupt", "lifecycle-corrupt", "users-corrupt", "cancelled", "contended"} {
		t.Run(damage, func(t *testing.T) {
			f := newAddressFixture(t, "one")
			ctx := context.Background()
			switch damage {
			case "ledger-missing":
				if err := os.Remove(f.life.nativePath()); err != nil {
					t.Fatal(err)
				}
			case "ledger-corrupt", "lifecycle-corrupt", "users-corrupt":
				path := f.life.nativePath()
				if damage == "lifecycle-corrupt" {
					path = f.life.path
				}
				if damage == "users-corrupt" {
					path = filepath.Join(f.config, "users.json")
				}
				if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled", "contended":
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
				defer cancel()
				if damage == "cancelled" {
					cancel()
				} else {
					release, err := NewLifecycleStore(f.config).LockDirectory()
					if err != nil {
						t.Fatal(err)
					}
					defer release()
				}
			}
			got, err := f.life.NativeDirectoryRepairSubjects(ctx, nativeIssuer, f.accounts)
			if damage == "users-corrupt" {
				// Lookup errors must reach the normal reconciliation path, not skip.
				if err != nil || !slices.Equal(got, []string{"one"}) {
					t.Fatal(got, err)
				}
			} else if err == nil || len(got) != 0 {
				t.Fatalf("failure became empty success: %v, %v", got, err)
			}
			if damage == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if damage == "contended" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		})
	}
}

// Discovery reads accounts after letting go of the directory fence: with the fence held across
// the reads, one large cell's discovery stalled every sign-in behind it.
func TestNativeRepairDiscoveryReadsAccountsWithoutTheDirectoryFence(t *testing.T) {
	f := newAddressFixture(t, "one")
	nativeDesired(t, f.life, "idle", "idle@example.test", 1, false) // needs the second read
	oldAccounts, oldSubjects := readLinkedAccounts, readLinkedSubjects
	var fenceFree error
	reads := 0
	check := func() {
		reads++
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, release, err := f.life.LockDirectoryContext(ctx)
		if err == nil {
			release()
		}
		fenceFree = errors.Join(fenceFree, err)
	}
	readLinkedAccounts = func(a *users.Store, issuer string) ([]users.User, error) {
		check()
		return oldAccounts(a, issuer)
	}
	readLinkedSubjects = func(a *users.Store, subjects []string) (map[string]bool, error) {
		check()
		return oldSubjects(a, subjects)
	}
	t.Cleanup(func() { readLinkedAccounts, readLinkedSubjects = oldAccounts, oldSubjects })
	if _, err := f.life.NativeDirectoryRepairSubjects(context.Background(), nativeIssuer, f.accounts); err != nil {
		t.Fatal(err)
	}
	if reads != 2 {
		t.Fatalf("%d account reads, want 2", reads)
	}
	if fenceFree != nil {
		t.Fatalf("the directory fence was held while accounts were read: %v", fenceFree)
	}
}

// countLifecycleReads counts reads of the whole lifecycle until the test ends.
func countLifecycleReads(t *testing.T) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	lifecycleReadHook = func() { n.Add(1) }
	t.Cleanup(func() { lifecycleReadHook = nil })
	return &n
}

// People who never got the app stay in the directory as inactive subjects. A pass over many
// of them costs its one snapshot, and anything that could still owe work stays listed.
func TestNativeRepairDiscoverySkipsOnlyFinishedInactiveSubjects(t *testing.T) {
	const otherIssuer = "https://other.example"
	idle := func(i int) string { return fmt.Sprintf("idle-%d", i) }
	setup := func(t *testing.T, n int) (addressFixture, func(want ...string)) {
		f := newAddressFixture(t, "one")
		for i := range n {
			nativeDesired(t, f.life, idle(i), idle(i)+"@example.test", 1, false)
		}
		return f, func(want ...string) {
			t.Helper()
			got, err := f.life.NativeDirectoryRepairSubjects(context.Background(), nativeIssuer, f.accounts)
			slices.Sort(got)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("discovery: got %v, %v; want %v", got, err, want)
			}
		}
	}
	stubAccounts := func(t *testing.T, read func(*users.Store, string) ([]users.User, error)) {
		old := readLinkedAccounts
		readLinkedAccounts = read
		t.Cleanup(func() { readLinkedAccounts = old })
	}
	stubSubjects := func(t *testing.T, read func(*users.Store, []string) (map[string]bool, error)) {
		old := readLinkedSubjects
		readLinkedSubjects = read
		t.Cleanup(func() { readLinkedSubjects = old })
	}

	// noAccounts hides every account from both reads.
	noAccounts := func(t *testing.T) {
		stubAccounts(t, func(*users.Store, string) ([]users.User, error) { return nil, nil })
		stubSubjects(t, func(*users.Store, []string) (map[string]bool, error) { return nil, nil })
	}

	t.Run("many finished subjects cost one read", func(t *testing.T) {
		f, discover := setup(t, 65)
		reads := countLifecycleReads(t)
		// The accounts cost one read of this issuer's and one narrow read of just these people.
		accountReads, narrow := 0, [][]string{}
		oldAccounts, oldSubjects := readLinkedAccounts, readLinkedSubjects
		stubAccounts(t, func(a *users.Store, issuer string) ([]users.User, error) {
			accountReads++
			return oldAccounts(a, issuer)
		})
		stubSubjects(t, func(a *users.Store, subjects []string) (map[string]bool, error) {
			narrow = append(narrow, slices.Sorted(slices.Values(subjects)))
			return oldSubjects(a, subjects)
		})
		discover()
		want := []string{}
		for i := range 65 {
			want = append(want, idle(i))
		}
		slices.Sort(want)
		if accountReads != 1 || len(narrow) != 1 || !slices.Equal(narrow[0], want) {
			t.Fatalf("%d issuer reads and narrow reads of %v; want one each, the narrow one of the 65", accountReads, narrow)
		}
		if n := reads.Load(); n != 1 {
			t.Fatalf("%d whole-lifecycle reads for one pass, want 1", n)
		}
		for i := range 65 {
			if err := f.life.CheckNativeReleaseFloor(nativeIssuer, idle(i), DirectoryState{Revision: 1}); err != nil {
				t.Fatal(err)
			}
		}
		if n := reads.Load(); n != 1 {
			t.Fatalf("the release floor check read the whole lifecycle %d times", n-1)
		}
	})
	t.Run("reactivated", func(t *testing.T) {
		f, discover := setup(t, 2)
		nativeDesired(t, f.life, idle(0), idle(0)+"@example.test", 2, true)
		discover(idle(0))
	})
	t.Run("reactivated under a release floor", func(t *testing.T) {
		f, discover := setup(t, 1)
		if err := f.life.RecordNativeReleaseFloors(nativeIssuer, map[string]NativeReleaseFloor{idle(0): {Revision: 1}}); err != nil {
			t.Fatal(err)
		}
		discover()
		nativeDesired(t, f.life, idle(0), idle(0)+"@example.test", 2, true)
		discover(idle(0))
	})
	t.Run("account without a ledger row", func(t *testing.T) {
		f, discover := setup(t, 2)
		u, err := f.accounts.CreateSSOUserIssuer(nativeIssuer, "late", users.RoleUser, idle(0), "late", "", "")
		if err != nil {
			t.Fatal(err)
		}
		// An external account is no repair work, before and after this rule.
		discover()
		stubAccounts(t, func(a *users.Store, issuer string) ([]users.User, error) {
			all, err := a.ListBySSOIssuer(issuer)
			for i := range all {
				if all[i].ID == u.ID {
					all[i].NativeMailboxIssuer, all[i].NativeMailboxSource = nativeIssuer, "source"
				}
			}
			return all, err
		})
		discover(idle(0))
	})
	t.Run("account of another issuer", func(t *testing.T) {
		f, discover := setup(t, 2)
		if _, err := f.accounts.CreateSSOUserIssuer(otherIssuer, "foreign", users.RoleUser, idle(0), "foreign", "", ""); err != nil {
			t.Fatal(err)
		}
		discover(idle(0))
	})
	t.Run("ledger row without an account", func(t *testing.T) {
		f, discover := setup(t, 1)
		noAccounts(t)
		nativeDesired(t, f.life, "one", "one@example.test", 2, false)
		discover("one")
	})
	t.Run("failed domain change", func(t *testing.T) {
		f, discover := setup(t, 1)
		nativeDesired(t, f.life, "one", "one@example.test", 2, false)
		editAssignment(t, f.life, func(a *NativeAssignment) { a.Status, a.Failure = "failed", "domain_change" })
		noAccounts(t)
		discover("one")
	})
	t.Run("failed account read", func(t *testing.T) {
		_, discover := setup(t, 2)
		stubAccounts(t, func(*users.Store, string) ([]users.User, error) { return nil, errors.New("read failed") })
		discover(idle(0), idle(1), "one")
	})
	t.Run("failed read across issuers", func(t *testing.T) {
		_, discover := setup(t, 2)
		stubSubjects(t, func(*users.Store, []string) (map[string]bool, error) { return nil, errors.New("read failed") })
		discover(idle(0), idle(1))
	})
}
