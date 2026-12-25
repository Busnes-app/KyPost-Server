package vol

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

func TestLockHonorsSharedDeadlineAndReleasesAfterExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sso-lifecycle.json")

	// Hold the file lock from another owner so Lock must wait until the shared budget expires.
	releaseHolder, err := fsutil.LockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseHolder()

	parent := context.Background()
	budget := 120 * time.Millisecond
	ctx := WithLockDeadline(parent, time.Now().Add(budget))

	// Layering a later deadline must preserve the earlier one.
	ctx = WithLockDeadline(ctx, time.Now().Add(5*time.Second))
	if d, ok := LockDeadline(ctx); !ok || time.Until(d) > time.Second {
		t.Fatalf("earlier deadline was not preserved: ok=%v remaining=%v", ok, time.Until(d))
	}

	start := time.Now()
	_, rel, err := Lock(ctx, path, FenceSSOLifecycle, Gated)
	elapsed := time.Since(start)
	if rel != nil {
		rel()
		t.Fatal("expected nil release on lock wait failure")
	}
	if !errors.Is(err, ErrLockWait) {
		t.Fatalf("Lock err = %v, want ErrLockWait", err)
	}
	if elapsed < budget/2 || elapsed > 2*time.Second {
		t.Fatalf("elapsed = %v, want bounded near %v", elapsed, budget)
	}
	if parent.Err() != nil {
		t.Fatalf("parent ctx unexpectedly cancelled: %v", parent.Err())
	}

	// Release the holder and verify an already-expired budget still refuses before taking the lock.
	releaseHolder()
	expiredCtx := WithLockDeadline(parent, time.Now().Add(-time.Millisecond))
	if _, rel, err := Lock(expiredCtx, path, FenceSSOLifecycle, Gated); !errors.Is(err, ErrLockWait) {
		if rel != nil {
			rel()
		}
		t.Fatalf("expired budget Lock err = %v, want ErrLockWait", err)
	}

	// A cancelled context must fail with context.Canceled immediately even when unlocked.
	cancelled, cancel := context.WithCancel(parent)
	cancel()
	if _, rel, err := Lock(cancelled, path, FenceSSOLifecycle, Gated); !errors.Is(err, context.Canceled) {
		if rel != nil {
			rel()
		}
		t.Fatalf("cancelled Lock err = %v, want context.Canceled", err)
	}
}

// A caller that sets no limit doesn't wait for ever either, and changes nothing when it gives up.
func TestFileLockWaitIsBounded(t *testing.T) {
	old := fileLockWait
	fileLockWait = 100 * time.Millisecond
	t.Cleanup(func() { fileLockWait = old })
	path := filepath.Join(t.TempDir(), "config.yaml")
	for name, mode := range map[string]LockMode{"exclusive": Exclusive, "gated": Gated, "shared": Shared, "existing": ExclusiveExisting} {
		release, err := fsutil.LockFile(path)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, _, err := Lock(context.Background(), path, FenceSSOLifecycle, mode); !errors.Is(err, ErrLockWait) || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v after %v", name, err, time.Since(start))
		}
		release()
		ctx, release, err := Lock(context.Background(), path, FenceSSOLifecycle, mode)
		if err != nil {
			t.Fatal(name, err)
		}
		time.Sleep(2 * fileLockWait)
		if ctx.Err() != nil { // the limit is for the wait, not for the work
			t.Errorf("%s: the holder's context ended: %v", name, ctx.Err())
		}
		release()
	}
}
