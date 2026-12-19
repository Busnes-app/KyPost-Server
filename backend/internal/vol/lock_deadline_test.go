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

	// Clearing the lock deadline lets post-commit work acquire locks while keeping cancellation.
	cleared := WithoutLockDeadline(expiredCtx)
	if _, ok := LockDeadline(cleared); ok {
		t.Fatal("WithoutLockDeadline did not clear deadline")
	}
	if _, rel, err := Lock(cleared, path, FenceSSOLifecycle, Gated); err != nil {
		t.Fatalf("Lock after WithoutLockDeadline failed: %v", err)
	} else {
		rel()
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
