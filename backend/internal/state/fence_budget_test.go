package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// TestHoldFencesSharesBudgetAcrossNestedFences proves that a caller-supplied
// vol.WithLockDeadline overrides the 10s default fenceWait across an entire
// nested acquisition chain (org -> sso-lifecycle -> sso-directory-read), ends
// the blocked nested wait cleanly via PostgreSQL lock_timeout without killing
// the outer session, and never grants a fence after the deadline has passed.
func TestHoldFencesSharesBudgetAcrossNestedFences(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, b := twoReplicas(t)

	// Keep fenceWait at its default 10s so the test fails loudly if HoldFences/nest
	// ignores vol.LockDeadline.
	if fenceWait < 5*time.Second {
		t.Fatalf("unexpectedly short fenceWait %v", fenceWait)
	}

	// Holder A blocks FenceSSODirectoryRead exclusively.
	_, releaseHolder, err := a.HoldFences(context.Background(), []Fence{{Name: vol.FenceSSODirectoryRead}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseHolder()

	budget := 250 * time.Millisecond
	ctx := vol.WithLockDeadline(context.Background(), time.Now().Add(budget))

	start := time.Now()
	owned, releaseOuter, err := b.HoldFences(ctx, []Fence{{Name: vol.FenceOrg + "org-budget", Shared: true}})
	if err != nil {
		t.Fatalf("outer org fence failed: %v", err)
	}
	defer releaseOuter()

	nestedLife, releaseLife, err := b.HoldFences(owned, []Fence{{Name: vol.FenceSSOLifecycle, Shared: true}})
	if err != nil {
		t.Fatalf("nested sso-lifecycle fence failed: %v", err)
	}
	defer releaseLife()

	// Nested sso-directory-read must time out within the shared 250ms budget, not 10s.
	_, releaseRead, err := b.HoldFences(nestedLife, []Fence{{Name: vol.FenceSSODirectoryRead}})
	elapsed := time.Since(start)
	if releaseRead != nil {
		releaseRead()
		t.Fatal("expected nil release on timed-out nested fence")
	}
	if !errors.Is(err, ErrFenceWait) {
		t.Fatalf("nested fence err = %v, want ErrFenceWait", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("nested fence waited %v, exceeding shared budget %v (fell back to fenceWait?)", elapsed, budget)
	}
	// PostgreSQL 55P03 must leave the outer fence session healthy (no ErrOwnershipLost).
	if err := owned.Err(); err != nil {
		t.Fatalf("outer session lost after nested lock_timeout: %v", err)
	}

	// Releasing the nested lifecycle fence and attempting another nested fence on the
	// now-expired budget must fail immediately with ErrFenceWait even when uncontended.
	releaseLife()
	if _, rel, err := b.HoldFences(owned, []Fence{{Name: vol.FenceSSOLifecycle, Shared: true}}); !errors.Is(err, ErrFenceWait) {
		if rel != nil {
			rel()
		}
		t.Fatalf("expired budget nested fence err = %v, want ErrFenceWait", err)
	}
}
