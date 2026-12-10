package sso

import (
	"context"
	"testing"
	"time"
)

// A reconcile that would write nothing takes only the shared directory fence, so readers
// (sign-in) never queue behind the minute pass; one with work still takes the exclusive one.
func TestReconcileNativeAddressesSettledPassIsShared(t *testing.T) {
	f := newAddressFixture(t, "one")
	if err := f.life.ReconcileNativeAddresses(context.Background()); err != nil { // settle any pending change
		t.Fatal(err)
	}
	reader, release, err := f.life.lockDirectoryShared(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(reader, 500*time.Millisecond)
	defer cancel()
	if settled, err := f.life.addressesSettled(ctx); err != nil || !settled {
		t.Fatalf("settled=%v err=%v", settled, err)
	}
	if err := f.life.ReconcileNativeAddresses(ctx); err != nil {
		t.Fatalf("a settled pass waited on a reader: %v", err)
	}
}
