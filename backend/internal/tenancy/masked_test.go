package tenancy

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// Concurrent creations never pass an org's cap, one org's use never spends another's,
// and a creation counts for 24 hours.
func TestAdmitMaskedCreation(t *testing.T) {
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, now := t.Context(), time.Now()
	var mu sync.Mutex
	results := map[string]int{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			err := AdmitMaskedCreation(ctx, db, "org-a", 5, now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				results["admitted"]++
			case errors.Is(err, ErrMaskedOrgQuota):
				results["refused"]++
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if results["admitted"] != 5 || results["refused"] != 11 {
		t.Fatalf("16 concurrent creations under a cap of 5: %v", results)
	}
	if err := AdmitMaskedCreation(ctx, db, "org-b", 1, now); err != nil {
		t.Fatal("org B spent by org A:", err)
	}
	if err := AdmitMaskedCreation(ctx, db, "org-b", 1, now); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("org B past its cap:", err)
	}
	if err := AdmitMaskedCreation(ctx, db, "org-c", 0, now); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("a cap of 0 admitted:", err)
	}
	if err := AdmitMaskedCreation(ctx, db, "org-a", 5, now.Add(24*time.Hour+time.Second)); err != nil {
		t.Fatal("a day-old creation still counts:", err)
	}
}
