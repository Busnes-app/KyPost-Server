package tenancy

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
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
	const orgA, orgB, orgC = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b", "00000000-0000-4000-8000-00000000000c"
	g := &Gate{DB: db, StaffOrg: "staff"}
	for _, org := range []string{orgA, orgB, orgC} {
		if err := ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 1, Enabled: true, HomeRegion: "test-1"}, now); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	results := map[string]int{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			err := g.AdmitMaskedCreation(ctx, orgA, 5, now)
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
	if err := g.AdmitMaskedCreation(ctx, orgB, 1, now); err != nil {
		t.Fatal("org B spent by org A:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgB, 1, now); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("org B past its cap:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgC, 0, now); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("a cap of 0 admitted:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgA, 5, now.Add(24*time.Hour+time.Second)); err != nil {
		t.Fatal("a day-old creation still counts:", err)
	}

	// Not served: refused, and nothing is charged.
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: orgB, Status: suitedir.OrgSuspended, Revision: 2, Enabled: true, HomeRegion: "test-1"}, now); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{orgB, "missing", ""} {
		if err := g.AdmitMaskedCreation(ctx, org, 5, now); !errors.Is(err, ErrNotServed) {
			t.Errorf("org %q: %v, want ErrNotServed", org, err)
		}
	}
	if err := g.AdmitMaskedCreation(ctx, "staff", 5, now); err != nil {
		t.Error("staff org:", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id IN (?,'missing')`, orgB).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d charges, %v; want org B's first one only", n, err)
	}
}
