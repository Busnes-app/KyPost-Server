package tenancy

import (
	"encoding/json"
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
	fine := func(Quotas) error { return nil }
	for org, quotas := range map[string]string{orgA: `{"maskedPerOrg":5}`, orgB: `{"maskedPerOrg":1,"maskedPerUser":7}`, orgC: `{"maskedPerOrg":0}`} {
		if err := ApplyOrg(ctx, db, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 1, Enabled: true, HomeRegion: "test-1", Quotas: json.RawMessage(quotas)}, now); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	results := map[string]int{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			err := g.AdmitMaskedCreation(ctx, orgA, now, fine)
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
	// The member's own check sees the org's quotas, and its refusal spends nothing.
	refused := errors.New("member's limit")
	if err := g.AdmitMaskedCreation(ctx, orgB, now, func(q Quotas) error {
		if q.MaskedPerUser == nil || *q.MaskedPerUser != 7 {
			t.Errorf("quotas %+v", q)
		}
		return refused
	}); !errors.Is(err, refused) {
		t.Fatal("member's refusal:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgB, now, fine); err != nil {
		t.Fatal("org B spent by org A:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgB, now, fine); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("org B past its cap:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgC, now, fine); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("a cap of 0 admitted:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgA, now.Add(24*time.Hour+time.Second), fine); err != nil {
		t.Fatal("a day-old creation still counts:", err)
	}

	// Not served: refused, and nothing is charged.
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: orgB, Status: suitedir.OrgSuspended, Revision: 2, Enabled: true, HomeRegion: "test-1"}, now); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{orgB, "missing", ""} {
		if err := g.AdmitMaskedCreation(ctx, org, now, fine); !errors.Is(err, ErrNotServed) {
			t.Errorf("org %q: %v, want ErrNotServed", org, err)
		}
	}
	if err := g.AdmitMaskedCreation(ctx, "staff", now, fine); err != nil {
		t.Error("staff org:", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id IN (?,'missing')`, orgB).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d charges, %v; want org B's first one only", n, err)
	}
}
