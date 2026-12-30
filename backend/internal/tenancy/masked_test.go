package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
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
	g := &Gate{DB: db, StaffOrg: "staff", Now: func() time.Time { return now }}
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
			err := g.AdmitMaskedCreation(ctx, orgA, fine)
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
	if err := g.AdmitMaskedCreation(ctx, orgB, func(q Quotas) error {
		if q.MaskedPerUser == nil || *q.MaskedPerUser != 7 {
			t.Errorf("quotas %+v", q)
		}
		return refused
	}); !errors.Is(err, refused) {
		t.Fatal("member's refusal:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgB, fine); err != nil {
		t.Fatal("org B spent by org A:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgB, fine); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("org B past its cap:", err)
	}
	if err := g.AdmitMaskedCreation(ctx, orgC, fine); !errors.Is(err, ErrMaskedOrgQuota) {
		t.Fatal("a cap of 0 admitted:", err)
	}
	later := now.Add(24*time.Hour + time.Second)
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: suitedir.OrgActive, Revision: 2, Enabled: true, HomeRegion: "test-1", Quotas: json.RawMessage(`{"maskedPerOrg":5}`)}, later); err != nil {
		t.Fatal(err)
	}
	if err := (&Gate{DB: db, StaffOrg: "staff", Now: func() time.Time { return later }}).AdmitMaskedCreation(ctx, orgA, fine); err != nil {
		t.Fatal("a day-old creation still counts:", err)
	}

	// Not served: refused, and nothing is charged.
	if err := ApplyOrg(ctx, db, suitedir.Org{ID: orgB, Status: suitedir.OrgSuspended, Revision: 2, Enabled: true, HomeRegion: "test-1"}, now); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{orgB, "missing", ""} {
		if err := g.AdmitMaskedCreation(ctx, org, fine); !errors.Is(err, ErrNotServed) {
			t.Errorf("org %q: %v, want ErrNotServed", org, err)
		}
	}
	if err := g.AdmitMaskedCreation(ctx, "staff", fine); err != nil {
		t.Error("staff org:", err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id IN (?,'missing')`, orgB).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d charges, %v; want org B's first one only", n, err)
	}
}

// maskedGate serves n orgs whose own quotas allow 1000 creations a day.
func maskedGate(t *testing.T, n int) (*Gate, []string) {
	t.Helper()
	db, err := Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var orgs []string
	for i := range n {
		org := fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1)
		orgs = append(orgs, org)
		if err := ApplyOrg(t.Context(), db, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 1, Enabled: true, HomeRegion: "test-1", Quotas: json.RawMessage(`{"maskedPerOrg":1000}`)}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return &Gate{DB: db, StaffOrg: "staff"}, orgs
}

// All orgs together stay within the platform's hour, one org alone within a fifth of it
// whatever its own quota allows, and both are free again an hour later.
func TestAdmitMaskedCreationPlatform(t *testing.T) {
	t.Setenv(config.MaskedCreationsPerHour.Key, "10")
	g, orgs := maskedGate(t, 7)
	ctx, now := t.Context(), time.Now()
	admit := func(org string, at time.Time) error {
		g := &Gate{DB: g.DB, StaffOrg: g.StaffOrg, Now: func() time.Time { return at }}
		return g.AdmitMaskedCreation(ctx, org, func(Quotas) error { return nil })
	}
	for i, want := range []error{nil, nil, ErrMaskedOrgHour} {
		if err := admit(orgs[0], now); !errors.Is(err, want) {
			t.Fatalf("creation %d of one org: %v, want %v", i+1, err, want)
		}
	}
	// The six others race for the eight that are left, more than they may have together.
	var mu sync.Mutex
	var wg sync.WaitGroup
	results := map[string]int{}
	for i := range 24 {
		wg.Go(func() {
			err := admit(orgs[1+i%6], now)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				results["admitted"]++
			case errors.Is(err, ErrMaskedOrgHour), errors.Is(err, ErrMaskedPlatform):
				results["refused"]++
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if results["admitted"] != 8 || results["refused"] != 16 {
		t.Fatalf("after 2 of 10 creations, 24 more at once: %v", results)
	}
	var idle string // an org the race left below its share
	for _, org := range orgs[1:] {
		var n int
		if err := g.DB.QueryRow(`SELECT count(*) FROM masked_creations WHERE org_id = ?`, org).Scan(&n); err != nil {
			t.Fatal(err)
		} else if n > 2 {
			t.Fatalf("%s made %d, past its share", org, n)
		} else if n < 2 {
			idle = org
		}
	}
	if err := admit(idle, now); !errors.Is(err, ErrMaskedPlatform) {
		t.Fatal("past the platform's limit:", err)
	}
	if use, err := g.MaskedCreations(ctx); err != nil || use != (MaskedUsage{LastHour: 10, PerHour: 10}) {
		t.Fatalf("the counter: %+v, %v", use, err)
	}
	for _, org := range []string{orgs[0], idle} {
		if err := admit(org, now.Add(time.Hour+time.Second)); err != nil {
			t.Fatal("an hour later:", err)
		}
	}
}

func TestMaskedOrgShare(t *testing.T) {
	for platform, want := range map[int64]int64{int64(config.MaskedCreationsPerHour.Min): 1, 9: 1, 10: 2, 500: 100, 5000: 1000} {
		if got := maskedOrgShare(platform); got != want {
			t.Errorf("share of %d: %d, want %d", platform, got, want)
		}
	}
}

// Only a creation that would be admitted waits for the platform's lock: an org at its own
// limit, or a member at theirs, is refused while another request holds it.
func TestMaskedRefusalsDontWaitForThePlatform(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv(config.MaskedCreationsPerHour.Key, "5")
	g, orgs := maskedGate(t, 2)
	fine := func(Quotas) error { return nil }
	if err := g.AdmitMaskedCreation(t.Context(), orgs[0], fine); err != nil {
		t.Fatal(err)
	}
	tx, err := g.DB.BeginTx(pgdialect.ScopedWrite(t.Context(), pgdialect.MaskedOrg.Key("another org")), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := pgdialect.LockWriteKey(t.Context(), tx, pgdialect.MaskedPlatform.Key()); err != nil {
		t.Fatal(err)
	}
	within := func(d time.Duration, org string, member func(Quotas) error) error {
		ctx, cancel := context.WithTimeout(t.Context(), d)
		defer cancel()
		return g.AdmitMaskedCreation(ctx, org, member)
	}
	if err := within(20*time.Second, orgs[0], fine); !errors.Is(err, ErrMaskedOrgHour) {
		t.Fatal("an org at its share:", err)
	}
	refused := errors.New("member's limit")
	if err := within(20*time.Second, orgs[1], func(Quotas) error { return refused }); !errors.Is(err, refused) {
		t.Fatal("a member at their limit:", err)
	}
	if err := within(time.Second, orgs[1], fine); err == nil {
		t.Fatal("admitted while another request held the platform's lock")
	}
	// One that waits is recorded, and counted, at the time it got the lock.
	waited := make(chan error, 1)
	go func() { waited <- within(20*time.Second, orgs[1], fine) }()
	select {
	case err := <-waited:
		t.Fatal("didn't wait for the platform's lock:", err)
	case <-time.After(2100 * time.Millisecond):
	}
	var freed, at int64
	if err := g.DB.QueryRow(`SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&freed); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-waited; err != nil {
		t.Fatal("after the lock was free:", err)
	}
	if err := g.DB.QueryRow(`SELECT at FROM masked_creations WHERE org_id = ?`, orgs[1]).Scan(&at); err != nil || at < freed {
		t.Fatalf("recorded %d seconds before it was admitted, %v", freed-at, err)
	}
}
