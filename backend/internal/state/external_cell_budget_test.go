package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func TestExternalCellBudgetKeepsFreshRestoreTargetEmpty(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var present bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM meta WHERE key='external_cell_budget_seeded')`).Scan(&present); err != nil || present {
		t.Fatal("empty restore target was populated", present, err)
	}
	if usage, err := s.ExternalCellUsage(context.Background(), 500, 0, time.Now()); err != nil || !usage.Available || usage.Used != 0 {
		t.Fatal(usage, err)
	}
	if err := s.EnsureExternalCellBudget(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdmitSend(context.Background(), "new-native-message", "user", 2, 20, 100, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if usage, err := s.SpendExternalCell(context.Background(), "delivery:new-native-message:0", 2, 500, 0, time.Now()); err != nil || usage.Used != 2 {
		t.Fatal("new quota charge was seeded twice", usage, err)
	}
}

func TestExternalCellBudgetReplicasAndAlerts(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, now := context.Background(), time.Now()
	budget, err := a.SpendExternalCell(ctx, "first", 400, 500, 0, now)
	if err != nil || budget.Used != 400 || budget.Alert != 80 || budget.Scope != "cell" {
		t.Fatal(budget, err)
	}
	replicaClock := now
	if dbbackend.Postgres() {
		replicaClock = now.Add(72 * time.Hour)
	}
	budget, err = b.SpendExternalCell(ctx, "first", 400, 500, 0, replicaClock)
	if err != nil || budget.Used != 400 || budget.Alert != 0 {
		t.Fatal("replica clock/idempotency bypassed shared budget", budget, err)
	}
	budget, err = b.SpendExternalCell(ctx, "second", 100, 500, 0, now)
	if err != nil || budget.Used != 500 || budget.Alert != 100 {
		t.Fatal(budget, err)
	}
	budget, err = a.SpendExternalCell(ctx, "over", 1, 500, 0, now)
	if !errors.Is(err, ErrExternalCellBudget) || budget.Used != 500 || budget.Remaining != 0 || budget.Alert != 0 {
		t.Fatal(budget, err)
	}
	if _, err := a.SpendExternalCell(ctx, "second", 99, 500, 0, now); err == nil {
		t.Fatal("same ID accepted different recipients")
	}
	if !dbbackend.Postgres() {
		budget, err = a.SpendExternalCell(ctx, "released", 400, 500, 0, now.Add(49*time.Hour))
		if err != nil || budget.Used != 400 || budget.Alert != 80 {
			t.Fatal("expired budget did not release and re-alert", budget, err)
		}
	}
}

func TestExternalCellBudgetAtomicAcrossReplicas(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, now := context.Background(), time.Now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	admitted := 0
	for i := range 40 {
		wg.Go(func() {
			store := a
			if i%2 == 1 {
				store = b
			}
			budget, err := store.SpendExternalCell(ctx, fmt.Sprint("send", i), 25, 500, 0, now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				admitted++
			} else if !errors.Is(err, ErrExternalCellBudget) {
				t.Error(budget, err)
			}
		})
	}
	wg.Wait()
	usage, err := a.ExternalCellUsage(ctx, 500, 0, now)
	if err != nil || admitted != 20 || usage.Used != 500 {
		t.Fatal(admitted, usage, err)
	}
}

func TestExternalCellBudgetExpiredDeliveryIsNotFree(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, now := context.Background(), time.Now()
	if _, err := s.SpendExternalCell(ctx, "old-delivery", 1, 500, 0, now); err != nil {
		t.Fatal(err)
	}
	future := now.Add(49 * time.Hour)
	if dbbackend.Postgres() {
		if _, err := s.db.Exec(`UPDATE external_cell_send_ledger SET at=at-? WHERE id=?`, int64(49*time.Hour/time.Second), "old-delivery"); err != nil {
			t.Fatal(err)
		}
		future = now // PostgreSQL's database clock, never a replica's fake clock.
	}
	if _, err := s.SpendExternalCell(ctx, "new-day-500", 500, 500, 0, future); err != nil {
		t.Fatal(err)
	}
	if budget, err := s.SpendExternalCell(ctx, "old-delivery", 1, 500, 0, future); !errors.Is(err, ErrExternalCellBudget) || budget.Used != 500 {
		t.Fatal("aged immutable ID bypassed today's full budget", budget, err)
	}
	if budget, err := s.SpendExternalCell(ctx, "new-day-500", 500, 500, 0, future); err != nil || budget.Used != 500 {
		t.Fatal("same-window replay charged twice", budget, err)
	}
}

func TestExternalCellBudgetLegacyRollupAndFailure(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	if _, err := a.AdmitSend(ctx, "legacy", "old-user", 500, 100, 1000, now.Unix()); err != nil {
		t.Fatal(err)
	}
	// Emulate a pre-feature database, not a classified outside count of zero.
	if _, err := a.db.Exec(`DELETE FROM meta WHERE key='external_cell_budget_seeded'; DELETE FROM external_cell_send_ledger`); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if budget, err := a.SpendExternalCell(ctx, "new", 1, 500, 0, now); !errors.Is(err, ErrExternalCellBudget) || budget.Used != 500 {
		t.Fatal("legacy recipients were forgotten", budget, err)
	}
	if _, err := a.db.Exec(`DROP TABLE external_cell_send_ledger`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SpendExternalCell(ctx, "unavailable", 1, 500, 0, now); err == nil {
		t.Fatal("unreadable ledger granted sending")
	}
	if _, err := a.ExternalCellUsage(ctx, 500, 0, now); err == nil {
		t.Fatal("unreadable metric claimed availability")
	}
}

// The last tenth is for changes and cancellations of calendar invitations alone, and ordinary mail
// counts as full without it.
func TestExternalCellReserve(t *testing.T) {
	s, ctx, now := newScheduledStore(t), context.Background(), time.Now()
	if b, err := s.SpendExternalCell(ctx, "mail", 90, 100, 10, now); err != nil || b.Alert != 100 || b.Remaining != 0 {
		t.Fatal(b, err)
	}
	if _, err := s.SpendExternalCell(ctx, "more", 1, 100, 10, now); !errors.Is(err, ErrExternalCellBudget) {
		t.Fatal(err)
	}
	if _, err := s.SpendExternalCell(ctx, "mail", 90, 100, 10, now); err != nil {
		t.Fatal("a charged one is tried again", err)
	}
	for i := range 10 {
		if _, err := s.SpendExternalCell(ctx, fmt.Sprint("change", i), 1, 100, 0, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := s.SpendExternalCell(ctx, "over", 1, 100, 0, now); !errors.Is(err, ErrExternalCellBudget) {
		t.Fatal(err)
	}
	if b, err := s.ExternalCellUsage(ctx, 100, 10, now); err != nil || b.Used != 100 || b.Limit != 90 || b.Remaining != 0 || b.Threshold != 100 {
		t.Fatal(b, err)
	}
}
