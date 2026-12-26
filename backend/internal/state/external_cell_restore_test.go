package state

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func TestExternalCellRestoreFenceOnlyHosted(t *testing.T) {
	dbbackend.IsolateForTest(t)
	dbbackend.SetURLForTest(t, "")
	for _, multi := range []bool{false, true} {
		dir := t.TempDir()
		s, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if multi {
			if err := s.RecordTenancy("multi", "11111111-1111-4111-8111-111111111111"); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		if err := FenceRestoredExternalCellBudget(dir); err != nil {
			t.Fatal(err)
		}
		s, err = New(dir)
		if err != nil {
			t.Fatal(err)
		}
		until, err := externalCellRestoreUntil(s.db)
		if err != nil {
			t.Fatal(err)
		}
		if !multi {
			if until != 0 {
				t.Fatal("self-hosted restore gained a hold", until)
			}
		} else {
			if until < before.Add(24*time.Hour).Unix() || until > time.Now().Add(24*time.Hour).Unix() {
				t.Fatal("restore fence is not a day from restore", until)
			}
			if _, err := s.SpendExternalCell(context.Background(), "blocked", 1, 10000, 0, before); !errors.Is(err, ErrExternalCellBudget) {
				t.Fatal("raised cap bypassed restore hold", err)
			}
			if usage, err := s.ExternalCellUsage(context.Background(), 10000, 0, before); err != nil || usage.Available || usage.HoldUntil != until {
				t.Fatal(usage, err)
			}
			if _, err := s.SpendExternalCell(context.Background(), "released", 1, 500, 0, time.Unix(until, 0)); err != nil {
				t.Fatal("time-derived fence did not expire", err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExternalCellRestoreFenceUsesSharedClockAndFailsClosed(t *testing.T) {
	s := newScheduledStore(t)
	ctx, now := context.Background(), time.Now()
	if err := setMeta(s.db, ExternalCellRestoreKey, strconv.FormatInt(now.Add(24*time.Hour).Unix(), 10)); err != nil {
		t.Fatal(err)
	}
	callerClock := now
	if dbbackend.Postgres() {
		callerClock = now.Add(72 * time.Hour)
	}
	if _, err := s.SpendExternalCell(ctx, "held", 1, 500, 0, callerClock); !errors.Is(err, ErrExternalCellBudget) {
		t.Fatal("replica clock bypassed hold", err)
	}
	if err := setMeta(s.db, ExternalCellRestoreKey, "damaged"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SpendExternalCell(ctx, "damaged", 1, 500, 0, now); err == nil {
		t.Fatal("corrupt restore fence granted sending")
	}
	if _, err := s.ExternalCellUsage(ctx, 500, 0, now); err == nil {
		t.Fatal("corrupt restore fence claimed availability")
	}
}
