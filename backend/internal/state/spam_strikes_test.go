package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSpamStrikesPauseAndLift(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	for range 5 {
		if err = s.RecordSpamStrike(ctx, "one", "same-job", 3, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.SendRefusal(ctx, "one", "", nil, now.Unix()); err != nil {
		t.Fatal("replayed strike paused", err)
	}
	for _, id := range []string{"two", "three"} {
		if err = s.RecordSpamStrike(ctx, "one", id, 3, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.SendRefusal(ctx, "one", "", nil, now.Unix()); !errors.Is(err, ErrSendPaused) {
		t.Fatal("missing pause", err)
	}
	if err = s.SendRefusal(ctx, "other", "", nil, now.Unix()); err != nil {
		t.Fatal("foreign account affected", err)
	}
	if err = s.LiftSendPause(ctx, "one", "staff", now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordSpamStrike(ctx, "one", "after-lift", 3, now); err != nil {
		t.Fatal(err)
	}
	if err = s.SendRefusal(ctx, "one", "", nil, now.Unix()); err != nil {
		t.Fatal("old strikes reapplied", err)
	}
}

func TestConcurrentSpamStrikes(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.RecordSpamStrike(ctx, "one", fmt.Sprint(i), 3, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err = s.SendRefusal(ctx, "one", "", nil, now.Unix()); !errors.Is(err, ErrSendPaused) {
		t.Fatal("concurrent strikes missed", err)
	}
}
