package pgdialect

import (
	"context"
	"errors"
	"testing"
	"time"
)

func take(t *testing.T, s *Slots, org string) (func(), error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(WithOrg(context.Background(), org), 20*time.Millisecond)
	defer cancel()
	return s.Take(ctx)
}

// One org holds at most half of a semaphore; another org and org-less work still get the
// rest, and a released slot is free again for its org.
func TestSlotsOrgShare(t *testing.T) {
	s := NewSlots(4)
	var held []func()
	for range 2 {
		r, err := take(t, s, "noisy")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, r)
	}
	if _, err := take(t, s, "noisy"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an org took more than half: %v", err)
	}
	quiet, err := take(t, s, "quiet")
	if err != nil {
		t.Fatalf("the other org was starved: %v", err)
	}
	none, err := take(t, s, "")
	if err != nil {
		t.Fatalf("org-less work was starved: %v", err)
	}
	if _, err := take(t, s, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("more slots than the semaphore holds")
	}
	held[0]()
	held[0]() // a second release is a no-op
	if r, err := take(t, s, "noisy"); err != nil {
		t.Fatalf("a released slot did not come back: %v", err)
	} else {
		r()
	}
	quiet()
	none()
	held[1]()
	if len(s.all) != 0 || len(s.orgs) != 0 {
		t.Fatalf("slots leaked: %d held, %d orgs", len(s.all), len(s.orgs))
	}
}

// TrackBusy reports a marked request only.
func TestTrackBusy(t *testing.T) {
	ctx, busy := TrackBusy(context.Background())
	MarkBusy(context.Background()) // untracked: no effect, no panic
	if busy() {
		t.Fatal("busy before a mark")
	}
	MarkBusy(ctx)
	if !busy() {
		t.Fatal("mark not seen")
	}
}
