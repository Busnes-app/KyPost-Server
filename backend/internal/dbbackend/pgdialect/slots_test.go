package pgdialect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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
	if s.all.free != s.n || len(s.orgs) != 0 {
		t.Fatalf("slots leaked: %d held, %d orgs", s.n-s.all.free, len(s.orgs))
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

// Work marked First gets the next free slot before those who came earlier; each kind is served in
// its order, and a wait that ends leaves nothing behind.
func TestTurnsServeFenceHoldersFirst(t *testing.T) {
	s := NewSlots(1)
	hold, err := s.Take(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	waiting := func() int {
		s.all.mu.Lock()
		defer s.all.mu.Unlock()
		return len(s.all.queue[0]) + len(s.all.queue[1])
	}
	quit, cancel := context.WithCancel(context.Background())
	order, gone := make(chan string, 4), make(chan error, 2)
	n := 0
	queue := func(ctx context.Context, name string) {
		go func() {
			release, err := s.Take(ctx)
			if err != nil {
				gone <- err
				return
			}
			order <- name
			release()
		}()
		for n++; waiting() != n; time.Sleep(time.Millisecond) {
		}
	}
	ctx := context.Background()
	queue(quit, "gone")
	queue(ctx, "other 1")
	queue(ctx, "other 2")
	queue(First(quit), "gone first")
	queue(First(ctx), "first 1")
	queue(SameTurn(First(quit)), "first 2") // it outlives its caller, in the same place
	cancel()
	for range 2 {
		if err := <-gone; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	hold()
	for _, want := range []string{"first 1", "first 2", "other 1", "other 2"} {
		if got := <-order; got != want {
			t.Fatalf("%s came when %s should have", got, want)
		}
	}
	if r, err := take(t, s, ""); err != nil {
		t.Fatal("a slot leaked", err)
	} else {
		r()
	}
	if isFirst(SameTurn(ctx)) || isFirst(ctx) {
		t.Fatal("an unmarked context comes first")
	}
}

// Fence holders that never stop asking don't keep the others out.
func TestTurnsLeaveOthersTheirShare(t *testing.T) {
	q := newTurns(1)
	if err := q.take(t.Context()); err != nil {
		t.Fatal(err)
	}
	wait := func(first int) chan struct{} {
		turn := make(chan struct{})
		q.queue[first] = append(q.queue[first], turn)
		return turn
	}
	for range 3 * firstInRow {
		wait(0)
	}
	for round := range 3 {
		other := wait(1)
		for n := 1; ; n++ {
			wait(0) // the next holder is there before the turn is given
			q.give()
			select {
			case <-other:
			default:
				if n <= firstInRow {
					continue
				}
				t.Fatalf("round %d: %d turns passed the others by", round, n)
			}
			if n != firstInRow+1 {
				t.Fatalf("round %d: the others' turn was number %d, want %d", round, n, firstInRow+1)
			}
			break
		}
	}
}

// Waits that end just as their turn comes lose no slot.
func TestTurnsUnderCancellation(t *testing.T) {
	s := NewSlots(3)
	var all sync.WaitGroup
	for i := range 24 {
		all.Go(func() {
			for j := range 200 {
				ctx, cancel := context.WithTimeout(WithOrg(context.Background(), []string{"", "a", "b"}[i%3]), time.Duration(j%40)*time.Microsecond)
				if i%4 == 0 {
					ctx = First(ctx)
				}
				if release, err := s.Take(ctx); err == nil {
					release()
				}
				cancel()
			}
		})
	}
	all.Wait()
	if s.all.free != s.n || len(s.all.queue[0])+len(s.all.queue[1]) != 0 || len(s.orgs) != 0 {
		t.Fatal("slots leaked", s.all.free, s.all.queue, s.orgs)
	}
}

// Questions about a commit and the clean-up of marks wait for their turn too: a connection taken
// past the turns is one that a fence holder waits for. No server listens here, so whoever gets as
// far as the pool gets a refusal and not the end of its context.
func TestMarksWaitForTheirTurn(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://nobody@127.0.0.1:1/none?pool_max_conns=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	asks := map[string]func(context.Context) error{
		"the question": func(ctx context.Context) error { _, err := markStored(ctx, pool, "mark"); return err },
		"the clean-up": func(ctx context.Context) error { return PruneMarks(ctx, pool) },
	}
	turns := turnsFor(pool)
	for name, ask := range asks {
		if err := turns.take(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if err := ask(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s did not wait: %v", name, err)
		}
		cancel()
		turns.give()
		if err := ask(t.Context()); err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s in its turn: %v", name, err)
		}
		if turns.free != 1 {
			t.Errorf("%s left %d turns, want 1", name, turns.free)
		}
	}
}
