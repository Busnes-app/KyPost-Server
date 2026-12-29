package pgdialect

import (
	"context"
	"slices"
	"sync"
)

type firstKey struct{}

// First marks ctx as the work of a fence holder (state.HoldFences). Everybody who wants that
// fence waits for its holder, so the holder's next transaction slot and connection come before
// those of callers that hold none; the others still get every fourth turn (firstInRow). The
// question what became of a commit goes first too.
func First(ctx context.Context) context.Context { return context.WithValue(ctx, firstKey{}, true) }

// SameTurn is a fresh context with ctx's place in the queue and nothing else of it: for a step
// that a caller's end must not break off.
func SameTurn(ctx context.Context) context.Context {
	if isFirst(ctx) {
		return First(context.Background())
	}
	return context.Background()
}

func isFirst(ctx context.Context) bool {
	first, _ := ctx.Value(firstKey{}).(bool)
	return first
}

// firstInRow is how many turns in a row go to waiters marked First while others wait: however
// many of them there are, the others' turn comes.
const firstInRow = 3

// turns is a semaphore that serves waiters marked First before the others (firstInRow), each in
// order.
type turns struct {
	mu    sync.Mutex
	free  int
	row   int                // turns given to First in a row
	queue [2][]chan struct{} // First, then the others
}

func newTurns(n int) *turns { return &turns{free: n} }

func (t *turns) take(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q := &t.queue[1]
	if isFirst(ctx) {
		q = &t.queue[0]
	}
	t.mu.Lock()
	if t.free > 0 { // then nobody waits
		t.free--
		t.mu.Unlock()
		return nil
	}
	turn := make(chan struct{})
	*q = append(*q, turn)
	t.mu.Unlock()
	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	}
	t.mu.Lock()
	i := slices.Index(*q, turn)
	if i >= 0 {
		*q = slices.Delete(*q, i, i+1)
	}
	t.mu.Unlock()
	if i < 0 {
		t.give() // the turn came as ctx ended
	}
	return ctx.Err()
}

func (t *turns) give() {
	t.mu.Lock()
	defer t.mu.Unlock()
	i := 0
	if len(t.queue[0]) == 0 || t.row >= firstInRow && len(t.queue[1]) > 0 {
		i = 1
	}
	q := t.queue[i]
	if len(q) == 0 {
		t.free++
		t.row = 0
		return
	}
	close(q[0])
	t.queue[i] = q[1:]
	if t.row++; i == 1 {
		t.row = 0
	}
}
