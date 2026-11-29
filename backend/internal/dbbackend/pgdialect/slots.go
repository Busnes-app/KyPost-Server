package pgdialect

import (
	"context"
	"sync"
	"sync/atomic"
)

// Per-org fairness on the shared pool (KyPost H6). A request's org travels in its context
// (WithOrg); every semaphore of pool budget (transaction, fence and key-hold slots) lets one
// org hold at most half of it, so a busy org always leaves the other half to the rest. Work
// with no org (single mode, the catalog, workers that serve no one org) takes only the
// global slot. ponytail: a fixed half; three busy orgs can still fill a semaphore between
// them. Weighted or per-cell shares are the upgrade if measured load needs them.

type orgKey struct{}

// WithOrg marks ctx as work for org; "" leaves ctx unchanged.
func WithOrg(ctx context.Context, org string) context.Context {
	if org == "" {
		return ctx
	}
	return context.WithValue(ctx, orgKey{}, org)
}

// OrgFrom is the org WithOrg set, or "".
func OrgFrom(ctx context.Context) string {
	org, _ := ctx.Value(orgKey{}).(string)
	return org
}

// Slots is a semaphore of n slots in which one org holds at most max(1, n/2).
type Slots struct {
	all  chan struct{}
	mu   sync.Mutex
	orgs map[string]*orgSlots
}

type orgSlots struct {
	ch    chan struct{}
	users int
}

// NewSlots is a semaphore of max(1, n) slots.
func NewSlots(n int) *Slots {
	return &Slots{all: make(chan struct{}, max(1, n)), orgs: map[string]*orgSlots{}}
}

// Cap is the number of slots.
func (s *Slots) Cap() int { return cap(s.all) }

// Take waits until ctx ends for the org's share (OrgFrom(ctx)) and then a global slot. The
// returned release frees both once; it is nil on error.
func (s *Slots) Take(ctx context.Context) (release func(), err error) {
	var mine *orgSlots
	org := OrgFrom(ctx)
	if org != "" {
		s.mu.Lock()
		mine = s.orgs[org]
		if mine == nil {
			mine = &orgSlots{ch: make(chan struct{}, max(1, cap(s.all)/2))}
			s.orgs[org] = mine
		}
		mine.users++
		s.mu.Unlock()
		select {
		case mine.ch <- struct{}{}:
		case <-ctx.Done():
			s.leave(org, mine, false)
			return nil, ctx.Err()
		}
	}
	select {
	case s.all <- struct{}{}:
	case <-ctx.Done():
		if mine != nil {
			s.leave(org, mine, true)
		}
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-s.all
			if mine != nil {
				s.leave(org, mine, true)
			}
		})
	}, nil
}

func (s *Slots) leave(org string, mine *orgSlots, held bool) {
	if held {
		<-mine.ch
	}
	s.mu.Lock()
	if mine.users--; mine.users == 0 {
		delete(s.orgs, org)
	}
	s.mu.Unlock()
}

// Busy marks a request whose database work found no free slot or connection in time, so its
// handler's 5xx can become 503 with Retry-After (TrackBusy). Pool waits set it.
type busyKey struct{}

// TrackBusy returns ctx carrying a flag, and a reader of it.
func TrackBusy(ctx context.Context) (context.Context, func() bool) {
	var b atomic.Bool
	return context.WithValue(ctx, busyKey{}, &b), b.Load
}

// MarkBusy sets ctx's TrackBusy flag, if any.
func MarkBusy(ctx context.Context) {
	if b, _ := ctx.Value(busyKey{}).(*atomic.Bool); b != nil {
		b.Store(true)
	}
}
