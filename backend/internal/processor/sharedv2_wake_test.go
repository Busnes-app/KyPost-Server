package processor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// wakeFake is the database and the mailbox pass the wake loop sees.
type wakeFake struct {
	mu        sync.Mutex
	unsettled []mailbox.DirtyMailbox // what the next listings return
	listErr   int                    // how many listings fail next
	snoozed   []state.ScopeRef
	clean     map[string]bool // per mailbox; absent means clean
	all       []mailbox.MailboxRef
	visits    []string // "mailbox@seconds" for each pass
	settled   []mailbox.DirtyMailbox
	start     time.Time
}

func (f *wakeFake) wake(t *testing.T) (*sharedWake, *bytes.Buffer) {
	var logs bytes.Buffer
	w := newSharedWake(slog.New(slog.NewTextHandler(&logs, nil)), func(_ context.Context, m mailbox.MailboxRef) (bool, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.visits = append(f.visits, m.Mailbox+"@"+time.Since(f.start).String())
		clean, ok := f.clean[m.Mailbox]
		return clean || !ok, nil
	}, func(_ context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []mailbox.MailboxRef
		for _, m := range f.all {
			if m.Org > after.Org || m.Org == after.Org && m.Mailbox > after.Mailbox {
				out = append(out, m)
			}
		}
		return out[:min(len(out), limit)], nil
	})
	w.unsettled = func(context.Context, mailbox.DirtyMailbox, int) ([]mailbox.DirtyMailbox, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.listErr > 0 {
			f.listErr--
			return nil, errors.New("connection refused")
		}
		return slices.Clone(f.unsettled), nil
	}
	w.snoozes = func(context.Context, time.Time, state.ScopeRef, int) ([]state.ScopeRef, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.snoozed), nil
	}
	w.settle = func(_ context.Context, d mailbox.DirtyMailbox) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.settled = append(f.settled, d)
		f.unsettled = slices.DeleteFunc(f.unsettled, func(u mailbox.DirtyMailbox) bool { return u.MailboxRef == d.MailboxRef && u.Seq <= d.Seq })
		return nil
	}
	return w, &logs
}

// runWake runs w for d of fake time and stops it.
func runWake(w *sharedWake, d time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.run(ctx)
		close(done)
	}()
	time.Sleep(d)
	synctest.Wait()
	cancel()
	<-done
}

func (f *wakeFake) snapshot() ([]string, []mailbox.DirtyMailbox) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.visits), slices.Clone(f.settled)
}

func ref(m string) mailbox.MailboxRef { return mailbox.MailboxRef{Org: "o", Mailbox: m} }

// The first tick runs at once. A clean pass settles at the sequence listed
// before it; a pass that left work is not settled and is retried after a
// growing backoff, never twice at once.
func TestSharedWakeSettlesOnlyCleanPasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), clean: map[string]bool{"b": false},
			unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 7}, {MailboxRef: ref("b"), Seq: 9}}}
		w, _ := f.wake(t)
		runWake(w, 11*time.Second)
		visits, settled := f.snapshot()
		if !slices.Equal(settled, []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 7}}) {
			t.Fatalf("settled %v", settled)
		}
		// b fails at 0s (backoff 5s), at 5s (10s), next due at 15s.
		if want := []string{"a@0s", "b@0s", "b@5s"}; !slices.Equal(sortVisits(visits), sortVisits(want)) {
			t.Fatalf("visits %v, want %v", visits, want)
		}
	})
}

func sortVisits(v []string) []string {
	v = slices.Clone(v)
	slices.Sort(v)
	return v
}

// A listing that fails dispatches and settles nothing, logs, and backs off
// (5 s, 10 s, 20 s); the first listing that succeeds dispatches as usual.
func TestSharedWakeListErrorSettlesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), listErr: 3, unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 3}}}
		w, logs := f.wake(t)
		runWake(w, 34*time.Second)
		visits, settled := f.snapshot()
		// Fails at 0s, 5s, 15s; succeeds at 35s, after the window.
		if len(visits) != 0 || len(settled) != 0 {
			t.Fatalf("visits %v, settled %v during listing errors", visits, settled)
		}
		if n := strings.Count(logs.String(), "nothing dispatched or settled"); n != 3 {
			t.Fatalf("%d error logs, want 3:\n%s", n, logs)
		}
		if !strings.Contains(logs.String(), "interval=20s") {
			t.Fatalf("backoff did not grow:\n%s", logs)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), listErr: 3, unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 3}}}
		w, _ := f.wake(t)
		runWake(w, 36*time.Second)
		if visits, settled := f.snapshot(); !slices.Equal(visits, []string{"a@35s"}) || len(settled) != 1 {
			t.Fatalf("after recovery: visits %v, settled %v", visits, settled)
		}
	})
}

// A due snooze passes its mailbox without settling it; a mailbox both
// unsettled and snoozed is passed once.
func TestSharedWakeSnoozeIsPassedNotSettled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), snoozed: []state.ScopeRef{{Org: "o", Scope: "s"}, {Org: "o", Scope: "a"}},
			unsettled: []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 4}}}
		w, _ := f.wake(t)
		runWake(w, time.Second)
		visits, settled := f.snapshot()
		if !slices.Equal(sortVisits(visits), []string{"a@0s", "s@0s"}) || !slices.Equal(settled, []mailbox.DirtyMailbox{{MailboxRef: ref("a"), Seq: 4}}) {
			t.Fatalf("visits %v, settled %v", visits, settled)
		}
	})
}

// The safety net visits every mailbox, paced at first for a full cell, then
// for the count it saw, and settles nothing.
func TestSharedWakeSafetyNetPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &wakeFake{start: time.Now(), all: []mailbox.MailboxRef{ref("a"), ref("b"), ref("c")}}
		w, _ := f.wake(t)
		pace := safetyNetPass / safetyNetCell
		runWake(w, 3*pace+safetyNetPass/3+time.Second)
		visits, settled := f.snapshot()
		want := []string{"a@" + pace.String(), "b@" + (2 * pace).String(), "c@" + (3 * pace).String(), "a@" + (3*pace + safetyNetPass/3).String()}
		if !slices.Equal(visits, want) || len(settled) != 0 {
			t.Fatalf("visits %v (want %v), settled %v", visits, want, settled)
		}
	})
}
