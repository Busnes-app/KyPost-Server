package processor

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// sharedWake is the poller's wake loop on the shared_v2 layout (KyPost
// database redesign Part B, spec §3.2), replacing PR 3c's sharedQuiet and its
// in-memory marks and [5m, 10m] rechecks. Every wakeTick, the first at once,
// it lists from the primary the unsettled mailboxes (dirty_seq > settled_seq,
// sys_unsettled_mailboxes) and those with a due snooze (sys_due_snoozes), and
// hands each to one of wakeWorkers unless it is already in flight or backing
// off. A clean pass settles the mailbox at the dirty_seq listed before the
// pass began (mailbox.SettleDirtyShared: settled_seq only grows and never
// passes dirty_seq), so a write during the pass, a transaction that commits
// late, or a crash before the settle leaves it unsettled for a later tick, and
// a restart needs nothing kept in memory. A listing that fails dispatches
// nothing and settles nothing: it is logged and the loop backs off; it is
// never read as "nothing to do". A separate safety-net pass visits every
// mailbox (all) with one worker, paced to finish within safetyNetPass, and
// never settles. No runtime path runs it until the cutover (PR 5), which
// injects process (the mailbox pass) and all (the cell's mailboxes).
type sharedWake struct {
	// process runs one pass over a mailbox; clean is false when it left
	// work for later (a deferred or failed message, a held checkpoint).
	process func(ctx context.Context, m mailbox.MailboxRef) (clean bool, err error)
	// all lists the cell's mailboxes after the keyset after, ordered.
	all func(ctx context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error)
	log *slog.Logger

	// The database calls, replaced in tests.
	unsettled func(ctx context.Context, after mailbox.DirtyMailbox, limit int) ([]mailbox.DirtyMailbox, error)
	snoozes   func(ctx context.Context, now time.Time, after state.ScopeRef, limit int) ([]state.ScopeRef, error)
	settle    func(ctx context.Context, d mailbox.DirtyMailbox) error

	sem      chan struct{}
	wg       sync.WaitGroup
	cursor   mailbox.DirtyMailbox // the unsettled keyset to resume after; the run loop's alone
	mu       sync.Mutex
	inflight map[mailbox.MailboxRef]bool
	backoff  map[mailbox.MailboxRef]wakeBackoff
}

type wakeBackoff struct {
	failures int
	until    time.Time
}

const (
	wakeTick       = 2500 * time.Millisecond
	wakeWorkers    = 4
	wakePage       = 1000 // sys_unsettled_mailboxes' own cap
	wakePages      = 5    // per tick; past them the cursor carries to the next
	wakeListMax    = time.Minute
	wakeMailboxMax = 5 * time.Minute
	safetyNetPass  = 5 * time.Hour // spec: a full pass within 6 h
	safetyNetCell  = 25000         // the first pass's pace assumes a full cell
)

func newSharedWake(log *slog.Logger, process func(context.Context, mailbox.MailboxRef) (bool, error),
	all func(context.Context, mailbox.MailboxRef, int) ([]mailbox.MailboxRef, error)) *sharedWake {
	return &sharedWake{process: process, all: all, log: log,
		unsettled: mailbox.UnsettledMailboxesShared, snoozes: state.DueSnoozesShared, settle: mailbox.SettleDirtyShared,
		sem: make(chan struct{}, wakeWorkers), inflight: map[mailbox.MailboxRef]bool{}, backoff: map[mailbox.MailboxRef]wakeBackoff{}}
}

// backoffFor is wakeTick doubled per failure, up to limit.
func backoffFor(failures int, limit time.Duration) time.Duration {
	return min(wakeTick<<min(failures, 16), limit)
}

// run drives the wake loop and the safety net until ctx ends, then waits for
// every pass it started.
func (w *sharedWake) run(ctx context.Context) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.safetyNet(ctx)
	}()
	defer w.wg.Wait()
	delay, failures := time.Duration(0), 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if err := w.tick(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			delay = backoffFor(failures, wakeListMax)
			w.log.Error("cannot list mailboxes to wake; nothing dispatched or settled, retrying after a backoff",
				"error", err.Error(), "attempts", strconv.Itoa(failures), "interval", delay.String())
			continue
		}
		delay, failures = wakeTick, 0
	}
}

// tick lists what is due and dispatches it. Every listing must succeed
// before anything is dispatched.
func (w *sharedWake) tick(ctx context.Context) error {
	now := time.Now()
	seqs := map[mailbox.MailboxRef]int64{}
	var order []mailbox.MailboxRef
	add := func(m mailbox.MailboxRef, seq int64) {
		if _, ok := seqs[m]; !ok {
			order = append(order, m)
		}
		seqs[m] = max(seqs[m], seq)
	}
	after := w.cursor
	for page := 0; ; page++ {
		if page == wakePages {
			break // the rest next tick, from after
		}
		got, err := w.unsettled(ctx, after, wakePage)
		if err != nil {
			return err
		}
		for _, d := range got {
			add(d.MailboxRef, d.Seq)
		}
		if len(got) < wakePage {
			after = mailbox.DirtyMailbox{}
			break
		}
		after = got[len(got)-1]
	}
	// A snooze is due on a scope; a mailbox's user-state scope shares its ID
	// (a primary mailbox its user's). It is passed, never settled for it (seq 0).
	var scope state.ScopeRef
	for {
		got, err := w.snoozes(ctx, now, scope, wakePage)
		if err != nil {
			return err
		}
		for _, s := range got {
			add(mailbox.MailboxRef{Org: s.Org, Mailbox: s.Scope}, 0)
		}
		if len(got) < wakePage {
			break
		}
		scope = got[len(got)-1]
	}
	w.cursor = after
	for _, m := range order {
		if !w.dispatch(ctx, m, seqs[m], now) {
			break // every worker busy: the rest stay unsettled for the next tick
		}
	}
	return nil
}

// dispatch starts a pass over m unless it is in flight or backing off; it
// reports false when no worker is free.
func (w *sharedWake) dispatch(ctx context.Context, m mailbox.MailboxRef, seq int64, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight[m] || now.Before(w.backoff[m].until) {
		return true
	}
	select {
	case w.sem <- struct{}{}:
	default:
		return false
	}
	w.inflight[m] = true
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() { <-w.sem }()
		w.visit(ctx, m, seq)
	}()
	return true
}

// visit passes over m and settles it at seq when the pass was clean.
func (w *sharedWake) visit(ctx context.Context, m mailbox.MailboxRef, seq int64) {
	clean, err := w.process(ctx, m)
	if err == nil && clean && seq > 0 {
		err = w.settle(ctx, mailbox.DirtyMailbox{MailboxRef: m, Seq: seq})
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.inflight, m)
	if err == nil && clean {
		delete(w.backoff, m)
		return
	}
	// ponytail: an entry stays for a mailbox that is never passed cleanly
	// again (purged); it is a few words each, bounded by the cell.
	b := w.backoff[m]
	b.failures++
	wait := backoffFor(b.failures, wakeMailboxMax)
	b.until = time.Now().Add(wait)
	w.backoff[m] = b
	if err != nil && ctx.Err() == nil {
		w.log.Error("mailbox pass failed; left unsettled and retried after a backoff",
			"target", m.Mailbox, "error", err.Error(), "attempts", strconv.Itoa(b.failures), "interval", wait.String())
	}
}

// safetyNet visits every mailbox, one at a time, paced so a pass over the
// count the previous pass saw takes safetyNetPass. It skips a mailbox in
// flight and settles nothing: it only catches what the wake loop missed.
func (w *sharedWake) safetyNet(ctx context.Context) {
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	total := safetyNetCell
	for {
		pace := safetyNetPass / time.Duration(max(total, 1))
		n := 0
		var after mailbox.MailboxRef
		for {
			page, err := w.all(ctx, after, wakePage)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				w.log.Error("safety-net pass cannot list mailboxes; retrying", "error", err.Error(), "interval", wakeListMax.String())
				if !sleep(wakeListMax) {
					return
				}
				continue
			}
			for _, m := range page {
				if !sleep(pace) {
					return
				}
				w.mu.Lock()
				busy := w.inflight[m]
				if !busy {
					w.inflight[m] = true
				}
				w.mu.Unlock()
				if busy {
					continue
				}
				if _, err := w.process(ctx, m); err != nil && ctx.Err() == nil {
					w.log.Error("safety-net mailbox pass failed", "target", m.Mailbox, "error", err.Error())
				}
				w.mu.Lock()
				delete(w.inflight, m)
				w.mu.Unlock()
				n++
			}
			if len(page) < wakePage {
				break
			}
			after = page[len(page)-1]
		}
		if n == 0 && !sleep(wakeListMax) {
			return
		}
		total = n
	}
}
