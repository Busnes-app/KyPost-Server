package processor

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// sharedWake is the poller's wake loop on the shared_v2 layout (KyPost
// database redesign Part B, spec §3.2), replacing PR 3c's sharedQuiet and its
// in-memory marks and [5m, 10m] rechecks. A lister walks the unsettled
// mailboxes (dirty_seq > settled_seq, sys_unsettled_mailboxes, oldest
// dirty_seq first) a page at a time, and at the start of each walk the
// mailboxes with a due snooze (sys_due_snoozes). It hands each mailbox not in
// flight or backing off to the first free worker, as soon as one is free,
// taking the organisations of a page in turn. The cursor moves past a page only
// once all of it was handed out, and the walk starts again from the oldest row
// at least every wakeRestart, so an old row is never skipped for long and the
// rows a restart cut off are listed again. A clean pass settles the mailbox at
// the dirty_seq listed before the pass began (mailbox.SettleDirtyShared:
// settled_seq only grows and never passes dirty_seq), so a write during the
// pass, a transaction that commits late, or a crash before the settle leaves it
// unsettled for a later walk, and a restart needs nothing kept in memory. A
// listing that fails hands out nothing and settles nothing: it is logged and
// the lister backs off; it is never read as "nothing to do". At the end of the
// set the lister waits wakeTick before the next walk. A separate
// safety-net pass visits every mailbox (all) with one worker, paced so a full
// pass takes safetyNetPass, and never settles. owe asks for a pass that no
// change of the mailbox asks for (its account changed); it is repeated until
// one is clean. sharedPoll (sharedv2_poll.go) runs it on the daemon.
type sharedWake struct {
	// process runs one pass over a mailbox.
	process func(ctx context.Context, m mailbox.MailboxRef) (passResult, error)
	// all lists the cell's mailboxes after the keyset after, ordered.
	all func(ctx context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error)
	log *slog.Logger
	// workers is how many mailboxes are passed at once (wakeWorkerCount).
	workers int

	// The database calls, replaced in tests.
	unsettled func(ctx context.Context, after mailbox.DirtyMailbox, limit int) ([]mailbox.DirtyMailbox, error)
	snoozes   func(ctx context.Context, now time.Time, after state.ScopeRef, limit int) ([]state.ScopeRef, error)
	settle    func(ctx context.Context, d mailbox.DirtyMailbox) error
	restart   time.Duration // wakeRestart, shorter in tests

	work     chan wakeItem // unbuffered: a send completes when a worker takes it
	wg       sync.WaitGroup
	mu       sync.Mutex
	inflight map[mailbox.MailboxRef]bool
	backoff  map[mailbox.MailboxRef]wakeBackoff
	owed     map[mailbox.MailboxRef]int // how often it was asked for, so an ask during a pass stays
	passes   int                        // since the last counts, and how many of them failed
	failed   int
}

// passResult is what a pass that returned no error left behind, the worst last.
type passResult int

const (
	passClean   passResult = iota // nothing: settled
	passWaiting                   // work that waits for a time or for somebody: again after a backoff, or as soon as new mail comes
	passMore                      // it handed over mail, and may have stopped before a body it could not read: again at once
	passFailed                    // a message failed, was deferred, or holds the checkpoint: again after a backoff
	passSkipped                   // the mailbox may not be passed now (disabled or paused): left as it is; a change of the account owes a pass
)

type wakeItem struct {
	m   mailbox.MailboxRef
	seq int64 // 0 for a due snooze: passed, never settled for it
}

type wakeBackoff struct {
	failures int
	until    time.Time
	seq      int64 // a pass that only waits: anything newer than seq does not wait for until
	waiting  bool
}

const (
	wakeTick         = 2500 * time.Millisecond // the pause when nothing is due
	wakeRestart      = 10 * time.Second        // the walk starts again from the oldest row at least this often
	wakePage         = 1000                    // sys_unsettled_mailboxes' own cap
	wakeListMax      = time.Minute
	wakeMailboxMax   = 90 * time.Second // today's tick, so a mailbox that keeps failing gets its new mail no later
	safetyNetPass    = 5 * time.Hour    // spec: a full pass within 6 h
	safetyNetCell    = 25000            // the first pass's pace assumes a full cell
	safetyNetPaceMin = 100 * time.Millisecond
	safetyNetPaceMax = time.Minute
)

// EnvWakeWorkers sets how many mailboxes the wake loop passes at once.
const EnvWakeWorkers = "KYPOST_WAKE_WORKERS"

// wakeWorkerCount is KYPOST_WAKE_WORKERS: a quarter of the connection pool by
// default (from 2 to 32; 4 for the default pool of 16), and at most half of it,
// the share transactions may hold (pgdialect's txSlots), so more could only
// wait. It alone sets how fast a backlog drains: unsettled mailboxes × time per
// pass / workers (spec §3.2).
func wakeWorkerCount() (int, error) {
	pool, err := dbbackend.PoolSize()
	if err != nil {
		return 0, err
	}
	raw := os.Getenv(EnvWakeWorkers)
	if raw == "" {
		return min(max(pool/4, 2), 32), nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > pool/2 {
		return 0, fmt.Errorf("%s must be a whole number from 1 to %d, half of %s", EnvWakeWorkers, pool/2, dbbackend.EnvPoolSize)
	}
	return n, nil
}

func newSharedWake(log *slog.Logger, workers int, process func(context.Context, mailbox.MailboxRef) (passResult, error),
	all func(context.Context, mailbox.MailboxRef, int) ([]mailbox.MailboxRef, error)) *sharedWake {
	return &sharedWake{process: process, all: all, log: log, workers: workers, restart: wakeRestart,
		unsettled: mailbox.UnsettledMailboxesShared, snoozes: state.DueSnoozesShared, settle: mailbox.SettleDirtyShared,
		work: make(chan wakeItem), inflight: map[mailbox.MailboxRef]bool{}, backoff: map[mailbox.MailboxRef]wakeBackoff{}, owed: map[mailbox.MailboxRef]int{}}
}

// backoffFor is wakeTick doubled per failure, up to limit.
func backoffFor(failures int, limit time.Duration) time.Duration {
	return min(wakeTick<<min(failures, 16), limit)
}

// safetyNetPace is the pause between safety-net passes when the previous full
// pass listed listed mailboxes: a full pass in safetyNetPass, within
// [safetyNetPaceMin, safetyNetPaceMax].
func safetyNetPace(listed int) time.Duration {
	return min(max(safetyNetPass/time.Duration(max(listed, 1)), safetyNetPaceMin), safetyNetPaceMax)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// run drives the lister, the workers and the safety net until ctx ends, then
// waits for every pass it started.
func (w *sharedWake) run(ctx context.Context) {
	for range w.workers {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case it := <-w.work:
					w.visit(ctx, it)
				}
			}
		}()
	}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.safetyNet(ctx)
	}()
	defer w.wg.Wait()
	w.list(ctx)
}

// list is the lister: see sharedWake.
func (w *sharedWake) list(ctx context.Context) {
	var cursor mailbox.DirtyMailbox // zero: the oldest row
	restartAt := time.Now().Add(w.restart)
	failures := 0
	for ctx.Err() == nil {
		items, full, err := w.page(ctx, cursor)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			delay := backoffFor(failures, wakeListMax)
			w.log.Error("cannot list mailboxes to wake; nothing dispatched or settled, retrying after a backoff",
				"error", err.Error(), "attempts", strconv.Itoa(failures), "interval", delay.String())
			sleepCtx(ctx, delay)
			continue
		}
		failures = 0
		complete := w.handOut(ctx, items, restartAt)
		switch {
		case !complete: // restart due: the rest of the page is listed again
			cursor, restartAt = mailbox.DirtyMailbox{}, time.Now().Add(w.restart)
		case full != nil:
			cursor = *full
		default: // the end of the unsettled set: a new walk after a pause,
			// so a snooze its pass did not consume is not listed in a loop
			cursor, restartAt = mailbox.DirtyMailbox{}, time.Now().Add(w.restart)
			sleepCtx(ctx, wakeTick)
		}
	}
}

// page lists one page of unsettled mailboxes after cursor (and, at the start
// of a walk, every due snooze and owed pass) and returns what may be handed out now, the
// organisations taken in turn. full is the page's last row when the page was
// full (more may follow), else nil. Every listing must succeed.
func (w *sharedWake) page(ctx context.Context, cursor mailbox.DirtyMailbox) (items []wakeItem, full *mailbox.DirtyMailbox, err error) {
	got, err := w.unsettled(ctx, cursor, wakePage)
	if err != nil {
		return nil, nil, err
	}
	seqs := map[mailbox.MailboxRef]int64{}
	var order []mailbox.MailboxRef
	add := func(m mailbox.MailboxRef, seq int64) {
		if _, ok := seqs[m]; !ok {
			order = append(order, m)
		}
		seqs[m] = max(seqs[m], seq)
	}
	for _, d := range got {
		add(d.MailboxRef, d.Seq)
	}
	if len(got) == wakePage {
		full = &got[len(got)-1]
	}
	// A snooze is due on a scope; a mailbox's user-state scope shares its ID
	// (a primary mailbox its user's). It is passed, never settled for it (seq 0).
	if cursor == (mailbox.DirtyMailbox{}) {
		var scope state.ScopeRef
		for {
			due, err := w.snoozes(ctx, time.Now(), scope, wakePage)
			if err != nil {
				return nil, nil, err
			}
			for _, s := range due {
				add(mailbox.MailboxRef{Org: s.Org, Mailbox: s.Scope}, 0)
			}
			if len(due) < wakePage {
				break
			}
			scope = due[len(due)-1]
		}
		w.mu.Lock()
		for m := range w.owed {
			add(m, 0)
		}
		w.mu.Unlock()
	}
	// The organisations in turn: each one's first, then each one's second...
	byOrg := map[string][]mailbox.MailboxRef{}
	var orgs []string
	for _, m := range order {
		if _, ok := byOrg[m.Org]; !ok {
			orgs = append(orgs, m.Org)
		}
		byOrg[m.Org] = append(byOrg[m.Org], m)
	}
	for round := 0; len(items) < len(order); round++ {
		for _, org := range orgs {
			if round < len(byOrg[org]) {
				m := byOrg[org][round]
				items = append(items, wakeItem{m: m, seq: seqs[m]})
			}
		}
	}
	return items, full, nil
}

// handOut gives each item not in flight or backing off to the next free
// worker, waiting for one. complete is false when restartAt passed first.
func (w *sharedWake) handOut(ctx context.Context, items []wakeItem, restartAt time.Time) (complete bool) {
	for _, it := range items {
		if !time.Now().Before(restartAt) {
			return false
		}
		w.mu.Lock()
		b := w.backoff[it.m]
		busy := w.inflight[it.m] || time.Now().Before(b.until) && (!b.waiting || it.seq <= b.seq)
		if !busy {
			w.inflight[it.m] = true
		}
		w.mu.Unlock()
		if busy {
			continue
		}
		select {
		case w.work <- it:
		case <-ctx.Done():
			w.mu.Lock()
			delete(w.inflight, it.m)
			w.mu.Unlock()
			return false
		}
	}
	return true
}

// owe asks for a pass over m though nothing in it changed.
func (w *sharedWake) owe(m mailbox.MailboxRef) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.owed[m]++
}

// hurry forgets every backoff.
func (w *sharedWake) hurry() {
	w.mu.Lock()
	defer w.mu.Unlock()
	clear(w.backoff)
}

// counts returns the passes since its last call, how many of them ended in an error, and how
// many owed ones are open.
func (w *sharedWake) counts() (passes, failed, owed int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	passes, failed, w.passes, w.failed = w.passes, w.failed, 0, 0
	return passes, failed, len(w.owed)
}

// visit passes over it.m and settles it at it.seq when the pass was clean.
func (w *sharedWake) visit(ctx context.Context, it wakeItem) {
	w.mu.Lock()
	asked := w.owed[it.m]
	w.mu.Unlock()
	res, err := w.process(ctx, it.m)
	if err == nil && res == passClean && it.seq > 0 {
		err = w.settle(ctx, mailbox.DirtyMailbox{MailboxRef: it.m, Seq: it.seq})
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.inflight, it.m)
	w.passes++
	if err != nil {
		w.failed++
	}
	if err == nil && (res == passClean || res == passSkipped) {
		if w.owed[it.m] == asked {
			delete(w.owed, it.m)
		}
	} else if it.seq == 0 && w.owed[it.m] == 0 {
		w.owed[it.m] = 1 // no unsettled row brings it back
	}
	if err == nil && (res == passClean || res == passMore) {
		delete(w.backoff, it.m)
		return
	}
	// ponytail: an entry stays for a mailbox that is never passed cleanly
	// again (purged); it is a few words each, bounded by the cell.
	b := w.backoff[it.m]
	b.failures++
	b.waiting, b.seq = err == nil && res == passWaiting, it.seq
	wait := backoffFor(b.failures, wakeMailboxMax)
	b.until = time.Now().Add(wait)
	w.backoff[it.m] = b
	if err != nil && ctx.Err() == nil {
		w.log.Error("mailbox pass failed; left unsettled and retried after a backoff",
			"target", it.m.Mailbox, "error", err.Error(), "attempts", strconv.Itoa(b.failures), "interval", wait.String())
	}
}

// safetyNet visits every mailbox, one at a time, paced by safetyNetPace for
// the count the previous pass listed (busy ones included, so a pass that
// found every mailbox in flight does not stop the next). It skips a mailbox
// in flight and settles nothing: it only catches what the wake loop missed,
// and what it leaves open is owed.
func (w *sharedWake) safetyNet(ctx context.Context) {
	listed := safetyNetCell
	for {
		pace := safetyNetPace(listed)
		n := 0
		var after mailbox.MailboxRef
		for {
			page, err := w.all(ctx, after, wakePage)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				w.log.Error("safety-net pass cannot list mailboxes; retrying", "error", err.Error(), "interval", wakeListMax.String())
				if !sleepCtx(ctx, wakeListMax) {
					return
				}
				continue
			}
			for _, m := range page {
				n++
				if !sleepCtx(ctx, pace) {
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
				w.visit(ctx, wakeItem{m: m})
			}
			if len(page) < wakePage {
				break
			}
			after = page[len(page)-1]
		}
		if n == 0 && !sleepCtx(ctx, wakeListMax) {
			return
		}
		listed = n
	}
}
