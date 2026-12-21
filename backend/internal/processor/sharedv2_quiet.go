package processor

import (
	"context"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// sharedQuiet is the poller's quiet skip on the shared_v2 layout (KyPost
// database redesign PR 3c, spec §3.1 row 7 and §3.2): instead of reading every
// mailbox's catalog stamp each tick, it reads only the mailboxes whose
// mailbox_dirty sequence moved (sys_dirty_mailboxes) and the scopes with a
// due snooze (sys_due_snoozes). A mailbox is skipped while its sequence is
// the one stamped before a pass that left nothing pending, none of its
// scope's snoozes is due, and that pass is younger than its quiet recheck.
//
// Everything is in memory and starts empty: a restarted poller, or one that
// takes over a mailbox from another replica, has no quiet entry and reads
// the dirty log from sequence 0, so its first pass visits every mailbox and
// nothing that went dirty meanwhile is skipped. No runtime path uses it
// until the cutover.
type sharedQuiet struct {
	mu    sync.Mutex
	marks [2]int64 // the dirty sequence read up to, one load back and now
	seqs  map[mailbox.MailboxRef]int64
	due   map[state.ScopeRef]bool
	quiet map[mailbox.MailboxRef]sharedQuietEntry
}

type sharedQuietEntry struct {
	seq int64
	at  time.Time
}

var sharedQuietPage = 1000 // a var so tests can shrink it

// load refreshes the dirty sequences and the due snoozes at now.
//
// ponytail: a sequence is taken when a write happens but seen when it
// commits, so a transaction can commit a sequence below one already read.
// Each load rereads from the mark one load back; a commit later than that is
// caught only by the quiet recheck (at most quietRecheck), the same bound as
// a missed SQLite stamp. Upgrade path: return the snapshot's xmin with the
// rows and read from the lowest sequence still in flight.
func (q *sharedQuiet) load(ctx context.Context, now time.Time) error {
	q.mu.Lock()
	from := q.marks[0]
	q.mu.Unlock()
	seqs := map[mailbox.MailboxRef]int64{}
	top := from
	for {
		page, err := mailbox.DirtyMailboxesShared(ctx, top, sharedQuietPage)
		if err != nil {
			return err
		}
		for _, d := range page {
			seqs[d.MailboxRef] = max(seqs[d.MailboxRef], d.Seq)
			top = max(top, d.Seq)
		}
		if len(page) < sharedQuietPage {
			break
		}
	}
	due := map[state.ScopeRef]bool{}
	var after state.ScopeRef
	for {
		page, err := state.DueSnoozesShared(ctx, now, after, sharedQuietPage)
		if err != nil {
			return err
		}
		for _, s := range page {
			due[s] = true
		}
		if len(page) < sharedQuietPage {
			break
		}
		after = page[len(page)-1]
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.seqs == nil {
		q.seqs = map[mailbox.MailboxRef]int64{}
	}
	for ref, seq := range seqs {
		q.seqs[ref] = max(q.seqs[ref], seq)
	}
	q.marks = [2]int64{q.marks[1], max(q.marks[1], top)}
	q.due = due
	return nil
}

// stamp is box's dirty sequence as of the last load, taken before a pass.
func (q *sharedQuiet) stamp(box mailbox.MailboxRef) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.seqs[box]
}

// setQuiet records a pass over box, stamped at seq, that left nothing pending.
func (q *sharedQuiet) setQuiet(box mailbox.MailboxRef, seq int64, at time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.quiet == nil {
		q.quiet = map[mailbox.MailboxRef]sharedQuietEntry{}
	}
	q.quiet[box] = sharedQuietEntry{seq: seq, at: at}
}

// skip reports whether box, whose user-state scope is scope, may be passed
// over at now.
func (q *sharedQuiet) skip(box mailbox.MailboxRef, scope state.ScopeRef, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	e, ok := q.quiet[box]
	return ok && now.Sub(e.at) < quietRecheckFor(quietKey(scope.Scope, box.Mailbox)) &&
		q.seqs[box] == e.seq && !q.due[scope]
}
