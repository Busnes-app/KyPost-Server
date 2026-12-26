package processor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The poller on the shared_v2 layout. The wake loop (sharedWake) passes a native mailbox
// within seconds of a change in it. The poll tick keeps what a mailbox change does not show:
// it owes a pass to every account whose documents or record changed (a settings notice, a new
// key, a send-as address), and reports the poll cycle. A mailbox at an IMAP provider is
// still polled by the tick.

// sharedPoll is what the tick remembers on that layout.
type sharedPoll struct {
	revisions map[string][2]int64              // dbbackend.AccountRevisions at the last tick; nil before the first
	highest   [2]int64                         // of them
	since     map[mailbox.MailboxRef]time.Time // when a tick first saw this mailbox unsettled; nil before the first
}

// revisionLag is how far below the saved revisions a restarted poller looks again: a
// revision is drawn before its transaction commits, so a lower one can appear later.
const revisionLag = 1000

// unsettledPages bounds one tick's list of unsettled mailboxes, in pages of wakePage.
const unsettledPages = 20

// wakeLoop starts the wake loop at its first call and returns it: nil on today's layout.
func (p *Poller) wakeLoop() (*sharedWake, error) {
	ctx := p.lifetimeCtx()
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil || !shared {
		return nil, err
	}
	p.wakeMu.Lock()
	defer p.wakeMu.Unlock()
	if p.wake == nil {
		workers, err := wakeWorkerCount()
		if err != nil {
			return nil, err
		}
		w := newSharedWake(slog.New(p.log.Handler()), workers, p.passShared, allMailboxes)
		p.wg.Go(func() { w.run(ctx) })
		p.wake = w
	}
	return p.wake, nil
}

func allMailboxes(ctx context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error) {
	page, err := dbbackend.Mailboxes(ctx, dbbackend.TenantRef{Org: after.Org, ID: after.Mailbox}, limit)
	out := make([]mailbox.MailboxRef, len(page))
	for i, m := range page {
		out[i] = mailbox.MailboxRef{Org: m.Org, Mailbox: m.ID}
	}
	return out, err
}

// passShared is the wake loop's mailbox pass: tickMailbox's work on m.
func (p *Poller) passShared(_ context.Context, m mailbox.MailboxRef) (res passResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mailbox pass panicked: %v", r)
		}
	}()
	id, extra := m.Mailbox, ""
	u, err := p.users.Get(id)
	if errors.Is(err, users.ErrNotFound) { // an extra mailbox: its owner's
		a, ok, aerr := p.lifecycleStore().NativeMailboxAssignment(id)
		if aerr != nil || !ok || a.Source == "" {
			return passSkipped, aerr
		}
		extra = id
		u, err = p.users.Get(a.UserID())
	}
	if err != nil {
		return passSkipped, err
	}
	if !u.Active || u.Paused || u.NativeMailboxSource == "" {
		return passSkipped, nil
	}
	if extra != "" {
		if active, err := p.extraMailboxActive(u.ID, extra); err != nil || !active {
			return passSkipped, err
		}
	}
	defer p.beginPoll(quietKey(u.ID, extra), u.ID)()
	res, err = p.passMailbox(u, extra, time.Time{})
	if errors.Is(err, errNotificationsHeld) {
		return max(res, passWaiting), nil
	}
	return res, err
}

func (p *Poller) extraMailboxActive(userID, id string) (bool, error) {
	all, err := p.lifecycleStore().NativeMailboxesOf(userID)
	for _, m := range all {
		if m.ID == id {
			return m.State == "active" && m.Prepared, err
		}
	}
	return false, err
}

// tickShared owes the accounts that changed a pass and returns the users the poll cycle does
// not vouch for: a mailbox that stayed unsettled for longer than a few ticks, or at this
// process's first tick for any time, since it knows no better. cut is set when there may be
// more. owed is how many passes were still owed before, revisions dbbackend.AccountRevisions.
func (p *Poller) tickShared(ctx context.Context, w *sharedWake, all []users.User, extras map[string][]string, owed int, revisions map[string][2]int64) (missed map[string]bool, cut bool, err error) {
	saved, err := p.globalStore.PolledRevisions()
	if err != nil {
		return nil, false, err
	}
	// Saved only once nothing is owed, so a restart looks again at what was still open.
	if h := p.shared.highest; owed == 0 && h != saved && p.shared.revisions != nil {
		if err := p.globalStore.SetPolledRevisions(h); err != nil {
			return nil, false, err
		}
	}
	owner := map[mailbox.MailboxRef]string{}
	var highest [2]int64
	for _, u := range all {
		if !u.Active || u.Paused || u.NativeMailboxSource == "" {
			continue
		}
		now := revisions[u.ID]
		changed := now != p.shared.revisions[u.ID]
		if p.shared.revisions == nil {
			changed = now[0] > saved[0]-revisionLag || now[1] > saved[1]-revisionLag
		}
		highest = [2]int64{max(highest[0], now[0]), max(highest[1], now[1])}
		for _, id := range append([]string{u.ID}, extras[u.ID]...) {
			m := mailbox.MailboxRef{Org: u.OrgID, Mailbox: id}
			owner[m] = u.ID
			if changed {
				w.owe(m)
			}
		}
	}
	p.shared.revisions, p.shared.highest = revisions, highest

	now, first := time.Now(), p.shared.since == nil
	long := 3 * time.Duration(p.currentConfig().Scan.IntervalSeconds) * time.Second
	since := map[mailbox.MailboxRef]time.Time{}
	missed = map[string]bool{}
	var after mailbox.DirtyMailbox
	for page := 0; ; page++ {
		if page == unsettledPages {
			cut = true
			break
		}
		got, err := w.unsettled(ctx, after, wakePage)
		if err != nil {
			return nil, false, err
		}
		for _, d := range got {
			id, ok := owner[d.MailboxRef]
			if !ok {
				continue
			}
			at, seen := p.shared.since[d.MailboxRef]
			if !seen && !first {
				at = now
			}
			since[d.MailboxRef] = at
			if now.Sub(at) > long {
				missed[id] = true
			}
		}
		if len(got) < wakePage {
			break
		}
		after = got[len(got)-1]
	}
	p.shared.since = since
	return missed, cut, nil
}
