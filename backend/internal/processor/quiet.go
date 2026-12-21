package processor

import (
	"context"
	"errors"
	"hash/fnv"
	"os"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// quietRecheck bounds how long the poller passes over an unchanged native
// mailbox (owner decision, 2026-11-16): snoozed mail, send-as checks and other
// timed work run at most this late.
const quietRecheck = 10 * time.Minute

// quietRecheckFor spreads quiet recheck expiry deterministically across
// [quietRecheck/2, quietRecheck] per mailbox so bursts of mailboxes created
// together (or after a daemon restart) do not all expire in the same tick.
func quietRecheckFor(key string) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	half := quietRecheck / 2
	return half + time.Duration(h.Sum64()%uint64(half+1))
}

// mailboxStamp is mailbox.db's and its WAL's size and modification time. A
// commit changes one of them; one it misses (same size within a timestamp
// tick) waits for quietRecheck.
type mailboxStamp [4]int64

// quietMailbox is a mailbox whose last pass left nothing pending, stamped
// before that pass fetched. On SQLite db is mailbox.db's path and stamp holds
// file/WAL size and mtime; on PostgreSQL db is the catalog schema name and
// pgStamp holds kypost_catalog.stores.stamp.
type quietMailbox struct {
	db      string
	stamp   mailboxStamp
	pgStamp int64
	at      time.Time
}

func stampMailbox(db string) (mailboxStamp, bool) {
	var s mailboxStamp
	fi, err := os.Stat(db)
	if err != nil {
		return s, false
	}
	s[0], s[1] = fi.Size(), fi.ModTime().UnixNano()
	if fi, err := os.Stat(db + "-wal"); err == nil {
		s[2], s[3] = fi.Size(), fi.ModTime().UnixNano()
	} else if !errors.Is(err, os.ErrNotExist) {
		return s, false
	}
	return s, true
}

func stampQuiet(ctx context.Context, db string) (quietMailbox, bool) {
	if dbbackend.Postgres() {
		schema, stamp, err := dbbackend.StoreStamp(ctx, db, mailbox.Kind)
		if err != nil {
			return quietMailbox{}, false
		}
		return quietMailbox{db: schema, pgStamp: stamp, at: time.Now()}, true
	}
	stamp, ok := stampMailbox(db)
	if !ok {
		return quietMailbox{}, false
	}
	return quietMailbox{db: db, stamp: stamp, at: time.Now()}, true
}

func quietKey(userID, mailboxID string) string { return userID + "\x00" + mailboxID }

// loadQuietStamps reads every PostgreSQL mailbox's change stamp in one query so
// skipQuiet checks all idle mailboxes without per-mailbox round trips. Returns
// nil on SQLite, when no quiet entry is still fresh, or on error (fail-open to
// polling).
func (p *Poller) loadQuietStamps(ctx context.Context) map[string]int64 {
	if !dbbackend.Postgres() {
		return nil
	}
	p.quietMu.Lock()
	now := time.Now()
	anyFresh := false
	for k, q := range p.quiet {
		if now.Sub(q.at) < quietRecheckFor(k) {
			anyFresh = true
			break
		}
	}
	p.quietMu.Unlock()
	if !anyFresh {
		return nil
	}
	stamps, err := dbbackend.StoreStamps(ctx, mailbox.Kind)
	if err != nil {
		if ctx.Err() == nil && p.log != nil {
			p.log.Error("failed to load mailbox stamps; polling all mailboxes", "error", err.Error())
		}
		return nil
	}
	return stamps
}

// skipQuiet reports whether key's mailbox is unchanged since a pass that left
// nothing pending, less than quietRecheck ago.
func (p *Poller) skipQuiet(key string, pgStamps map[string]int64) bool {
	p.quietMu.Lock()
	q, ok := p.quiet[key]
	p.quietMu.Unlock()
	if !ok || time.Since(q.at) >= quietRecheckFor(key) {
		return false
	}
	if dbbackend.Postgres() {
		if pgStamps == nil {
			return false
		}
		s, ok := pgStamps[q.db]
		return ok && s == q.pgStamp
	}
	s, ok := stampMailbox(q.db)
	return ok && s == q.stamp
}

// setQuiet records key's pass: q.db empty forgets it.
func (p *Poller) setQuiet(key string, q quietMailbox) {
	p.quietMu.Lock()
	defer p.quietMu.Unlock()
	if q.db == "" {
		delete(p.quiet, key)
		return
	}
	if p.quiet == nil {
		p.quiet = map[string]quietMailbox{}
	}
	p.quiet[key] = q
}

// forgetQuiet makes the next tick a full pass.
func (p *Poller) forgetQuiet() {
	p.quietMu.Lock()
	p.quiet = nil
	p.quietMu.Unlock()
}
