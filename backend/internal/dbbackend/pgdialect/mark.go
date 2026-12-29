package pgdialect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A commit whose connection breaks may have been carried out all the same: in a failover, or a
// PgBouncer restart. The caller would report as failed what is stored, and the person or the
// sending server repeats it.
//
// So a write transaction begun under Settled leaves a mark, a random ID of its own, in the same
// transaction as its rows. When COMMIT returns an error, Settle asks for that ID on another
// connection. The mark says that this very transaction was committed and nothing more; it needs
// no look at the rows, which others may have changed, moved or deleted since, and whose IDs can
// be given out again.
//
// A promoted standby that lacks the commit lacks the mark too: "failed" is right then.

// MarkDDL is the table of marks, one for all stores of the database. It holds nothing about any
// of them. Never UNLOGGED: it would be empty after a failover, and stored mail count as failed.
//
// Every start runs this. On a database that has the table it must take no lock on it, or a
// starting replica and a writer wait for each other; so the index for PruneMarks is part of the
// table, not a CREATE INDEX of its own, which locks the table even when there is nothing to do.
const MarkDDL = `CREATE TABLE IF NOT EXISTS kypost_catalog.commit_marks (
 id UUID PRIMARY KEY, created TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE (created, id));`

// leaveMark names the time itself: a table from an earlier build has now() as its default, the
// start of the transaction, which can be long ago.
const leaveMark = `INSERT INTO kypost_catalog.commit_marks (id, created) VALUES ($1::text::uuid, clock_timestamp())`

// NewMark returns a fresh mark, made for one attempt.
func NewMark() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// MarkSQL is leaveMark with a NewMark in its text, for a simple-protocol BEGIN.
func MarkSQL(mark string) string { return strings.Replace(leaveMark, "$1", "'"+mark+"'", 1) }

// MarksKept is how long PruneMarks leaves a mark. A claim can be given back for as long as a
// database is allowed to be away, a day, and needs its mark until then.
const MarksKept = 25 * time.Hour

// markFresh is how old a mark may be at its COMMIT, far below MarksKept.
// A transaction that has run longer leaves a new one (stale): the first could be deleted between
// the commit and the question. A var for tests.
var markFresh = 20 * time.Minute

// stale reports whether a transaction that left its mark at left needs a new one to commit.
func stale(left time.Time) bool { return time.Since(left) > markFresh }

// CommitMarked commits tx, begun at began with mark, and returns the mark to settle with.
func CommitMarked(ctx context.Context, tx pgx.Tx, mark string, began time.Time) (string, error) {
	if mark != "" && stale(began) {
		mark = NewMark()
		if _, err := tx.Exec(ctx, leaveMark, mark); err != nil {
			return "", err // no COMMIT was sent, so there is nothing to ask
		}
	}
	return mark, tx.Commit(ctx)
}

type settledKey struct{}

// Settled is for the context of one BeginTx or one standalone write: its commit reports an error
// only if it was not carried out, or nobody could say within settleWait. SQLite ignores it; its
// commit says what it did.
func Settled(ctx context.Context) context.Context { return context.WithValue(ctx, settledKey{}, true) }

func settled(ctx context.Context) bool { return ctx.Value(settledKey{}) == true }

// settleWait bounds how long Settle asks: a failover or a PgBouncer restart is usually over by
// then, and an SMTP sender still waits. A var for tests.
var settleWait = 10 * time.Second

// Settle finds out what became of the transaction that left mark and whose COMMIT returned err:
// nil if it was carried out, else err. After err the outcome can still be unknown, so nothing
// the write names may be deleted. An error that asking again can't change ends it at once.
func Settle(pool *pgxpool.Pool, err error, mark string) error {
	if err == nil || mark == "" {
		return err
	}
	// Not the caller's context: its end may be why the commit failed.
	stored := false
	askErr := Ask(func(ctx context.Context) (err error) { stored, err = markStored(ctx, pool, mark); return err })
	switch {
	case askErr != nil:
		return &Unsettled{Err: err, Mark: mark, pool: pool}
	case stored:
		return nil
	}
	return err
}

// Unsettled is a COMMIT's error Err after which nobody could say in time whether it was carried
// out.
type Unsettled struct {
	Err  error
	Mark string
	pool *pgxpool.Pool
}

func (u *Unsettled) Error() string { return u.Err.Error() }
func (u *Unsettled) Unwrap() error { return u.Err }

// Stored asks again. It is no once ConsumeMark took the mark.
func (u *Unsettled) Stored(ctx context.Context) (bool, error) { return markStored(ctx, u.pool, u.Mark) }

// ConsumeMark deletes mark $1. In the transaction that undoes the marked one, it makes that
// happen once: whoever deletes no row must change nothing.
const ConsumeMark = `DELETE FROM kypost_catalog.commit_marks WHERE id = $1::text::uuid`

// Ask repeats ask for up to settleWait until it returns nil, or an error that asking again can't
// change.
func Ask(ask func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), settleWait)
	defer cancel()
	for {
		err := ask(ctx)
		if err == nil || permanent(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// permanent reports a server's error that is the same every time: a missing object or right.
func permanent(err error) bool {
	pg := (*pgconn.PgError)(nil)
	return errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "42") || strings.HasPrefix(pg.Code, "3F"))
}

// markStored leaves the same mark itself and rolls back. PostgreSQL lets that wait for a
// transaction still running with it, so either answer is final: a unique violation says that the
// mark is stored, and an insert that succeeds that it is not and never will be. Anything else is
// no answer: a standby not promoted yet refuses the READ WRITE transaction itself.
func markStored(ctx context.Context, pool *pgxpool.Pool, mark string) (stored bool, err error) {
	// First: whoever asks may hold a fence, and its context is not this one (Settle).
	c, release, err := acquire(First(ctx), pool)
	if err != nil {
		return false, err
	}
	defer release()
	tx, err := c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, leaveMark, mark)
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.Code == "23505" {
		return true, nil
	}
	return false, err
}

// PruneMarks deletes marks older than MarksKept, which nobody asks for any more, in batches.
func PruneMarks(ctx context.Context, pool *pgxpool.Pool) error {
	const batch = 5000
	for {
		c, release, err := acquire(ctx, pool)
		if err != nil {
			return err
		}
		tag, err := c.Exec(ctx, `DELETE FROM kypost_catalog.commit_marks WHERE id IN (
 SELECT id FROM kypost_catalog.commit_marks WHERE created < now() - $2 * interval '1 second' ORDER BY created LIMIT $1)`, batch, int64(MarksKept/time.Second))
		release()
		if err != nil || tag.RowsAffected() < batch {
			return err
		}
	}
}

// settle is Settle for a transaction of c, whose broken connection it gives back first.
func (c *conn) settle(err error, mark string) error {
	if err == nil || mark == "" {
		return err
	}
	c.freeSlot()
	if c.inner != nil {
		_ = c.giveBack()
	}
	return Settle(c.c.pool, err, mark)
}

// MarkFreshForTest sets markFresh until the returned func is called.
func MarkFreshForTest(d time.Duration) (restore func()) {
	old := markFresh
	markFresh = d
	return func() { markFresh = old }
}

// SettleWaitForTest sets settleWait until the returned func is called.
func SettleWaitForTest(d time.Duration) (restore func()) {
	old := settleWait
	settleWait = d
	return func() { settleWait = old }
}
