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
 id UUID PRIMARY KEY, created TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE (created, id));`

const leaveMark = `INSERT INTO kypost_catalog.commit_marks (id) VALUES ($1::text::uuid)`

// NewMark returns a fresh mark, made for one attempt.
func NewMark() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// MarkSQL is leaveMark with a NewMark in its text, for a simple-protocol BEGIN.
func MarkSQL(mark string) string { return strings.Replace(leaveMark, "$1", "'"+mark+"'", 1) }

type settledKey struct{}

// Settled is for the context of one BeginTx or one standalone write: its commit reports an error
// only if it was not carried out, or nobody could say within settleWait. SQLite ignores it; its
// commit says what it did.
func Settled(ctx context.Context) context.Context { return context.WithValue(ctx, settledKey{}, true) }

func settled(ctx context.Context) bool { return ctx.Value(settledKey{}) == true }

// settleWait bounds how long Settle asks: a failover or a PgBouncer restart is usually over by
// then, and an SMTP sender still waits.
const settleWait = 10 * time.Second

// Settle finds out what became of the transaction that left mark and whose COMMIT returned err:
// nil if it was carried out, else err. After err the outcome can still be unknown, so nothing
// the write names may be deleted.
func Settle(pool *pgxpool.Pool, err error, mark string) error {
	if err == nil || mark == "" {
		return err
	}
	stored := false
	if askErr := Ask(func(ctx context.Context) (err error) { stored, err = markStored(ctx, pool, mark); return err }); askErr == nil && stored {
		return nil
	}
	return err
}

// Ask repeats ask until it returns nil, for as long as Settle waits for a database that is away.
func Ask(ask func(context.Context) error) error {
	// Not the caller's context: its end may be why the commit failed.
	ctx, cancel := context.WithTimeout(context.Background(), settleWait)
	defer cancel()
	for {
		err := ask(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// markStored leaves the same mark itself and rolls back. PostgreSQL lets that wait for a
// transaction still running with it, so either answer is final: a unique violation says that the
// mark is stored, and an insert that succeeds that it is not and never will be. Anything else is
// no answer: a standby not promoted yet refuses the READ WRITE transaction itself.
func markStored(ctx context.Context, pool *pgxpool.Pool, mark string) (stored bool, err error) {
	c, err := pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer c.Release()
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

// PruneMarks deletes marks older than an hour, which nobody asks for any more, in batches.
func PruneMarks(ctx context.Context, pool *pgxpool.Pool) error {
	const batch = 5000
	for {
		tag, err := pool.Exec(ctx, `DELETE FROM kypost_catalog.commit_marks WHERE id IN (
 SELECT id FROM kypost_catalog.commit_marks WHERE created < now() - interval '1 hour' ORDER BY created LIMIT $1)`, batch)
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
		_ = c.inner.Close()
		c.inner = nil
	}
	return Settle(c.c.pool, err, mark)
}
