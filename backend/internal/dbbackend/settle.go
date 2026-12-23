package dbbackend

import (
	"context"
	"database/sql"
	"time"
)

// settleWait bounds how long SettleCommit asks: a failover or a PgBouncer restart is usually
// over by then, and an SMTP sender still waits.
const settleWait = 10 * time.Second

// Xact is the SQL for the number of the transaction a statement writes in, which SettleCommit
// asks about later: read it in a RETURNING, so it costs no round trip. SQLite has none.
func Xact() string { return SQL("''", "pg_catalog.pg_current_xact_id()::text") }

// CommittedSQL asks whether transaction $1 (from Xact) was committed.
const CommittedSQL = `SELECT coalesce(pg_catalog.pg_xact_status($1::text::xid8) = 'committed', false)`

// Committed is CommittedSQL in tx, a write transaction of the store that wrote xact.
func Committed(ctx context.Context, tx *sql.Tx, xact string) (is bool, err error) {
	err = tx.QueryRowContext(ctx, CommittedSQL, xact).Scan(&is)
	return is, err
}

// SettleCommit finds out what became of transaction xact, whose COMMIT returned err. The
// connection can break after PostgreSQL has carried the commit out, and the caller would report
// as failed what is stored: the person or the sending server repeats it, and there are two. Only
// an error of the COMMIT itself belongs here; any other says that nothing is stored.
//
// landed asks, on another connection, whether xact was committed and its row is there. IDs from
// a counter are given out again after a rollback, and a promoted standby can give out both the
// ID and the transaction's number again, so the row must be equal in all that tells this write
// from another one: then it is the same thing in the same place, whoever wrote it. What others
// may have changed since (a worker sent it, a rule moved it) must not count. landed must first take the lock the write held, so
// that a commit still running is waited for. nil means the write is stored; otherwise err comes
// back, also when nobody answered in time or the answer is unclear. Then the outcome stays
// unknown, and nothing the write names may be deleted.
//
// "Not stored" is only as good as the database that says so: a promoted asynchronous standby may
// lack a commit the old primary had carried out. The caller then answers as it would without
// asking. Cells run with a synchronous standby (docs/OPERATIONS.md).
func SettleCommit(ctx context.Context, err error, xact string, landed func(context.Context) (bool, error)) error {
	if err == nil || xact == "" {
		return err // a SQLite commit says what it did
	}
	is := false
	if askErr := Ask(ctx, func(ctx context.Context) (err error) { is, err = landed(ctx); return err }); askErr == nil && is {
		return nil
	}
	return err
}

// Ask repeats ask until it returns nil, for as long as SettleCommit waits for a database.
func Ask(ctx context.Context, ask func(context.Context) error) error {
	// Past the caller's own end: it may be why the commit failed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleWait)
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
