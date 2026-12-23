package dbbackend

import (
	"context"
	"time"
)

// settleWait bounds how long SettleCommit asks: a failover or a PgBouncer restart is usually
// over by then, and an SMTP sender still waits.
const settleWait = 10 * time.Second

// SettleCommit finds out what became of a commit that returned err. The connection can break
// after PostgreSQL has carried the commit out, and the caller would report as failed what is
// stored: the person or the sending server repeats it, and there are two.
//
// landed asks, on another connection, whether this very write is there. It must first take the
// lock the write held, so that a commit still running is waited for. nil means the write is
// stored; otherwise err comes back, also when nobody answered in time. Then the outcome stays
// unknown, and nothing the write names may be deleted.
func SettleCommit(ctx context.Context, err error, landed func(context.Context) (bool, error)) error {
	if err == nil || !Postgres() {
		return err // a SQLite commit says what it did
	}
	// Past the caller's own end: it may be why the commit failed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleWait)
	defer cancel()
	for {
		is, askErr := landed(ctx)
		switch {
		case askErr == nil && is:
			return nil
		case askErr == nil:
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}
