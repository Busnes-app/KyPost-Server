package dbbackend

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// Reader is what ScopedRead lends: one query, by either method.
type Reader interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrOneQuery refuses a second query in a ScopedRead: the COMMIT went out with the first.
var ErrOneQuery = errors.New("dbbackend: a scoped read runs one query")

// ScopedRead is a read-only ScopedTx whose fn runs exactly one query. BEGIN, the capability,
// the query and COMMIT go out in one round trip, so nothing fn does runs under the capability.
// fn may read rows before COMMIT has answered; a COMMIT that fails is ScopedRead's error. The
// connection goes back without a session reset when the query is a plain read that calls only
// known functions (pgdialect.CleanRead) and its transaction committed; otherwise it is fully reset.
func ScopedRead(ctx context.Context, s Scope, fn func(context.Context, Reader) error) error {
	if err := s.check(); err != nil {
		return err
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	var result error
	if err := onSharedPool(ctx, "scoped reads", func(ctx context.Context, c *pgx.Conn, url string) (clean bool, err error) {
		r := &scopedReader{c: c, url: url, key: key, scope: s}
		if clean, result = r.finish(ctx, fn(ctx, r)); clean {
			return true, nil // also when fn found no row or refused what it read
		}
		return false, result
	}); err != nil {
		return err
	}
	return result
}

type scopedReader struct {
	c     *pgx.Conn
	url   string
	key   ScopeKey
	scope Scope
	res   pgx.BatchResults // nil until the query
	clean bool
}

func (r *scopedReader) send(ctx context.Context, query string, args []any) error {
	if r.res != nil {
		return ErrOneQuery
	}
	r.clean = pgdialect.CleanRead(query)
	bind, values := bindSQL(r.key, r.scope) // signed only now, with a connection in hand
	var b pgx.Batch
	b.Queue(BootstrapBegin)
	b.Queue(bind, values...)
	b.Queue(query, args...)
	b.Queue("COMMIT")
	r.res = r.c.SendBatch(ctx, &b)
	for range 2 {
		if _, err := r.res.Exec(); err != nil {
			if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) {
				return pgErr
			}
			return scrub(err, r.url)
		}
	}
	return nil
}

func (r *scopedReader) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if err := r.send(ctx, query, args); err != nil {
		return nil, err
	}
	return r.res.Query()
}

func (r *scopedReader) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if err := r.send(ctx, query, args); err != nil {
		return errRow{err}
	}
	return r.res.QueryRow()
}

type errRow struct{ err error }

func (r errRow) Scan(...any) error { return r.err }

// finish reads what is left of the batch and ends the transaction if the batch did not.
func (r *scopedReader) finish(ctx context.Context, err error) (clean bool, _ error) {
	if r.res == nil {
		return true, err // nothing was sent
	}
	closeErr := r.res.Close()
	if err == nil {
		err = closeErr
	}
	return idle(ctx, r.c) && r.clean && closeErr == nil, err
}

// idle reports whether c is outside a transaction; it rolls back one that is still open.
func idle(ctx context.Context, c *pgx.Conn) bool {
	if c.IsClosed() {
		return false
	}
	if c.PgConn().TxStatus() == 'I' {
		return true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, _ = c.Exec(ctx, "ROLLBACK")
	return false
}

// onSharedPool lends fn one connection of the runtime's pool; fn says whether the session is
// as it found it (pgdialect.WithCleanReadOnlyPGX).
func onSharedPool(ctx context.Context, what string, fn func(ctx context.Context, c *pgx.Conn, url string) (clean bool, err error)) error {
	sel := current()
	if sel.err != nil {
		return sel.err
	}
	if sel.tenant == "" {
		return errors.New("dbbackend: " + what + " need PostgreSQL")
	}
	mu.Lock()
	pool, err := sharedLocked(sel.tenant)
	mu.Unlock()
	if err != nil {
		return err
	}
	return pgdialect.WithCleanReadOnlyPGX(ctx, pool, func(ctx context.Context, c *pgx.Conn) (bool, error) {
		return fn(ctx, c, sel.tenant)
	})
}
