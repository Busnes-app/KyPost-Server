package pgdialect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type readsOnlyKey struct{}

// ReadsOnly marks the context of a BeginTx whose transaction only reads and takes no lock. Such a
// transaction needs no round trip of its own for its scope, for BEGIN or for the release's reset:
// BEGIN waits for the first statement and goes out ahead of it with the scope and the scope's
// check. Both end with the transaction, whoever has the server connection next. The full reset
// goes out behind COMMIT or ROLLBACK. The snapshot is the first statement's, as ever; a store
// whose schema is gone is reported by the first statement, not by BeginTx.
func ReadsOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, readsOnlyKey{}, true)
}

var readBegins = map[sql.IsolationLevel]string{
	sql.LevelReadCommitted:  "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY",
	sql.LevelRepeatableRead: "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
}

// readBegin is the BEGIN of a ReadsOnly transaction, or "" for the long way: for another
// isolation, and on a connection that is scoped or holds something of its session.
func (c *conn) readBegin(ctx context.Context, opts driver.TxOptions) string {
	if ctx.Value(readsOnlyKey{}) != true || c.dirty || c.inner != nil && !c.unscoped || !opts.ReadOnly && !c.readOnly {
		return ""
	}
	level := sql.IsolationLevel(opts.Isolation)
	if level == sql.LevelDefault { // as beginTx has it
		switch {
		case c.readOnly:
			level = sql.LevelRepeatableRead
		case !c.rowWrites:
			level = sql.LevelReadCommitted
		}
	}
	return readBegins[level]
}

// queueBegin queues the owed BEGIN, the scope and its check: three results.
func (c *conn) queueBegin(b *pgx.Batch) {
	path, want := SearchPath(c.c.schema), c.c.schema
	if want == "" {
		path, want = "public", "public"
	}
	b.Queue(c.owed)
	b.Queue(scopeOnePathSQL, path)
	b.Queue(scopeOneCheckSQL, path, want, true)
}

func (c *conn) begun() {
	c.owed, c.unscoped = "", false
	NoteConnSchema(c.inner.Conn(), c.c.schema)
}

// startWith runs a transaction's first query, with the owed BEGIN ahead of it in the same trip
// when the connection holds the query prepared.
func (c *conn) startWith(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	pc := c.inner.Conn()
	plain := isCleanReadQuery(query)
	if s := c.holds(query); plain && s != nil {
		var b pgx.Batch
		c.queueBegin(&b)
		b.Queue(query, values(args)...)
		r := pc.SendBatch(ctx, &b)
		var err error
		for i := 0; i < 3 && err == nil; i++ {
			_, err = r.Exec()
		}
		if err == nil {
			c.begun()
			return batchRead(r, pc)
		}
		_ = r.Close()
		if pc.IsClosed() || ctx.Err() != nil || pc.PgConn().TxStatus() != 'I' {
			return nil, c.notBegun(ctx, err)
		}
		s.forget(query) // not prepared here any more: nothing was sent
	}
	if err := c.start(ctx); err != nil {
		return nil, err
	}
	r, err := c.inner.QueryContext(ctx, query, args)
	if err == nil && plain {
		c.noteOneTrip(query, r)
	}
	return r, err
}

// start sends the owed BEGIN by itself.
func (c *conn) start(ctx context.Context) error {
	var b pgx.Batch
	c.queueBegin(&b)
	if err := c.inner.Conn().SendBatch(ctx, &b).Close(); err != nil {
		return c.notBegun(ctx, err)
	}
	c.begun()
	return nil
}

// notBegun closes the connection, so that no statement of the transaction runs outside it, and
// says what was wrong with the scope when its check failed.
func (c *conn) notBegun(ctx context.Context, err error) error {
	pc := c.inner.Conn()
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.Code == "22012" {
		err = ErrScope
		if _, rerr := pc.Exec(ctx, "ROLLBACK"); rerr != nil {
			err = rerr
		} else if serr := scope(ctx, pc, c.c.schema, true, false); serr != nil {
			err = serr
		}
	}
	_ = pc.Close(ctx)
	return err
}

type readTxn struct {
	ctx context.Context
	c   *conn
}

func (t *readTxn) Commit() error   { return t.end("COMMIT") }
func (t *readTxn) Rollback() error { return t.end("ROLLBACK") }

func (t *readTxn) end(how string) error {
	c := t.c
	c.inTx = false
	defer c.freeSlot()
	pc := c.inner.Conn()
	if c.owed != "" && !pc.IsClosed() { // no statement came, so nothing was sent
		c.owed, c.dirty = "", false
		return nil
	}
	c.owed = ""
	var b pgx.Batch
	b.Queue(how)
	// A failed transaction prepares nothing any more: the release sends its reset then.
	reset := pc.PgConn().TxStatus() == 'T' && QueueReset(&b, pc)
	r := pc.SendBatch(t.ctx, &b)
	tag, err := r.Exec()
	rerr := r.Close()
	if err != nil {
		_ = pc.Close(t.ctx)
		return err
	}
	c.unscoped, c.dirty = true, !reset || rerr != nil
	if how == "COMMIT" && tag.String() == "ROLLBACK" {
		return pgx.ErrTxCommitRollback
	}
	return nil
}
