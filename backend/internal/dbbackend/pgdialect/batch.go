package pgdialect

import (
	"context"
	"database/sql/driver"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Several statements of one transaction in one round trip. A script inside a transaction is sent
// as a pgx batch: PostgreSQL runs its statements in order, each seeing what the ones before it
// did, and skips the rest once one fails, which ends the transaction as it would one by one.

// dataOnly reports whether no statement changes what a later one is parsed against: a batch
// prepares all of them before it runs the first.
func dataOnly(stmts []string) bool {
	for _, q := range stmts {
		word, _, _ := strings.Cut(strings.TrimLeft(q, " \t\r\n"), " ")
		switch strings.ToUpper(word) {
		case "INSERT", "UPDATE", "DELETE":
		default:
			return false
		}
	}
	return true
}

// execBatch runs the statements, params[i] arguments each, and answers with the last one's result.
func (c *conn) execBatch(ctx context.Context, stmts []string, params []int, args []driver.NamedValue) (driver.Result, error) {
	var b pgx.Batch
	for i, q := range stmts {
		values := make([]any, params[i])
		for j := range values {
			values[j] = args[j].Value
		}
		args = args[params[i]:]
		b.Queue(Translate(q), values...)
	}
	r := c.inner.Conn().SendBatch(ctx, &b)
	var rows int64
	for range stmts {
		tag, err := r.Exec()
		if err != nil {
			_ = r.Close()
			return nil, err
		}
		rows = tag.RowsAffected()
	}
	return driver.RowsAffected(rows), r.Close()
}

// queryBatch answers each query as one result set of the rows (sql.Rows.NextResultSet). Their
// columns are of the types in oneTripTypes.
func (c *conn) queryBatch(ctx context.Context, stmts []string) (driver.Rows, error) {
	c.dirty = true
	var b pgx.Batch
	for _, q := range stmts {
		b.Queue(Translate(q))
	}
	pc := c.inner.Conn()
	r := &batchRows{oneTripRows: oneTripRows{batch: pc.SendBatch(ctx, &b), types: pc.TypeMap()}, left: len(stmts)}
	if err := r.NextResultSet(); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

type batchRows struct {
	oneTripRows
	left int
}

func (r *batchRows) HasNextResultSet() bool { return r.left > 0 }

func (r *batchRows) NextResultSet() error {
	if r.rows != nil {
		r.rows.Close()
		if err := r.rows.Err(); err != nil {
			return err
		}
	}
	r.left--
	rows, _ := r.batch.Query()
	r.rows, r.values, r.started, r.more = rows, nil, false, rows.Next()
	if err := rows.Err(); err != nil {
		return err // a failed query has no fields to ask for
	}
	r.fields = rows.FieldDescriptions()
	return nil
}
