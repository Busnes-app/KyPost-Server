package pgdialect

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// scopeOneSQL scopes one pipeline to a store: statements sent up to one Sync are one implicit
// transaction, and these settings end with it. scopeOneCheckSQL is scope()'s check for it, made by
// the server: where the scope is not right it fails by dividing by zero, and PostgreSQL skips
// everything behind a failed statement, so the store's own is never run.
const (
	scopeOneSQL      = `SELECT pg_catalog.set_config('search_path', $1, true), pg_catalog.set_config('transaction_read_only', $2, true)`
	scopeOnePathSQL  = `SELECT pg_catalog.set_config('search_path', $1, true)`
	scopeOneCheckSQL = `SELECT 1 OPERATOR(pg_catalog./) CASE WHEN pg_catalog.current_setting('search_path') OPERATOR(pg_catalog.=) $1::pg_catalog.text
 AND pg_catalog.current_schema()::pg_catalog.text OPERATOR(pg_catalog.=) $2::pg_catalog.text
 AND pg_catalog.current_setting(CASE WHEN $3::pg_catalog.bool THEN 'transaction_read_only' ELSE 'default_transaction_read_only' END) OPERATOR(pg_catalog.=) CASE WHEN $3::pg_catalog.bool THEN 'on' ELSE 'off' END
 THEN 1 ELSE 0 END`
)

// maxOneTrip keeps the statements a connection may send in one trip well below pgx's own cache
// (512), so that pgx still holds them prepared.
const maxOneTrip = 384

// oneTripTypes are the column types pgx's batch and its database/sql driver both hand over as the
// same value. A type pgx doesn't know (citext) comes as text both ways.
var oneTripTypes = map[string]bool{"BOOL": true, "BYTEA": true, "INT2": true, "INT4": true, "INT8": true, "FLOAT4": true, "FLOAT8": true,
	"TEXT": true, "VARCHAR": true, "BPCHAR": true, "NAME": true, "TIMESTAMPTZ": true, "TIMESTAMP": true, "DATE": true}

// noteOneTrip remembers that this connection holds query prepared, so its next standalone read
// needs one trip. The first always goes the long way: pgx would prepare it before the batch,
// where the connection has no search_path yet.
func (c *conn) noteOneTrip(query string, r driver.Rows) {
	pc := c.inner.Conn()
	v, ok := connStates.Load(pc)
	if !ok || pc.Config().DefaultQueryExecMode != pgx.QueryExecModeCacheStatement {
		return
	}
	types, ok := r.(driver.RowsColumnTypeDatabaseTypeName)
	if !ok {
		return
	}
	for i := range r.Columns() {
		if name := types.ColumnTypeDatabaseTypeName(i); !oneTripTypes[name] && strings.Trim(name, "0123456789") != "" {
			return
		}
	}
	s := v.(*connState)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.oneTrip == nil {
		s.oneTrip = make(map[string]struct{})
	}
	if len(s.oneTrip) < maxOneTrip {
		s.oneTrip[query] = struct{}{}
	}
}

// holds returns the state of a connection that holds query prepared for one trip, else nil.
func (c *conn) holds(query string) *connState {
	v, ok := connStates.Load(c.inner.Conn())
	if !ok {
		return nil
	}
	s := v.(*connState)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.oneTrip[query]; !ok {
		return nil
	}
	return s
}

func (s *connState) forget(query string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.oneTrip, query)
}

func values(args []driver.NamedValue) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

// oneTrip runs a standalone read together with its scope, in one round trip. It answers false when
// the long way must be taken: nothing of the statement has been handed out then, and the
// connection is as it was.
func (c *conn) oneTrip(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, bool, error) {
	pc := c.inner.Conn()
	s := c.holds(query)
	if s == nil {
		return nil, false, nil
	}
	path, want := SearchPath(c.c.schema), c.c.schema
	if want == "" {
		path, want = "public", "public"
	}
	var b pgx.Batch
	if c.c.readOnly {
		b.Queue(scopeOneSQL, path, "on")
	} else {
		b.Queue(scopeOnePathSQL, path)
	}
	b.Queue(scopeOneCheckSQL, path, want, c.c.readOnly)
	b.Queue(query, values(args)...)
	QueueReset(&b, pc) // last, so the connection goes back as it came whatever the statement called
	r := pc.SendBatch(ctx, &b)
	_, err := r.Exec()
	if err == nil {
		_, err = r.Exec()
	}
	if err != nil {
		_ = r.Close()
		// The scope was not right (22012), the statement was not prepared here any more, or an
		// argument did not encode: the long way says which. Anything else fails as scoping does.
		var pg *pgconn.PgError
		if !pc.IsClosed() && ctx.Err() == nil && (!errors.As(err, &pg) || pg.Code == "22012" || pg.Code == "42P01" || pg.Code == "3F000") {
			s.forget(query)
			return nil, false, nil
		}
		return nil, true, err
	}
	NoteConnSchema(pc, c.c.schema)
	out, err := batchRead(r, pc)
	return out, true, err
}

// batchRead hands out the rows of the store's own read, the next result of r.
func batchRead(r pgx.BatchResults, pc *pgx.Conn) (driver.Rows, error) {
	rows, _ := r.Query()
	out := &oneTripRows{batch: r, rows: rows, types: pc.TypeMap()}
	out.more = rows.Next() // as pgx's driver does: the statement's own error comes from Query
	if err := rows.Err(); err != nil {
		_ = out.Close()
		return nil, err
	}
	out.fields = rows.FieldDescriptions()
	oneTripCount.Add(1)
	return out, nil
}

// oneTripRows hands a batch's rows to database/sql with the values pgx's own driver gives.
type oneTripRows struct {
	batch   pgx.BatchResults
	rows    pgx.Rows
	types   *pgtype.Map
	fields  []pgconn.FieldDescription
	values  []func([]byte) (driver.Value, error)
	started bool
	more    bool // the row read ahead
}

func (r *oneTripRows) Columns() []string {
	names := make([]string, len(r.fields))
	for i, f := range r.fields {
		names[i] = f.Name
	}
	return names
}

func (r *oneTripRows) Close() error {
	r.rows.Close()
	err := r.rows.Err()
	if cerr := r.batch.Close(); err == nil {
		err = cerr
	}
	return err
}

func (r *oneTripRows) Next(dest []driver.Value) error {
	more := r.more
	if r.started {
		more = r.rows.Next()
	}
	r.started = true
	if !more {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	if r.values == nil {
		for _, f := range r.fields {
			r.values = append(r.values, valueOf(r.types, f))
		}
	}
	for i, raw := range r.rows.RawValues() {
		dest[i] = nil
		if raw != nil {
			var err error
			if dest[i], err = r.values[i](raw); err != nil {
				return err
			}
		}
	}
	return nil
}

func valueOf(m *pgtype.Map, f pgconn.FieldDescription) func([]byte) (driver.Value, error) {
	switch f.DataTypeOID {
	case pgtype.BoolOID:
		return reader(m, f, func(v bool) (driver.Value, error) { return v, nil })
	case pgtype.ByteaOID:
		return reader(m, f, func(v []byte) (driver.Value, error) { return v, nil })
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.Int8OID:
		return reader(m, f, func(v int64) (driver.Value, error) { return v, nil })
	case pgtype.Float4OID:
		return reader(m, f, func(v float32) (driver.Value, error) { return float64(v), nil })
	case pgtype.Float8OID:
		return reader(m, f, func(v float64) (driver.Value, error) { return v, nil })
	case pgtype.DateOID:
		return reader(m, f, pgtype.Date.Value)
	case pgtype.TimestampOID:
		return reader(m, f, pgtype.Timestamp.Value)
	case pgtype.TimestamptzOID:
		return reader(m, f, pgtype.Timestamptz.Value)
	}
	return reader(m, f, func(v string) (driver.Value, error) { return v, nil })
}

func reader[T any](m *pgtype.Map, f pgconn.FieldDescription, value func(T) (driver.Value, error)) func([]byte) (driver.Value, error) {
	var zero T
	plan := m.PlanScan(f.DataTypeOID, f.Format, &zero)
	return func(raw []byte) (driver.Value, error) {
		var v T
		if err := plan.Scan(raw, &v); err != nil {
			return nil, err
		}
		return value(v)
	}
}
