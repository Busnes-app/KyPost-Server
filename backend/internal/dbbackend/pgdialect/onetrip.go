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
// transaction, and these settings end with it. lightResetSQL goes last, so the connection goes back
// to the pool as it came whatever the statement called. scopeOneCheckSQL is scope()'s check for
// it; nothing the statement answers is handed out before it has passed.
const (
	scopeOneSQL      = `SELECT pg_catalog.set_config('search_path', $1, true), pg_catalog.set_config('transaction_read_only', $2, true)`
	scopeOnePathSQL  = `SELECT pg_catalog.set_config('search_path', $1, true)`
	scopeOneCheckSQL = `SELECT pg_catalog.current_setting('search_path'), COALESCE(pg_catalog.current_schema(), ''), pg_catalog.current_setting('transaction_read_only'), pg_catalog.current_setting('default_transaction_read_only')`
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

// oneTrip runs a standalone read together with its scope, in one round trip. It answers false when
// the long way must be taken: nothing of the statement has been handed out then, and the
// connection is as it was.
func (c *conn) oneTrip(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, bool, error) {
	pc := c.inner.Conn()
	v, ok := connStates.Load(pc)
	if !ok {
		return nil, false, nil
	}
	s := v.(*connState)
	s.mu.Lock()
	_, ok = s.oneTrip[query]
	s.mu.Unlock()
	if !ok {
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
	b.Queue(scopeOneCheckSQL)
	values := make([]any, len(args))
	for i, a := range args {
		values[i] = a.Value
	}
	b.Queue(query, values...)
	b.Queue(lightResetSQL)
	r := pc.SendBatch(ctx, &b)
	var path2, schema, ro, defaultRO string
	_, err := r.Exec()
	if err == nil {
		err = r.QueryRow().Scan(&path2, &schema, &ro, &defaultRO)
	}
	if err != nil {
		_ = r.Close()
		// The statement was not prepared here any more, or an argument did not encode: the long
		// way says which. Anything else fails as scoping does.
		var pg *pgconn.PgError
		if !pc.IsClosed() && ctx.Err() == nil && (!errors.As(err, &pg) || pg.Code == "42P01" || pg.Code == "3F000") {
			s.mu.Lock()
			delete(s.oneTrip, query)
			s.mu.Unlock()
			return nil, false, nil
		}
		return nil, true, err
	}
	if c.c.schema != "" && schema != want && path2 == path {
		_ = r.Close()
		return nil, true, ErrSchemaGone
	}
	if path2 != path || schema != want || c.c.readOnly && ro != "on" || !c.c.readOnly && defaultRO != "off" {
		_ = r.Close()
		return nil, true, ErrScope
	}
	NoteConnSchema(pc, c.c.schema)
	rows, _ := r.Query()
	out := &oneTripRows{batch: r, rows: rows, types: pc.TypeMap()}
	out.more = rows.Next() // as pgx's driver does: the statement's own error comes from Query
	if err := rows.Err(); err != nil {
		_ = out.Close()
		return nil, true, err
	}
	out.fields = rows.FieldDescriptions()
	oneTripCount.Add(1)
	return out, true, nil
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
