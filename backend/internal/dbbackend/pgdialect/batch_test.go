package pgdialect

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
)

// Several statements in one round trip read, write and fail as they do one by one.
func TestBatchInATransaction(t *testing.T) {
	one, open, trips := oneTripPool(t)
	if _, err := one.Exec(`CREATE TABLE onetrip_a.n(id BIGINT PRIMARY KEY, body BYTEA)`); err != nil {
		t.Fatal(err)
	}
	db := open("onetrip_a", false)
	inTx := func(fn func(*sql.Tx) error) error {
		t.Helper()
		var err error
		trips(0, "transaction", func() {
			tx, beginErr := db.Begin()
			if beginErr != nil {
				t.Fatal(beginErr)
			}
			if err = fn(tx); err != nil {
				_ = tx.Rollback()
				return
			}
			err = tx.Commit()
		})
		return err
	}
	sets := func(tx *sql.Tx, query string) (out [][][]any, err error) {
		rows, err := tx.QueryContext(context.Background(), query)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for more := true; more; more = rows.NextResultSet() {
			names, err := rows.Columns()
			if err != nil {
				return nil, err
			}
			set := [][]any{}
			for rows.Next() {
				row, to := make([]any, len(names)), make([]any, len(names))
				for i := range row {
					to[i] = &row[i]
				}
				if err := rows.Scan(to...); err != nil {
					return nil, err
				}
				set = append(set, row)
			}
			out = append(out, set)
		}
		return out, rows.Err()
	}

	const insert = `INSERT INTO n(id, body) VALUES(?, ?)`
	if err := inTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(insert+`; `+insert+`; UPDATE n SET body = ? WHERE id >= ?`, int64(1), []byte{0, 255}, int64(2), nil, []byte("x;?"), int64(1))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 2 {
			t.Errorf("the last statement changed %d rows, want 2: %v", n, err)
		}
		_, err = tx.Exec(insert+`; DELETE FROM n WHERE id = ?`, int64(3), nil, int64(2))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	if err := inTx(func(tx *sql.Tx) error {
		got, err := sets(tx, `SELECT v FROM t; SELECT id, body FROM n ORDER BY id; SELECT v FROM t WHERE false; SELECT 'a;b' AS v`)
		want := [][][]any{{{"onetrip_a"}}, {{int64(1), []byte("x;?")}, {int64(3), nil}}, {}, {{"a;b"}}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("read %v, want %v", got, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Rows left unread leave the connection usable; an error in the middle ends the transaction.
	if err := inTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT i::bigint FROM generate_series(1,2000) i; SELECT v FROM t`)
		if err != nil {
			return err
		}
		rows.Next()
		if err := rows.Close(); err != nil {
			return err
		}
		var v string
		return tx.QueryRow(`SELECT v FROM t`).Scan(&v)
	}); err != nil {
		t.Fatal(err)
	}
	if err := inTx(func(tx *sql.Tx) error {
		_, err := sets(tx, `SELECT v FROM t; SELECT 1/id FROM (VALUES (0)) z(id); SELECT v FROM t`)
		return err
	}); err == nil {
		t.Error("a failed read in the middle went unnoticed")
	}
	if err := inTx(func(tx *sql.Tx) error {
		_, err := tx.Exec(insert+`; `+insert+`; `+insert, int64(4), nil, int64(1), nil, int64(5), nil)
		return err
	}); err == nil {
		t.Error("a duplicate key in the middle went unnoticed")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM n`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d rows after a failed batch, want 2: %v", n, err)
	}
}
