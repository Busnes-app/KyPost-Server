package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// StoreStamp returns the catalog schema name and monotonic change stamp for the
// settled store of kind at path.
func StoreStamp(ctx context.Context, path, kind string) (string, int64, error) {
	if !Postgres() {
		return "", 0, ErrNotFound
	}
	cat, err := root(ctx)
	if err != nil {
		return "", 0, err
	}
	schema, rel, err := SchemaName(path)
	if err != nil {
		return "", 0, err
	}
	var stamp int64
	err = cat.QueryRowContext(ctx, `SELECT stamp FROM kypost_catalog.stores WHERE path=? AND schema=? AND kind=?`, rel, schema, kind).Scan(&stamp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, fmt.Errorf("%w: %s", ErrNotFound, rel)
	}
	if err != nil {
		return "", 0, scrub(err, current().url)
	}
	return schema, stamp, nil
}

// StoreStamps returns the current change stamp for every settled store of kind,
// keyed by catalog schema name, in a single query.
func StoreStamps(ctx context.Context, kind string) (map[string]int64, error) {
	if !Postgres() {
		return nil, ErrNotFound
	}
	cat, err := root(ctx)
	if err != nil {
		return nil, err
	}
	if servesShared() {
		// No list is not "none changed": a caller that forgot this layout must not go idle.
		return nil, errors.New("the shared_v2 layout has no change stamp per account or mailbox")
	}
	rows, err := cat.QueryContext(ctx, `SELECT schema, stamp FROM kypost_catalog.stores WHERE kind=?`, kind)
	if err != nil {
		return nil, scrub(err, current().url)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var schema string
		var stamp int64
		if err := rows.Scan(&schema, &stamp); err != nil {
			return nil, err
		}
		out[schema] = stamp
	}
	return out, rows.Err()
}
