package dbbackend

import (
	"context"
	"database/sql"
	"strings"
)

// ReadOnlySchemas resolves paths to their verified Postgres schemas in one read-only
// transaction and runs fn with that transaction and the map of path -> schema. Paths that
// are SQLite/scratch, missing, pending, purged by any ancestor, mismatched or of another
// kind are omitted from the map so callers can fall back to per-store opens and fail
// closed per store. Callers reading many schemas must chunk paths across separate calls
// so each transaction's relation locks stay below PostgreSQL's max_locks_per_transaction.
func ReadOnlySchemas(ctx context.Context, paths []string, kind string, fn func(tx *sql.Tx, schemas map[string]string) error) error {
	if !Postgres() || len(paths) == 0 {
		return nil
	}
	if _, err := root(ctx); err != nil {
		return err
	}
	db, err := Pool("", true)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	type candidate struct {
		path   string
		schema string
	}
	byRel := make(map[string][]candidate, len(paths))
	rels := make([]string, 0, len(paths))
	ancestorSet := map[string]struct{}{}
	for _, p := range paths {
		schema, rel, err := SchemaName(p)
		if err != nil || rel == "state/"+ScratchDir || strings.HasPrefix(rel, "state/"+ScratchDir+"/") {
			continue
		}
		if _, seen := byRel[rel]; !seen {
			rels = append(rels, rel)
			for _, anc := range directoryAncestors(rel) {
				ancestorSet[anc] = struct{}{}
			}
		}
		byRel[rel] = append(byRel[rel], candidate{path: p, schema: schema})
	}
	if len(rels) == 0 {
		return nil
	}
	ancestors := make([]string, 0, len(ancestorSet))
	for a := range ancestorSet {
		ancestors = append(ancestors, a)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	purged := map[string]struct{}{}
	if len(ancestors) > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT path FROM kypost_catalog.stores WHERE kind=? AND path=ANY(?)`, purgedKind, ancestors)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				rows.Close()
				return err
			}
			purged[p] = struct{}{}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}

	rows, err := tx.QueryContext(ctx, `SELECT path, schema, kind FROM kypost_catalog.stores WHERE path=ANY(?)`, rels)
	if err != nil {
		return err
	}
	schemas := make(map[string]string, len(paths))
	for rows.Next() {
		var rel, heldSchema, heldKind string
		if err := rows.Scan(&rel, &heldSchema, &heldKind); err != nil {
			rows.Close()
			return err
		}
		if strings.HasPrefix(heldKind, pendingPrefix) || (kind != "" && heldKind != kind) {
			continue
		}
		isPurged := false
		for _, anc := range directoryAncestors(rel) {
			if _, gone := purged[anc]; gone {
				isPurged = true
				break
			}
		}
		if isPurged {
			continue
		}
		for _, c := range byRel[rel] {
			if heldSchema == c.schema {
				schemas[c.path] = heldSchema
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(schemas) == 0 {
		return nil
	}
	return fn(tx, schemas)
}

// CatalogCheck holds precomputed catalog query paths and schema expectations
// for verifying multiple stores inside a single PostgreSQL batch/transaction.
type CatalogCheck struct {
	QueryPaths []string
	byRel      map[string][]catalogCandidate
}

type catalogCandidate struct {
	path   string
	schema string
	kind   string
}

// NewCatalogCheck builds a CatalogCheck for expected (path -> required kind,
// or "" for any non-pending kind), returning the deterministic schema names
// computed by SchemaName so callers can pipeline catalog verification alongside
// store queries and validate the catalog rows before accepting any result.
func NewCatalogCheck(expected map[string]string) (*CatalogCheck, map[string]string) {
	byRel := make(map[string][]catalogCandidate, len(expected))
	queryPaths := make([]string, 0, len(expected)*3)
	seenPath := make(map[string]struct{}, len(expected)*3)
	computed := make(map[string]string, len(expected))
	for p, k := range expected {
		schema, rel, err := SchemaName(p)
		if err != nil || rel == "state/"+ScratchDir || strings.HasPrefix(rel, "state/"+ScratchDir+"/") {
			continue
		}
		computed[p] = schema
		if _, ok := seenPath[rel]; !ok {
			seenPath[rel] = struct{}{}
			queryPaths = append(queryPaths, rel)
		}
		for _, anc := range directoryAncestors(rel) {
			if _, ok := seenPath[anc]; !ok {
				seenPath[anc] = struct{}{}
				queryPaths = append(queryPaths, anc)
			}
		}
		byRel[rel] = append(byRel[rel], catalogCandidate{path: p, schema: schema, kind: k})
	}
	return &CatalogCheck{QueryPaths: queryPaths, byRel: byRel}, computed
}

// CatalogRow is one row scanned from kypost_catalog.stores.
type CatalogRow struct {
	Path   string
	Schema string
	Kind   string
}

// Verify checks rows scanned from kypost_catalog.stores WHERE path = ANY(QueryPaths)
// and reports whether every expected path is live, non-pending, unpurged, and
// matches its expected kind and schema.
func (c *CatalogCheck) Verify(rows []CatalogRow) bool {
	purged := make(map[string]struct{})
	found := make(map[string]CatalogRow, len(c.byRel))
	for _, r := range rows {
		if r.Kind == purgedKind {
			purged[r.Path] = struct{}{}
			continue
		}
		found[r.Path] = r
	}
	for rel, cands := range c.byRel {
		row, ok := found[rel]
		if !ok || strings.HasPrefix(row.Kind, pendingPrefix) {
			return false
		}
		for _, anc := range directoryAncestors(rel) {
			if _, gone := purged[anc]; gone {
				return false
			}
		}
		for _, cand := range cands {
			if (cand.kind != "" && row.Kind != cand.kind) || row.Schema != cand.schema {
				return false
			}
		}
	}
	return len(c.byRel) > 0
}
