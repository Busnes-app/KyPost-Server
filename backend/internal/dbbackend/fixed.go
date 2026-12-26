package dbbackend

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// fixedDDL lists the digest of every install-wide DDL a release has provisioned, one
// "<schema> <digest>" a line, a schema's current one last (TestFixedDDLUpgrades).
//
//go:embed fixed_ddl.txt
var fixedDDL string

// fixedKinds is the store kind of every install-wide database, by catalog path.
func fixedKinds() (map[string]Kind, error) {
	fixed := map[string]Kind{}
	for rel := range rootSchemas {
		k, ok := KindOf(path.Base(rel))
		if !ok {
			return nil, fmt.Errorf("no store kind is registered for %s", rel)
		}
		fixed[rel] = k
	}
	return fixed, nil
}

// FixedDefinitions is the DDL of every install-wide database, in a fixed order.
func FixedDefinitions() (string, error) {
	fixed, err := fixedKinds()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, rel := range slices.Sorted(maps.Keys(fixed)) {
		fmt.Fprintf(&b, "%s %s\n", rel, ddlDigest(fixed[rel].DDL))
	}
	return b.String(), nil
}

// ProvisionFixed creates the store catalog and the install-wide schemas (rootSchemas) in tx,
// or runs a changed store DDL again. On the shared_v2 layout the runtime role may not
// create or alter tables, so this is the only place that does, as the superuser
// `kypost-server shared-v2 provision` runs as; it then moves every table to kypost_owner.
// The caller has refused schemas other roles could have changed (sharedv2.refuseStrangers).
// It refuses a recorded schema that is gone, whose data a new empty one would hide, and DDL
// this release does not know, which a newer one ran.
func ProvisionFixed(ctx context.Context, tx pgx.Tx) error {
	exec := func(sql string) error {
		_, err := tx.Exec(ctx, sql)
		return err
	}
	if err := prepareServer(func(sql string, dest ...any) error { return tx.QueryRow(ctx, sql).Scan(dest...) }, exec); err != nil {
		return err
	}
	fixed, err := fixedKinds()
	if err != nil {
		return err
	}
	for _, rel := range slices.Sorted(maps.Keys(fixed)) {
		k := fixed[rel]
		schema, digest := rootSchemas[rel], ddlDigest(k.DDL)
		var kind, stored string
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT to_regnamespace($1) IS NOT NULL`, schema).Scan(&exists); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT kind, ddl FROM kypost_catalog.stores WHERE path = $1`, rel).Scan(&kind, &stored)
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		case err == nil && !exists:
			return fmt.Errorf("the schema %s is recorded but missing; restore the database from a backup", schema)
		case err != nil && exists:
			return fmt.Errorf("the schema %s exists but is not recorded in kypost_catalog.stores; restore the database from a backup", schema)
		case err == nil && kind != k.Name:
			return fmt.Errorf("%s is a %s store, not %s", rel, kind, k.Name)
		case err == nil && stored == digest:
			continue
		case err == nil && !slices.Contains(strings.Split(fixedDDL, "\n"), schema+" "+stored):
			return fmt.Errorf("the schema %s was provisioned by a newer release; run provisioning with that release's image", schema)
		}
		name := QuoteIdent(schema)
		if err := exec(`CREATE SCHEMA IF NOT EXISTS ` + name + `; SET LOCAL search_path TO ` + name); err != nil {
			return err
		}
		if err := exec(k.DDL); err != nil {
			return fmt.Errorf("creating the %s schema: %w", k.Name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_catalog.stores (path, schema, kind, ddl) VALUES ($1, $2, $3, $4)
			ON CONFLICT (path) DO UPDATE SET ddl = excluded.ddl`, rel, schema, k.Name, digest); err != nil {
			return err
		}
	}
	return exec(`SET LOCAL search_path TO pg_catalog`)
}
