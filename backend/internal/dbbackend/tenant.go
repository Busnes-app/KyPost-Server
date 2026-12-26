package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Serving shared_v2, an account's or extra mailbox's databases are rows of one organization
// in shared tables. Its stores' openers ask here which organization, by the path or owner
// they already open with, so a caller neither chooses a layout nor names an organization.

// ServesShared reports whether the database this process serves records the shared_v2
// layout. An error is "unknown", never "today's layout".
func ServesShared(ctx context.Context) (bool, error) {
	if !Postgres() {
		return false, nil
	}
	if _, err := root(ctx); err != nil {
		return false, err
	}
	return servesShared(), nil
}

// Tenant is the organization and entity of the per-account or per-mailbox database at path:
// "state.db" or "mailbox/mailbox.db" in users/<id> or mailboxes/<id> under STATE_DIR. shared
// is false on today's layout, for SQLite files and for an install-wide database. An unbound
// account or mailbox, or one under a purge's tombstone, is refused.
// ponytail: one statement per open; the bindings are write-once, so a cache is safe if opens
// ever show up in the statement count.
func Tenant(ctx context.Context, path string) (org, id string, shared bool, err error) {
	if pg, err := Held(path); err != nil || !pg {
		return "", "", false, err
	}
	_, rel, err := SchemaName(path)
	if err != nil {
		return "", "", false, err
	}
	if _, fixed := rootSchemas[rel]; fixed || testNames() {
		return "", "", false, nil
	}
	if shared, err = ServesShared(ctx); err != nil || !shared {
		return "", "", false, err
	}
	var query string
	p := strings.SplitN(rel, "/", 4)
	if len(p) != 4 || p[3] != "state.db" && p[3] != "mailbox/mailbox.db" {
		p = []string{"", "", ""}
	}
	switch p[0] + "/" + p[1] {
	case "state/users":
		id, query = p[2], `SELECT o.org_id FROM kypost_tenancy.user_orgs AS o WHERE o.user_id = ?`
	case "state/mailboxes":
		id, query = p[2], `SELECT o.org_id FROM kypost_native_authority.mailboxes AS m
 JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = m.issuer AND o.subject = m.subject WHERE m.id = ?`
	default:
		return "", "", true, fmt.Errorf("%s has no database of its own on the shared_v2 layout", rel)
	}
	cat, err := root(ctx)
	if err != nil {
		return "", "", true, err
	}
	if err := refusePurged(cat.QueryRowContext(ctx, tombstoneQuery, directoryAncestors(rel))); err != nil {
		return "", "", true, err
	}
	org, err = tenantOrg(ctx, query, id)
	return org, id, true, err
}

// OwnerTenant is the organization of a mailbox owner's identity, which its signed directory
// event bound before the mailbox could be prepared. shared is false on today's layout.
func OwnerTenant(ctx context.Context, issuer, subject string) (org string, shared bool, err error) {
	if shared, err = ServesShared(ctx); err != nil || !shared {
		return "", false, err
	}
	org, err = tenantOrg(ctx, `SELECT o.org_id FROM kypost_tenancy.subject_orgs AS o WHERE o.issuer = ? AND o.subject = ?`, issuer, subject)
	return org, true, err
}

func tenantOrg(ctx context.Context, query string, args ...any) (string, error) {
	cat, err := root(ctx)
	if err != nil {
		return "", err
	}
	var org string
	if err := cat.QueryRowContext(ctx, query, args...).Scan(&org); errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: no organization is bound to this account or mailbox", ErrNotFound)
	} else if err != nil {
		return "", scrub(err, current().url)
	}
	return org, nil
}

// TenantRef pairs an organization with one of its accounts or extra mailboxes.
type TenantRef struct{ Org, ID string }

// Mailboxes lists up to limit of the cell's active mailboxes after the keyset after, on the
// shared_v2 layout. One without storage yet has no source.
func Mailboxes(ctx context.Context, after TenantRef, limit int) (out []TenantRef, err error) {
	err = eachRow(ctx, func(rows *sql.Rows) error {
		var r TenantRef
		err := rows.Scan(&r.Org, &r.ID)
		out = append(out, r)
		return err
	}, `SELECT o.org_id, m.id FROM kypost_native_authority.mailboxes AS m
 JOIN kypost_tenancy.subject_orgs AS o ON o.issuer = m.issuer AND o.subject = m.subject
 WHERE m.state = 'active' AND m.source <> '' AND (o.org_id, m.id) > (?, ?) ORDER BY 1, 2 LIMIT ?`, after.Org, after.ID, limit)
	return out, err
}

// AccountRevisions is the highest revision of each account's documents and of its record, on
// the shared_v2 layout. Both only go up, so a change of the account changes one of them;
// two accounts' revisions say nothing about which was committed first.
//
// ponytail: it reads every row's revision (not the bodies), a few times 10,000 rows on a
// full cell; an index on (owner, revision) if that shows up.
func AccountRevisions(ctx context.Context) (map[string][2]int64, error) {
	out := map[string][2]int64{}
	err := eachRow(ctx, func(rows *sql.Rows) error {
		var id string
		var r [2]int64
		err := rows.Scan(&id, &r[0], &r[1])
		out[id] = r
		return err
	}, `SELECT a.id, COALESCE(max(d.revision), 0), a.revision FROM kypost_volumes.accounts AS a
 LEFT JOIN kypost_volumes.documents AS d ON d.owner = a.id GROUP BY a.id`)
	return out, err
}

func eachRow(ctx context.Context, scan func(*sql.Rows) error, query string, args ...any) error {
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	rows, err := cat.QueryContext(ctx, query, args...)
	if err != nil {
		return scrub(err, current().url)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
