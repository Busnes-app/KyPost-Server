package ingress

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// The org purge's receiving steps (tenancy design, "Purge (`deleted`)" step 2). Multi-tenant
// only.

// PurgeMailboxes deletes the mailboxes' routes and bindings, purgeMailboxesAtOnce to a
// transaction, so arrivals go on in between. A delivery bound only to these mailboxes is
// archived as discarded, so its bytes go and an exact replay is still recognised
// (ScrubArchived later drops its recipients); a delivery shared with another mailbox loses
// only these bindings.
func (s *Store) PurgeMailboxes(ctx context.Context, mailboxes []string) error {
	purged := make(map[string]bool, len(mailboxes))
	for _, m := range mailboxes {
		purged[m] = true
	}
	for some := range slices.Chunk(mailboxes, purgeMailboxesAtOnce) {
		if err := s.purgeMailboxes(ctx, some, purged); err != nil {
			return err
		}
	}
	s.scrub(ctx)
	return nil
}

const purgeMailboxesAtOnce = 100

func (s *Store) purgeMailboxes(ctx context.Context, mailboxes []string, purged map[string]bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	type key struct{ gateway, id string }
	bound := map[key][]string{}
	for _, m := range mailboxes {
		rows, err := tx.QueryContext(ctx, "SELECT b.gateway,b.id,a.mailbox FROM bindings b JOIN bindings a ON a.gateway=b.gateway AND a.id=b.id WHERE b.mailbox=?", m)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k key
			var other string
			if err := rows.Scan(&k.gateway, &k.id, &other); err != nil {
				rows.Close()
				return err
			}
			bound[k] = append(bound[k], other)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
	}
	for k, owners := range bound {
		if !slices.ContainsFunc(owners, func(m string) bool { return !purged[m] }) {
			if err := archive(ctx, tx, s.postgres, "INSERT", "discarded", "gateway=? AND id=?", k.gateway, k.id); err != nil {
				return err
			}
		}
	}
	for _, m := range mailboxes {
		if _, err := tx.ExecContext(ctx, "DELETE FROM bindings WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM delivery_orgs WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sealed WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM copy_receipts WHERE mailbox=?", m); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM routes WHERE mailbox=?", m); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ScrubArchived removes every recipient gone reports from the tombstones' recipient lists
// (purge step 4, after the addresses are tombstoned). The tombstone itself stays. only names
// the addresses to look for; nil reads every tombstone. Each page commits on its own, and
// only one with something to remove takes the writer lock: arrivals go on, and a repeat
// finds the finished pages clean.
func (s *Store) ScrubArchived(ctx context.Context, only []string, gone func(address string) bool) error {
	dirty := func(r archivedRecipients) bool { return keep(r.recipients, gone) != r.recipients }
	return s.archivedPages(ctx, only, func(page []archivedRecipients) error {
		if !slices.ContainsFunc(page, dirty) {
			return nil
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		// Again under the writer lock: another purge may have changed the same rows.
		page = slices.DeleteFunc(page, func(r archivedRecipients) bool { return !dirty(r) })
		keys := make([]any, 0, 2*len(page))
		for _, r := range page {
			keys = append(keys, r.gateway, r.id)
		}
		page, err = readArchived(ctx, tx, "", "(gateway,id) IN (VALUES (?,?)"+strings.Repeat(",(?,?)", len(page)-1)+")", keys...)
		if err != nil {
			return err
		}
		page = slices.DeleteFunc(page, func(r archivedRecipients) bool { return !dirty(r) })
		if len(page) == 0 {
			return nil
		}
		args := make([]any, 0, 3*len(page))
		for _, r := range page {
			args = append(args, r.gateway, r.id, keep(r.recipients, gone))
		}
		if _, err := tx.ExecContext(ctx, "UPDATE archived SET recipients=v.column3 FROM (VALUES (?,?,?)"+strings.Repeat(",(?,?,?)", len(page)-1)+") AS v WHERE archived.gateway=v.column1 AND archived.id=v.column2", args...); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// PurgeLeft counts the mailboxes' routes, bindings, sealed copies, receipt bindings and
// delivery orgs, and archived recipients gone reports, looked for as in ScrubArchived. With
// only, a tombstone may count more than once.
func (s *Store) PurgeLeft(ctx context.Context, mailboxes, only []string, gone func(address string) bool) (int, error) {
	total := 0
	for _, m := range mailboxes {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM bindings WHERE mailbox=?) + (SELECT count(*) FROM routes WHERE mailbox=?) + (SELECT count(*) FROM delivery_orgs WHERE mailbox=?) + (SELECT count(*) FROM sealed WHERE mailbox=?) + (SELECT count(*) FROM copy_receipts WHERE mailbox=?)", m, m, m, m, m).Scan(&n); err != nil {
			return 0, err
		}
		total += n
	}
	err := s.archivedPages(ctx, only, func(page []archivedRecipients) error {
		for _, r := range page {
			total += len(splitRecipients(r.recipients)) - len(splitRecipients(keep(r.recipients, gone)))
		}
		return nil
	})
	return total, err
}

// archivedPage is how many tombstones a purge changes in one transaction, and reads in one
// statement when it reads every one.
const archivedPage = 1000

type archivedRecipients struct{ gateway, id, recipients string }

// A lookup by recipient names purgeAddressesAtOnce addresses and reads purgeFoundAtOnce of
// their tombstones. Each further read looks them all up again, so it takes more than a page.
const (
	purgeAddressesAtOnce = 50
	purgeFoundAtOnce     = 10 * archivedPage
)

// namesOne finds the tombstones that name one of the addresses, on PostgreSQL. Its left side
// is the expression of the index archived_recipients.
const namesOne = "string_to_array(lower(recipients),chr(10)) && string_to_array(lower(?),chr(10))"

// foundArchived reads only those. MATERIALIZED, or the LIMIT of a page could make PostgreSQL
// walk the primary key instead of the index.
const foundArchived = "WITH archived AS MATERIALIZED (SELECT gateway,id,recipients FROM archived WHERE " + namesOne + ") "

// archivedPages calls fn with the tombstones that name one of only, or with every one if
// only is nil, a page at a time, with no transaction or statement open meanwhile. SQLite has
// no index by recipient and always reads every one.
func (s *Store) archivedPages(ctx context.Context, only []string, fn func(page []archivedRecipients) error) error {
	if only != nil && s.postgres {
		for some := range slices.Chunk(only, purgeAddressesAtOnce) {
			if err := s.pagesOf(ctx, foundArchived, purgeFoundAtOnce, fn, strings.Join(some, "\n")); err != nil {
				return err
			}
		}
		return nil
	}
	return s.pagesOf(ctx, "", archivedPage, fn)
}

// pagesOf reads the tombstones atOnce at a time, from those the clause with (and its args)
// leaves, and calls fn for each page of them.
func (s *Store) pagesOf(ctx context.Context, with string, atOnce int, fn func(page []archivedRecipients) error, args ...any) error {
	for after := (archivedRecipients{}); ; {
		read, err := readArchived(ctx, s.db, with, "(gateway,id)>(?,?) ORDER BY gateway,id LIMIT "+strconv.Itoa(atOnce), append(slices.Clip(args), after.gateway, after.id)...)
		if err != nil || len(read) == 0 {
			return err
		}
		after = read[len(read)-1] // fn may reorder a page
		for page := range slices.Chunk(read, archivedPage) {
			if err := fn(page); err != nil {
				return err
			}
		}
	}
}

func readArchived(ctx context.Context, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, with, where string, args ...any) ([]archivedRecipients, error) {
	rows, err := db.QueryContext(ctx, with+"SELECT gateway,id,recipients FROM archived WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]archivedRecipients, 0, archivedPage)
	for rows.Next() {
		var r archivedRecipients
		if err := rows.Scan(&r.gateway, &r.id, &r.recipients); err != nil {
			return nil, err
		}
		page = append(page, r)
	}
	return page, rows.Err()
}

func splitRecipients(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func keep(recipients string, gone func(string) bool) string {
	return strings.Join(slices.DeleteFunc(splitRecipients(recipients), gone), "\n")
}
