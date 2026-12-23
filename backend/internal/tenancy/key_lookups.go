package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// KeyLookupWindow is the rolling day every recipient-key lookup limit counts over.
const KeyLookupWindow = 24 * time.Hour

// A member's limits, and the org ceilings of the 18 Dec key-directory design
// (docs/superpowers/specs/2026-12-18-hosted-wkd-and-internal-key-directory-design.md,
// "Rate limits"): the member's times the square root of the org's accounts, rounded up,
// to a fixed maximum.
const (
	memberKeyLookups = 200
	memberKeyMisses  = 50
	orgKeyLookups    = 5000
	orgKeyMisses     = 1000
)

// ErrKeyLookupQuota refuses a lookup of new addresses past a member's or org's limits.
var ErrKeyLookupQuota = errors.New("too many recipient key lookups today")

// KeyLookup is one looked-up address: a keyed hash, never the address, and whether it had
// no key.
type KeyLookup struct {
	MAC  string
	Miss bool
}

func orgKeyLimit(member, maximum, accounts int) int {
	root := 1
	for root*root < accounts && member*root < maximum {
		root++
	}
	return min(member*root, maximum)
}

// ChargeKeyLookups records user's lookups, or refuses them all with ErrKeyLookupQuota. An
// address user already looked up in the window is free. The refusal depends only on the
// number of new addresses and on earlier lookups, never on this call's answers, so it says
// nothing about an address; one call may therefore pass a miss limit by its own size. The
// per-org lock (SQLite's single writer) keeps concurrent calls from passing a limit
// together.
func ChargeKeyLookups(ctx context.Context, db *sql.DB, org, user string, lookups []KeyLookup, now time.Time) error {
	since := now.Add(-KeyLookupWindow).Unix()
	// The usual case, repeats while a message is written, takes no lock.
	known, _, err := memberKeyRows(ctx, db, user, since)
	if err != nil || len(newKeyLookups(lookups, known)) == 0 {
		return err
	}
	tx, err := db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.KeyLookupOrg.Key(org)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	known, misses, err := memberKeyRows(ctx, tx, user, since)
	if err != nil {
		return err
	}
	fresh := newKeyLookups(lookups, known)
	var orgTotal, orgMissed, accounts int
	// A member's misses count towards the org only up to the member's own limit, so one
	// member can't use up the org's.
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(n), 0), COALESCE(sum(CASE WHEN missed > ? THEN ? ELSE missed END), 0)
 FROM (SELECT count(*) AS n, sum(miss) AS missed FROM key_lookups WHERE org_id = ? AND at > ? GROUP BY user_id) AS members`, memberKeyMisses, memberKeyMisses, org, since).Scan(&orgTotal, &orgMissed); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_orgs WHERE org_id = ?`, org).Scan(&accounts); err != nil {
		return err
	}
	if len(known)+len(fresh) > memberKeyLookups || misses >= memberKeyMisses ||
		orgTotal+len(fresh) > orgKeyLimit(memberKeyLookups, orgKeyLookups, accounts) ||
		orgMissed >= orgKeyLimit(memberKeyMisses, orgKeyMisses, accounts) {
		return ErrKeyLookupQuota
	}
	for _, l := range fresh {
		miss := 0
		if l.Miss {
			miss = 1
		}
		// An expired row the sweep has not reached yet starts a new window.
		if _, err := tx.ExecContext(ctx, `INSERT INTO key_lookups(org_id, user_id, address_mac, miss, at) VALUES(?, ?, ?, ?, ?)
 ON CONFLICT(user_id, address_mac) DO UPDATE SET org_id = excluded.org_id, miss = excluded.miss, at = excluded.at`, org, user, l.MAC, miss, now.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func memberKeyRows(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, user string, since int64) (known map[string]bool, misses int, err error) {
	rows, err := q.QueryContext(ctx, `SELECT address_mac, miss FROM key_lookups WHERE user_id = ? AND at > ?`, user, since)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	known = map[string]bool{}
	for rows.Next() {
		var mac string
		var miss int
		if err := rows.Scan(&mac, &miss); err != nil {
			return nil, 0, err
		}
		known[mac] = true
		misses += miss
	}
	return known, misses, rows.Err()
}

func newKeyLookups(lookups []KeyLookup, known map[string]bool) []KeyLookup {
	var fresh []KeyLookup
	seen := map[string]bool{}
	for _, l := range lookups {
		if !known[l.MAC] && !seen[l.MAC] {
			seen[l.MAC] = true
			fresh = append(fresh, l)
		}
	}
	return fresh
}

// SweepKeyLookups deletes the rows no limit counts any more.
func SweepKeyLookups(ctx context.Context, db *sql.DB, now time.Time) error {
	_, err := db.ExecContext(ctx, `DELETE FROM key_lookups WHERE at <= ?`, now.Add(-KeyLookupWindow).Unix())
	return err
}
