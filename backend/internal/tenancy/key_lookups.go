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

// A counted address's miss column: its last counted answer, or keyRefused for an address
// without a key that a miss limit refused. That one counts towards the total alone.
const (
	keyFound   = 0
	keyMissed  = 1
	keyRefused = 2
)

// ChargeKeyLookups records user's lookups, or refuses them all with ErrKeyLookupQuota. An
// address user already looked up in the window is free.
//
// Past a miss limit only a call with a new address without a key is refused. That refusal
// tells that there is one, so its addresses still count towards the total, which nothing
// passes: refusals tell no more about addresses than answers do. The total's own refusal
// depends only on the number of new addresses. A miss limit is one on earlier lookups; one
// call may pass it by its own size. The per-org lock (SQLite's single writer) keeps
// concurrent calls from passing a limit together.
func ChargeKeyLookups(ctx context.Context, db *sql.DB, org, user string, lookups []KeyLookup, now time.Time) error {
	since := now.Add(-KeyLookupWindow).Unix()
	// The usual case, repeats while a message is written, takes no lock.
	known, err := memberKeyRows(ctx, db, user, since)
	if err != nil || len(newKeyLookups(lookups, known)) == 0 {
		return err
	}
	tx, err := db.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.KeyLookupOrg.Key(org)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if known, err = memberKeyRows(ctx, tx, user, since); err != nil {
		return err
	}
	var orgTotal, orgMissed, accounts int
	// A member's misses count towards the org only up to the member's own limit, so one
	// member can't use up the org's.
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(n), 0), COALESCE(sum(CASE WHEN missed > ? THEN ? ELSE missed END), 0)
 FROM (SELECT count(*) AS n, sum(CASE WHEN miss = ? THEN 1 ELSE 0 END) AS missed FROM key_lookups WHERE org_id = ? AND at > ? GROUP BY user_id) AS members`,
		memberKeyMisses, memberKeyMisses, keyMissed, org, since).Scan(&orgTotal, &orgMissed); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_orgs WHERE org_id = ?`, org).Scan(&accounts); err != nil {
		return err
	}
	misses, added, missing := 0, 0, false
	for _, answer := range known {
		if answer == keyMissed {
			misses++
		}
	}
	fresh := newKeyLookups(lookups, known)
	for _, l := range fresh {
		if _, counted := known[l.MAC]; !counted {
			added++
		}
		missing = missing || l.Miss
	}
	if len(known)+added > memberKeyLookups || orgTotal+added > orgKeyLimit(memberKeyLookups, orgKeyLookups, accounts) {
		return ErrKeyLookupQuota
	}
	refused := missing && (misses >= memberKeyMisses || orgMissed >= orgKeyLimit(memberKeyMisses, orgKeyMisses, accounts))
	for _, l := range fresh {
		answer := keyFound
		switch _, counted := known[l.MAC]; {
		case refused && counted:
			continue // refused before: it keeps its time
		case l.Miss && refused:
			answer = keyRefused
		case l.Miss:
			answer = keyMissed
		}
		// An expired row the sweep has not reached yet starts a new window.
		if _, err := tx.ExecContext(ctx, `INSERT INTO key_lookups(org_id, user_id, address_mac, miss, at) VALUES(?, ?, ?, ?, ?)
 ON CONFLICT(user_id, address_mac) DO UPDATE SET org_id = excluded.org_id, miss = excluded.miss, at = excluded.at`, org, user, l.MAC, answer, now.Unix()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if refused {
		return ErrKeyLookupQuota
	}
	return nil
}

// memberKeyRows is each address user looked up since, with its miss column.
func memberKeyRows(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, user string, since int64) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, `SELECT address_mac, miss FROM key_lookups WHERE user_id = ? AND at > ?`, user, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	known := map[string]int{}
	for rows.Next() {
		var mac string
		var miss int
		if err := rows.Scan(&mac, &miss); err != nil {
			return nil, err
		}
		known[mac] = miss
	}
	return known, rows.Err()
}

// newKeyLookups is each address not answered yet: one refused before is new again, unless
// it has a key by now.
func newKeyLookups(lookups []KeyLookup, known map[string]int) []KeyLookup {
	var fresh []KeyLookup
	seen := map[string]bool{}
	for _, l := range lookups {
		answer, counted := known[l.MAC]
		if (!counted || answer == keyRefused && l.Miss) && !seen[l.MAC] {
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
