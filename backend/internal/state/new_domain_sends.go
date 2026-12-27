package state

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// NewDomainRecipientsPerDay is how many outside recipients a customer's own domain reaches a day
// in its first week, all its members together. tenancy decides when that week ends.
const NewDomainRecipientsPerDay = 200

// ErrNewDomainQuota is an ErrSendQuota: queued mail waits for it like for any other quota.
var ErrNewDomainQuota = fmt.Errorf("%w: a new domain sends to at most %d outside recipients a day in its first 7 days", ErrSendQuota, NewDomainRecipientsPerDay)

// The rows name the domain alone, neither organisation nor account, so a domain that is removed,
// added again or moved keeps its count. They live one day (SpendExternalCell and SweepSES remove them).
const newDomainSchema = `
CREATE TABLE IF NOT EXISTS domain_send_ledger(domain TEXT NOT NULL, id TEXT NOT NULL, at BIGINT NOT NULL, recipients BIGINT NOT NULL, PRIMARY KEY(domain, id));
CREATE INDEX IF NOT EXISTS domain_send_domain ON domain_send_ledger(domain, at);
CREATE INDEX IF NOT EXISTS domain_send_at ON domain_send_ledger(at);
`

// chargeNewDomain counts message id against domain's cap in the send's own transaction. Each
// attempt renews the charge, which never counts twice. Senders of one domain take turns: SQLite
// has one writer, PostgreSQL locks the domain. A refusal says when enough of the day is over.
func chargeNewDomain(ctx context.Context, tx *sql.Tx, id, domain string, recipients int, now int64) (time.Duration, error) {
	if dbbackend.Postgres() {
		if err := pgdialect.LockWriteKey(ctx, tx, pgdialect.NewDomainSends.Key(domain)); err != nil {
			return 0, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, at, recipients FROM domain_send_ledger WHERE domain=? AND at>? ORDER BY at, id`, domain, now-sendDay)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ats []int64
	var counts []int
	used := 0
	for rows.Next() {
		var other string
		var at int64
		var n int
		if err := rows.Scan(&other, &at, &n); err != nil {
			return 0, err
		}
		if other == id {
			recipients = max(recipients, n)
			continue
		}
		ats, counts, used = append(ats, at), append(counts, n), used+n
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if recipients > NewDomainRecipientsPerDay {
		return 0, ErrSendTooLarge
	}
	if over := used + recipients - NewDomainRecipientsPerDay; over > 0 {
		until := now
		for i := 0; over > 0; i++ {
			over -= counts[i]
			until = ats[i] + sendDay
		}
		return time.Duration(max(until-now, 1)) * time.Second, ErrNewDomainQuota
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO domain_send_ledger(domain,id,at,recipients) VALUES(?,?,?,?)
 ON CONFLICT(domain, id) DO UPDATE SET at=excluded.at, recipients=excluded.recipients`, domain, id, now, recipients)
	return 0, err
}
