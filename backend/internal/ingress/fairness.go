package ingress

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Multi-mode fairness on the shared receiving buffer (KyPost H8). One cell's buffer holds
// mail for every org in it, so in multi mode:
//   - one org's deliveries may hold at most half of the record limit (checked at bind) and
//     half of the payload limit (checked at accept); a busy org leaves the rest to others;
//   - staged deliveries (RCPT bound, no DATA committed, no 250 sent) older than StagedTTL
//     are archived as discarded tombstones, and tombstones older than TombstoneTTL are
//     pruned. The tombstone refuses the ID's later RCPTs for new recipients and its DATA,
//     so a transaction alive past StagedTTL gets a temporary refusal and retries, never an
//     acceptance for only its later recipients. TombstoneTTL must outlive any transaction.
//
// ponytail: a fixed half per org; three busy orgs can still fill the buffer between them.
// Weighted shares are the upgrade if measured load needs them.
const (
	StagedTTL    = time.Hour
	TombstoneTTL = 30 * 24 * time.Hour
	expiryEvery  = time.Minute
)

// SetTenancy accounts for frozen pre-upgrade bindings before enabling fairness. Only a
// multi-mode receiving runtime calls it, before serving. Stop the old writers first.
func (s *Store) SetTenancy(ctx context.Context, orgOf func(ctx context.Context, issuer, subject string) (string, error)) error {
	const missing = `FROM bindings b WHERE (b.issuer<>'' OR b.subject<>'' OR b.mailbox<>'')
		AND NOT EXISTS (SELECT 1 FROM delivery_orgs h
		WHERE h.gateway=b.gateway AND h.id=b.id AND h.mailbox=b.mailbox)`
	var pending bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 "+missing+")").Scan(&pending); err != nil {
		return err
	}
	if pending {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		type owner struct{ issuer, subject string }
		type binding struct {
			owner
			gateway, id, mailbox string
		}
		var uncounted []binding
		rows, err := tx.QueryContext(ctx, "SELECT DISTINCT b.issuer,b.subject,b.gateway,b.id,b.mailbox "+missing)
		if err != nil {
			return err
		}
		for rows.Next() {
			var b binding
			if err := rows.Scan(&b.issuer, &b.subject, &b.gateway, &b.id, &b.mailbox); err != nil {
				_ = rows.Close()
				return err
			}
			uncounted = append(uncounted, b)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		orgs := map[owner]string{}
		for _, b := range uncounted {
			org, ok := orgs[b.owner]
			if !ok {
				org, err = orgOf(ctx, b.issuer, b.subject)
				if err != nil {
					return err
				}
				if org == "" {
					return errors.New("cannot account for an existing receiving binding: reconcile its org membership before retrying")
				}
				orgs[b.owner] = org
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO delivery_orgs VALUES(?,?,?,?) ON CONFLICT DO NOTHING", b.gateway, b.id, b.mailbox, org); err != nil {
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	s.orgOf = orgOf
	return nil
}

// bindOrg records route's org for the mailbox being bound and refuses a delivery new to
// that org once the org holds its share of the records. It runs inside Bind's admission
// transaction.
func (s *Store) bindOrg(ctx context.Context, tx *sql.Tx, gateway, id string, route Route) error {
	if s.orgOf == nil {
		return nil
	}
	org, err := s.orgOf(ctx, route.Issuer, route.Subject)
	if err != nil {
		return err
	}
	if org == "" {
		return ErrRoute
	}
	var bound, held int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM delivery_orgs WHERE gateway=? AND id=? AND org=?", gateway, id, org).Scan(&bound); err != nil {
		return err
	}
	if bound == 0 {
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT DISTINCT gateway,id FROM delivery_orgs WHERE org=?) held", org).Scan(&held); err != nil {
			return err
		}
		if held >= max(1, s.limits.Records/2) {
			return ErrCapacity
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO delivery_orgs VALUES(?,?,?,?) ON CONFLICT DO NOTHING", gateway, id, route.Mailbox, org)
	return err
}

// admitQuarantineOrg leaves an unresolved binding in the global budget until it has an owner.
func (s *Store) admitQuarantineOrg(ctx context.Context, tx *sql.Tx, gateway, id string, b Binding, newBytes int64) error {
	if b.Unresolved() {
		return nil
	}
	if err := s.bindOrg(ctx, tx, gateway, id, Route{Issuer: b.Issuer, Subject: b.Subject, Mailbox: b.Mailbox}); err != nil {
		return err
	}
	return s.admitOrgPayload(ctx, tx, gateway, id, newBytes, nil)
}

// admitOrgPayload charges each org for its own sealed copies, or once for shared raw bytes.
func (s *Store) admitOrgPayload(ctx context.Context, tx *sql.Tx, gateway, id string, rawSize int64, copies map[string]Copy) error {
	if s.orgOf == nil {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `WITH bound AS (SELECT mailbox,org FROM delivery_orgs WHERE gateway=? AND id=?),
		usage AS (SELECT o.org,
			(SELECT COALESCE(SUM(length(d.raw)),0) FROM deliveries d WHERE EXISTS(
				SELECT 1 FROM delivery_orgs h WHERE h.gateway=d.gateway AND h.id=d.id AND h.org=o.org)) +
			(SELECT COALESCE(SUM(length(c.raw)),0) FROM sealed c JOIN delivery_orgs h
				ON h.gateway=c.gateway AND h.id=c.id AND h.mailbox=c.mailbox WHERE h.org=o.org) AS held
			FROM (SELECT DISTINCT org FROM bound) o)
		SELECT b.mailbox,b.org,u.held FROM bound b JOIN usage u ON u.org=b.org`, gateway, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	remaining := map[string]int64{}
	for rows.Next() {
		var mailbox, org string
		var held int64
		if err := rows.Scan(&mailbox, &org, &held); err != nil {
			return err
		}
		if _, ok := remaining[org]; !ok {
			remaining[org] = max(1, s.limits.PayloadBytes/2) - held - rawSize
		}
		remaining[org] -= int64(len(copies[mailbox].Raw))
		if remaining[org] < 0 {
			return ErrCapacity
		}
	}
	return rows.Err()
}

// expire archives staged deliveries and prunes tombstones past their age, at most once a
// minute, in its own writer transaction before a bind (multi mode only), so a bind that
// fails never rolls the cleanup back. Bindings and orgs cascade.
func (s *Store) expire(ctx context.Context) error {
	now := time.Now()
	if s.orgOf == nil || now.Unix()-s.expiredAt.Load() < int64(expiryEvery/time.Second) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM archived WHERE archived_at < ?", now.Add(-TombstoneTTL).Unix()); err != nil {
		return err
	}
	// An expired transaction keeps a tombstone, so it can never reopen with fewer recipients:
	// a later RCPT for another recipient or its DATA is refused, and the sender retries.
	if err := archive(ctx, tx, s.postgres, "INSERT", "discarded", "state='staged' AND created < ?", now.Add(-StagedTTL).Unix()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.expiredAt.Store(now.Unix())
	return nil
}
