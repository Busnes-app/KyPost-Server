package ingress

import (
	"context"
	"database/sql"
	"time"
)

// Multi-mode fairness on the shared receiving buffer (KyPost H8). One cell's buffer holds
// mail for every org in it, so in multi mode:
//   - one org's deliveries may hold at most half of the record limit (checked at bind) and
//     half of the payload limit (checked at accept); a busy org leaves the rest to others;
//   - staged deliveries (RCPT bound, no DATA committed, no 250 sent) older than StagedTTL
//     are deleted, and tombstones older than TombstoneTTL are pruned. A sender whose
//     transaction outlives StagedTTL gets a temporary refusal at DATA and retries. StagedTTL
//     must exceed the time a sender can take over its RCPTs (Maddy: 100 recipients at a
//     30 s read timeout each, 50 minutes), so a delivery is never expired between two of
//     its RCPTs and accepted for the later ones only.
//
// ponytail: a fixed half per org; three busy orgs can still fill the buffer between them.
// Weighted shares are the upgrade if measured load needs them.
const (
	StagedTTL    = time.Hour
	TombstoneTTL = 30 * 24 * time.Hour
	expiryEvery  = time.Minute
)

// SetTenancy turns on the multi-mode rules above. orgOf names a bound owner's org ("" for
// none). Only a multi-mode receiving runtime calls it, once, before serving.
func (s *Store) SetTenancy(orgOf func(ctx context.Context, issuer, subject string) (string, error)) error {
	if !s.postgres {
		var n int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('delivery_orgs','archived_at')").Scan(&n); err != nil {
			return err
		}
		if n != 2 {
			if _, err := s.db.Exec(orgsSchema); err != nil {
				return err
			}
		}
	}
	s.orgOf = orgOf
	return nil
}

// bindOrg records route's org for a delivery being bound and refuses it when that org
// already holds its share of the records. It runs inside Bind's admission transaction.
func (s *Store) bindOrg(ctx context.Context, tx *sql.Tx, gateway, id string, route Route) error {
	if s.orgOf == nil {
		return nil
	}
	org, err := s.orgOf(ctx, route.Issuer, route.Subject)
	if err != nil || org == "" {
		return err
	}
	var bound, held int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM delivery_orgs WHERE gateway=? AND id=? AND org=?", gateway, id, org).Scan(&bound); err != nil || bound > 0 {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM delivery_orgs WHERE org=?", org).Scan(&held); err != nil {
		return err
	}
	if held >= max(1, s.limits.Records/2) {
		return ErrCapacity
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO delivery_orgs VALUES(?,?,?)", gateway, id, org)
	return err
}

// admitOrgPayload refuses size more bytes for a delivery when any org it is bound to would
// hold more than half of the payload limit.
func (s *Store) admitOrgPayload(ctx context.Context, tx *sql.Tx, gateway, id string, size int64) error {
	if s.orgOf == nil {
		return nil
	}
	var over int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_orgs o WHERE o.gateway=? AND o.id=? AND ?+(SELECT COALESCE(SUM(length(d.raw)),0) FROM deliveries d JOIN delivery_orgs h ON h.gateway=d.gateway AND h.id=d.id WHERE h.org=o.org) > ?`,
		gateway, id, size, max(1, s.limits.PayloadBytes/2)).Scan(&over)
	if err != nil {
		return err
	}
	if over > 0 {
		return ErrCapacity
	}
	return nil
}

// expire deletes staged deliveries and tombstones past their age, at most once a minute,
// inside the caller's writer transaction (multi mode only). Bindings and orgs cascade.
func (s *Store) expire(ctx context.Context, tx *sql.Tx) error {
	now := time.Now()
	if s.orgOf == nil || now.Unix()-s.expiredAt.Load() < int64(expiryEvery/time.Second) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM deliveries WHERE state='staged' AND created < ?", now.Add(-StagedTTL).Unix()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM archived WHERE archived_at < ?", now.Add(-TombstoneTTL).Unix()); err != nil {
		return err
	}
	s.expiredAt.Store(now.Unix())
	return nil
}
