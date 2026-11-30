package ingress

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

const forwardAttemptSchema = `
CREATE TABLE IF NOT EXISTS forward_attempts (
  gateway TEXT NOT NULL, delivery TEXT NOT NULL, mailbox TEXT NOT NULL, destination TEXT NOT NULL,
  cell TEXT NOT NULL, owner TEXT NOT NULL, revision BIGINT NOT NULL, return_tag TEXT NOT NULL UNIQUE,
  began BIGINT NOT NULL, outcome TEXT NOT NULL CHECK (outcome IN ('begun','accepted','failed','uncertain')),
  PRIMARY KEY(gateway,delivery,mailbox,destination));
CREATE INDEX IF NOT EXISTS forward_attempt_clock ON forward_attempts(began);`

var ErrForwardAttempt = errors.New("forwarding attempt is no longer authorized")

func forwardReturnTag(address string) string {
	h := sha256.Sum256([]byte(address))
	return hex.EncodeToString(h[:])
}

// BeginForwardAttempt spends independent budget and commits a single attempt
// before handing any plaintext to SMTP. The caller must hold the revocation
// fences while recomputing currentAuthority and calling this method, and must
// drop them before sending. No caller may retry a begun attempt after a crash.
func (s *Store) BeginForwardAttempt(ctx context.Context, scope ForwardScope, currentAuthority, returnPath string, key []byte) ([]byte, error) {
	if s.orgOf != nil || scope.Org != "" || scope.Gateway != LocalSMTPGateway || scope.Owner != scope.Mailbox || !address(returnPath, false) || !identifier(currentAuthority) {
		return nil, ErrForwardAttempt
	}
	aad, err := scope.associated()
	if err != nil {
		return nil, err
	}
	gcm, err := forwardGCM(key)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var payload []byte
	var now int64
	err = tx.QueryRowContext(ctx, `SELECT j.payload,unixepoch() FROM forward_jobs j
	  JOIN deliveries d ON d.gateway=j.gateway AND d.id=j.delivery
	  JOIN forward_settings s ON s.owner=j.owner AND s.destination=j.destination AND s.revision=j.revision
	  JOIN forward_destinations a ON a.owner=j.owner AND a.id=j.destination AND a.revision=s.dest_revision
	  JOIN forward_arrivals w ON w.gateway=j.gateway AND w.id=j.delivery AND w.owner=j.owner
	    AND w.revision=j.revision AND w.destination=j.destination AND w.authority=a.authority AND w.expires>unixepoch()
	  WHERE j.gateway=? AND j.delivery=? AND j.mailbox=? AND j.destination=? AND j.cell=? AND j.org='' AND j.owner=? AND j.revision=?
	  AND j.expires>unixepoch() AND d.state='pending' AND d.scan_verdict=? AND s.enabled=1 AND a.authority=? AND a.verified_until>unixepoch()
	  AND NOT EXISTS (SELECT 1 FROM forward_attempts x WHERE x.gateway=j.gateway AND x.delivery=j.delivery AND x.mailbox=j.mailbox AND x.destination=j.destination)`,
		scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, scope.Owner, scope.Revision, ScanClean, currentAuthority).Scan(&payload, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrForwardAttempt
	}
	if err != nil {
		return nil, err
	}
	var ownerHour, ownerDay, cellHour, cellDay int
	if err := tx.QueryRowContext(ctx, `SELECT count(CASE WHEN owner=? AND began>? THEN 1 END),count(CASE WHEN owner=? THEN 1 END),
	  count(CASE WHEN began>? THEN 1 END),count(*) FROM forward_attempts WHERE began>?`,
		scope.Owner, now-3600, scope.Owner, now-3600, now-86400).Scan(&ownerHour, &ownerDay, &cellHour, &cellDay); err != nil {
		return nil, err
	}
	// The dedicated install is also one org, so the org ceiling is tighter
	// than the cell ceiling. Confirmation mail has its own hourly/day ledger.
	if ownerHour >= 10 || ownerDay >= 50 || cellHour >= 60 || cellDay >= 300 {
		return nil, ErrCapacity
	}
	raw, err := gcm.Open(nil, nil, payload, aad)
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO forward_attempts(gateway,delivery,mailbox,destination,cell,owner,revision,return_tag,began,outcome)
	  VALUES (?,?,?,?,?,?,?,?,?,'begun') ON CONFLICT DO NOTHING`, scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination,
		scope.Cell, scope.Owner, scope.Revision, forwardReturnTag(returnPath), now)
	if err != nil {
		clear(raw)
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		clear(raw)
		return nil, errors.Join(ErrForwardAttempt, err)
	}
	if err := tx.Commit(); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// FinishForwardAttempt removes the outbound payload. It never discards the
// original receiving obligation; local settlement is a separate decision.
func (s *Store) FinishForwardAttempt(ctx context.Context, scope ForwardScope, returnPath, outcome string) error {
	if s.orgOf != nil || scope.Org != "" || (outcome != "accepted" && outcome != "failed" && outcome != "uncertain") {
		return ErrForwardAttempt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE forward_attempts SET outcome=? WHERE gateway=? AND delivery=? AND mailbox=? AND destination=?
	  AND cell=? AND owner=? AND revision=? AND return_tag=? AND outcome='begun'`, outcome, scope.Gateway, scope.Delivery, scope.Mailbox,
		scope.Destination, scope.Cell, scope.Owner, scope.Revision, forwardReturnTag(returnPath))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrForwardAttempt, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_jobs WHERE gateway=? AND delivery=? AND mailbox=? AND destination=? AND cell=? AND owner=? AND revision=?`,
		scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, scope.Owner, scope.Revision); err != nil {
		return err
	}
	return tx.Commit()
}
