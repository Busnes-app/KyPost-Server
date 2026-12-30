package ingress

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

const forwardAttemptSchema = `
CREATE TABLE IF NOT EXISTS forward_attempts (
  gateway TEXT NOT NULL, delivery TEXT NOT NULL, mailbox TEXT NOT NULL, destination TEXT NOT NULL,
  cell TEXT NOT NULL, owner TEXT NOT NULL, revision BIGINT NOT NULL, return_tag TEXT NOT NULL,
  began BIGINT NOT NULL, outcome TEXT NOT NULL CHECK (outcome IN ('begun','accepted','failed','uncertain','pre-data-retry')),
  attempt BIGINT NOT NULL CHECK (attempt BETWEEN 1 AND 3), retry_after BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT forward_attempt_slot PRIMARY KEY(gateway,delivery,mailbox,destination,attempt),
  CONSTRAINT forward_attempt_return UNIQUE(return_tag));
CREATE INDEX IF NOT EXISTS forward_attempt_clock ON forward_attempts(began);`

func migrateForwardAttemptRetries(db openingDB, pg bool) error {
	query := pick(pg, `SELECT count(*) FROM pragma_table_info('forward_attempts') WHERE name='attempt'`,
		`SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='forward_attempts' AND column_name='attempt'`)
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil || n == 1 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(query).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec(`ALTER TABLE forward_attempts RENAME TO forward_attempts_legacy; DROP INDEX forward_attempt_clock;` + forwardAttemptSchema + `
INSERT INTO forward_attempts(gateway,delivery,mailbox,destination,cell,owner,revision,return_tag,began,outcome,attempt)
 SELECT gateway,delivery,mailbox,destination,cell,owner,revision,return_tag,began,outcome,1 FROM forward_attempts_legacy;
DROP TABLE forward_attempts_legacy;`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

var ErrForwardAttempt = errors.New("forwarding attempt is no longer authorized")

func forwardReturnTag(address string) string {
	h := sha256.Sum256([]byte(address))
	return hex.EncodeToString(h[:])
}

// BeginForwardAttempt spends independent budget and commits a single attempt
// before handing any plaintext to SMTP. The caller must hold the revocation
// fences while recomputing currentAuthority and calling this method, and must
// drop them before sending. No caller may retry a begun attempt after a crash. After any error but
// ErrForwardAttempt and ErrCapacity the attempt may be stored: give it back (ReleaseForwardAttempt).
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
	// Nothing is sent yet: an attempt that is stored and looks failed would never be tried again.
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var payload []byte
	var recipient string
	var now, attempt int64
	err = tx.QueryRowContext(ctx, liveForwardWitnesses+`SELECT j.payload,unixepoch(),COALESCE(x.attempt,0)+1,w.address FROM forward_jobs j
	  JOIN deliveries d ON d.gateway=j.gateway AND d.id=j.delivery
	  JOIN forward_witnesses w ON w.gateway=j.gateway AND w.id=j.delivery AND w.owner=j.owner
	    AND w.revision=j.revision AND w.destination=j.destination
	  LEFT JOIN forward_attempts x ON x.gateway=j.gateway AND x.delivery=j.delivery AND x.mailbox=j.mailbox AND x.destination=j.destination
	    AND x.attempt=(SELECT MAX(y.attempt) FROM forward_attempts y WHERE y.gateway=j.gateway AND y.delivery=j.delivery AND y.mailbox=j.mailbox AND y.destination=j.destination)
	  WHERE j.gateway=? AND j.delivery=? AND j.mailbox=? AND j.destination=? AND j.cell=? AND j.org='' AND j.owner=? AND j.revision=?
	  AND j.expires>unixepoch() AND d.state='pending' AND d.scan_verdict=? AND w.authority=? AND w.rules_hash=?
	  AND (x.attempt IS NULL OR (x.outcome='pre-data-retry' AND x.retry_after<=unixepoch() AND x.attempt<3 AND x.revision=j.revision AND x.cell=j.cell AND x.owner=j.owner))`,
		scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, scope.Owner, scope.Revision, ScanClean, currentAuthority, scope.RulesHash).Scan(&payload, &now, &attempt, &recipient)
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
		return nil, ErrForwardAttempt
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO forward_attempts(gateway,delivery,mailbox,destination,cell,owner,revision,return_tag,began,outcome,attempt,recipient_tag)
	  VALUES (?,?,?,?,?,?,?,?,?,'begun',?,?) ON CONFLICT DO NOTHING`, scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination,
		scope.Cell, scope.Owner, scope.Revision, forwardReturnTag(returnPath), now, attempt, forwardRecipientTag(key, recipient))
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

// ReleaseForwardAttempt takes back a begun attempt after which nothing was sent, told by its own
// return path, as if it had never begun: it doesn't count. It is safe to repeat.
func (s *Store) ReleaseForwardAttempt(ctx context.Context, returnPath string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM forward_attempts WHERE return_tag=? AND outcome='begun'`, forwardReturnTag(returnPath))
	return err
}

// FinishForwardAttempt purges terminal payloads. Only the transport's definite
// pre-DATA result can retain ciphertext for another attempt.
func (s *Store) FinishForwardAttempt(ctx context.Context, scope ForwardScope, returnPath, outcome string) error {
	const retry = "pre-data-retry"
	if s.orgOf != nil || scope.Org != "" || (outcome != "accepted" && outcome != "failed" && outcome != "uncertain" && outcome != retry) {
		return ErrForwardAttempt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var terminal string
	err = tx.QueryRowContext(ctx, `UPDATE forward_attempts
	  SET outcome=CASE WHEN ?='pre-data-retry' AND attempt=3 THEN 'failed' ELSE ? END,
	      retry_after=CASE WHEN ?='pre-data-retry' AND attempt<3 THEN unixepoch()+30*attempt ELSE 0 END
	  WHERE gateway=? AND delivery=? AND mailbox=? AND destination=?
	  AND cell=? AND owner=? AND revision=? AND return_tag=? AND outcome='begun' RETURNING outcome`, outcome, outcome, outcome,
		scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, scope.Owner, scope.Revision, forwardReturnTag(returnPath)).Scan(&terminal)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrForwardAttempt
	}
	if err != nil {
		return err
	}
	if terminal == retry {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_jobs WHERE gateway=? AND delivery=? AND mailbox=? AND destination=? AND cell=? AND owner=? AND revision=?`,
		scope.Gateway, scope.Delivery, scope.Mailbox, scope.Destination, scope.Cell, scope.Owner, scope.Revision); err != nil {
		return err
	}
	return tx.Commit()
}

// ReadyForwardAttempts returns ciphertext jobs whose next attempt is due, not a send grant.
func (s *Store) ReadyForwardAttempts(ctx context.Context) ([]ForwardScope, error) {
	if s.orgOf != nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT j.delivery,j.owner,j.destination,j.revision FROM forward_jobs j
	 JOIN deliveries d ON d.gateway=j.gateway AND d.id=j.delivery
	 LEFT JOIN forward_attempts x ON x.gateway=j.gateway AND x.delivery=j.delivery AND x.mailbox=j.mailbox AND x.destination=j.destination
	  AND x.attempt=(SELECT MAX(y.attempt) FROM forward_attempts y WHERE y.gateway=j.gateway AND y.delivery=j.delivery AND y.mailbox=j.mailbox AND y.destination=j.destination)
	 WHERE j.gateway=? AND j.cell='install' AND j.org='' AND j.mailbox=j.owner AND d.state='pending' AND j.expires>unixepoch()
	  AND (x.attempt IS NULL OR (x.outcome='pre-data-retry' AND x.retry_after<=unixepoch() AND x.attempt<3))
	 ORDER BY j.expires,j.delivery,j.owner LIMIT 40`, LocalSMTPGateway)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ForwardScope
	for rows.Next() {
		k := ForwardScope{Cell: "install", Gateway: LocalSMTPGateway}
		if err := rows.Scan(&k.Delivery, &k.Owner, &k.Destination, &k.Revision); err != nil {
			return nil, err
		}
		k.Mailbox = k.Owner
		out = append(out, k)
	}
	return out, rows.Err()
}

// CancelForwardJob drops payload only before DATA can have started.
func (s *Store) CancelForwardJob(ctx context.Context, k ForwardScope) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM forward_jobs WHERE gateway=? AND delivery=? AND mailbox=? AND destination=?
	 AND cell=? AND org=? AND owner=? AND revision=? AND NOT EXISTS (SELECT 1 FROM forward_attempts x
	 WHERE x.gateway=forward_jobs.gateway AND x.delivery=forward_jobs.delivery AND x.mailbox=forward_jobs.mailbox
	 AND x.destination=forward_jobs.destination AND x.outcome='begun')`,
		k.Gateway, k.Delivery, k.Mailbox, k.Destination, k.Cell, k.Org, k.Owner, k.Revision)
	return err
}

// ForwardFeedbackID namespaces the durable attempt in the shared reputation ledger.
func ForwardFeedbackID(returnPath string) string { return "forward:" + forwardReturnTag(returnPath) }

func forwardRecipientTag(payloadKey []byte, recipient string) string {
	key, _ := hkdf.Key(sha256.New, payloadKey, nil, "kypost/forward-recipient", 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.ToLower(recipient)))
	return hex.EncodeToString(mac.Sum(nil))
}

// ForwardFeedbackAttempt maps only this install's own possibly accepted attempt
// and verifies its attempted recipient without keeping a second address list.
func (s *Store) ForwardFeedbackAttempt(ctx context.Context, returnPath, recipient string, key []byte) (owner string, err error) {
	if s.orgOf != nil || len(key) != 32 || !address(recipient, false) {
		return "", ErrForwardAttempt
	}
	err = s.db.QueryRowContext(ctx, `SELECT x.owner FROM forward_attempts x
	 WHERE x.return_tag=? AND x.recipient_tag=? AND x.cell='install' AND x.gateway=? AND x.owner=x.mailbox
	 AND x.outcome IN ('begun','accepted','uncertain') AND x.began>unixepoch()-604800`,
		forwardReturnTag(returnPath), forwardRecipientTag(key, recipient), LocalSMTPGateway).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrForwardAttempt
	}
	return owner, err
}

const pgForwardAttemptRecipient = `ALTER TABLE forward_attempts ADD COLUMN IF NOT EXISTS recipient_tag TEXT NOT NULL DEFAULT '';`

func migrateForwardAttemptRecipient(db openingDB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM pragma_table_info('forward_attempts') WHERE name='recipient_tag'`,
		`SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='forward_attempts' AND column_name='recipient_tag'`,
		`ALTER TABLE forward_attempts ADD COLUMN recipient_tag TEXT NOT NULL DEFAULT '';`, pgForwardAttemptRecipient)
}

// A queued/retried job retains the original. Only accepted plus the same
// still-enabled no-copy revision can omit it. Read both in one snapshot.
func (s *Store) forwardLocalDisposition(ctx context.Context, d Delivery, mailbox string) (wait, omit bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
	 EXISTS(SELECT 1 FROM forward_jobs j WHERE j.gateway=? AND j.delivery=? AND j.mailbox=? AND j.expires>unixepoch()),
	 EXISTS(SELECT 1 FROM forward_attempts x
		JOIN forward_settings s ON s.owner=x.owner AND s.destination=x.destination AND s.revision=x.revision
		WHERE x.gateway=? AND x.delivery=? AND x.mailbox=? AND x.owner=x.mailbox AND x.cell='install'
		AND x.outcome='accepted' AND s.enabled=1 AND s.keep_copy=0)`,
		d.Gateway, d.ID, mailbox, d.Gateway, d.ID, mailbox).Scan(&wait, &omit)
	return wait, omit, err
}
