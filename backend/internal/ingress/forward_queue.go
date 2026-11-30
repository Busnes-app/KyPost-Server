package ingress

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
)

const LocalSMTPGateway = "maddy-local"

const forwardQueueDDL = `CREATE TABLE IF NOT EXISTS forward_jobs (
  gateway TEXT NOT NULL, delivery TEXT NOT NULL, mailbox TEXT NOT NULL, destination TEXT NOT NULL,
  cell TEXT NOT NULL, org TEXT NOT NULL, owner TEXT NOT NULL, revision BIGINT NOT NULL,
  expires BIGINT NOT NULL, payload `
const forwardQueueDDLFinish = ` NOT NULL,
  PRIMARY KEY(gateway,delivery,mailbox,destination),
  FOREIGN KEY(gateway,delivery) REFERENCES deliveries(gateway,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS forward_jobs_expiry ON forward_jobs(expires);`
const forwardQueueSchema = forwardQueueDDL + "BLOB" + forwardQueueDDLFinish
const pgForwardQueueSchema = forwardQueueDDL + "BYTEA" + forwardQueueDDLFinish

func migrateForwardQueue(db *sql.DB, pg bool) error {
	query := pick(pg, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('forward_jobs','forward_audit','forward_attempts')",
		"SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename IN ('forward_jobs','forward_audit','forward_attempts')")
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		return err
	}
	if n == 3 {
		return migrateForwardAttemptRetries(db, pg)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(pick(pg, forwardQueueSchema, pgForwardQueueSchema) + forwardConsentSchema + forwardAttemptSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// ForwardScope names the admitted control and receipt used to prepare a job.
// Revalidation at begin-attempt still needs the current authority and consent.
type ForwardScope struct {
	Cell, Org, Owner, Mailbox, Gateway, Delivery, Destination string
	Revision                                                  int64
}

func (s ForwardScope) associated() ([]byte, error) {
	if s.Revision < 1 || s.Org != "" && !identifier(s.Org) {
		return nil, ErrConflict
	}
	for _, v := range []string{s.Cell, s.Owner, s.Mailbox, s.Gateway, s.Delivery, s.Destination} {
		if !identifier(v) {
			return nil, ErrConflict
		}
	}
	return json.Marshal(struct {
		Purpose string
		ForwardScope
	}{"kypost:forward-payload:1", s})
}

// ForwardJob is a recipient-specific encrypted payload, not a send grant.
// Only the dedicated forwarding key may be used, never a mailbox key.
type ForwardJob struct {
	scope   ForwardScope
	payload []byte
}

func SealForwardJob(scope ForwardScope, key, raw []byte) (ForwardJob, error) {
	if len(key) != 32 || len(raw) == 0 || int64(len(raw)) > ReceivingLimits.MessageBytes {
		return ForwardJob{}, ErrConflict
	}
	aad, err := scope.associated()
	if err != nil {
		return ForwardJob{}, err
	}
	gcm, err := forwardGCM(key)
	if err != nil {
		return ForwardJob{}, err
	}
	return ForwardJob{scope: scope, payload: gcm.Seal(nil, nil, raw, aad)}, nil
}

func forwardGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrConflict
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// PruneForwardJobs removes ciphertext without touching the original receipt.
func (s *Store) PruneForwardJobs(ctx context.Context) error {
	where := `expires<=unixepoch() OR NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.gateway=forward_jobs.gateway AND d.id=forward_jobs.delivery AND d.state='pending')`
	const oldAttempt = `began<=unixepoch()-2592000`
	var pending bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM forward_jobs WHERE `+where+`) OR EXISTS (SELECT 1 FROM forward_attempts WHERE `+oldAttempt+`)`).Scan(&pending); err != nil || !pending {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_jobs WHERE `+where); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_attempts WHERE `+oldAttempt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) saveOptionalForwards(ctx context.Context, tx *sql.Tx, gateway, delivery string, bound map[string]bool, jobs []ForwardJob) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT optional_forward_jobs`); err != nil {
		return err
	}
	if err := s.saveForwardJobs(ctx, tx, gateway, delivery, bound, jobs); err != nil {
		// Queue failures must not undo the normal inbound receipt.
		if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT optional_forward_jobs`); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
	}
	_, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT optional_forward_jobs`)
	return err
}

// saveForwardJobs runs only in the first-accept writer transaction. Two
// selections per mailbox are the most that forward-all plus redirect can add.
// If either selection cannot queue, neither queues for that mailbox.
func (s *Store) saveForwardJobs(ctx context.Context, tx *sql.Tx, gateway, delivery string, bound map[string]bool, jobs []ForwardJob) error {
	byMailbox := map[string][]ForwardJob{}
	for _, job := range jobs {
		scope := job.scope
		if scope.Org != "" || scope.Gateway != gateway || scope.Delivery != delivery || !bound[scope.Mailbox] {
			continue
		}
		byMailbox[scope.Mailbox] = append(byMailbox[scope.Mailbox], job)
	}
	for _, group := range byMailbox {
		first := group[0].scope
		if len(group) > 2 || len(group) == 2 && (group[1].scope.Destination == first.Destination ||
			group[1].scope.Cell != first.Cell || group[1].scope.Owner != first.Owner || group[1].scope.Revision != first.Revision) {
			continue
		}
		var size int64
		valid := true
		for _, job := range group {
			n := int64(len(job.payload))
			if n < 29 || n > s.limits.MessageBytes+28 {
				valid = false
				break
			}
			size += n
		}
		if !valid {
			continue
		}
		var ownerN, ownerBytes, queueN, queueBytes int64
		err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(SUM(length(payload)),0),
		  count(CASE WHEN owner=? THEN 1 END),
		  COALESCE(SUM(CASE WHEN owner=? THEN length(payload) ELSE 0 END),0) FROM forward_jobs`,
			first.Owner, first.Owner).Scan(&queueN, &queueBytes, &ownerN, &ownerBytes)
		if err != nil {
			return err
		}
		// In single mode the whole install also counts as one org.
		if ownerN+int64(len(group)) > 8 || ownerBytes+size > 50<<20 || queueN+int64(len(group)) > 40 || queueBytes+size > 250<<20 {
			continue
		}
		if err = s.admitPayload(ctx, tx, size); errors.Is(err, ErrCapacity) {
			continue
		} else if err != nil {
			return err
		}
		for _, job := range group {
			k := job.scope
			if _, err := tx.ExecContext(ctx, `INSERT INTO forward_jobs(gateway,delivery,mailbox,destination,cell,org,owner,revision,expires,payload)
			  VALUES (?,?,?,?,?,?,?,?,unixepoch()+900,?)`, k.Gateway, k.Delivery, k.Mailbox, k.Destination, k.Cell, k.Org, k.Owner, k.Revision, job.payload); err != nil {
				return err
			}
		}
	}
	return nil
}
