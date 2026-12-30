package ingress

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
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

func migrateForwardQueue(db openingDB, pg bool) error {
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
	Policy                                                    string `json:",omitempty"`
	RulesHash                                                 string `json:",omitempty"`
}

func (s ForwardScope) associated() ([]byte, error) {
	if s.Revision == 0 || (s.Revision < 0) != (len(s.RulesHash) == 64) || s.Org != "" && !identifier(s.Org) {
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
	spilled io.ReaderAt // holds payload from at on
	at      int64
	size    int64
}

// Spill is Copy.Spill for j's payload.
func (j *ForwardJob) Spill(file *os.File) error {
	at, err := spill(file, j.payload)
	if err != nil {
		return err
	}
	j.spilled, j.at, j.payload = file, at, nil
	return nil
}

// Size is the length of j's payload, spilled or not.
func (j ForwardJob) Size() int64 { return j.size }

func (j ForwardJob) bytes() ([]byte, error) {
	return Copy{Raw: j.payload, spilled: j.spilled, at: j.at, size: j.size}.bytes()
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
	payload := gcm.Seal(nil, nil, raw, aad)
	return ForwardJob{scope: scope, payload: payload, size: int64(len(payload))}, nil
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
	where := `expires<=unixepoch() OR NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.gateway=forward_jobs.gateway AND d.id=forward_jobs.delivery AND d.state='pending') OR EXISTS (SELECT 1 FROM forward_attempts x
	 WHERE x.gateway=forward_jobs.gateway AND x.delivery=forward_jobs.delivery AND x.mailbox=forward_jobs.mailbox
	 AND x.destination=forward_jobs.destination AND x.outcome='begun' AND x.began<=unixepoch()-40)`
	const oldAttempt = `began<=unixepoch()-2592000`
	var pending bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM forward_jobs WHERE `+where+`) OR EXISTS (SELECT 1 FROM forward_attempts WHERE `+oldAttempt+`) OR EXISTS (SELECT 1 FROM forward_receipts WHERE arrived<=unixepoch()-2592000)`).Scan(&pending); err != nil || !pending {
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
	if _, err := tx.ExecContext(ctx, `UPDATE forward_attempts SET outcome='uncertain' WHERE outcome='begun' AND began<=unixepoch()-40`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_attempts WHERE `+oldAttempt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_receipts WHERE arrived<=unixepoch()-2592000`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) saveOptionalForwards(ctx context.Context, tx *sql.Tx, gateway, delivery string, bound map[string]bool, scan ScanVerdict, jobs []ForwardJob) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT optional_forward_jobs`); err != nil {
		return err
	}
	err := addForwardReceipts(ctx, tx, gateway, delivery, scan)
	if err == nil && scan == ScanClean && len(jobs) != 0 {
		err = s.saveForwardJobs(ctx, tx, gateway, delivery, bound, jobs)
	}
	if err != nil {
		// Queue failures must not undo the normal inbound receipt.
		if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT optional_forward_jobs`); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
	}
	_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT optional_forward_jobs`)
	return err
}

// saveForwardJobs runs only in the first-accept writer transaction. Each destination needs its own pre-DATA witness.
func (s *Store) saveForwardJobs(ctx context.Context, tx *sql.Tx, gateway, delivery string, bound map[string]bool, jobs []ForwardJob) error {
	byMailbox := map[string][]ForwardJob{}
	for _, job := range jobs {
		k := job.scope
		if k.Org == "" && k.Gateway == gateway && k.Delivery == delivery && k.Mailbox == k.Owner && bound[k.Mailbox] {
			byMailbox[k.Mailbox] = append(byMailbox[k.Mailbox], job)
		}
	}
	for _, group := range byMailbox {
		if len(group) > 2 || len(group) == 2 && group[0].scope.Destination == group[1].scope.Destination {
			continue
		}
		for _, job := range group {
			k, size := job.scope, job.size
			if size < 29 || size > s.limits.MessageBytes+28 {
				continue
			}
			var expires int64
			err := tx.QueryRowContext(ctx, liveForwardWitnesses+`SELECT expires FROM forward_witnesses WHERE gateway=? AND id=? AND owner=? AND destination=? AND revision=? AND rules_hash=?`, k.Gateway, k.Delivery, k.Owner, k.Destination, k.Revision, k.RulesHash).Scan(&expires)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			var ownerN, ownerBytes, queueN, queueBytes int64
			err = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(SUM(length(payload)),0),
		  count(CASE WHEN owner=? THEN 1 END),
		  COALESCE(SUM(CASE WHEN owner=? THEN length(payload) ELSE 0 END),0) FROM forward_jobs`,
				k.Owner, k.Owner).Scan(&queueN, &queueBytes, &ownerN, &ownerBytes)
			if err != nil {
				return err
			}
			// In single mode the whole install also counts as one org.
			if ownerN >= 8 || ownerBytes+size > 50<<20 || queueN >= 40 || queueBytes+size > 250<<20 {
				continue
			}
			if err = s.admitPayload(ctx, tx, size); errors.Is(err, ErrCapacity) {
				continue
			} else if err != nil {
				return err
			}
			payload, err := job.bytes()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO forward_jobs(gateway,delivery,mailbox,destination,cell,org,owner,revision,expires,payload)
		  VALUES (?,?,?,?,?,?,?,?,?,?)`, k.Gateway, k.Delivery, k.Mailbox, k.Destination, k.Cell, k.Org, k.Owner, k.Revision, expires, payload); err != nil {
				return err
			}
		}
	}
	return nil
}

const pgForwardFallbackVerdict = `ALTER TABLE sealed ADD COLUMN IF NOT EXISTS forward_verdict TEXT NOT NULL DEFAULT 'null';`

func migrateForwardFallback(db openingDB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM pragma_table_info('sealed') WHERE name='forward_verdict'`,
		`SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='sealed' AND column_name='forward_verdict'`,
		`ALTER TABLE sealed ADD COLUMN forward_verdict TEXT NOT NULL DEFAULT 'null';`, pgForwardFallbackVerdict)
}

func migrateForwardColumn(db openingDB, pg bool, sqliteCheck, pgCheck, sqliteAdd, pgAdd string) error {
	query := pick(pg, sqliteCheck, pgCheck)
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
		if _, err := tx.Exec(pick(pg, sqliteAdd, pgAdd)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
