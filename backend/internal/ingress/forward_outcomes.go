package ingress

import (
	"context"
	"database/sql"
)

const forwardOutcomeSchema = `CREATE TABLE IF NOT EXISTS forward_receipts (
 gateway TEXT NOT NULL, delivery TEXT NOT NULL, owner TEXT NOT NULL,
 arrived BIGINT NOT NULL, scan BIGINT NOT NULL, PRIMARY KEY(gateway,delivery,owner));
 CREATE INDEX IF NOT EXISTS forward_receipts_owner ON forward_receipts(owner,arrived);
 CREATE INDEX IF NOT EXISTS forward_receipts_age ON forward_receipts(arrived);`

func migrateForwardOutcomes(db openingDB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='forward_receipts'`,
		`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='forward_receipts'`,
		forwardOutcomeSchema, forwardOutcomeSchema)
}

const pgForwardFeedbackOutcomeColumn = `ALTER TABLE forward_attempts ADD COLUMN IF NOT EXISTS feedback_failure BIGINT NOT NULL DEFAULT 0;`

func migrateForwardFeedbackOutcome(db openingDB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM pragma_table_info('forward_attempts') WHERE name='feedback_failure'`,
		`SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='forward_attempts' AND column_name='feedback_failure'`,
		`ALTER TABLE forward_attempts ADD COLUMN feedback_failure BIGINT NOT NULL DEFAULT 0;`, pgForwardFeedbackOutcomeColumn)
}

// RecordForwardFeedbackOutcome does not change the original SMTP settlement decision.
func (s *Store) RecordForwardFeedbackOutcome(ctx context.Context, owner, returnPath string) error {
	if s.orgOf != nil || !identifier(owner) {
		return ErrForwardAttempt
	}
	_, err := s.db.ExecContext(ctx, `UPDATE forward_attempts SET feedback_failure=1
	 WHERE owner=? AND gateway=? AND return_tag=?`, owner, LocalSMTPGateway, forwardReturnTag(returnPath))
	return err
}

// addForwardReceipts runs inside the accept savepoint, only on first acceptance.
func addForwardReceipts(ctx context.Context, tx *sql.Tx, gateway, delivery string, scan ScanVerdict) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO forward_receipts(gateway,delivery,owner,arrived,scan)
	 SELECT w.gateway,w.id,w.owner,unixepoch(),CAST(? AS BIGINT) FROM (SELECT gateway,id,owner,expires FROM forward_arrivals UNION ALL SELECT gateway,id,owner,expires FROM forward_redirect_arrivals) w
	 JOIN bindings b ON b.gateway=w.gateway AND b.id=w.id AND b.mailbox=w.owner
	 WHERE w.gateway=? AND w.id=? AND w.expires>unixepoch() ON CONFLICT DO NOTHING`, scan, gateway, delivery)
	return err
}

// ForwardOutcomes counts arrivals, not retries, and never returns message or address data.
type ForwardOutcomes struct {
	Relayed   int64 `json:"relayed"`
	Failed    int64 `json:"failed"`
	Uncertain int64 `json:"uncertain"`
	Pending   int64 `json:"pending"`
	NoScan    int64 `json:"noScan"`
	Suspect   int64 `json:"suspect"`
	KeptLocal int64 `json:"keptLocal"`
}

func (s *Store) ForwardOutcomes(ctx context.Context, owner string) (ForwardOutcomes, error) {
	var out ForwardOutcomes
	if s.orgOf != nil || !identifier(owner) {
		return out, ErrForwardDestination
	}
	err := s.db.QueryRowContext(ctx, `WITH recent AS (
	 SELECT CASE WHEN EXISTS (SELECT 1 FROM forward_jobs j JOIN deliveries d ON d.gateway=j.gateway AND d.id=j.delivery
	   WHERE j.gateway=r.gateway AND j.delivery=r.delivery AND j.owner=r.owner AND j.expires>unixepoch() AND d.state='pending') THEN 'pending'
	  ELSE COALESCE((SELECT CASE
	    WHEN count(CASE WHEN a.feedback_failure=1 OR a.outcome IN ('failed','pre-data-retry') THEN 1 END)>0 THEN 'failed'
	    WHEN count(CASE WHEN a.outcome IN ('begun','uncertain') THEN 1 END)>0 THEN 'uncertain'
	    ELSE 'accepted' END FROM forward_attempts a
	    WHERE a.gateway=r.gateway AND a.delivery=r.delivery AND a.owner=r.owner
	    AND NOT EXISTS (SELECT 1 FROM forward_attempts later WHERE later.gateway=a.gateway AND later.delivery=a.delivery
	      AND later.mailbox=a.mailbox AND later.destination=a.destination AND later.attempt>a.attempt)
	    GROUP BY a.owner),
    CASE r.scan WHEN ? THEN 'no-scan' WHEN ? THEN 'suspect' ELSE 'local' END) END AS result
	 FROM forward_receipts r WHERE r.owner=? AND r.arrived>unixepoch()-2592000)
	SELECT count(CASE WHEN result='accepted' THEN 1 END),count(CASE WHEN result='failed' THEN 1 END),
	 count(CASE WHEN result='uncertain' THEN 1 END),count(CASE WHEN result='pending' THEN 1 END),
	 count(CASE WHEN result='no-scan' THEN 1 END),count(CASE WHEN result='suspect' THEN 1 END),
	 count(CASE WHEN result='local' THEN 1 END) FROM recent`, ScanUnknown, ScanSuspect, owner).Scan(
		&out.Relayed, &out.Failed, &out.Uncertain, &out.Pending, &out.NoScan, &out.Suspect, &out.KeptLocal)
	return out, err
}
