package ingress

import "database/sql"

// ScanVerdict records what the trusted SMTP scanner decided, not a mailbox's
// final disposition. The zero value is also the result for legacy mail.
type ScanVerdict uint8

const (
	ScanUnknown ScanVerdict = iota
	ScanClean
	ScanSuspect
)

const scanColumn = `scan_verdict BIGINT NOT NULL DEFAULT 0 CHECK (scan_verdict BETWEEN 0 AND 2);`
const pgScanMigration = `ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS ` + scanColumn

func migrateScanVerdict(db *sql.DB, pg bool) error {
	query := pick(pg, "SELECT count(*) FROM pragma_table_info('deliveries') WHERE name='scan_verdict'",
		"SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='deliveries' AND column_name='scan_verdict'")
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
		if _, err := tx.Exec(pick(pg, `ALTER TABLE deliveries ADD COLUMN `+scanColumn, pgScanMigration)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
