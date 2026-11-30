package ingress

import (
	"context"
	"database/sql"
	"errors"
)

const forwardArrivalSchema = `
CREATE TABLE IF NOT EXISTS forward_arrivals (
  gateway TEXT NOT NULL, id TEXT NOT NULL, address TEXT NOT NULL, owner TEXT NOT NULL,
  revision BIGINT NOT NULL, destination TEXT NOT NULL, authority TEXT NOT NULL, expires BIGINT NOT NULL,
  PRIMARY KEY(gateway,id,owner),
  FOREIGN KEY(gateway,id,address) REFERENCES bindings(gateway,id,address) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS forward_arrivals_owner ON forward_arrivals(owner);`

func migrateForwardArrivals(db *sql.DB, pg bool) error {
	var present bool
	if err := db.QueryRow(pick(pg,
		`SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='forward_arrivals')`,
		`SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname=current_schema() AND tablename='forward_arrivals')`)).Scan(&present); err != nil || present {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(forwardArrivalSchema); err != nil {
		return err
	}
	return tx.Commit()
}

func witnessForwardConsent(ctx context.Context, tx *sql.Tx, gateway, id, address, owner string) error {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT forward_arrival`); err != nil {
		return err
	}
	// A second address on the same mailbox cannot upgrade a first RCPT that had no grant.
	_, err := tx.ExecContext(ctx, `INSERT INTO forward_arrivals(gateway,id,address,owner,revision,destination,authority,expires)
	  SELECT ?,?,?,s.owner,s.revision,s.destination,a.authority,unixepoch()+900 FROM forward_settings s
	  JOIN forward_destinations a ON a.owner=s.owner AND a.id=s.destination AND a.revision=s.dest_revision
	  WHERE s.owner=? AND s.enabled=1 AND a.verified_until>unixepoch()
	  AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.gateway=? AND b.id=? AND b.mailbox=s.owner AND b.address<>?)`,
		gateway, id, address, owner, gateway, id, address)
	if err != nil {
		if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT forward_arrival`); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
	}
	_, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT forward_arrival`)
	return err
}

type ForwardArrival struct {
	Scope    ForwardScope
	KeepCopy bool
}

// ForwardArrivals reads possible first-RCPT grants without arming any of them.
func (s *Store) ForwardArrivals(ctx context.Context, id string) ([]ForwardArrival, error) {
	if s.orgOf != nil {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT w.owner,w.destination,w.revision,s.keep_copy FROM forward_arrivals w
     JOIN forward_settings s ON s.owner=w.owner AND s.revision=w.revision AND s.destination=w.destination
	 WHERE w.gateway=? AND w.id=? AND w.expires>unixepoch() AND s.enabled=1`, LocalSMTPGateway, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ForwardArrival
	for rows.Next() {
		k := ForwardScope{Cell: "install", Gateway: LocalSMTPGateway, Delivery: id}
		var keep bool
		if err := rows.Scan(&k.Owner, &k.Destination, &k.Revision, &keep); err != nil {
			return nil, err
		}
		k.Mailbox = k.Owner
		out = append(out, ForwardArrival{Scope: k, KeepCopy: keep})
	}
	return out, rows.Err()
}
