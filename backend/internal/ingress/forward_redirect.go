package ingress

import (
	"context"
	"database/sql"
	"errors"
)

const forwardRedirectSchema = `
CREATE TABLE IF NOT EXISTS forward_redirect_grants (
 owner TEXT NOT NULL, destination TEXT NOT NULL, revision BIGINT NOT NULL, dest_revision BIGINT NOT NULL,
 rules_hash TEXT NOT NULL, PRIMARY KEY(owner,destination));
CREATE TABLE IF NOT EXISTS forward_redirect_arrivals (
 gateway TEXT NOT NULL, id TEXT NOT NULL, address TEXT NOT NULL, owner TEXT NOT NULL,
 revision BIGINT NOT NULL, destination TEXT NOT NULL, authority TEXT NOT NULL, expires BIGINT NOT NULL,
 PRIMARY KEY(gateway,id,owner,destination),
 FOREIGN KEY(gateway,id,address) REFERENCES bindings(gateway,id,address) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS forward_redirect_arrivals_owner ON forward_redirect_arrivals(owner);`

func migrateForwardRedirects(db openingDB, pg bool) error {
	return migrateForwardColumn(db, pg,
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='forward_redirect_grants'`,
		`SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='forward_redirect_grants'`,
		forwardRedirectSchema, forwardRedirectSchema)
}

type ForwardRedirectProof struct {
	Authority string
	Required  bool
}

// SetForwardRedirects replaces every grant for the same owner and rules snapshot.
// The caller holds the rules document lock across this transaction and publication.
func (s *Store) SetForwardRedirects(ctx context.Context, owner string, revision int64, rulesHash string, proofs map[string]ForwardRedirectProof, publish func() error) error {
	if s.orgOf != nil || !identifier(owner) || revision <= 0 || len(rulesHash) != 64 || len(proofs) > 3 {
		return ErrForwardDestination
	}
	tx, err := s.admissionTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM forward_redirect_grants WHERE owner=?`, owner); err != nil {
		return err
	}
	for id, proof := range proofs {
		res, err := tx.ExecContext(ctx, `INSERT INTO forward_redirect_grants(owner,destination,revision,dest_revision,rules_hash)
		 SELECT owner,id,?,revision,? FROM forward_destinations WHERE owner=? AND id=? AND authority=? AND verified_until>unixepoch()`,
			-revision, rulesHash, owner, id, proof.Authority)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 && proof.Required {
			return errors.Join(ErrForwardDestination, err)
		}
	}
	var now int64
	if err := tx.QueryRowContext(ctx, `SELECT unixepoch()`).Scan(&now); err != nil {
		return err
	}
	if err := forwardAudit(ctx, tx, owner, "", "redirect-rules", revision, now); err != nil {
		return err
	}
	if publish != nil {
		if err := publish(); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func witnessForwardRedirects(ctx context.Context, tx *sql.Tx, gateway, id, address, owner string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO forward_redirect_arrivals(gateway,id,address,owner,revision,destination,authority,expires)
	 SELECT ?,?,?,g.owner,g.revision,g.destination,a.authority,unixepoch()+900 FROM forward_redirect_grants g
	 JOIN forward_destinations a ON a.owner=g.owner AND a.id=g.destination AND a.revision=g.dest_revision
	 WHERE g.owner=? AND a.verified_until>unixepoch()
	 AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.gateway=? AND b.id=? AND b.mailbox=g.owner AND b.address<>?)`,
		gateway, id, address, owner, gateway, id, address)
	return err
}

const liveForwardWitnesses = `WITH forward_witnesses AS (
 SELECT w.gateway,w.id,w.owner,w.destination,w.revision,w.authority,w.expires,s.keep_copy,'' AS rules_hash,a.address
 FROM forward_arrivals w
 JOIN forward_settings s ON s.owner=w.owner AND s.destination=w.destination AND s.revision=w.revision
 JOIN forward_destinations a ON a.owner=w.owner AND a.id=w.destination AND a.revision=s.dest_revision AND a.authority=w.authority
 WHERE s.enabled=1 AND a.verified_until>unixepoch() AND w.expires>unixepoch()
 UNION ALL
 SELECT w.gateway,w.id,w.owner,w.destination,w.revision,w.authority,w.expires,1,g.rules_hash,a.address
 FROM forward_redirect_arrivals w
 JOIN forward_redirect_grants g ON g.owner=w.owner AND g.destination=w.destination AND g.revision=w.revision
 JOIN forward_destinations a ON a.owner=w.owner AND a.id=w.destination AND a.revision=g.dest_revision AND a.authority=w.authority
 WHERE a.verified_until>unixepoch() AND w.expires>unixepoch()) `
