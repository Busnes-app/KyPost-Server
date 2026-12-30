package ingress

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

const orgMailBlocksSchema = `
CREATE TABLE IF NOT EXISTS org_block_requests (
  org TEXT NOT NULL, account TEXT NOT NULL, session_hash TEXT NOT NULL, id TEXT NOT NULL UNIQUE,
  created BIGINT NOT NULL, expires BIGINT NOT NULL, action TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, block_id TEXT NOT NULL,
  issuer TEXT NOT NULL DEFAULT '', jti TEXT NOT NULL DEFAULT '', issued BIGINT NOT NULL DEFAULT 0, grant_expires BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY(org,account));
CREATE INDEX IF NOT EXISTS org_block_requests_expiry ON org_block_requests(expires);
CREATE TABLE IF NOT EXISTS org_block_spends (issuer TEXT NOT NULL, jti TEXT NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY(issuer,jti));
CREATE INDEX IF NOT EXISTS org_block_spends_expiry ON org_block_spends(expires);
CREATE TABLE IF NOT EXISTS org_block_audit (
  org TEXT NOT NULL, account TEXT NOT NULL, operation_id TEXT NOT NULL, action TEXT NOT NULL, block_id TEXT NOT NULL, at BIGINT NOT NULL,
  PRIMARY KEY(org,account,operation_id));`

func migrateOrgMailBlocks(db openingDB, pg bool) error {
	var n int
	if err := db.QueryRow(pick(pg,
		"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='org_block_audit'",
		"SELECT count(*) FROM pg_tables WHERE schemaname=current_schema() AND tablename='org_block_audit'")).Scan(&n); err != nil || n == 1 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(orgMailBlocksSchema); err != nil {
		return err
	}
	return tx.Commit()
}

var ErrOrgBlockApproval = errors.New("org sender-block approval is missing, expired or spent")

type OrgBlockAction struct {
	Action string `json:"action"`
	Kind   string `json:"kind,omitempty"`
	Value  string `json:"value,omitempty"`
	ID     string `json:"id,omitempty"`
}

type OrgBlockResult struct {
	Blocks  *[]MailBlock `json:"blocks,omitempty"`
	Block   *MailBlock   `json:"block,omitempty"`
	Removed bool         `json:"removed,omitempty"`
}

func (s *Store) StageOrgBlock(ctx context.Context, scope MailBlockScope, session, id string, action OrgBlockAction, lifetime int64) error {
	_, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `INSERT INTO org_block_requests(org,account,session_hash,id,created,expires,action,kind,value,block_id)
		VALUES(?,?,?,?,unixepoch(),unixepoch()+?,?,?,?,?) ON CONFLICT(org,account) DO UPDATE SET session_hash=excluded.session_hash,id=excluded.id,
		created=excluded.created,expires=excluded.expires,action=excluded.action,kind=excluded.kind,value=excluded.value,block_id=excluded.block_id,
		issuer='',jti='',issued=0,grant_expires=0`, scope.Org, scope.Account, session, id, lifetime, action.Action, action.Kind, action.Value, action.ID)
	return err
}

func (s *Store) ApproveOrgBlock(ctx context.Context, scope MailBlockScope, id, issuer, jti string, issued, expires, restoreFloor int64) error {
	res, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `UPDATE org_block_requests SET issuer=?,jti=?,issued=?,grant_expires=?
		WHERE org=? AND account=? AND id=? AND jti='' AND created>? AND expires>unixepoch() AND ?<=unixepoch() AND ?>unixepoch()
		AND NOT EXISTS(SELECT 1 FROM org_block_spends WHERE issuer=? AND jti=?)`, issuer, jti, issued, expires,
		scope.Org, scope.Account, id, restoreFloor, issued, expires, issuer, jti)
	return orgApprovalRow(res, err)
}

func orgApprovalRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrOrgBlockApproval
	}
	return nil
}

func (s *Store) FinishOrgBlock(ctx context.Context, scope MailBlockScope, session, id, issuer string, restoreFloor int64) (OrgBlockResult, error) {
	var result OrgBlockResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()
	var action OrgBlockAction
	var jti string
	var issued, expiry, requestExpiry int64
	err = tx.QueryRowContext(ctx, `DELETE FROM org_block_requests WHERE org=? AND account=? AND session_hash=? AND id=? AND issuer=? AND jti<>''
		AND created>? AND issued>? AND expires>unixepoch() RETURNING action,kind,value,block_id,jti,issued,grant_expires,expires`,
		scope.Org, scope.Account, session, id, issuer, restoreFloor, restoreFloor).Scan(&action.Action, &action.Kind, &action.Value, &action.ID, &jti, &issued, &expiry, &requestExpiry)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrOrgBlockApproval
	}
	if err != nil {
		return result, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO org_block_spends(issuer,jti,expires) SELECT ?,?,? WHERE ?<=unixepoch() AND ?>unixepoch()
		ON CONFLICT DO NOTHING`, issuer, jti, expiry, issued, expiry)
	if err := orgApprovalRow(res, err); err != nil {
		return result, err
	}
	orgScope := MailBlockScope{Org: scope.Org}
	var blockID string
	switch action.Action {
	case "list":
		blocks, err := listMailBlocks(ctx, tx, orgScope)
		if err != nil {
			return result, err
		}
		result.Blocks = &blocks
	case "add":
		block, err := putMailBlock(ctx, tx, orgScope, action.Kind, action.Value)
		if err != nil {
			return result, err
		}
		blockID, result.Block = block.ID, &block
	case "remove":
		if err := removeMailBlock(ctx, tx, orgScope, action.ID); err != nil {
			return result, err
		}
		blockID, result.Removed = action.ID, true
	default:
		return result, ErrBlockInvalid
	}
	if blockID != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO org_block_audit(org,account,operation_id,action,block_id,at)
			VALUES(?,?,?,?,?,unixepoch())`, scope.Org, scope.Account, id, action.Action, blockID); err != nil {
			return result, err
		}
	}
	var live bool
	if err := tx.QueryRowContext(ctx, `SELECT ? > unixepoch()`, min(expiry, requestExpiry)).Scan(&live); err != nil {
		return result, err
	}
	if !live {
		return result, ErrOrgBlockApproval
	}
	return result, tx.Commit()
}

func pruneOrgBlockRequests(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM org_block_requests WHERE expires<=unixepoch()`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM org_block_spends WHERE expires<=unixepoch()-86400`)
	return err
}
