package tenancy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// BindUserAccount is step 3 for table accounts. Cache deletion and account
// removal exclude creation of a new user_orgs row even if the org fence was
// lost. All stores share this PostgreSQL database; only the schema differs.
func BindUserAccount(ctx context.Context, db *sql.DB, stateDir, userID, org, staffOrg string) error {
	if db == nil || !config.ValidOrgID(org) {
		return ErrOrgMismatch
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(stateDir, volumes.File))
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var prior string
	err = tx.QueryRowContext(ctx, `SELECT org_id FROM user_orgs WHERE user_id=?`, userID).Scan(&prior)
	if err == nil {
		if prior != org {
			return ErrOrgMismatch
		}
		return tx.Commit() // no new authority, including an inactive signed event
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if org != staffOrg {
		var status string
		if err = tx.QueryRowContext(ctx, `SELECT status FROM orgs WHERE id=? FOR SHARE`, org).Scan(&status); errors.Is(err, sql.ErrNoRows) {
			return ErrNotServed
		} else if err != nil {
			return err
		}
		if status == "deleted" {
			return ErrNotServed
		}
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT record FROM "`+schema+`".accounts WHERE id=? FOR KEY SHARE`, userID).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
		return ErrNotServed
	} else if err != nil {
		return err
	}
	var u struct {
		ID      string `json:"id"`
		Org     string `json:"orgId"`
		Issuer  string `json:"ssoIssuer"`
		Subject string `json:"ssoSub"`
	}
	if json.Unmarshal(raw, &u) != nil || u.ID != userID || u.Org != org {
		return ErrOrgMismatch
	}
	var bound string
	if err = tx.QueryRowContext(ctx, `SELECT org_id FROM subject_orgs WHERE issuer=? AND subject=?`, u.Issuer, u.Subject).Scan(&bound); err != nil {
		return err
	}
	if bound != org {
		return ErrOrgMismatch
	}
	if org != staffOrg {
		var purges int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM org_purges WHERE org_id=? AND (subject='' OR subject=?)`, org, u.Subject).Scan(&purges); err != nil {
			return err
		}
		if purges != 0 {
			return ErrNotServed
		}
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO user_orgs(user_id,org_id) VALUES(?,?) ON CONFLICT DO NOTHING`, userID, org); err != nil {
		return err
	}
	return tx.Commit()
}

// UnboundAccount is an account without a user_orgs row, and the organisation its subject is
// bound to.
type UnboundAccount struct{ User, Org string }

// UnboundAccounts lists the accounts under issuer whose subject has an organisation and that
// have no user_orgs row themselves, for BindUserAccount. Those it would refuse for good,
// because the organisation is deleted or the erasure is recorded, are left out.
func UnboundAccounts(ctx context.Context, db *sql.DB, stateDir, issuer string) ([]UnboundAccount, error) {
	schema, _, err := dbbackend.SchemaName(filepath.Join(stateDir, volumes.File))
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT a.id, s.org_id FROM "`+schema+`".accounts a
 JOIN subject_orgs s ON s.issuer = a.issuer AND s.subject = a.subject
 WHERE a.issuer = ? AND NOT EXISTS (SELECT 1 FROM user_orgs u WHERE u.user_id = a.id)
 AND NOT EXISTS (SELECT 1 FROM orgs o WHERE o.id = s.org_id AND o.status = 'deleted')
 AND NOT EXISTS (SELECT 1 FROM org_purges p WHERE p.org_id = s.org_id AND p.subject IN ('', a.subject))
 ORDER BY a.id`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnboundAccount
	for rows.Next() {
		var a UnboundAccount
		if err := rows.Scan(&a.User, &a.Org); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
