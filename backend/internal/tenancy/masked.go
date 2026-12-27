package tenancy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// DefaultMaskedPerOrg is an org's masked-address creations in any 24 hours when its
// quotas_json sets no maskedPerOrg (M D7): five members at the per-member rate of 20.
const DefaultMaskedPerOrg = 100

// MaskedOrgPerDay is the org's masked-address creations in any 24 hours.
func (q Quotas) MaskedOrgPerDay() int64 {
	if q.MaskedPerOrg != nil {
		return *q.MaskedPerOrg
	}
	return DefaultMaskedPerOrg
}

// ErrMaskedOrgQuota refuses a masked address past its org's creations a day.
var ErrMaskedOrgQuota = errors.New("your organisation has made as many of these addresses today as its plan allows")

// AdmitMaskedCreation records one masked-address creation for org unless org isn't served now
// (ServeErr), member refuses the org's quotas as they are now, or the org already made its
// MaskedOrgPerDay in the 24 hours before now. The checks, the count and the insert are one
// transaction, under a per-org lock on PostgreSQL and SQLite's single writer: concurrent creations
// by any members on any replica never pass the cap together, and an org switched off or given a
// lower cap before the commit gets nothing. A refusal records nothing.
// ponytail: a creation that then fails keeps its charge; the cap counts attempts.
func (g *Gate) AdmitMaskedCreation(ctx context.Context, org string, now time.Time, member func(Quotas) error) error {
	if g == nil || g.DB == nil || org == "" {
		return ErrNotServed
	}
	since := now.Add(-24 * time.Hour).Unix()
	tx, err := g.DB.BeginTx(pgdialect.ScopedWrite(ctx, pgdialect.MaskedOrg.Key(org)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if dbbackend.Postgres() {
		// Holds the org's row as it is until the commit.
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM orgs WHERE id = ? FOR SHARE`, org); err != nil {
			return err
		}
	}
	o, err := lookupOrg(ctx, tx, org)
	if err != nil {
		return err
	}
	if org != g.StaffOrg {
		if err := o.ServeErr(g.now()); err != nil {
			return err
		}
	}
	if err := member(o.Quotas); err != nil {
		return err
	}
	limit := o.Quotas.MaskedOrgPerDay()
	if _, err := tx.ExecContext(ctx, `DELETE FROM masked_creations WHERE org_id = ? AND at <= ?`, org, since); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, dbbackend.SQL(
		`INSERT INTO masked_creations(org_id, at) SELECT ?1, ?2 WHERE (SELECT count(*) FROM masked_creations WHERE org_id = ?1 AND at > ?3) < ?4`,
		`INSERT INTO masked_creations(org_id, at) SELECT ?1::text, ?2::bigint WHERE (SELECT count(*) FROM masked_creations WHERE org_id = ?1 AND at > ?3::bigint) < ?4::bigint`),
		org, now.Unix(), since, limit)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return fmt.Errorf("%w (%d per 24 hours); try again later", ErrMaskedOrgQuota, limit)
	}
	return tx.Commit()
}
