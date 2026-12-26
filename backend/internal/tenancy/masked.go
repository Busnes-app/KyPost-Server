package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// DefaultMaskedPerOrg is an org's masked-address creations in any 24 hours when its
// quotas_json sets no maskedPerOrg (M D7): five members at the per-member rate of 20.
const DefaultMaskedPerOrg = 100

// ErrMaskedOrgQuota refuses a masked address past its org's creations a day.
var ErrMaskedOrgQuota = errors.New("your organisation has made as many of these addresses today as its plan allows")

// AdmitMaskedCreation records one masked-address creation for org unless org already
// made limit in the 24 hours before now. The check and the insert are one statement, under
// a per-org lock on PostgreSQL and SQLite's single writer, so concurrent creations by any
// members on any replica never pass the cap together.
// ponytail: a creation that then fails keeps its charge; the cap counts attempts.
func AdmitMaskedCreation(ctx context.Context, db *sql.DB, org string, limit int64, now time.Time) error {
	since := now.Add(-24 * time.Hour).Unix()
	key := pgdialect.MaskedOrg.Key(org)
	if _, err := db.ExecContext(pgdialect.ScopedWrite(ctx, key), `DELETE FROM masked_creations WHERE org_id = ? AND at <= ?`, org, since); err != nil {
		return err
	}
	res, err := db.ExecContext(pgdialect.ScopedWrite(ctx, key), dbbackend.SQL(
		`INSERT INTO masked_creations(org_id, at) SELECT ?1, ?2 WHERE (SELECT count(*) FROM masked_creations WHERE org_id = ?1 AND at > ?3) < ?4`,
		`INSERT INTO masked_creations(org_id, at) SELECT ?1::text, ?2::bigint WHERE (SELECT count(*) FROM masked_creations WHERE org_id = ?1 AND at > ?3::bigint) < ?4::bigint`),
		org, now.Unix(), since, limit)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return ErrMaskedOrgQuota
}
