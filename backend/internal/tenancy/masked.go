package tenancy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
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

// ErrMaskedOrgHour refuses one past its org's share of the platform's creations an hour.
var ErrMaskedOrgHour = errors.New("your organisation has made many of these addresses in the last hour; try again later")

// ErrMaskedPlatform refuses one past config.MaskedCreationsPerHour.
var ErrMaskedPlatform = errors.New("too many new addresses are being made right now; try again later")

// maskedOrgShare is what one org may use of the platform's hourly limit, whatever its own
// quotas say: a fifth, so no org alone can stop the others from making addresses.
func maskedOrgShare(platform int64) int64 { return max(platform/5, 1) }

// AdmitMaskedCreation records one masked-address creation for org unless org isn't served now
// (ServeErr), member refuses the org's quotas as they are now, the org already made its
// MaskedOrgPerDay in the 24 hours or its maskedOrgShare in the hour before now, or all orgs
// together made config.MaskedCreationsPerHour in that hour. The checks, the counts and the insert
// are one transaction, under a per-org lock on PostgreSQL and SQLite's single writer: concurrent
// creations by any members on any replica never pass a cap together, and an org switched off or
// given a lower cap before the commit gets nothing. The platform's lock is taken last, so
// requests the org's own limits refuse never wait for it. A refusal records nothing.
// ponytail: a creation that then fails keeps its charge; the caps count attempts.
func (g *Gate) AdmitMaskedCreation(ctx context.Context, org string, now time.Time, member func(Quotas) error) error {
	if g == nil || g.DB == nil || org == "" {
		return ErrNotServed
	}
	perHour, err := config.MaskedCreationsPerHour.Get()
	if err != nil {
		return err
	}
	platform := int64(perHour)
	day, hour := now.Add(-24*time.Hour).Unix(), now.Add(-time.Hour).Unix()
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM masked_creations WHERE org_id = ? AND at <= ?`, org, day); err != nil {
		return err
	}
	var today, lastHour int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN at > ? THEN 1 END) FROM masked_creations WHERE org_id = ?`, hour, org).Scan(&today, &lastHour); err != nil {
		return err
	}
	if limit := o.Quotas.MaskedOrgPerDay(); today >= limit {
		return fmt.Errorf("%w (%d per 24 hours); try again later", ErrMaskedOrgQuota, limit)
	}
	if lastHour >= maskedOrgShare(platform) {
		return ErrMaskedOrgHour
	}
	if dbbackend.Postgres() {
		if err := pgdialect.LockWriteKey(ctx, tx, pgdialect.MaskedPlatform.Key()); err != nil {
			return err
		}
	}
	made, err := maskedCreationsSince(ctx, tx, hour)
	if err != nil {
		return err
	}
	if made >= platform {
		return ErrMaskedPlatform
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO masked_creations(org_id, at) VALUES(?, ?)`, org, now.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// MaskedUsage is how much of the platform's hourly limit all orgs together have used.
type MaskedUsage struct {
	LastHour int64 `json:"lastHour"`
	PerHour  int64 `json:"perHour"`
}

// MaskedCreations reads MaskedUsage for staff.
func (g *Gate) MaskedCreations(ctx context.Context) (MaskedUsage, error) {
	perHour, err := config.MaskedCreationsPerHour.Get()
	if err != nil {
		return MaskedUsage{}, err
	}
	n, err := maskedCreationsSince(ctx, g.DB, g.now().Add(-time.Hour).Unix())
	return MaskedUsage{LastHour: n, PerHour: int64(perHour)}, err
}

func maskedCreationsSince(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, since int64) (n int64, err error) {
	err = q.QueryRowContext(ctx, `SELECT count(*) FROM masked_creations WHERE at > ?`, since).Scan(&n)
	return n, err
}
