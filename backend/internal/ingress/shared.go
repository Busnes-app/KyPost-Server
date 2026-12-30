package ingress

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// PruneMailBlocksShared is PruneMailBlockDays on the shared_v2 layout (KyPost
// database redesign PR 3c): the runtime role's DELETE would reach only the
// rows of the capability it holds, so the tenant-wide expiry runs in
// kypost_ingress.sys_prune_mail_blocks, whose cutoffs are the database clock
// and the fixed 30-day window. No runtime path calls it until its area moves.
func PruneMailBlocksShared(ctx context.Context) (int64, error) {
	return pruneShared(ctx, `SELECT kypost_ingress.sys_prune_mail_blocks()`)
}

// PruneForwardJobsShared is PruneForwardJobs on the shared_v2 layout, through
// kypost_ingress.sys_prune_forward_jobs; it returns the jobs removed.
func PruneForwardJobsShared(ctx context.Context) (int64, error) {
	return pruneShared(ctx, `SELECT kypost_ingress.sys_prune_forward_jobs()`)
}

// ExpireAuditsShared deletes what is over its time in the shared layout's two
// ingress audits (kypost_ingress.sys_expire_audits): 24 hours for the sender
// blocks of an organization, 30 days for forwarding.
func ExpireAuditsShared(ctx context.Context) error {
	_, err := dbbackend.SweepBatches(ctx, 1000, `SELECT kypost_ingress.sys_expire_audits($1)`)
	return err
}

func pruneShared(ctx context.Context, q string) (n int64, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, q).Scan(&n)
	})
	return n, err
}
