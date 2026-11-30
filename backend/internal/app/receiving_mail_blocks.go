package app

import (
	"context"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

func (r *receivingRuntime) pruneBlockCounts(ctx context.Context, logger *logging.Logger) {
	if err := r.holding.PruneMailBlockDays(ctx); err != nil && ctx.Err() == nil {
		logger.Error("sender block counts could not be pruned; reconcile receiving storage", "error", err.Error())
	}
}
