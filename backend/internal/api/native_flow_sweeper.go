package api

import (
	"context"
	"time"
)

// nativeFlowSweep is how often lapsed native sign-in flows are reclaimed without waiting for
// the next start, and the live api replica count behind the aggregate shares is refreshed.
const nativeFlowSweep = time.Minute

// StartNativeFlowSweeper runs in every api process: each minute it drops this replica's
// expired ledger entries and, on PostgreSQL, refreshes the live api replica count that
// divides the aggregate quotas. Call once after NewServer.
func (s *Server) StartNativeFlowSweeper(ctx context.Context) {
	s.refreshNativeReplicas(ctx)
	ticker := time.NewTicker(nativeFlowSweep)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.nativeFlows.sweep(time.Now())
			s.refreshNativeReplicas(ctx)
		}
	}
}

// refreshNativeReplicas keeps the last count when the query fails, and never goes below one.
func (s *Server) refreshNativeReplicas(ctx context.Context) {
	if s.shared == nil {
		return
	}
	n, err := s.shared.LiveInstanceCount(ctx, "api")
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Error("live api replica count failed", "error", err.Error())
		}
		return
	}
	s.nativeReplicas.Store(int32(max(n, 1)))
}

// StartNativeFlowRowSweeper deletes expired sso_native_flows rows each minute, so a lapsed
// sign-in leaves nothing stored once nobody starts another. It runs on the api-sweepers owner.
func (s *Server) StartNativeFlowRowSweeper(ctx context.Context) {
	ticker := time.NewTicker(nativeFlowSweep)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			store := s.nativeFlowStore()
			if store == nil {
				continue
			}
			if err := store.PruneExpiredNativeFlows(ctx, time.Now()); err != nil && ctx.Err() == nil {
				s.logger.Error("native sign-in flow sweep failed", "error", err.Error())
			}
		}
	}
}
