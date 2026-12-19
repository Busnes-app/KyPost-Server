package api

import (
	"context"
	"time"
)

// StartNativeFlowRowSweeper deletes expired legacy sso_native_flows rows each minute. New flows
// store nothing (the state is sealed); rows come only from replicas older than that during a
// rolling deploy and lapse within the 18-minute flow TTL. It runs on the api-sweepers owner.
func (s *Server) StartNativeFlowRowSweeper(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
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
