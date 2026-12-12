package api

import (
	"context"
	"time"
)

// StartRevokedNativeDeviceSweeper drops lapsed native-device revocation tombstones, so
// the table shrinks even when nobody revokes a device. Call once after NewServer.
func (s *Server) StartRevokedNativeDeviceSweeper(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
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
			if err := store.PruneExpiredRevokedNativeDevices(ctx, time.Now()); err != nil && ctx.Err() == nil {
				s.logger.Error("revoked native device sweep failed", "error", err.Error())
			}
		}
	}
}
