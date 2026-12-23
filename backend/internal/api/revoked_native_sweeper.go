package api

import (
	"context"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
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
			s.releaseGoneDevices(ctx, store)
			if err := store.PruneExpiredRevokedNativeDevices(ctx, time.Now()); err != nil && ctx.Err() == nil {
				s.logger.Error("revoked native device sweep failed", "error", err.Error())
			}
		}
	}
}

// releaseGoneDevices lets a tombstone lapse like any other once its device row is gone, however
// it went: a removal that stopped between the two leaves the row to its idle expiry, and its
// tombstone would otherwise never end or make room. One whose row is still there stays, since
// it alone keeps the removed device out.
func (s *Server) releaseGoneDevices(ctx context.Context, tombstones *state.Store) {
	kept, err := tombstones.RowLiveRevokedNativeDevices(ctx)
	for _, rec := range kept {
		var there bool
		if there, err = s.removedDeviceRowThere(rec); err == nil && !there {
			err = tombstones.ReleaseGoneNativeDevice(ctx, rec)
		}
		if err != nil {
			break // read again next time; until then it stays
		}
	}
	if err != nil && ctx.Err() == nil {
		s.logger.Error("tombstones of removed devices not checked", "error", err.Error())
	}
}

// removedDeviceRowThere reports whether the row rec was written for still exists. One paired
// again under the same ID has another secret.
func (s *Server) removedDeviceRowThere(rec state.RevokedNativeDevice) (bool, error) {
	if !s.userHasStateDB(rec.UserID) {
		return false, nil
	}
	store, err := s.userStore(rec.UserID)
	if err != nil {
		return true, err
	}
	dev, found, err := store.GetNativeDevice(rec.DeviceID)
	return found && dev.SecretHash == rec.SecretHash, err
}
