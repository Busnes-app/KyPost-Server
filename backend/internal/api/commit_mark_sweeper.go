package api

import (
	"context"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// StartCommitMarkSweeper deletes the marks that settled commits left (pgdialect.Settled) once
// nobody asks for them any more. It runs on the api-sweepers owner.
func (s *Server) StartCommitMarkSweeper(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		if err := dbbackend.PruneCommitMarks(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("commit mark sweep failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
