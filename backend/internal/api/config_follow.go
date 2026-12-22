package api

import (
	"context"
	"time"

	"github.com/Busnes-app/ky-primitives/netallow"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// followInterval is how often a PostgreSQL replica re-reads what another replica may have
// changed: config.yaml on the shared volume and the stored office networks.
const followInterval = 5 * time.Second

// StartConfigFollower keeps a PostgreSQL replica's settings in step with the others: the
// API's config reloads when config.yaml's identity changes, and the office networks follow
// the database. Every process runs it; SQLite has one API and does nothing.
func (s *Server) StartConfigFollower(ctx context.Context) {
	if s.shared == nil {
		return
	}
	t := time.NewTicker(followInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.followConfigContext(ctx)
		s.followExemptNetworks()
	}
}

func (s *Server) followConfig() { s.followConfigContext(context.Background()) }

// Config reads the body only on a new table revision or file identity. Values
// derived at startup and the server-owned VAPID material are carried over.
func (s *Server) followConfigContext(ctx context.Context) {
	s.cfgMu.RLock()
	previous := s.cfgStamp
	s.cfgMu.RUnlock()
	rev, table, err := vol.OpenDocument(s.configPath).TableRevision(ctx)
	stamp := fileIdentity{revision: rev, ok: err == nil}
	if !table {
		stamp = fileIdentityOf(s.configPath)
	}
	if stamp == previous || !stamp.ok {
		return
	}
	next, err := config.LoadContext(ctx, s.configPath)
	if err != nil {
		s.logger.Error("config.yaml changed but could not be read; keeping the settings in use", "error", err.Error())
		return
	}
	s.cfgMu.Lock()
	if s.cfgStamp != previous {
		s.cfgMu.Unlock()
		return
	}
	if next.Timezone == "" {
		next.Timezone = s.cfg.Timezone
	}
	if len(next.Labels.Allowlist) == 0 {
		next.Labels.Allowlist = s.cfg.Labels.Allowlist
	}
	next.Notifications = s.cfg.Notifications
	s.cfg, s.cfgStamp = next, stamp
	cb := s.onConfigUpdated
	s.cfgMu.Unlock()
	if cb != nil {
		cb(next)
	}
}

// followExemptNetworks rebuilds the office list when the stored networks changed.
func (s *Server) followExemptNetworks() {
	stored, err := s.storedExemptNetworks()
	if err != nil {
		return // keep the list in use; a later read retries
	}
	if s.exemptStored.Load() != nil && *s.exemptStored.Load() == stored {
		return
	}
	list, err := netallow.Parse(s.exemptNetworksEnv + "," + stored)
	if err != nil {
		list, _ = netallow.Parse(s.exemptNetworksEnv)
	}
	s.exemptNetworks.Store(list)
	s.exemptStored.Store(&stored)
}
