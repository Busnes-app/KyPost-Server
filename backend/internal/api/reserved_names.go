package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func (s *Server) checkNativeName(ctx context.Context, org, address string) (string, error) {
	if !s.multiTenant() {
		return "", nil
	}
	canonical, err := sso.CanonicalNativeAddress(address)
	if err != nil {
		return "", err
	}
	target, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", tenancy.ErrNameCheck
	}
	dir := s.ssoStore.Load().NameCheckDirectory()
	return tenancy.CheckReservedNames(ctx, s.tenancy, s.cells, dir, org, target, []tenancy.NameClaim{{Field: "native_address", Value: canonical}})
}

func (s *Server) checkSendAsName(ctx context.Context, org string, a sendas.Alias) (string, error) {
	if !s.multiTenant() {
		return "", nil
	}
	dir := s.ssoStore.Load().NameCheckDirectory()
	return tenancy.CheckReservedNames(ctx, s.tenancy, s.cells, dir, org, a.ID, tenancy.SendAsNameClaims(a.Email, a.DisplayName))
}

func (s *Server) auditNameDecision(decision, action, target string) {
	if decision != "" {
		s.logger.Info("reserved name admission committed", "decision_id", decision, "action", action, "target", target)
	}
}

func writeNameRefusal(w http.ResponseWriter, err error) bool {
	var status int
	switch {
	case errors.Is(err, tenancy.ErrNameUnavailable):
		status = http.StatusConflict
	case errors.Is(err, tenancy.ErrNameCheck):
		status = http.StatusServiceUnavailable
	case errors.Is(err, tenancy.ErrInvalidName):
		status = http.StatusBadRequest
	default:
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]string{"error": "name_unavailable", "error_description": tenancy.NameUnavailableMessage})
	return true
}
