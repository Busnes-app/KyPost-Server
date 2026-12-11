package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func (s *Server) handleDirectFeedback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	reporters, err := config.DirectReporters()
	if err != nil {
		http.Error(w, "feedback policy unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(reporters) == 0 {
		http.NotFound(w, r)
		return
	}
	if s.feedbackOff(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(r.Body, directfeedback.MaxReport+1))
	if err != nil || len(raw) > directfeedback.MaxReport {
		http.Error(w, "invalid delivery report", http.StatusBadRequest)
		return
	}
	lookupTXT := net.DefaultResolver.LookupTXT
	if s.dnsResolver != nil {
		lookupTXT = s.dnsResolver.LookupTXT
	}
	d, kind, err := sso.ProcessDirectFeedback(ctx, s.globalStore, s.stateDir, raw, reporters, nil, lookupTXT)
	var denied sso.DirectReportDenied
	switch {
	case errors.Is(err, directfeedback.ErrReport):
		http.Error(w, "invalid delivery report", http.StatusBadRequest)
		return
	case errors.As(err, &denied):
		http.Error(w, denied.Error(), http.StatusForbidden)
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if d.UserID != "" {
		s.logger.Info("direct delivery feedback recorded", "task_id", "direct-feedback", "actor", "direct-reporter", "user_id", d.UserID, "target", d.UserID, "correlation_id", d.Job, "action", "record_feedback", "result", kind)
	}
	w.WriteHeader(http.StatusNoContent)
}
