package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handleCalendarEnrolled is KyCalendar telling KyPost an account enrolled (contract section
// 4d): KyPost marks the account's held invitations due, and its next poll tick asks for the
// inbox key and delivers them. It takes no key from the request, so a forged or replayed call
// can only make KyPost ask sooner.
func (s *Server) handleCalendarEnrolled(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.kycal.Available() {
		writeITIP(w, http.StatusNotFound, "kycalendar_off", "KyCalendar is not configured on this server")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<12+1))
	if err != nil || len(body) > 1<<12 {
		writeITIP(w, http.StatusBadRequest, "bad_body", "request body unreadable or too large")
		return
	}
	ev, err := s.kycal.Verify(r, kycalendar.EventEnrolled, body)
	switch {
	case errors.Is(err, syncauth.ErrReplay):
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "duplicate"})
		return
	case errors.Is(err, syncauth.ErrReplayGuardFull):
		w.Header().Set("Retry-After", "5")
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "KyPost cannot check this request right now; retry")
		return
	case err != nil:
		writeITIP(w, http.StatusUnauthorized, "bad_signature", "Bad signature")
		return
	}
	var req struct {
		Sub    string `json:"sub"`
		Issuer string `json:"issuer"`
	}
	if json.Unmarshal(body, &req) != nil || req.Sub == "" || req.Issuer == "" {
		s.kycal.Forget(ev.ID)
		writeITIP(w, http.StatusBadRequest, "bad_body", "malformed request or missing fields")
		return
	}
	u, err := s.users.GetBySSOSubIssuer(req.Issuer, req.Sub)
	if err != nil && !errors.Is(err, users.ErrNotFound) && !errors.Is(err, users.ErrNativeAccountConflict) {
		s.kycal.Forget(ev.ID)
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "storage unavailable; retry later")
		return
	}
	if err != nil || !u.Active || u.SSOLinkRevokedAt != 0 || !s.peerOrgAdmit(body, u) {
		s.kycal.Forget(ev.ID)
		writeITIP(w, http.StatusNotFound, "no_user", "no active KyPost account for this subject")
		return
	}
	held, err := kycalendar.OpenDeferred(s.userStateDir(u.ID), u.ID, kycalendar.DeferredKeyPath()).MarkDue()
	if err != nil {
		s.kycal.Forget(ev.ID)
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "storage unavailable; retry later")
		return
	}
	if err := s.wantCalendarKey(r.Context(), u); err != nil {
		s.kycal.Forget(ev.ID)
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "storage unavailable; retry later")
		return
	}
	s.logger.Info("kycalendar enrollment received", "event_id", ev.ID, "user_id", u.ID)
	if !held {
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "none"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"outcome": "delivering"})
}

// wantCalendarKey has the main process ask for u's calendar key again, for the parts of mail still
// to arrive (multi mode).
func (s *Server) wantCalendarKey(ctx context.Context, u users.User) error {
	if s.tenancy == nil || u.OrgID == "" {
		return nil
	}
	h, err := s.openHolding()
	if err != nil || h == nil {
		return err
	}
	return errors.Join(h.WantCalendarKey(ctx, u.ID, u.OrgID), h.Close())
}

// forgetCalendarKey deletes the key kept for userID's calendar: nothing more is sealed to it.
func (s *Server) forgetCalendarKey(ctx context.Context, userID string) error {
	if s.tenancy == nil {
		return nil
	}
	h, err := s.openHolding()
	if err != nil || h == nil {
		return err
	}
	return errors.Join(h.SetCalendarKey(ctx, ingress.CalendarKey{Owner: userID}), h.Close())
}
