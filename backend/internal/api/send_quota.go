package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const reasonQuota = "your sending quota was reached"

var errSendQuotaUnavailable = errors.New("sending quota unavailable")

// installSendQuota is config.yaml's sendQuota, which config.MemberSendQuota reads.
func (s *Server) installSendQuota() config.SendQuota {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg.SendQuota
}

// sendAdmitter is the one send admission, shared with out-of-office replies.
func (s *Server) sendAdmitter() sendadmit.Admitter {
	return sendadmit.Admitter{Store: s.globalStore, Tenancy: s.tenancy, StaffOrg: s.staffOrg, SES: s.sesVerifier != nil}
}

// chargeSend counts one message to recipients against the user's quota and
// its org's ceiling (sendadmit). id keeps a retried send from being charged
// twice. It fails closed: without the ledger nothing is sent.
func (s *Server) chargeSend(ctx context.Context, id, userID string, recipients []string, now time.Time) (time.Duration, error) {
	if s.globalStore == nil {
		return 0, errSendQuotaUnavailable
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return 0, err
	}
	return s.sendAdmitter().Admit(ctx, id, u, recipients, s.installSendQuota(), now)
}

// admitSend charges an immediate send, answering the client itself when the
// send may not go out. A charged send that then fails still counts, so a
// failing relay cannot be hammered past the quota.
func (s *Server) admitSend(w http.ResponseWriter, ctx context.Context, userID string, recipients []string) bool {
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		http.Error(w, "sending unavailable; retry later", http.StatusServiceUnavailable)
		return false
	}
	wait, err := s.chargeSend(ctx, id, userID, recipients, time.Now())
	var suppressed *state.SuppressedError
	switch {
	case err == nil:
		return true
	case errors.Is(err, state.ErrSendQuota):
		s.logger.Warn("sending quota reached", "user_id", userID)
		seconds := int(wait.Seconds())
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":             fmt.Sprintf("sending quota reached; try again in about %d minutes", (seconds+59)/60),
			"retryAfterSeconds": seconds,
		})
	case errors.Is(err, state.ErrSendTooLarge):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
	case errors.Is(err, state.ErrSendPaused):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
	case errors.As(err, &suppressed):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "suppressed": suppressed.Addresses})
	case errors.Is(err, users.ErrNotFound):
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	case errors.Is(err, tenancy.ErrNotServed):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sending is paused for this account"})
	default:
		s.logger.Error("sending quota check failed", "error", err.Error())
		http.Error(w, "sending unavailable; retry later", http.StatusServiceUnavailable)
	}
	return false
}

// handleUserSendQuota sets or clears (null) one account's quota override.
func (s *Server) handleUserSendQuota(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SendQuota *config.SendQuota `json:"sendQuota"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.SendQuota != nil && !req.SendQuota.Valid() {
		http.Error(w, "sending quota limits must be greater than zero", http.StatusBadRequest)
		return
	}
	if err := s.staffTarget(r, r.PathValue("id")); err != nil {
		writeUserStoreError(w, err)
		return
	}
	u, err := s.users.SetSendQuota(r.PathValue("id"), req.SendQuota)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	s.logger.Info("user send quota updated", "user_id", u.ID)
	writeJSON(w, http.StatusOK, u.Public())
}
