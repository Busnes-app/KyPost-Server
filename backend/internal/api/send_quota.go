package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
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
	a := sendadmit.Admitter{Store: s.globalStore, Tenancy: s.tenancy, StaffOrg: s.staffOrg}
	if s.multiTenant() {
		a.LocalDomains = s.nativeDomains.InternalSendDomains()
	}
	return a
}

// chargeSend counts one message to recipients against the user's quota and
// its org's ceiling (sendadmit). id keeps a retried send from being charged
// twice. It fails closed: without the ledger nothing is sent.
func (s *Server) chargeSend(ctx context.Context, id, userID string, recipients []string, now time.Time, deferHostedNative ...bool) (time.Duration, error) {
	if s.globalStore == nil {
		return 0, errSendQuotaUnavailable
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return 0, err
	}
	a := s.sendAdmitter()
	a.CheckOnly = len(deferHostedNative) == 1 && deferHostedNative[0] && s.multiTenant() && u.NativeMailboxSource != ""
	return a.Admit(ctx, id, u, recipients, s.installSendQuota(), now)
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
	wait, err := s.chargeSend(ctx, id, userID, recipients, time.Now(), true)
	if err == nil {
		return true
	}
	s.writeSendRefusal(w, userID, wait, err)
	return false
}

func (s *Server) writeSendRefusal(w http.ResponseWriter, userID string, wait time.Duration, err error) {
	var suppressed *state.SuppressedError
	var external *tenancy.ExternalSendError
	switch {
	case errors.Is(err, state.ErrSendQuota):
		s.logger.Warn("sending quota reached", "user_id", userID)
		seconds, reason := int(wait.Seconds()), "sending quota reached"
		if errors.Is(err, state.ErrNewDomainQuota) {
			reason = err.Error()
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":             fmt.Sprintf("%s; try again in about %d minutes", reason, (seconds+59)/60),
			"retryAfterSeconds": seconds,
		})
	case errors.As(err, &external):
		s.writeExternalSendRefusal(w, external)
	case errors.Is(err, tenancy.ErrMessageRecipientLimit):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
	case errors.Is(err, state.ErrSendTooLarge):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
	case errors.Is(err, state.ErrSendPaused):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
	case errors.As(err, &suppressed):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "suppressed": suppressed.Addresses})
	case errors.Is(err, users.ErrNotFound):
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	case errors.Is(err, tenancy.ErrStale): // an out-of-date organisation cache: try again
		writeUnavailable(w)
	case errors.Is(err, tenancy.ErrNotServed):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sending is paused for this account"})
	default:
		s.logger.Error("sending quota check failed", "error", err.Error())
		http.Error(w, "sending unavailable; retry later", http.StatusServiceUnavailable)
	}
}

func (s *Server) recipientLimit() int {
	if s.multiTenant() {
		return tenancy.HostedRecipientLimit
	}
	return maxRecipientsPerSend
}

// Scheduling never freezes a message that payment or message policy refuses.
// Quotas are still charged only at dispatch, and IP-only holds stay in the outbox.
func (s *Server) preflightHostedRecipients(w http.ResponseWriter, r *http.Request, recipients []string) bool {
	if !s.multiTenant() {
		return true
	}
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	if err := s.orgServe(r.Context(), ac.OrgID); err != nil {
		if errors.Is(err, tenancy.ErrNotServed) && !errors.Is(err, tenancy.ErrStale) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sending is paused for this account"})
		} else {
			writeUnavailable(w)
		}
		return false
	}
	_, _, err := s.orgGate().CheckExternal(r.Context(), ac.OrgID, recipients, s.nativeDomains.InternalSendDomains(), time.Now())
	var external *tenancy.ExternalSendError
	switch {
	case err == nil:
		return true
	case errors.As(err, &external):
		s.writeExternalSendRefusal(w, external)
	case errors.Is(err, tenancy.ErrMessageRecipientLimit):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sending unavailable; retry later"})
	}
	return false
}

func (s *Server) writeExternalSendRefusal(w http.ResponseWriter, external *tenancy.ExternalSendError) {
	failures := make([]map[string]string, 0, len(external.Recipients))
	for _, recipient := range external.Recipients {
		failures = append(failures, map[string]string{"recipient": recipient, "error": external.Error()})
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": external.Error(), "code": "external_send_blocked", "recipientErrors": failures, "billingUrl": s.externalSendBillingURL()})
}

// Billing is a separate service; these are its fixed public portal origins,
// never a client-provided return URL or an entitlement source.
func (s *Server) externalSendBillingURL() string {
	if s.ssoStore != nil {
		switch strings.TrimRight(s.ssoStore.Load().IssuerURL, "/") {
		case "https://id.staging.zentri.me", "https://id.staging.krotri.app":
			return "https://billing.staging.krotri.app/billing"
		}
	}
	return "https://billing.krotri.app/billing"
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
