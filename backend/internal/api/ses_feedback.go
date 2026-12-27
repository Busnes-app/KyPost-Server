package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sesfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Feedback enforcement and management use the shared ledger, independently of
// notification transport. Only SNS intake requires SES configuration.

const maxSuppressedAddress = 320

// StartFeedbackSweeper expires feedback on idle cells too, on the elected API worker.
func (s *Server) StartFeedbackSweeper(ctx context.Context) {
	if s.globalStore == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.globalStore.SweepSES(ctx, time.Now().Unix()); err != nil && ctx.Err() == nil {
			s.logger.Warn("feedback retention sweep failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// SNS posts from many AWS addresses; one address gets a burst of 60, then
// 10 a second. Over it the answer is 503 with Retry-After, which SNS retries.
const (
	sesRateBurst        = 60
	sesRateRefillPerSec = 10
)

func (s *Server) withSESRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := s.sesLimiter.allow(s.limiterAddr(r)); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
			http.Error(w, "too many notifications; retry", http.StatusServiceUnavailable)
			return
		}
		next(w, r)
	}
}

func (s *Server) feedbackOff(w http.ResponseWriter) bool {
	if s.globalStore == nil {
		http.Error(w, "feedback ledger unavailable; retry", http.StatusServiceUnavailable)
		return true
	}
	return false
}

// sesEventID keys one recipient's outcome of one sent message, not the SNS
// envelope: the same bounce published twice (identity notifications and a
// configuration set on one topic) or replayed is recorded once.
func sesEventID(messageID string, e sesfeedback.Event) string {
	return messageID + ":" + e.Kind + ":" + strings.ToLower(strings.TrimSpace(e.Address))
}

// handleSESNotification is the SNS subscription endpoint. The signed body is
// its only credential: topic, freshness, signature and certificate host are
// all checked by the verifier before anything is read or done.
func (s *Server) handleSESNotification(w http.ResponseWriter, r *http.Request) {
	if s.sesVerifier == nil {
		http.NotFound(w, r)
		return
	}
	if s.feedbackOff(w) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, sesfeedback.MaxBody+1))
	if err != nil || len(body) > sesfeedback.MaxBody {
		http.Error(w, "invalid notification", http.StatusBadRequest)
		return
	}
	m, err := s.sesVerifier.VerifySNS(r.Context(), body)
	switch {
	case errors.Is(err, sesfeedback.ErrCertUnavailable):
		// SNS retries a 5xx; a 403 would drop a genuine notification for good.
		s.logger.Warn("sns message deferred", "task_id", "ses-feedback", "result", "certificate_unavailable")
		http.Error(w, "signing certificate unavailable; retry", http.StatusServiceUnavailable)
		return
	case errors.Is(err, sesfeedback.ErrSignature):
		s.logger.Warn("sns message refused", "task_id", "ses-feedback", "result", "bad_signature")
		http.Error(w, "signature not verified", http.StatusForbidden)
		return
	case err != nil:
		s.logger.Warn("sns message refused", "task_id", "ses-feedback", "result", "invalid")
		http.Error(w, "invalid notification", http.StatusBadRequest)
		return
	}
	switch m.Type {
	case "SubscriptionConfirmation":
		if err := s.sesVerifier.Confirm(r.Context(), m); err != nil {
			s.logger.Error("sns subscription not confirmed", "task_id", "ses-feedback", "correlation_id", m.MessageID)
			http.Error(w, "subscription not confirmed", http.StatusBadGateway)
			return
		}
		s.logger.Info("sns subscription confirmed", "task_id", "ses-feedback", "correlation_id", m.MessageID)
	case "UnsubscribeConfirmation":
		s.logger.Warn("sns subscription removed", "task_id", "ses-feedback", "correlation_id", m.MessageID)
	default:
		held, err := s.applySESNotice(r, m)
		if err != nil {
			s.logger.Error("ses notification not recorded", "task_id", "ses-feedback", "correlation_id", m.MessageID, "error", err.Error())
			http.Error(w, "notification not recorded; retry", http.StatusServiceUnavailable)
			return
		}
		if held {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

// applySESNotice records a verified notification's bounces and complaints
// against the account that sent the message, then re-evaluates its rates.
// It reports whether any events were held pending the message ID mapping.
func (s *Server) applySESNotice(r *http.Request, m sesfeedback.Message) (bool, error) {
	notice, err := sesfeedback.ParseNotice(m.Message)
	if err != nil || len(notice.Events) == 0 {
		return false, nil // signed by AWS but not a bounce or complaint: nothing to do
	}
	if !s.sesVerifier.Ours(notice) {
		// Another cell's mail (owner D4), or an identity notification: never stored.
		s.logger.Warn("ses notification dropped", "task_id", "ses-feedback", "correlation_id", m.MessageID, "result", "foreign_configuration_set")
		return false, nil
	}
	ctx := r.Context()
	userID, orgID, err := s.globalStore.SESMessageAccount(ctx, notice.MessageID)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	if userID == "" {
		// This cell's mail that beat its mapping: held for an hour, applied
		// if RecordSESMessage follows.
		var held bool
		for _, e := range notice.Events {
			if len(e.Address) <= maxSuppressedAddress {
				waiting, err := s.globalStore.HoldSESEvent(ctx, sesEventID(notice.MessageID, e), notice.MessageID, e.Kind, e.Address, now)
				if err != nil {
					return false, err
				}
				held = held || waiting
			}
		}
		if held {
			s.logger.Info("ses notification held for mapping", "task_id", "ses-feedback", "correlation_id", m.MessageID)
		}
		return held, nil
	}
	counted := false
	for _, e := range notice.Events {
		if len(e.Address) > maxSuppressedAddress {
			continue
		}
		added, err := s.globalStore.RecordSESEvent(ctx, sesEventID(notice.MessageID, e), userID, notice.MessageID, e.Kind, e.Address, now)
		if err != nil {
			return false, err
		}
		counted = counted || added && (e.Kind == state.SESHard || e.Kind == state.SESComplaint)
	}
	s.logger.Info("ses notification recorded", "task_id", "ses-feedback", "user_id", userID, "correlation_id", m.MessageID, "result", strconv.Itoa(len(notice.Events)))
	if !counted {
		return false, nil
	}
	scope, reason, err := s.globalStore.EvaluateSESPause(ctx, userID, orgID, now)
	if _, ok := state.PausedDomain(scope); ok {
		scope = "domain" // the pause list names it, the log does not
	}
	if scope != "" {
		s.logger.Warn("sending paused for review", "task_id", "ses-feedback", "user_id", userID, "target", scope, "action", "send_pause", "result", reason)
	}
	return false, err
}

// handleOwnSuppressions lists the caller's suppression list.
func (s *Server) handleOwnSuppressions(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	ac, _ := authFromContext(r)
	list, err := s.globalStore.Suppressions(r.Context(), ac.UserID, time.Now().Unix())
	if err != nil {
		http.Error(w, "suppression list unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suppressions": list})
}

// handleOwnSuppressionRemove removes one of the caller's bounce entries.
func (s *Server) handleOwnSuppressionRemove(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	ac, _ := authFromContext(r)
	s.removeSuppression(w, r, ac.UserID, r.PathValue("address"), false)
}

// handleUserSuppressionRemove is staff removing any entry, complaints included.
func (s *Server) handleUserSuppressionRemove(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	var body struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Address == "" { // bounded by withActionDigest
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	s.removeSuppression(w, r, id, body.Address, true)
}

func (s *Server) removeSuppression(w http.ResponseWriter, r *http.Request, userID, address string, staff bool) {
	ac, _ := authFromContext(r)
	result := "removed"
	err := s.globalStore.RemoveSuppression(r.Context(), userID, address, staff)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case errors.Is(err, state.ErrComplaintSuppression):
		result = "refused"
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
	case errors.Is(err, state.ErrSuppressionNotFound):
		result = "not_found"
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	default:
		result = "failed"
		http.Error(w, "suppression list unavailable", http.StatusServiceUnavailable)
	}
	s.logger.Info("suppression removal", "actor", ac.UserID, "task_id", "ses-feedback", "action", "remove_suppression", "target", userID, "result", result)
}

// handleSendPauses lists the paused accounts for staff review.
func (s *Server) handleSendPauses(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	list, err := s.globalStore.SendPauses(r.Context())
	if err != nil {
		http.Error(w, "send pauses unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pauses": list})
}

// handleSendPauseLift is staff lifting a pause after review: step-up confirmed
// and audited. Rates restart from the lift.
func (s *Server) handleSendPauseLift(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	id := r.PathValue("id")
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	s.liftSendPause(w, r, id, id)
}

// handleBreakerLift is platform staff lifting an org breaker
// ({"scope":"org","orgId":…}), a customer domain's ({"scope":"domain","domainId":…}, any
// binding of it) or the cell's ({"scope":"cell"}): step-up confirmed and audited, like an
// account lift.
func (s *Server) handleBreakerLift(w http.ResponseWriter, r *http.Request) {
	if s.feedbackOff(w) {
		return
	}
	var body struct {
		Scope    string `json:"scope"`
		OrgID    string `json:"orgId"`
		DomainID string `json:"domainId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil { // bounded by withActionDigest
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	switch {
	case body.Scope == "cell" && body.OrgID == "" && body.DomainID == "":
		s.liftSendPause(w, r, state.CellPauseKey, state.CellPauseKey)
	case body.Scope == "domain" && body.OrgID == "" && body.DomainID != "":
		s.liftDomainPause(w, r, body.DomainID)
	case body.Scope == "org" && body.OrgID != "" && body.DomainID == "":
		s.liftSendPause(w, r, state.OrgPauseKey(body.OrgID), state.OrgPauseKey(body.OrgID))
	default:
		http.Error(w, "invalid request", http.StatusBadRequest)
	}
}

func (s *Server) liftDomainPause(w http.ResponseWriter, r *http.Request, id string) {
	if s.customDomainsOff(w) {
		return
	}
	domain, err := s.domainKeeper().Name(r.Context(), id)
	switch {
	case errors.Is(err, tenancy.ErrDomainBinding):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	case err != nil:
		http.Error(w, "send pause unavailable", http.StatusServiceUnavailable)
	default:
		s.liftSendPause(w, r, state.DomainPauseKey(domain), "mail-domain:"+id)
	}
}

// liftSendPause lifts key's pause; the log names target.
func (s *Server) liftSendPause(w http.ResponseWriter, r *http.Request, key, target string) {
	ac, _ := authFromContext(r)
	result := "lifted"
	err := s.globalStore.LiftSendPause(r.Context(), key, ac.UserID, time.Now().Unix())
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case errors.Is(err, state.ErrNotPaused):
		result = "not_paused"
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	default:
		result = "failed"
		http.Error(w, "send pause unavailable", http.StatusServiceUnavailable)
	}
	s.logger.Info("send pause lift", "actor", ac.UserID, "task_id", "ses-feedback", "action", "lift_send_pause", "target", target, "result", result)
}
