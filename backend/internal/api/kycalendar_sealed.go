package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Sealed send (docs/calendar-sealed-send.md): KyCalendar hands KyPost an iMIP object the
// organizer's client sealed to KyPost's sending key. KyPost opens it in memory only to send
// it. No answer, log or error text carries anything from inside it.

// SetSealedKeys turns sealed send on with KyPost's sending keys. Startup-only; nil leaves it off.
func (s *Server) SetSealedKeys(k *kycalendar.SealedKeys) { s.sealedKeys = k }

// sealedITIP is one sealed send in flight.
type sealedITIP struct {
	sub, issuer string
	mail        kycalendar.SealedMail
	payload     []byte
	now         time.Time
	job         string // outbox job ID, and this attempt's claim token
	mailbox     string // native mailbox, "" for an IMAP send
	claimed     bool
	booking     *kycalendar.Booking // booking mail (section 5); nil for an iMIP object
}

// sealedText is the only text a sealed-send refusal carries: never the opened object's.
var sealedText = map[string]string{
	"bad_body":              "malformed request or missing fields",
	"sealed_off":            "this KyPost holds no sending key for that cell",
	"expired":               "the payload has expired",
	"no_user":               "no active KyPost account for this subject",
	"sending_off":           "the user has not let KyCalendar send from their mailbox",
	"no_mailbox":            "no outgoing mail server for this address",
	"bad_from":              "from is not the user's own address",
	"bad_seal":              "the payload does not open",
	"bad_ics":               "the opened object is not a valid iTIP message",
	"bad_booking":           "the payload is not this booking's mail",
	"bad_recipient":         "the sender or recipient does not match the object",
	"no_invitation":         "this mailbox holds no verified invitation for that event from that organizer",
	"external_send_blocked": "sending to outside addresses unlocks when the subscription starts",
	"rate_limited":          "the user's sending quota is reached",
	"too_many_recipients":   "more recipients than the user's quota allows",
	"suppressed":            "the recipient is on the user's suppression list",
	"send_paused":           "the user's sending is paused for review",
	"send_safety":           "outbound safety checks refused the message",
	"smtp_failed":           "the mail relay did not accept the message; retry later",
	"unavailable":           "storage unavailable; retry later",
}

func (s *Server) handleITIPSealed(w http.ResponseWriter, r *http.Request) {
	if s.multiTenant() {
		s.serveCalendarSend(w, r) // version 2 only
		return
	}
	s.serveSealed(w, r, kycalendar.EventSealed, s.parseSealed)
}

// handleBookingSealed is booking mail (section 5): the same route as sealed send, but KyPost
// writes the message from its booking template.
func (s *Server) handleBookingSealed(w http.ResponseWriter, r *http.Request) {
	s.serveSealed(w, r, kycalendar.EventBooking, s.parseBooking)
}

func (s *Server) serveSealed(w http.ResponseWriter, r *http.Request, eventType string, parse func(string, []byte) (*sealedITIP, *itipRefusal)) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.kycal.Available() {
		writeITIP(w, http.StatusNotFound, "kycalendar_off", "KyCalendar is not configured on this server")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxITIPRequestBytes+1))
	if err != nil || len(body) > maxITIPRequestBytes {
		writeITIP(w, http.StatusBadRequest, "bad_body", sealedText["bad_body"])
		return
	}
	ev, err := s.kycal.Verify(r, eventType, body)
	switch {
	case errors.Is(err, syncauth.ErrReplay):
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "duplicate"})
		return
	case errors.Is(err, syncauth.ErrReplayGuardFull):
		w.Header().Set("Retry-After", "5")
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "KyPost cannot check this request right now; retry")
		return
	case err != nil:
		s.logger.Info("kycalendar request refused", "reason", err.Error())
		writeITIP(w, http.StatusUnauthorized, "bad_signature", "Bad signature")
		return
	}
	sealed, f := parse(ev.ID, body)
	if f == nil {
		f = s.sendITIP(r.Context(), ev.ID, body, sealed)
	}
	if f == nil {
		s.logger.Info("kycalendar sealed send completed", "event_id", ev.ID)
		writeJSON(w, http.StatusAccepted, map[string]any{"outcome": "sent"})
		return
	}
	if !f.keep {
		s.kycal.Forget(ev.ID)
		if sealed != nil && sealed.claimed {
			if err := s.globalStore.ReleaseSealedSend(context.WithoutCancel(r.Context()), sealed.mail.MessageID, sealed.job); err != nil {
				s.logger.Error("kycalendar sealed claim not released", "event_id", ev.ID)
			}
		}
	}
	s.logger.Info("kycalendar sealed send refused", "event_id", ev.ID, "result", f.code)
	if f.code == "duplicate" {
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "duplicate"})
		return
	}
	if f.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
	}
	msg, ok := sealedText[f.code]
	if !ok {
		msg = "refused"
	}
	writeITIP(w, f.status, f.code, msg)
}

// parseSealed checks the body's shape, the cell and the expiry, before any account lookup.
func (s *Server) parseSealed(eventID string, body []byte) (*sealedITIP, *itipRefusal) {
	var req struct {
		kycalendar.SealedMail
		Sub    string `json:"sub"`
		Issuer string `json:"issuer"`
		Sealed []byte `json:"sealed"`
	}
	badBody := refuse(http.StatusBadRequest, "bad_body", "")
	if json.Unmarshal(body, &req) != nil || req.Sub == "" || req.Issuer == "" || len(req.Sealed) == 0 || !req.Valid() ||
		eventID != "kycal-sealed-"+req.MessageID {
		return nil, badBody
	}
	if !s.sealedKeys.Serves(req.Cell) || s.globalStore == nil {
		return nil, refuse(http.StatusNotFound, "sealed_off", "")
	}
	return s.sealedIn(req.Sub, req.Issuer, req.SealedMail, req.Sealed)
}

// parseBooking is parseSealed for booking mail: the strict body of section 5b.
func (s *Server) parseBooking(eventID string, body []byte) (*sealedITIP, *itipRefusal) {
	var req struct {
		kycalendar.SealedMail
		kycalendar.Booking
		Sub    string `json:"sub"`
		Issuer string `json:"issuer"`
		Sealed []byte `json:"sealed"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.More() || req.Sub == "" || req.Issuer == "" || len(req.Sealed) == 0 ||
		!req.ValidBooking(req.Booking) || eventID != "kycal-booking-"+req.MessageID {
		return nil, refuse(http.StatusBadRequest, "bad_body", "")
	}
	if !s.sealedKeys.Serves(req.Cell) || s.globalStore == nil {
		return nil, refuse(http.StatusNotFound, "sealed_off", "")
	}
	sealed, f := s.sealedIn(req.Sub, req.Issuer, req.SealedMail, req.Sealed)
	if sealed != nil {
		sealed.booking = &req.Booking
	}
	return sealed, f
}

// sealedIn checks the expiry and starts a sealed send.
func (s *Server) sealedIn(sub, issuer string, mail kycalendar.SealedMail, payload []byte) (*sealedITIP, *itipRefusal) {
	now := time.Now()
	switch {
	case time.Unix(mail.Expires, 0).After(now.Add(kycalendar.SealedMaxAhead)):
		return nil, refuse(http.StatusBadRequest, "bad_body", "")
	case now.Unix() >= mail.Expires:
		return nil, refuse(http.StatusGone, "expired", "")
	}
	job, err := fsutil.NewUUIDv4()
	if err != nil {
		return nil, errUnavailable
	}
	return &sealedITIP{sub: sub, issuer: issuer, mail: mail, payload: payload, now: now, job: job}, nil
}

// admitSealed runs after the object opened and matched the account: paid-before-external-send
// (multi-tenant: an org that hasn't paid sends only to Krotri), then the one-time claim of
// the message ID.
func (s *Server) admitSealed(ctx context.Context, u users.User, recipients []string, sealed *sealedITIP) *itipRefusal {
	if s.multiTenant() {
		if err := s.orgServe(ctx, u.OrgID); err != nil {
			return refuse(http.StatusServiceUnavailable, "unavailable", "")
		}
		if sealed.booking != nil { // booking mail names the cell's guest links: it must be the org's
			cell, err := tenancy.OrgCell(ctx, s.tenancy, u.OrgID, s.staffOrg, s.cells)
			if err != nil {
				return errUnavailable
			}
			if cell != sealed.mail.Cell {
				return refuse(http.StatusBadRequest, "bad_body", "")
			}
		}
		_, _, err := s.orgGate().CheckExternal(ctx, u.OrgID, recipients, s.nativeDomains.InternalSendDomains(), time.Now())
		var external *tenancy.ExternalSendError
		switch {
		case errors.As(err, &external):
			return refuse(http.StatusForbidden, "external_send_blocked", "")
		case err != nil:
			return errUnavailable
		}
	}
	fresh, err := s.globalStore.ClaimSealedSend(ctx, state.SealedSend{MessageID: sealed.mail.MessageID, UserID: u.ID, Mailbox: sealed.mailbox, Job: sealed.job, ExpiresAt: sealed.mail.Expires})
	switch {
	case err != nil:
		return errUnavailable
	case !fresh:
		f := refuse(http.StatusOK, "duplicate", "")
		f.keep = true // the earlier attempt's claim stays
		return f
	}
	sealed.claimed = true
	return nil
}

// StartSealedSendSweeper ends and compacts each sealed send's native job once its payload
// expired, whatever the job's state, then deletes the row. Runs on the api-sweepers owner.
func (s *Server) StartSealedSendSweeper(ctx context.Context) {
	// Not gated on the sending keys: with them unset (a rollback, a retired file) the jobs
	// already queued must still end at their expiry.
	if s.globalStore == nil {
		return
	}
	t := time.NewTicker(sealedSweepInterval)
	defer t.Stop()
	for {
		s.sweepSealedSends(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

const sealedSweepInterval = 5 * time.Minute

func (s *Server) sweepSealedSends(ctx context.Context, now time.Time) {
	rows, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), 500)
	if err != nil {
		s.logger.Error("kycalendar sealed sweep deferred", "error", "storage unavailable")
		return
	}
	for _, row := range rows {
		if row.Job != "" && (row.Event != "" || row.State != "") {
			s.endCalendarSend(ctx, row, now)
			continue
		}
		done := row.Mailbox == "" // also a kept end of version 2
		if !done {
			done, err = s.nativeOutbound().Expire(ctx, row.Mailbox, row.Job, now)
			if err != nil {
				s.logger.Error("kycalendar sealed job not expired yet", "correlation_id", row.Job)
			}
		}
		if done {
			if err := s.globalStore.ForgetSealedSend(ctx, row.MessageID); err != nil {
				s.logger.Error("kycalendar sealed row not deleted", "correlation_id", row.Job)
			}
		}
	}
}
