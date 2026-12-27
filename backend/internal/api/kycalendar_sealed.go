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

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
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
	claim       state.SealedSend    // valid once claimed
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
	"not_confirmed":         "an earlier attempt may have been sent; it is not sent again",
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
		// Seen is not sent: the claim of the message ID decides.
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
	if sealed != nil && sealed.claimed {
		s.endClaim(sealed.claim, f)
	}
	if f == nil {
		s.logger.Info("kycalendar sealed send completed", "event_id", ev.ID)
		writeJSON(w, http.StatusAccepted, map[string]any{"outcome": "sent"})
		return
	}
	if !f.keep {
		s.kycal.Forget(ev.ID)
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
	claim := state.SealedSend{MessageID: state.KyCalendarClaim(u.ID, sealed.mail.MessageID), UserID: u.ID, Mailbox: sealed.mailbox, Job: sealed.job, ExpiresAt: sealed.mail.Expires}
	job, f := s.claimSend(ctx, claim)
	if f != nil {
		return f
	}
	claim.Job = job
	sealed.job, sealed.claim, sealed.claimed = job, claim, true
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

const (
	sealedSweepInterval = 5 * time.Minute
	sealedSweepPage     = 500
	kypulseClaimFor     = 24 * time.Hour
	// A claim stays this long past its end. The servers' clocks differ a little: without it one
	// would drop the claim while another still takes a late repeat for in time, and sends again.
	claimKeptPast = 5 * time.Minute
)

// sweepSealedSends looks once at every send whose time is over, so none that can't end now, however
// many there are, keeps another from ending.
func (s *Server) sweepSealedSends(ctx context.Context, now time.Time) {
	var last state.SealedSend
	for ctx.Err() == nil {
		rows, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), last, sealedSweepPage)
		if err != nil {
			s.logger.Error("kycalendar sealed sweep deferred", "error", "storage unavailable")
			return
		}
		s.sweepSealedPage(ctx, rows, now)
		if len(rows) < sealedSweepPage {
			return
		}
		last = rows[len(rows)-1].SealedSend
	}
}

func (s *Server) sweepSealedPage(ctx context.Context, rows []state.CalendarSend, now time.Time) {
	for _, row := range rows {
		if row.Job != "" && (row.Event != "" || row.State != "") {
			s.endCalendarSend(ctx, row, now)
			continue
		}
		done := row.Mailbox == "" // also a kept end of version 2
		if !done && row.KyPulse() {
			// The job ends by itself. Its claim stays while it may still deliver, and at least the
			// day it was made for: KyPulse repeats an alert for about 40 seconds.
			_, open, err := s.nativeOutbound().Progress(ctx, row.Mailbox, row.Job)
			if err != nil { // nothing is known, so nothing changes; the next sweep asks again
				s.logger.Error("kypulse claim not checked", "correlation_id", row.Job, "error", "mailbox storage unavailable")
				continue
			}
			if done = !open; !done {
				if _, err := s.globalStore.MoveSealedSend(ctx, row.SealedSend, row.Job, now.Add(kypulseClaimFor).Unix()); err != nil {
					s.logger.Error("kypulse claim not postponed", "correlation_id", row.Job)
				}
				continue
			}
		} else if !done {
			var err error
			if _, done, err = s.nativeOutbound().Expire(ctx, row.Mailbox, row.Job, now); err != nil {
				s.logger.Error("kycalendar sealed job not expired yet", "correlation_id", row.Job)
			}
		}
		if done && now.Unix() >= row.ExpiresAt+int64(claimKeptPast/time.Second) {
			if err := s.globalStore.ForgetSealedSend(ctx, row.SealedSend); err != nil {
				s.logger.Error("kycalendar sealed row not deleted", "correlation_id", row.Job)
			}
		}
	}
}

// errDuplicate answers a send that an earlier attempt handed over: the relay took it, or it is in
// the outbox, which finishes it. errNotConfirmed answers one that may have gone out, or not: it
// is not sent again, and the caller must not take it for sent.
var (
	errDuplicate    = &itipRefusal{status: http.StatusOK, code: "duplicate", keep: true}
	errNotConfirmed = &itipRefusal{status: http.StatusConflict, code: "not_confirmed", msg: sealedText["not_confirmed"], keep: true}
)

// claimSend takes claim's message ID for one send and returns the outbox job to send it under.
// An earlier claim of the ID isn't proof of a send: its process may have stopped before it handed
// anything over. For a native mailbox the outbox knows. If the job isn't there, this attempt goes
// on under the same job ID, so an earlier one still running can't send a second copy: the outbox
// takes an ID once. Without an outbox (IMAP) nobody knows.
func (s *Server) claimSend(ctx context.Context, claim state.SealedSend) (job string, f *itipRefusal) {
	prior, fresh, err := s.globalStore.ClaimSealedSend(ctx, claim)
	switch {
	case err != nil:
		if claim.Mailbox == "" { // may be stored; for a native mailbox the retry asks the outbox
			dbbackend.Owe(func(ctx context.Context) error {
				return s.globalStore.ForgetSealedSend(ctx, claim)
			})
		}
		return "", errUnavailable
	case fresh:
		return claim.Job, nil
	case prior.Job == "":
		return "", errDuplicate
	case prior.Mailbox == "" || prior.Mailbox != claim.Mailbox:
		return "", errNotConfirmed
	}
	progress, _, err := s.nativeOutbound().Progress(ctx, prior.Mailbox, prior.Job)
	switch {
	case err != nil:
		return "", errUnavailable
	case progress == "":
		job = prior.Job
	case progress == "submitting":
		return "", errUnavailable // being sent right now: the next request sees how it went
	case progress == "uncertain":
		return "", errNotConfirmed
	case progress != "failed":
		return "", errDuplicate
	default:
		job = claim.Job // every delivery failed for good: a new attempt, under a new job
	}
	if s.beforeClaimMove != nil {
		s.beforeClaimMove()
	}
	if moved, err := s.globalStore.MoveSealedSend(ctx, prior, job, claim.ExpiresAt); err != nil || !moved {
		return "", errUnavailable // another request took it up, or the sweep took it; the next one sees which
	}
	return job, nil
}

// endClaim records what became of an IMAP send, f as it was answered: handed over, or refused
// before anything could go out, which frees the ID. In between it stays not confirmed. A native
// send needs none of it: the outbox knows.
func (s *Server) endClaim(claim state.SealedSend, f *itipRefusal) {
	if claim.Mailbox != "" || f != nil && f.keep {
		return
	}
	dbbackend.Owe(func(ctx context.Context) error {
		if f != nil {
			return s.globalStore.ForgetSealedSend(ctx, claim)
		}
		_, err := s.globalStore.MoveSealedSend(ctx, claim, "", claim.ExpiresAt)
		return err
	})
}
