package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// maxITIPRequestBytes bounds a send request: a 1 MiB object, JSON-escaped.
const maxITIPRequestBytes = 4 << 20

// SetKyCalendar pairs KyCalendar (docs/KYCALENDAR.md). Startup-only; nil or
// an unpaired Client leaves the feature off.
func (s *Server) SetKyCalendar(c *kycalendar.Client) { s.kycal = c }

// itipRefusal is a contract answer: KyCalendar records code.
type itipRefusal struct {
	status     int
	code, msg  string
	retryAfter int
	// keep leaves the event ID in the replay guard: something may have gone
	// out, so a retry must not send again.
	keep bool
}

func writeITIP(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "code": code})
}

// handleITIPSend mails an iTIP object for KyCalendar from the user's own
// mailbox. Signature only; every check below is a refusal KyCalendar records. Self-hosted only:
// a multi-tenant server takes the sealed route.
func (s *Server) handleITIPSend(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.multiTenant() || !s.kycal.Available() {
		writeITIP(w, http.StatusNotFound, "kycalendar_off", "KyCalendar is not configured on this server")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxITIPRequestBytes+1))
	if err != nil || len(body) > maxITIPRequestBytes {
		writeITIP(w, http.StatusBadRequest, "bad_body", "request body unreadable or too large")
		return
	}
	ev, err := s.kycal.Verify(r, kycalendar.EventSend, body)
	if errors.Is(err, syncauth.ErrReplay) {
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "duplicate"})
		return
	}
	if errors.Is(err, syncauth.ErrReplayGuardFull) {
		// The replay record could not decide: not a bad signature, retry later.
		w.Header().Set("Retry-After", "5")
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "KyPost cannot check this request right now; retry")
		return
	}
	if err != nil {
		s.logger.Info("kycalendar request refused", "reason", err.Error())
		writeITIP(w, http.StatusUnauthorized, "bad_signature", "Bad signature")
		return
	}
	if f := s.sendITIP(r.Context(), ev.ID, body, nil); f != nil {
		if !f.keep {
			s.kycal.Forget(ev.ID)
		}
		if f.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
		}
		s.logger.Info("kycalendar send refused", "event_id", ev.ID, "result", f.code)
		writeITIP(w, f.status, f.code, f.msg)
		return
	}
	s.logger.Info("kycalendar send completed", "event_id", ev.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{"outcome": "sent"})
}

func refuse(status int, code, msg string) *itipRefusal {
	return &itipRefusal{status: status, code: code, msg: msg}
}

var errUnavailable = refuse(http.StatusServiceUnavailable, "unavailable", "storage unavailable; retry later")

// calendarPerson is whom a KyCalendar call is about.
type calendarPerson struct{ Issuer, Sub string }

// calendarUser is who's account, once it belongs to the organisation that body names. With the
// sending_off refusal the account is valid too.
func (s *Server) calendarUser(body []byte, who calendarPerson) (users.User, config.UserSettings, *itipRefusal) {
	noUser := refuse(http.StatusNotFound, "no_user", "no active KyPost account for this subject")
	u, err := s.users.GetBySSOSubIssuer(who.Issuer, who.Sub)
	switch {
	case errors.Is(err, users.ErrNotFound) || errors.Is(err, users.ErrNativeAccountConflict):
		return users.User{}, config.UserSettings{}, noUser
	case err != nil:
		return users.User{}, config.UserSettings{}, errUnavailable
	// Dedicated administrator identities have no mailbox in native mode.
	case !u.Active || u.Paused || u.SSOLinkRevokedAt != 0 || s.nativeMail && u.Role == users.RoleAdmin || !s.peerOrgAdmit(body, u):
		return users.User{}, config.UserSettings{}, noUser
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(u.ID))
	if err != nil {
		return users.User{}, config.UserSettings{}, errUnavailable
	}
	if !settings.KyCalendarOn(s.kycal.DefaultOn()) {
		return u, settings, refuse(http.StatusConflict, "sending_off", "the user has not let KyCalendar send from their mailbox")
	}
	return u, settings, nil
}

// sendITIP sends KyCalendar's iTIP object, or with sealed set, the object sealed opens to
// (sealed send, docs/calendar-sealed-send.md): then no Sent copy is filed, the native job
// expires with the payload, and the message ID is claimed once.
func (s *Server) sendITIP(ctx context.Context, eventID string, body []byte, sealed *sealedITIP) *itipRefusal {
	var req struct {
		Sub        string   `json:"sub"`
		Issuer     string   `json:"issuer"`
		From       string   `json:"from"`
		Recipients []string `json:"recipients"`
		Method     string   `json:"method"`
		ICS        string   `json:"ics"`
	}
	if sealed != nil {
		req.Sub, req.Issuer, req.From, req.Method = sealed.sub, sealed.issuer, sealed.mail.From, sealed.mail.Method
		req.Recipients = []string{sealed.mail.Recipient}
	} else if json.Unmarshal(body, &req) != nil || req.Sub == "" || req.Issuer == "" || req.From == "" || req.ICS == "" ||
		len(req.Recipients) == 0 || len(req.Recipients) > maxRecipientsPerSend {
		return refuse(http.StatusBadRequest, "bad_body", "malformed request or missing fields")
	}
	if req.Method != "REQUEST" && req.Method != "CANCEL" && req.Method != "REPLY" {
		return refuse(http.StatusBadRequest, "bad_body", "method must be REQUEST, CANCEL or REPLY")
	}
	var recipients []string
	for _, raw := range req.Recipients {
		a, err := mail.ParseAddress(raw)
		if err != nil || a.Name != "" || a.Address != strings.TrimSpace(raw) {
			return refuse(http.StatusBadRequest, "bad_body", "recipients must be bare addresses")
		}
		if addr := strings.ToLower(a.Address); !slices.Contains(recipients, addr) {
			recipients = append(recipients, addr)
		}
	}

	u, settings, f := s.calendarUser(body, calendarPerson{req.Issuer, req.Sub})
	if f != nil {
		return f
	}
	// deliver sends the built message and files its Sent copy.
	var deliver func(wire, sent []byte) *itipRefusal
	var headerFrom, envelopeFrom string
	a, native, err := s.nativeMailboxAssignment(ctx, u.ID, "")
	switch {
	case errors.Is(err, sso.ErrNativeAdministrator):
		return refuse(http.StatusNotFound, "no_user", "no active KyPost account for this subject")
	case errors.Is(err, sso.ErrNativeMailDisabled):
		return refuse(http.StatusConflict, "no_mailbox", "native mail is off on this server")
	case err != nil:
		return errUnavailable
	case native:
		envelopeFrom = strings.ToLower(strings.TrimSpace(req.From))
		headerFrom = envelopeFrom
		mailboxID, f := s.nativeITIPMailbox(ctx, u.ID, a, envelopeFrom)
		if f != nil {
			return f
		}
		if sealed != nil {
			sealed.mailbox = mailboxID
		}
		deliver = func(wire, sent []byte) *itipRefusal {
			if sealed != nil {
				return s.sendNativeITIPJob(ctx, "kycalendar", u, mailboxID, sealed.job, sealed.mail.Expires, envelopeFrom, recipients, wire, nil)
			}
			return s.sendNativeITIP(ctx, "kycalendar", u, mailboxID, "", envelopeFrom, recipients, wire, sent)
		}
	default:
		payload, exists, err := s.outboundMailConfig(u.ID)
		if err != nil {
			return errUnavailable
		}
		smtpHost, smtpPort, addr, err := mailmsg.ResolveSMTPTarget(payload)
		accountAddr := sanitizeHeaderValue(payload.Username)
		if !exists || err != nil || accountAddr == "" {
			return refuse(http.StatusConflict, "no_mailbox", "the user has no outgoing mail server configured")
		}
		var status int
		headerFrom, envelopeFrom, status, _ = s.resolveSendFrom(accountAddr, req.From, func() (*sendas.Store, error) {
			return s.userSendAsStore(u.ID)
		})
		if status == http.StatusInternalServerError {
			return errUnavailable
		}
		if status != 0 {
			return refuse(http.StatusConflict, "bad_from", "from is neither the account address nor a verified send-as alias")
		}
		deliver = func(wire, sent []byte) *itipRefusal {
			if err := mailmsg.SMTPDeliver(smtpHost, smtpPort, addr, payload.Username, payload.Password, envelopeFrom, recipients, wire); err != nil &&
				!errors.Is(err, mailmsg.ErrSMTPAcceptedThenFailed) {
				f := refuse(http.StatusServiceUnavailable, "smtp_failed", "the user's mail server did not accept the message; retry later")
				f.keep = errors.Is(err, mailmsg.ErrSMTPAcceptanceUncertain)
				return f
			}
			if sealed != nil {
				return nil // a sealed send keeps nothing, not even Sent
			}
			if mailClient, err := s.userMailClient(u.ID); err == nil {
				if err := mailClient.SaveSent(ctx, imapadapter.DraftMessage{To: recipients, Raw: sent}); err != nil {
					s.logger.Error("kycalendar send not saved to Sent", "event_id", eventID)
				}
			}
			return nil
		}
	}

	var booking *mailmsg.Message // the booking template's message (section 5c)
	switch {
	case sealed != nil && sealed.booking != nil:
		p, err := s.sealedKeys.OpenBooking(sealed.mail, *sealed.booking, sealed.payload, sealed.now)
		switch {
		case errors.Is(err, kycalendar.ErrSealed):
			return refuse(http.StatusUnprocessableEntity, "bad_seal", "the payload does not open")
		case err != nil || !s.sealedKeys.GuestLinkOK(sealed.mail.Cell, sealed.booking.GuestLink):
			return refuse(http.StatusUnprocessableEntity, "bad_booking", "")
		}
		m := kycalendar.RenderBooking(*sealed.booking, p, sealed.mail.From, sealed.mail.Recipient, time.Now())
		booking, req.ICS = &m, string(m.Calendar)
	case sealed != nil:
		plain, err := s.sealedKeys.Open(sealed.mail, sealed.payload, sealed.now)
		if err != nil {
			return refuse(http.StatusUnprocessableEntity, "bad_seal", "the payload does not open")
		}
		req.ICS = string(plain)
	}
	it, ics, err := mailmsg.ParseITIP(req.ICS, req.Method)
	if err != nil {
		return refuse(http.StatusUnprocessableEntity, "bad_ics", err.Error())
	}
	if o := settings.OutOfOffice; req.Method == "REPLY" && !s.oooRemoteCommentAllowed(o) {
		texts := []string{o.RemoteMessage}
		for _, t := range o.CalendarRemoteTexts {
			texts = append(texts, t.Text)
		}
		ics = stripRemoteOOOComment(ics, texts)
	}
	sender := strings.ToLower(envelopeFrom)
	allowed := it.Attendees
	if req.Method == "REPLY" {
		if !slices.Contains(it.Attendees, sender) {
			return refuse(http.StatusConflict, "bad_recipient", "from must be an ATTENDEE of the reply")
		}
		allowed = []string{it.Organizer}
	} else if it.Organizer != sender {
		return refuse(http.StatusConflict, "bad_recipient", "from must be the ORGANIZER")
	}
	for i, rcpt := range recipients {
		if !slices.Contains(allowed, rcpt) {
			return refuse(http.StatusConflict, "bad_recipient", "every recipient must be named by the object")
		}
		if clean, err := asciiAddress(rcpt); err == nil && s.multiTenant() {
			recipients[i] = clean // one that can't be converted is refused below as one without a key
		}
	}
	if req.Method == "REPLY" {
		seen, err := kycalendar.OpenInvitations(s.userStateDir(u.ID)).Has(it.UID, it.Organizer)
		if err != nil {
			return errUnavailable
		}
		if !seen {
			return refuse(http.StatusConflict, "no_invitation", "this mailbox holds no verified invitation for that event from that organizer")
		}
	}

	if sealed != nil {
		if f := s.admitSealed(ctx, u, recipients, sealed); f != nil {
			return f
		}
	}
	// Keyed by the event ID, so a retry of a lost answer is charged once.
	wait, err := s.chargeSend(ctx, "kycalendar:"+u.ID+":"+eventID, u.ID, recipients, time.Now(), true)
	switch {
	case errors.Is(err, state.ErrSendQuota):
		f := refuse(http.StatusTooManyRequests, "rate_limited", "the user's sending quota is reached")
		f.retryAfter = max(1, int(wait.Seconds()))
		return f
	case errors.Is(err, state.ErrSendTooLarge):
		return refuse(http.StatusUnprocessableEntity, "too_many_recipients", "more recipients than the user's daily quota")
	case errors.Is(err, state.ErrSendPaused):
		return refuse(http.StatusForbidden, "send_paused", "the user's sending is paused for review")
	case errors.As(err, new(*state.SuppressedError)):
		return refuse(http.StatusUnprocessableEntity, "suppressed", "a recipient is on the user's suppression list")
	case err != nil:
		return errUnavailable
	}

	m := mailmsg.Message{
		From:           headerFrom,
		To:             recipients,
		Subject:        mailmsg.ITIPSubject(it),
		Body:           itipBody[req.Method],
		Calendar:       ics,
		CalendarMethod: req.Method,
	}
	if booking != nil {
		m = *booking
	}
	wire, sent, _ := composeSend(m, nil)
	return deliver(wire, sent)
}

// nativeITIPMailbox picks the user's native mailbox that owns from as an
// active address: the primary, or an extra one admitted for this user.
func (s *Server) nativeITIPMailbox(ctx context.Context, userID string, primary sso.NativeAssignment, from string) (string, *itipRefusal) {
	relay, exists, err := mailmsg.ReadDomainRelay(filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"))
	noRelay := refuse(http.StatusConflict, "no_mailbox", "no outgoing relay is configured for this address's domain")
	if sso.Temporary(err) {
		return "", errUnavailable
	}
	if err != nil || !exists {
		return "", noRelay
	}
	badFrom := refuse(http.StatusConflict, "bad_from", "from is not an active address of the user's mailbox")
	mailboxID := userID
	if from != primary.Address {
		x, err := s.ssoLifecycle.NativeAddress(from)
		if err != nil {
			return "", errUnavailable
		}
		if x.State != "active" || x.Mailbox == "" {
			return "", badFrom
		}
		if x.Mailbox != primary.Owner.Mailbox {
			_, _, err := s.nativeMailboxAssignment(ctx, userID, x.Mailbox)
			if errors.Is(err, sso.ErrNativeProvisioning) && !sso.Temporary(err) {
				return "", badFrom
			}
			if err != nil {
				return "", errUnavailable
			}
			mailboxID = x.Mailbox
		}
	}
	if !relay.Sends(sso.AddressDomain(from)) {
		return "", noRelay
	}
	return mailboxID, nil
}

// sendNativeITIP sends a suite feature's message (KyCalendar, KyPulse)
// through the native outbox, which files Sent. The event ID is forgotten only
// when nothing went out and nothing will: the job was never queued, or every
// delivery failed for good. Otherwise a retry of the same event would queue a
// second copy.
func (s *Server) sendNativeITIP(ctx context.Context, feature string, u users.User, mailboxID, job, from string, recipients []string, wire, sent []byte) *itipRefusal {
	if job == "" {
		var err error
		if job, err = fsutil.NewUUIDv4(); err != nil {
			return errUnavailable
		}
	}
	return s.sendNativeITIPJob(ctx, feature, u, mailboxID, job, 0, from, recipients, wire, sent)
}

// sendNativeITIPJob is sendNativeITIP under a chosen job ID, with an expiry (0 for none)
// after which the outbox never sends the job and ExpireOutbound compacts it.
func (s *Server) sendNativeITIPJob(ctx context.Context, feature string, u users.User, mailboxID, id string, expiresAt int64, from string, recipients []string, wire, sent []byte) *itipRefusal {
	raw, err := mailmsg.NormalizeSMTPMessage(wire)
	if err != nil {
		if feature != "kycalendar" {
			return refuse(http.StatusBadRequest, "bad_body", "the message cannot be sent as mail")
		}
		return refuse(http.StatusUnprocessableEntity, "bad_ics", "the invitation cannot be sent as mail")
	}
	job := mailbox.OutboundJob{From: from, Deliveries: []mailbox.OutboundDelivery{{Recipients: recipients, Raw: raw}}, Sent: sent,
		NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Account: u.ID, ExpiresAt: expiresAt, System: feature == "kypulse", CalendarPart: feature == "kycalendar"}
	if u.PGPKeyring != nil {
		job.MaterialGeneration = u.PGPKeyring.MaterialGeneration
	}
	sender := s.nativeOutbound()
	sendCtx := mailbox.WithLocalSortBudget(ctx)
	first, sendErr := sender.Send(sendCtx, mailboxID, id, job)
	if errors.As(sendErr, new(*encryptionRequired)) {
		return refuse(http.StatusConflict, "encryption_required", "a recipient is on this server, so this can't go to them as readable mail; nothing was sent")
	}
	if errors.Is(sendErr, errMemberKeys) { // asked before the job is stored
		return errUnavailable
	}
	if first.Queued {
		f := refuse(http.StatusAccepted, "queued", "queued until outside sending capacity is available; delivery will retry automatically")
		f.keep = true
		return f
	}
	var admission *state.SendAdmissionError
	if errors.As(sendErr, &admission) {
		switch {
		case errors.Is(sendErr, state.ErrSendQuota):
			f := refuse(http.StatusTooManyRequests, "rate_limited", "the user's sending quota is reached")
			f.retryAfter = max(1, int(admission.Wait.Seconds()))
			return f
		case errors.Is(sendErr, state.ErrSendTooLarge), errors.Is(sendErr, config.ErrMessageRecipientLimit):
			return refuse(http.StatusUnprocessableEntity, "too_many_recipients", sendErr.Error())
		case errors.Is(sendErr, state.ErrSendPaused):
			return refuse(http.StatusForbidden, "send_paused", "the user's sending is paused for review")
		case errors.As(sendErr, new(*state.SuppressedError)):
			return refuse(http.StatusUnprocessableEntity, "suppressed", "a recipient is on the user's suppression list")
		default:
			return errUnavailable
		}
	}
	// Direct mode: one delivery per recipient; workers finish any left over.
	for seq := 1; first.Independent && seq < first.Deliveries && sendCtx.Err() == nil; seq++ {
		_, _ = sender.Submit(sendCtx, mailboxID, id, seq)
	}
	if first.Accepted {
		if !first.SentSaved {
			finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			if sender.FileSent(finish, mailboxID, id) != nil {
				s.logger.Error(feature+" send not saved to Sent", "correlation_id", id)
			}
			cancel()
		}
		return nil
	}
	if sso.Refused(sendErr) {
		return refuse(http.StatusUnprocessableEntity, "send_safety", sendErr.Error())
	}
	if errors.Is(sendErr, outboundscan.ErrPending) {
		// Durably queued for the safety checks: accepted, as direct-mode leftovers
		// the workers finish are; the event ID stays in the replay guard.
		s.logger.Info(feature+" native send queued for safety checks", "correlation_id", id)
		return nil
	}
	f := refuse(http.StatusServiceUnavailable, "smtp_failed", "the mail relay did not accept the message; retry later")
	if first.Deliveries == 0 && nativeRefusedBeforeQueue(sendErr) {
		return f
	}
	f.keep = true
	if statuses, _, err := sender.Status(context.WithoutCancel(ctx), mailboxID, id); err == nil && len(statuses) > 0 {
		f.keep = slices.ContainsFunc(statuses, func(st mailbox.OutboundStatus) bool { return st.State != "failed" || st.NextAttempt != 0 })
	}
	s.logger.Info(feature+" native send not confirmed", "correlation_id", id)
	return f
}

// nativeRefusedBeforeQueue reports an authority refusal, which the outbox
// returns only before it stores the job.
func nativeRefusedBeforeQueue(err error) bool {
	var external *tenancy.ExternalSendError
	var admission *state.SendAdmissionError
	if errors.As(err, &admission) || errors.As(err, &external) || errors.Is(err, tenancy.ErrMessageRecipientLimit) {
		return true
	}
	for _, target := range []error{sso.ErrNativeProvisioning, sso.ErrNativeOutboundStale, sso.ErrNativeDomain, sso.ErrNativeRestoreHold, mailmsg.ErrDomainRelay} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

var itipBody = map[string]string{
	"REQUEST": "You are invited to an event. Your calendar app can add it and answer from the attached invitation.\r\n",
	"CANCEL":  "This event has been cancelled. Your calendar app can remove it using the attached update.\r\n",
	"REPLY":   "This is an answer to your invitation. Your calendar app records it from the attached reply.\r\n",
}

// handleAdminKyCalendar reports how KyCalendar is paired: through KyIdentity,
// by the environment, or not, and why. Never the secret.
func (s *Server) handleAdminKyCalendar(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.kycal.Status())
}

// handleKyCalendarSettings reads and sets the caller's KyCalendar switch.
// available reports whether this server is paired with KyCalendar at all.
func (s *Server) handleKyCalendarSettings(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	path := s.userSettingsPath(ac.UserID)
	if r.Method == http.MethodPut {
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&req) != nil || req.Enabled == nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
			st.KyCalendar = req.Enabled
			return nil
		}); err != nil {
			http.Error(w, "failed to save settings", failed(w, err))
			return
		}
		if !*req.Enabled {
			if err := s.forgetCalendarKey(r.Context(), ac.UserID); err != nil {
				// The switch is off. The daemon drops the key with the next part that arrives.
				s.logger.Error("calendar key not deleted yet", "user_id", ac.UserID, "error", err.Error())
			}
		}
	}
	settings, err := config.LoadUserSettings(path)
	if err != nil {
		http.Error(w, "failed to read settings", failed(w, err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": s.kycal.Available(), "enabled": settings.KyCalendarOn(s.kycal.DefaultOn())})
}

// handleCalendarRSVP answers an invitation in the caller's mailbox through
// KyCalendar. The invitation is read from the message server-side; a client
// never supplies the ics. Off (409 kycalendar_off) when the server is not
// paired or the user has not turned KyCalendar on: the client then sends its
// calendarReply through POST /api/mail/send as before.
func (s *Server) handleCalendarRSVP(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	var req struct {
		MessageID    string `json:"messageId"`
		Mailbox      string `json:"mailbox"`
		Index        int    `json:"index"`
		PartStat     string `json:"partstat"`
		RecurrenceID string `json:"recurrenceId"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&req) != nil || req.Index < 0 || len(req.RecurrenceID) > 64 ||
		strings.ContainsFunc(req.RecurrenceID, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		writeITIP(w, http.StatusBadRequest, "bad_request", "invalid request")
		return
	}
	if req.PartStat != "ACCEPTED" && req.PartStat != "TENTATIVE" && req.PartStat != "DECLINED" {
		writeITIP(w, http.StatusBadRequest, "bad_partstat", "partstat must be ACCEPTED, TENTATIVE or DECLINED")
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "account unavailable")
		return
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(u.ID))
	if err != nil {
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "settings unavailable")
		return
	}
	if !s.kycal.Available() || !settings.KyCalendarOn(s.kycal.DefaultOn()) || u.SSOSub == "" || u.SSOIssuer == "" || u.SSOLinkRevokedAt != 0 {
		writeITIP(w, http.StatusConflict, "kycalendar_off", "KyCalendar is not in use for this account; send the reply by mail")
		return
	}
	mailClient, err := s.mailFor(r)
	if err != nil {
		writeITIP(w, http.StatusServiceUnavailable, "mailbox_unavailable", "could not open the mailbox")
		return
	}
	if req.Mailbox != "" && imapadapter.ValidateMailboxName(req.Mailbox) != nil {
		writeITIP(w, http.StatusBadRequest, "bad_request", "invalid mailbox")
		return
	}
	id, err := imapadapter.ResolveMessageReference(mailClient, strings.TrimSpace(req.MessageID))
	uid, convErr := strconv.Atoi(id)
	if err != nil || convErr != nil || uid <= 0 {
		writeITIP(w, http.StatusBadRequest, "bad_request", "invalid messageId; refresh the mailbox")
		return
	}
	// KyCalendar answers from the account address, so an invitation to a masked address, or one whose
	// receipt doesn't say, is answered by mail.
	if len(settings.MaskedAddresses) > 0 {
		bodies, err := mailClient.GetMessageBodies(r.Context(), req.Mailbox, []int{uid})
		if errors.Is(err, imapadapter.ErrOpenBusy) {
			w.Header().Set("Retry-After", openRetryAfter)
			writeITIP(w, http.StatusServiceUnavailable, "mailbox_unavailable", err.Error())
			return
		}
		if err != nil {
			writeITIP(w, http.StatusBadGateway, "mailbox_unavailable", "could not read the invitation")
			return
		}
		if to := bodies[uid].DeliveredTo; len(to) == 0 || processor.MaskedReceipt(settings, to) {
			writeITIP(w, http.StatusConflict, "kycalendar_off", "KyCalendar does not answer for this address; send the reply by mail")
			return
		}
	}
	info, content, err := mailClient.GetAttachment(r.Context(), req.Mailbox, uid, req.Index)
	if errors.Is(err, imapadapter.ErrAttachmentNotFound) {
		writeITIP(w, http.StatusNotFound, "not_found", "invitation not found")
		return
	}
	if errors.Is(err, imapadapter.ErrOpenBusy) {
		w.Header().Set("Retry-After", openRetryAfter)
		writeITIP(w, http.StatusServiceUnavailable, "mailbox_unavailable", err.Error())
		return
	}
	if err != nil {
		writeITIP(w, http.StatusBadGateway, "mailbox_unavailable", "could not read the invitation")
		return
	}
	it, ics, err := mailmsg.ParseITIP(string(content), "REQUEST")
	if !strings.EqualFold(strings.TrimSpace(strings.Split(info.MimeType, ";")[0]), "text/calendar") || err != nil {
		writeITIP(w, http.StatusUnprocessableEntity, "not_invitation", "that attachment is not a calendar invitation")
		return
	}
	body := withOrg(map[string]any{"sub": u.SSOSub, "issuer": u.SSOIssuer, "uid": it.UID, "partstat": req.PartStat, "ics": string(ics)}, u)
	if req.RecurrenceID != "" {
		body["recurrence_id"] = req.RecurrenceID
	}
	// One answer, one event: KyPost does not retry it, the user does.
	rid, err := fsutil.NewUUIDv4()
	eventID := "kypost-respond-" + rid
	if err != nil {
		writeITIP(w, http.StatusServiceUnavailable, "unavailable", "retry later")
		return
	}
	mailOpened(r.Context(), len(content))
	status, answer, err := s.kycal.Post(r.Context(), "/api/itip/respond", kycalendar.EventRespond, eventID, body)
	if err != nil {
		s.logger.Error("kycalendar respond failed", "event_id", eventID, "reason", "network")
		writeITIP(w, http.StatusBadGateway, "kycalendar_unavailable", "KyCalendar could not be reached; try again")
		return
	}
	code := kycalendar.Outcome(answer)
	s.logger.Info("kycalendar respond answered", "event_id", eventID, "result", strconv.Itoa(status)+" "+code)
	switch {
	case status == http.StatusOK:
		writeJSON(w, http.StatusOK, map[string]any{"outcome": "answered"})
	case status == http.StatusNotFound && code == "no_user":
		// The user has no KyCalendar account: KyCalendar is not in use for them, so the
		// client mails the answer, as when their switch is off.
		writeITIP(w, http.StatusConflict, "kycalendar_off", "KyCalendar is not in use for this account; send the reply by mail")
	case rsvpErrors[code] != "" && (status < 500 || status == http.StatusInsufficientStorage):
		writeITIP(w, status, code, rsvpErrors[code])
	default:
		writeITIP(w, http.StatusBadGateway, "kycalendar_unavailable", "KyCalendar could not record the answer; try again")
	}
}

// rsvpErrors are the respond codes a client can act on.
var rsvpErrors = map[string]string{
	"no_event":     "KyCalendar has no event for this invitation",
	"not_invited":  "this account is not invited to that event",
	"bad_partstat": "KyCalendar refused that answer",
	"conflict":     "the event changed; reload the invitation and answer again",
	"quota":        "the calendar is full",
	// Final: the calendar was set up for another address than the account's now.
	"address_changed": "Your address changed after your calendar was set up. Contact support before you answer.",
}
