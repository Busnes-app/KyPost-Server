package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/calpart"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Calendar mail to guests outside Krotri (docs/calendar-sealed-send-v2.md, multi mode only). KyPost
// opens the payload in memory, checks that it holds one event for one person, writes the mail
// around it and gives it to the native outbox. No answer, log or error text carries anything from
// inside it.

// v2Text is the text of the codes that version 1 doesn't have.
var v2Text = map[string]string{
	"now_outside":           "the recipient has no mailbox on this service any more",
	"encryption_required":   "the recipient has a mailbox on this service, so this can't go to them as readable mail",
	"krotri_no_key":         "the recipient has a mailbox on this service and can't get this yet",
	"directory_unavailable": "the recipient's address can't be looked up right now; retry later",
	"key_lookup_limit":      "too many new addresses looked up today",
	"rate_limited":          "too many requests; retry later",
	"invite_limit":          "too many invitations today; retry later",
	"too_many_open":         "too many open invitations",
	"too_many_changes":      "this invitation was changed too often",
	"address_limit":         "this address can't be invited now",
}

// serveCalendar verifies a signed KyCalendar call and answers what handle returns. An event ID that
// was seen before runs again: what a repeat may do is for handle to know, or a request that was
// broken off would lose its message.
func (s *Server) serveCalendar(w http.ResponseWriter, r *http.Request, eventType string, handle func(ctx context.Context, eventID string, body []byte) (status int, answer any, f *itipRefusal)) {
	w.Header().Set("Cache-Control", "no-store")
	refused := func(f *itipRefusal) {
		msg := v2Text[f.code]
		if msg == "" {
			msg = sealedText[f.code]
		}
		if msg == "" {
			msg = "refused"
		}
		if f.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
		}
		writeITIP(w, f.status, f.code, msg)
	}
	if !s.multiTenant() || !s.kycal.Available() {
		writeITIP(w, http.StatusNotFound, "kycalendar_off", "KyCalendar is not configured on this server")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxITIPRequestBytes+1))
	if err != nil || len(body) > maxITIPRequestBytes {
		refused(refuse(http.StatusBadRequest, "bad_body", ""))
		return
	}
	ev, err := s.kycal.Verify(r, eventType, body)
	switch {
	case err == nil, errors.Is(err, syncauth.ErrReplay):
	case errors.Is(err, syncauth.ErrReplayGuardFull):
		f := refuse(http.StatusServiceUnavailable, "unavailable", "")
		f.retryAfter = 5
		refused(f)
		return
	default:
		s.logger.Info("kycalendar request refused", "reason", err.Error())
		writeITIP(w, http.StatusUnauthorized, "bad_signature", "Bad signature")
		return
	}
	status, answer, f := handle(r.Context(), ev.ID, body)
	if f != nil {
		s.logger.Info("kycalendar request refused", "event_id", ev.ID, "result", f.code)
		refused(f)
		return
	}
	writeJSON(w, status, answer)
}

// strictJSON reads one JSON object without unknown fields.
func strictJSON(body []byte, into any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(into) == nil && !dec.More()
}

func (s *Server) serveCalendarSend(w http.ResponseWriter, r *http.Request) {
	s.serveCalendar(w, r, kycalendar.EventSealed, func(ctx context.Context, eventID string, body []byte) (int, any, *itipRefusal) {
		outcome, f := s.calendarSend(ctx, eventID, body)
		if f != nil {
			return 0, nil, f
		}
		s.logger.Info("kycalendar sealed send completed", "event_id", eventID, "result", outcome)
		status := http.StatusAccepted
		if outcome == "duplicate" {
			status = http.StatusOK
		}
		return status, map[string]any{"outcome": outcome}, nil
	})
}

// calendarSend is section 3: sent, queued or duplicate, or why nothing was sent.
func (s *Server) calendarSend(ctx context.Context, eventID string, body []byte) (string, *itipRefusal) {
	var req struct {
		kycalendar.SealedMailV2
		Sub    string `json:"sub"`
		Issuer string `json:"issuer"`
		Sealed []byte `json:"sealed"`
	}
	if !strictJSON(body, &req) || req.Sub == "" || req.Issuer == "" || len(req.Sealed) == 0 || len(req.Sealed) > kycalendar.MaxSealed ||
		!req.Valid() || eventID != "kycal-sealed-"+req.MessageID {
		return "", refuse(http.StatusBadRequest, "bad_body", "")
	}
	tags, err := kycalendar.LoadTags()
	if err != nil || !s.sealedKeys.Serves(req.Cell) || s.globalStore == nil {
		return "", refuse(http.StatusNotFound, "sealed_off", "")
	}
	if !guestAddress(req.Recipient) {
		return "", refuse(http.StatusBadRequest, "bad_body", "")
	}
	now := time.Now()
	switch {
	case time.Unix(req.Expires, 0).After(now.Add(kycalendar.SealedMaxAhead)):
		return "", refuse(http.StatusBadRequest, "bad_body", "")
	case now.Unix() >= req.Expires:
		return "", refuse(http.StatusGone, "expired", "")
	}
	u, settings, f := s.calendarUser(body, calendarPerson{req.Issuer, req.Sub})
	if f != nil {
		return "", f
	}
	a, native, err := s.nativeMailboxAssignment(ctx, u.ID, "")
	switch {
	case errors.Is(err, sso.ErrNativeAdministrator):
		return "", refuse(http.StatusNotFound, "no_user", "")
	case errors.Is(err, sso.ErrNativeMailDisabled), err == nil && !native:
		return "", refuse(http.StatusConflict, "no_mailbox", "")
	case err != nil:
		return "", errUnavailable
	}
	mailboxID, f := s.nativeITIPMailbox(ctx, u.ID, a, req.From)
	if f != nil {
		return "", f
	}

	ics, changed, err := s.sealedKeys.OpenV2(req.SealedMailV2, req.Sealed, now)
	if err != nil {
		return "", refuse(http.StatusUnprocessableEntity, "bad_seal", "")
	}
	object, code := calpart.CheckOutgoing(ctx, ics, req.Method, req.From, req.Recipient)
	if code == calpart.None && req.Method == "REPLY" && !s.oooRemoteCommentAllowed(settings.OutOfOffice) {
		// An automatic answer to outsiders, which this person has turned off since.
		texts := []string{settings.OutOfOffice.RemoteMessage}
		for _, t := range settings.OutOfOffice.CalendarRemoteTexts {
			texts = append(texts, t.Text)
		}
		ics = stripRemoteOOOComment(ics, texts)
		object, code = calpart.CheckOutgoing(ctx, ics, req.Method, req.From, req.Recipient)
	}
	switch code {
	case calpart.None:
	case calpart.BadRecipient:
		return "", refuse(http.StatusConflict, "bad_recipient", "")
	case calpart.Busy: // the request has ended
		return "", errUnavailable
	default:
		return "", refuse(http.StatusUnprocessableEntity, "bad_ics", "")
	}
	if req.Method == "REPLY" {
		seen := false
		if err := s.withHolding(func(h *ingress.Store) (err error) {
			if h != nil {
				seen, err = h.HasInvitation(ctx, u.ID, tags.Invitation(u.ID, object.UID, req.Recipient), now)
			}
			return err
		}); err != nil {
			return "", errUnavailable
		}
		if !seen {
			return "", refuse(http.StatusConflict, "no_invitation", "")
		}
	}
	found, err := s.calendarClass(ctx, u.ID, req.Recipient)
	switch {
	case err != nil:
		s.logger.Error("kycalendar recipient class unknown", "event_id", eventID, "error", "directory unavailable")
		return "", refuse(http.StatusServiceUnavailable, "directory_unavailable", "")
	case found != classOutside && req.Class == kycalendar.ClassOutside:
		return "", refuse(http.StatusConflict, "encryption_required", "")
	case found != classOutside: // also with a key, until guests in other organisations are built
		return "", refuse(http.StatusConflict, "krotri_no_key", "")
	case req.Class != kycalendar.ClassOutside:
		return "", refuse(http.StatusConflict, "now_outside", "")
	}
	if err := s.orgServe(ctx, u.OrgID); err != nil {
		return "", errUnavailable
	}
	recipients := []string{req.Recipient}
	claimID, event := state.KyCalendarClaim(u.ID, req.MessageID), tags.Event(u.OrgID, u.ID, object.UID, req.From, req.Recipient)
	_, _, err = s.orgGate().CheckCalendar(ctx, u.OrgID, recipients, s.nativeDomains.InternalSendDomains(), now)
	if refused := new(tenancy.ExternalSendError); errors.As(err, &refused) {
		if !refused.Calendar || req.Method != "CANCEL" {
			return "", refuse(http.StatusForbidden, "external_send_blocked", "")
		}
		reached, err := s.calendarInviteReached(ctx, state.CalendarSend{SealedSend: state.SealedSend{MessageID: claimID, UserID: u.ID, Mailbox: mailboxID}, Event: event}, now)
		if err != nil {
			return "", errUnavailable
		} else if !reached {
			return "", refuse(http.StatusForbidden, "external_send_blocked", "")
		}
	} else if err != nil {
		return "", errUnavailable
	}

	job, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", errUnavailable
	}
	row := state.CalendarSend{SealedSend: state.SealedSend{MessageID: claimID, UserID: u.ID, Mailbox: mailboxID, Job: job, ExpiresAt: req.Expires},
		Event: event}
	claim, err := s.globalStore.ClaimCalendarSend(ctx, &row, now)
	if err != nil {
		return "", errUnavailable
	}
	switch claim {
	case state.SealedStored:
		return "duplicate", nil
	case state.SealedRuns:
		return "", retrySoon()
	}
	// From here on the claim stands. It goes only when the outbox surely has nothing.
	settle := context.WithoutCancel(ctx)
	if row.Job != job { // taken over: the earlier attempt may have stored its message
		stored, err := s.calendarStored(settle, row)
		if err != nil {
			return "", errUnavailable
		}
		if stored {
			return "duplicate", s.markCalendarQueued(settle, row)
		}
		if row.Code == "superseded" { // a newer message replaced it while nobody was sending it
			return s.calendarReplaced(settle, row)
		}
	}
	outcome, f := s.calendarQueue(ctx, u, row, eventID, tags.Guest(req.Recipient), object, ics, changed, req.SealedMailV2)
	if f == nil {
		return outcome, nil
	}
	stored, err := s.calendarStored(settle, row)
	switch {
	case err != nil:
		return "", errUnavailable // the claim stays, and a repeat finds out
	case stored:
		return "queued", s.markCalendarQueued(settle, row)
	}
	release := s.globalStore.ReleaseCalendarSend
	if row.Job != job { // the earlier attempt may still store this job
		release = s.globalStore.LeaveCalendarSend
	}
	if err := release(settle, row); err != nil {
		s.logger.Error("kycalendar sealed claim not released", "event_id", eventID)
	}
	return "", f
}

// calendarInviteReached reports whether the invitation that row cancels reached its guest. Only its
// cancellation goes out under a grant.
func (s *Server) calendarInviteReached(ctx context.Context, row state.CalendarSend, now time.Time) (bool, error) {
	row.Arrival = math.MaxInt64
	waiting, _, err := s.globalStore.OlderCalendarSends(ctx, row, now)
	if err != nil {
		return false, err
	}
	for _, r := range waiting { // one may have left since anybody asked
		if _, _, err := s.calendarEnd(ctx, r); err != nil {
			return false, err
		}
	}
	return s.globalStore.CalendarInviteReached(ctx, row.MessageID, row.Event, now)
}

// calendarReplaced ends row, which a newer message replaced before it was stored, once that one is
// stored itself. Sent now, it would reach the guest after the newer one.
func (s *Server) calendarReplaced(ctx context.Context, row state.CalendarSend) (string, *itipRefusal) {
	open, err := s.globalStore.NewerCalendarSendOpen(ctx, row)
	if err != nil {
		return "", errUnavailable
	}
	if open {
		if err := s.globalStore.LeaveCalendarSend(ctx, row); err != nil {
			return "", errUnavailable
		}
		return "", retrySoon()
	}
	if err := s.globalStore.EndCalendarSend(ctx, row.MessageID, "failed", "superseded", time.Now()); err != nil {
		return "", errUnavailable
	}
	return "duplicate", nil
}

func retrySoon() *itipRefusal {
	f := refuse(http.StatusServiceUnavailable, "unavailable", "")
	f.retryAfter = 30
	return f
}

// calendarStored reports whether the outbox has row's job.
func (s *Server) calendarStored(ctx context.Context, row state.CalendarSend) (bool, error) {
	return s.nativeOutbound().Stored(ctx, row.Mailbox, row.Job)
}

func (s *Server) markCalendarQueued(ctx context.Context, row state.CalendarSend) *itipRefusal {
	if err := s.globalStore.MarkCalendarQueued(ctx, row.MessageID, row.Job); err != nil {
		return errUnavailable // the claim stays, and a repeat finds the job
	}
	return nil
}

// calendarQueue charges and stores the mail and makes the first attempt. A refusal says nothing
// about whether the job is stored: the caller looks.
func (s *Server) calendarQueue(ctx context.Context, u users.User, row state.CalendarSend, eventID, guest string, object *calpart.Outgoing, ics []byte, changed bool, m kycalendar.SealedMailV2) (string, *itipRefusal) {
	now := time.Now()
	older, wait, err := s.globalStore.OlderCalendarSends(ctx, row, now)
	if err != nil {
		return "", errUnavailable
	}
	if wait {
		return "", retrySoon()
	}
	// How the older ones ended counts for the limits, and one that ended needs no replacing.
	waiting := older[:0]
	for _, o := range older {
		end, _, err := s.calendarEnd(ctx, o)
		if err != nil {
			return "", errUnavailable
		}
		if end == "" && !o.Stuck {
			waiting = append(waiting, o)
		}
	}
	older = waiting
	kind, f := s.countCalendar(ctx, u, row, guest, object, now)
	if f != nil {
		return "", f
	}
	recipients := []string{m.Recipient}
	delay, err := s.chargeSend(ctx, "kycalendar:"+u.ID+":"+eventID, u.ID, recipients, now, true)
	if err != nil {
		return "", sendRefusal(err, delay)
	}
	subject, text := object.Text(changed)
	wire, _, _ := composeSend(mailmsg.Message{From: m.From, To: recipients, Subject: subject, Body: text, Calendar: ics, CalendarMethod: m.Method}, nil)
	raw, err := mailmsg.NormalizeSMTPMessage(wire)
	if err != nil {
		return "", refuse(http.StatusUnprocessableEntity, "bad_ics", "")
	}
	job := mailbox.OutboundJob{From: m.From, Deliveries: []mailbox.OutboundDelivery{{Recipients: recipients, Raw: raw}},
		NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Account: u.ID, ExpiresAt: m.Expires, Calendar: m.Class, CalendarKind: kind}
	if u.PGPKeyring != nil {
		job.MaterialGeneration = u.PGPKeyring.MaterialGeneration
	}
	settle := context.WithoutCancel(ctx)
	unnote := func() error {
		var failed error
		for _, o := range older {
			failed = errors.Join(failed, s.globalStore.ClearSuperseded(settle, o.Job))
		}
		return failed
	}
	for i, o := range older {
		job.Supersedes = append(job.Supersedes, o.Job)
		// Before it ends: afterwards nobody could tell why.
		if still, err := s.globalStore.NoteSuperseded(ctx, o); err != nil || !still {
			_ = unnote()
			return "", retrySoon()
		}
		older[i].Code = cmp.Or(o.Code, "superseded")
	}
	first, err := s.nativeOutbound().Send(ctx, row.Mailbox, row.Job, job)
	if !first.Accepted && len(older) > 0 {
		// Where nobody can tell whether it is stored, the notes stay and a repeat settles them.
		if stored, unknown := s.calendarStored(settle, row); unknown == nil && !stored && unnote() != nil {
			return "", errUnavailable
		}
	}
	if errors.Is(err, mailbox.ErrOutboundBusy) {
		if err := s.globalStore.NoteCalendarBusy(ctx, older, now); err != nil {
			return "", errUnavailable
		}
		return "", retrySoon()
	}
	if !first.NotStored {
		// The end of those it replaced, and its own if it is known, free what they counted. If it
		// isn't written down now, the next look at them does it.
		ends := older
		if first.Accepted {
			row.Queued = true
			ends = append(ends, row)
		}
		for _, o := range ends {
			if _, _, err := s.calendarEnd(settle, o); err != nil {
				s.logger.Error("kycalendar send not settled yet", "correlation_id", o.Job, "error", "storage unavailable")
			}
		}
	}
	if first.Accepted {
		return "sent", s.markCalendarQueued(settle, row)
	}
	return "", sendRefusal(err, 0)
}

// maxCalendarSettled bounds how many waiting messages one refused invitation looks at.
const maxCalendarSettled = 100

// countCalendar applies the limits of section 3c. Before it refuses, it looks how the person's
// waiting messages ended: what never left isn't counted.
func (s *Server) countCalendar(ctx context.Context, u users.User, row state.CalendarSend, guest string, object *calpart.Outgoing, now time.Time) (string, *itipRefusal) {
	ends, repeats := object.Ends()
	if repeats {
		ends = now.Add(kycalendar.RepeatingInviteKept)
	} else {
		ends = later(now.Add(24*time.Hour), earlier(ends, now.Add(400*24*time.Hour)))
	}
	count := state.CalendarCount{MessageID: row.MessageID, UserID: u.ID, Org: u.OrgID, Event: row.Event, Address: guest, Method: object.Method, Repeats: repeats, Ends: ends}
	kind, wait, err := s.globalStore.CountCalendarSend(ctx, count, now)
	if calendarLimit(err) != nil {
		rows, listErr := s.globalStore.WaitingCalendarSends(ctx, u.ID, maxCalendarSettled)
		if listErr != nil {
			return "", errUnavailable
		}
		for _, r := range rows {
			if _, _, err := s.calendarEnd(ctx, r); err != nil {
				return "", errUnavailable
			}
		}
		kind, wait, err = s.globalStore.CountCalendarSend(ctx, count, now)
	}
	if f := calendarLimit(err); f != nil {
		if f.status == http.StatusTooManyRequests {
			f.retryAfter = max(1, int(wait.Seconds()))
		}
		return "", f
	}
	if err != nil {
		return "", errUnavailable
	}
	return kind, nil
}

func calendarLimit(err error) *itipRefusal {
	switch {
	case errors.Is(err, state.ErrInviteLimit):
		return refuse(http.StatusTooManyRequests, "invite_limit", "")
	case errors.Is(err, state.ErrTooManyOpen):
		return refuse(http.StatusConflict, "too_many_open", "")
	case errors.Is(err, state.ErrTooManyChanges):
		return refuse(http.StatusConflict, "too_many_changes", "")
	case errors.Is(err, state.ErrAddressLimit):
		return refuse(http.StatusConflict, "address_limit", "")
	}
	return nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// sendRefusal is the answer for a message the outbox didn't take.
func sendRefusal(err error, wait time.Duration) *itipRefusal {
	var admission *state.SendAdmissionError
	if errors.As(err, &admission) && wait == 0 {
		wait = admission.Wait
	}
	switch {
	case errors.Is(err, state.ErrSendQuota):
		f := refuse(http.StatusTooManyRequests, "rate_limited", "")
		f.retryAfter = max(1, int(wait.Seconds()))
		return f
	case errors.Is(err, state.ErrSendTooLarge), errors.Is(err, tenancy.ErrMessageRecipientLimit):
		return refuse(http.StatusUnprocessableEntity, "too_many_recipients", "")
	case errors.Is(err, state.ErrSendPaused):
		return refuse(http.StatusForbidden, "send_paused", "")
	case errors.As(err, new(*state.SuppressedError)):
		return refuse(http.StatusUnprocessableEntity, "suppressed", "")
	case errors.As(err, new(*tenancy.ExternalSendError)):
		return refuse(http.StatusForbidden, "external_send_blocked", "")
	case errors.As(err, new(*encryptionRequired)):
		return refuse(http.StatusConflict, "encryption_required", "")
	case sso.Refused(err):
		return refuse(http.StatusUnprocessableEntity, "send_safety", "")
	}
	return errUnavailable
}

// What KyPost finds about a guest (section 3a).
const (
	classOutside     = "outside"
	classKrotri      = "krotri"
	classKrotriNoKey = "krotri_no_key"
)

// calendarClass says whether address is on Krotri: on this server's domains or on another one of
// the suite's list. An error means that nobody can tell, which is never "outside".
func (s *Server) calendarClass(ctx context.Context, asker, address string) (string, error) {
	classes, err := s.calendarClasses(ctx, asker, []string{address})
	return classes[address], err
}

func (s *Server) calendarClasses(ctx context.Context, asker string, addresses []string) (map[string]string, error) {
	domains, err := tenancy.SendDomains(ctx, s.tenancy)
	if err != nil {
		return nil, err
	}
	keys, err := s.internalKeys(ctx, asker, addresses, true)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, address := range addresses {
		rk, here := keys[address]
		switch {
		case here && rk.Usable && !rk.masked: // a masked address is no person with a calendar
			out[address] = classKrotri
		case here:
			out[address] = classKrotriNoKey
		default:
			clean, err := asciiAddress(address)
			if err != nil {
				return nil, err
			}
			out[address] = classOutside
			if slices.Contains(domains, sso.AddressDomain(strings.ToLower(clean))) {
				out[address] = classKrotriNoKey
			}
		}
	}
	return out, nil
}

// calendarClassFits asks again before a stored calendar mail goes out.
func (s *Server) calendarClassFits(ctx context.Context, class string, recipients []string) (bool, error) {
	if class != kycalendar.ClassOutside {
		return false, nil // guests in other organisations aren't built
	}
	for _, r := range recipients {
		found, err := s.calendarClass(ctx, "", strings.ToLower(r))
		if err != nil || found != classOutside {
			return false, err
		}
	}
	return true, nil
}

// guestAddress reports a bare address in small letters that mail can go to.
func guestAddress(a string) bool {
	_, err := asciiAddress(a)
	return err == nil && kycalendar.BareLower(a)
}

// maxCalendarGuests is how many guests one question may name.
const maxCalendarGuests = 25

// handleCalendarRecipients is section 6: whom the organizer is typing.
func (s *Server) handleCalendarRecipients(w http.ResponseWriter, r *http.Request) {
	s.serveCalendar(w, r, kycalendar.EventRecipients, func(ctx context.Context, _ string, body []byte) (int, any, *itipRefusal) {
		var req struct {
			Sub        string   `json:"sub"`
			Issuer     string   `json:"issuer"`
			OrgID      string   `json:"org_id"`
			Recipients []string `json:"recipients"`
		}
		if !strictJSON(body, &req) || req.Sub == "" || req.Issuer == "" || len(req.Recipients) == 0 || len(req.Recipients) > maxCalendarGuests ||
			slices.ContainsFunc(req.Recipients, func(a string) bool { return !guestAddress(a) }) {
			return 0, nil, refuse(http.StatusBadRequest, "bad_body", "")
		}
		u, _, f := s.calendarUser(body, calendarPerson{req.Issuer, req.Sub})
		if f != nil {
			return 0, nil, f
		}
		if ok, wait := s.calendarAsks.allow(u.ID); !ok {
			f := refuse(http.StatusTooManyRequests, "rate_limited", "")
			f.retryAfter = max(1, int(wait.Seconds()))
			return 0, nil, f
		}
		o, err := tenancy.LookupOrg(ctx, s.tenancy, u.OrgID)
		if err != nil || s.orgServe(ctx, u.OrgID) != nil {
			return 0, nil, errUnavailable
		} else if allowed, _ := o.ExternalAllowed(time.Now()); !allowed {
			return 0, nil, refuse(http.StatusForbidden, "external_send_blocked", "")
		}
		if on, err := s.calendarSends(ctx, u.OrgID); err != nil {
			return 0, nil, errUnavailable
		} else if !on {
			return 0, nil, refuse(http.StatusNotFound, "sealed_off", "")
		}
		classes, err := s.calendarClasses(ctx, u.ID, req.Recipients)
		if err != nil {
			return 0, nil, refuse(http.StatusServiceUnavailable, "directory_unavailable", "")
		}
		// It tells who has an account here, as the key lookup does, so it counts as one.
		told := map[string]resolvedKey{}
		for address, class := range classes {
			if class != classOutside {
				told[address] = resolvedKey{Usable: class == classKrotri}
			}
		}
		if len(told) > 0 {
			switch err := s.chargeKeyLookups(ctx, u, told); {
			case errors.Is(err, tenancy.ErrKeyLookupQuota):
				return 0, nil, refuse(http.StatusTooManyRequests, "key_lookup_limit", "")
			case err != nil:
				return 0, nil, errUnavailable
			}
		}
		out := []map[string]string{}
		for _, address := range req.Recipients {
			out = append(out, map[string]string{"address": address, "class": classes[address]})
		}
		left := 0 // a grant includes no invitations to outside guests
		if !o.Granted() {
			if left, err = s.globalStore.CalendarInvitesLeft(ctx, u.ID, u.OrgID, time.Now()); err != nil {
				return 0, nil, errUnavailable
			}
		}
		return http.StatusOK, map[string]any{"recipients": out, "left": left}, nil
	})
}

// handleCalendarStates is section 7: what became of the person's messages.
func (s *Server) handleCalendarStates(w http.ResponseWriter, r *http.Request) {
	s.serveCalendar(w, r, kycalendar.EventStates, func(ctx context.Context, _ string, body []byte) (int, any, *itipRefusal) {
		var req struct {
			Sub        string   `json:"sub"`
			Issuer     string   `json:"issuer"`
			OrgID      string   `json:"org_id"`
			MessageIDs []string `json:"message_ids"`
		}
		if !strictJSON(body, &req) || req.Sub == "" || req.Issuer == "" || len(req.MessageIDs) == 0 || len(req.MessageIDs) > 100 ||
			slices.ContainsFunc(req.MessageIDs, func(id string) bool { return !kycalendar.ValidMessageID(id) }) {
			return 0, nil, refuse(http.StatusBadRequest, "bad_body", "")
		}
		u, _, f := s.calendarUser(body, calendarPerson{req.Issuer, req.Sub})
		if f != nil && f.code != "sending_off" {
			return 0, nil, f
		}
		if s.globalStore == nil {
			return 0, nil, errUnavailable
		}
		claims := make([]string, len(req.MessageIDs))
		for i, id := range req.MessageIDs {
			claims[i] = state.KyCalendarClaim(u.ID, id)
		}
		rows, err := s.globalStore.CalendarSends(ctx, u.ID, claims)
		if err != nil {
			return 0, nil, errUnavailable
		}
		out := []map[string]string{}
		for i, id := range req.MessageIDs {
			answer := map[string]string{"message_id": id, "state": "unknown"}
			if row, ok := rows[claims[i]]; ok && (row.State != "" || row.Event != "") {
				end, code, err := s.calendarEnd(ctx, row)
				if err != nil {
					return 0, nil, errUnavailable
				}
				if answer["state"] = end; end == "" {
					answer["state"] = "waiting"
				}
				if code != "" {
					answer["code"] = code
				}
			}
			out = append(out, answer)
		}
		missed := 0
		if err := s.withHolding(func(h *ingress.Store) (err error) {
			if h != nil {
				missed, err = h.MissedCalendarParts(ctx, u.ID)
			}
			return err
		}); err != nil {
			return 0, nil, errUnavailable
		}
		return http.StatusOK, map[string]any{"states": out, "missed": missed}, nil
	})
}

// calendarEnd is how row ended, "" while it waits. A new end is written down, so that it outlives
// the outbox's job.
func (s *Server) calendarEnd(ctx context.Context, row state.CalendarSend) (end, code string, err error) {
	if row.State != "" {
		return row.State, row.Code, nil
	}
	stored, err := s.calendarStored(ctx, row)
	if err != nil || !stored {
		return "", "", err
	}
	statuses, _, err := s.nativeOutbound().Status(ctx, row.Mailbox, row.Job)
	if err != nil || len(statuses) == 0 {
		return "", "", err
	}
	if end, code = calendarEndOf(statuses[0].State, row.Code); end == "" {
		return "", "", nil
	}
	return end, code, s.globalStore.EndCalendarSend(ctx, row.MessageID, end, code, time.Now())
}

// calendarEndOf is what KyCalendar hears of a delivery that ended as st, "" while it hasn't. noted
// is the reason written down before. A quarantined delivery still waits: only one that surely hasn't
// left is quarantined, and a newer message or its expiry ends it.
func calendarEndOf(st, noted string) (end, code string) {
	switch st {
	case "accepted":
		return "handed_over", ""
	case "failed":
		return "failed", cmp.Or(noted, "refused_by_server")
	case "uncertain":
		return "failed", "uncertain"
	}
	return "", ""
}

// endCalendarSend ends a send whose 24 hours are over, makes the outbox let go of what it still
// holds, and keeps the end alone.
func (s *Server) endCalendarSend(ctx context.Context, row state.CalendarSend, now time.Time) {
	end, _, err := s.calendarEnd(ctx, row)
	var last string
	done := false
	if err == nil && end == "" {
		err = s.globalStore.NoteExpiring(ctx, row.Job)
	}
	if err == nil {
		last, done, err = s.nativeOutbound().Expire(ctx, row.Mailbox, row.Job, now)
	}
	if err == nil && !done {
		return // an attempt is still running
	}
	if err == nil && end == "" {
		// It may have ended since it was read above, so what counts is what the expiry found.
		err = s.endExpired(ctx, row, last, now)
	}
	if err == nil {
		err = s.globalStore.KeepCalendarEnd(ctx, row.MessageID, now)
	}
	if err != nil { // its text can name an address or an account
		s.logger.Error("kycalendar sealed job not expired yet", "correlation_id", row.Job, "error", "storage unavailable")
	}
}

// endExpired writes the end of an expired send whose delivery had ended as last, "" when it never
// went out.
func (s *Server) endExpired(ctx context.Context, row state.CalendarSend, last string, now time.Time) error {
	noted := row.Code
	if last == "failed" { // with the reason noted just before
		rows, err := s.globalStore.CalendarSends(ctx, row.UserID, []string{row.MessageID})
		if err != nil {
			return err
		}
		if noted = rows[row.MessageID].Code; noted == "uncertain" { // from NoteExpiring, but it is known
			noted = ""
		}
	}
	end, code := calendarEndOf(last, noted)
	return s.globalStore.EndCalendarSend(ctx, row.MessageID, cmp.Or(end, "expired"), code, now)
}

// calendarSends reports whether orgID's people can send to guests outside: version 2 is on, with
// sending keys for the organisation's cell.
func (s *Server) calendarSends(ctx context.Context, orgID string) (bool, error) {
	if _, err := kycalendar.LoadTags(); err != nil || s.globalStore == nil {
		return false, nil
	}
	cell, err := tenancy.OrgCell(ctx, s.tenancy, orgID, s.staffOrg, s.cells)
	if errors.Is(err, tenancy.ErrOrgCell) {
		return false, nil
	}
	return err == nil && s.sealedKeys.Serves(cell), err
}
