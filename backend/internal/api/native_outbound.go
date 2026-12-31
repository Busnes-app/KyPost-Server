package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// SetLocalReplies takes who answers hosted mail to people who are away. Startup-only.
func (s *Server) SetLocalReplies(take func(sso.LocalArrival)) { s.localReplies = take }

func (s *Server) nativeOutbound() sso.NativeOutbound {
	out := sso.NativeOutbound{ConfigDir: s.configDir, StateRoot: s.stateDir, SecretDir: config.SecretDir(), Accounts: s.users, Domains: s.nativeDomains, Settings: s.ssoStore, Logger: s.logger, Orgs: s.orgGate(), SendLedger: s.globalStore, Install: s.installSendQuota(), Safety: s.globalStore, CellSigner: s.feedbackSigner}
	if s.multiTenant() {
		a := s.sendAdmitter()
		out.Admission = a.AdmitFrom
		out.CheckEncryption = func(ctx context.Context, job mailbox.OutboundJob) error {
			return s.requireMemberEncryption(ctx, AuthContext{}, outboxPath, job.Deliveries)
		}
		out.Sealed = s.DeliverySealed
		out.Customers = processor.DomainSending(s.tenancy, s.ssoStore, s.globalStore, s.cells)
		out.Arrived = s.localReplies
	}
	if s.globalStore != nil {
		out.Feedback = s.globalStore
	}
	if s.sesVerifier != nil {
		out.SESConfigSet = s.sesVerifier.ConfigSet()
	}
	return out
}

// What the sender reads about mail that isn't delivered yet. Mail that is stored and tried
// again by itself is a success (ok and queued), so that the composer clears it and nobody
// sends it twice. An error is for mail that won't be, or where nobody can tell.
const (
	queuedAllText   = "it can't be delivered right now. Mail keeps it and tries again by itself, so don't send it again."
	queuedSomeText  = "some recipients can't get it right now. Mail keeps it for them and tries again by itself, so don't send it again."
	unsureText      = "Mail can't tell whether this message went out. Look in Sent or ask the recipient before you send it again."
	unsureSomeText  = "Some recipients may not have got it. Ask them before you send it again."
	refusedSomeText = "Some recipients' mail servers refused this message. A notice in the Inbox will name them. Send it again only to those."
	refusedMailText = "the receiving server refused this message. It wasn't delivered and isn't tried again."
	notStoredText   = "Mail can't send right now. Nothing was sent, so try again later."
	tooLargeText    = "This message is too large for so many recipients. Nothing was sent. Send it to fewer people at a time, or make it smaller."
	domainWaitsText = "Your organisation's own domain can't send right now. Nothing was sent. Try again later, or choose another From address."
	domainGoneText  = "This From address's domain no longer belongs to your organisation. Nothing was sent. Choose another From address."
)

// openDeliveries counts what isn't accepted of a stored job: tried again by itself, refused for
// good, or neither. errs holds what this request's own attempts got.
func openDeliveries(statuses []mailbox.OutboundStatus, errs []error) (waiting, refused, unsure int) {
	for i, status := range statuses {
		switch {
		case status.State == "accepted":
		case i < len(errs) && sso.WillRetry(status, errs[i]):
			waiting++
		case status.State == "failed":
			refused++
		default:
			unsure++
		}
	}
	return waiting, refused, unsure
}

// OK means confirmed primary SMTP acceptance, or with queued that the message is stored and
// goes out by itself.
func (s *Server) finishNativeSend(w http.ResponseWriter, r *http.Request, ac AuthContext, u users.User, from string, deliveries []mailbox.OutboundDelivery, sent []byte, enrollment bool, generation *uint64, expiresAt int64, warning string) {
	job, ok := outboundJob(w, ac, u, from, deliveries, sent, enrollment, generation, expiresAt)
	if !ok {
		return
	}
	job.CalendarPart, _ = r.Context().Value(calendarReplySentKey{}).(bool)
	hasSent := len(sent) > 0
	ctx, done := mailbox.Sending(r.Context())
	defer done()
	r = r.WithContext(ctx)
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		http.Error(w, "cannot create native delivery intent; retry later", http.StatusServiceUnavailable)
		return
	}
	sender := s.nativeOutbound()
	// The selected mailbox sends and files Sent; a primary's ID is its user's.
	mailboxID := cmp.Or(ac.Mailbox, ac.UserID)
	sendCtx := mailbox.WithLocalSortBudget(r.Context())
	first, sendErr := sender.Send(sendCtx, mailboxID, id, job)
	if sso.Refused(sendErr) {
		writeSafetyRefusal(w, sendErr)
		return
	}
	if refuseMemberEncryption(w, sendErr, !enrollment) {
		return
	}
	if errors.Is(sendErr, outboundscan.ErrPending) {
		// Durably queued: a success, so the composer clears it and never sends it twice.
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "queued": true, "outboxId": id,
			"warning": "safety checks are temporarily unavailable; it is queued and goes out once they pass, so don't send it again"})
		return
	}
	if first.Queued {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": false, "queued": true, "outboxId": id, "message": "Queued: outside sending budget is full. Delivery will retry automatically."})
		return
	}
	if first.Independent {
		s.finishNativeDirectSend(w, r, sendCtx, sender, mailboxID, id, first, sendErr, hasSent, warning)
		return
	}
	if !first.Accepted {
		var admission *state.SendAdmissionError
		if errors.As(sendErr, &admission) {
			s.writeSendRefusal(w, u.ID, admission.Wait, admission.Cause)
			return
		}
		if errors.Is(sendErr, tenancy.ErrMessageRecipientLimit) || errors.Is(sendErr, state.ErrExternalCellTooLarge) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": sendErr.Error()})
			return
		}
		var external *tenancy.ExternalSendError
		if errors.As(sendErr, &external) {
			s.writeExternalSendRefusal(w, external)
			return
		}
		if s.refuseNativeAdministrator(w, r, ac.UserID, sendErr) {
			return
		}
		// Refused at enqueue: nothing was queued or sent.
		if errors.Is(sendErr, mailbox.ErrPoolFull) {
			writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": mailbox.ErrPoolFull.Error(), "ok": false})
			return
		}
		if s.logger != nil && sendErr != nil {
			s.logger.Error("native outbound submission not confirmed", "correlation_id", id, "reason", nativeSendErrorReason(sendErr))
		}
		if first.NotStored && (writeSendBusy(w, sendErr) || writeTooLarge(w, sendErr)) {
			return
		}
		message := unsureText
		if first.NotStored {
			message = notStoredText
			if errors.Is(sendErr, sso.ErrCustomerDomainWaits) {
				message = domainWaitsText
			}
		}
		if statuses, _, err := sender.Status(r.Context(), mailboxID, id); err == nil && len(statuses) > 0 {
			// The others wait for the primary one, and end with it.
			waiting, refused, _ := openDeliveries(statuses[:1], []error{sendErr})
			if waiting > 0 {
				writeJSON(w, http.StatusOK, withCalendarReplyAck(r, map[string]any{"ok": true, "queued": true, "outboxId": id, "warning": joinWarnings(warning, queuedAllText)}))
				return
			}
			if refused > 0 {
				message = refusedMailText
			}
		}
		if (errors.Is(sendErr, sso.ErrNativeOutboundStale) || errors.Is(sendErr, sso.ErrNativeProvisioning)) && !sso.Temporary(sendErr) {
			message = "native sender authority changed; reload account and domain setup before sending"
			if first.NotStored && errors.Is(sendErr, sso.ErrCustomerDomainGone) {
				message = domainGoneText
			}
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": message, "outboxId": id, "ok": false})
		return
	}
	if sendErr != nil {
		warning = joinWarnings(warning, "relay accepted the primary message but completion failed; do not resubmit it")
	}
	unconfirmed := false
	queued := false
	missed := 0
	errs := make([]error, first.Deliveries)
	for sequence := 1; sequence < first.Deliveries; sequence++ {
		result, err := sender.Submit(sendCtx, mailboxID, id, sequence)
		queued = queued || result.Queued
		errs[sequence] = err
		unconfirmed = unconfirmed || !result.Accepted || err != nil
	}
	if unconfirmed {
		statuses, _, err := sender.Status(r.Context(), mailboxID, id)
		waiting, refused, unsure := openDeliveries(statuses, errs)
		missed = refused
		warning = joinWarnings(warning, openText(waiting, refused, unsure, err))
	}
	if !first.SentSaved && hasSent {
		finish, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		first.SentSaved = sender.FileSent(finish, mailboxID, id) == nil
		cancel()
	}
	if !first.SentSaved && hasSent {
		warning = joinWarnings(warning, "email accepted but Sent filing remains pending; sending it again will not repair Sent")
	}
	if missed > 0 {
		s.tellRefused(r, sender, mailboxID, id)
	}
	response := map[string]any{"ok": true, "sentSaved": first.SentSaved, "warning": warning, "outboxId": id}
	if queued {
		response["queued"] = true
		response["message"] = "Some recipients are queued until outside sending capacity is available; other recipients may already have received this message."
	}
	writeJSON(w, http.StatusOK, withCalendarReplyAck(r, response))
}

// writeTooLarge answers for a message refused for its size before it was stored, and says
// whether err was that.
func writeTooLarge(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, mailmsg.ErrMessageTooLarge) {
		return false
	}
	message := tooLargeText
	if refused := (*sso.TooLargeError)(nil); errors.As(err, &refused) {
		message = refused.Error()
	}
	http.Error(w, message, http.StatusRequestEntityTooLarge) // plain: some clients show the body as it is
	return true
}

// openText names what became of the recipients who don't have the message.
func openText(waiting, refused, unsure int, statusErr error) string {
	text := ""
	if waiting > 0 {
		text = queuedSomeText
	}
	if unsure > 0 || statusErr != nil {
		text = joinWarnings(text, unsureSomeText)
	} else if refused > 0 {
		text = joinWarnings(text, refusedSomeText)
	}
	return text
}

// tellRefused names in the Inbox who was refused, now rather than at the next hourly pass, which
// does it if this fails or a recipient still waits. The answer to the request names nobody, so
// that nobody is told twice, or not at all because the window is closed.
func (s *Server) tellRefused(r *http.Request, sender sso.NativeOutbound, mailboxID, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	if err := sender.Finish(ctx, mailboxID); err != nil && s.logger != nil {
		s.logger.Warn("the notice about refused recipients waits for the hourly pass", "correlation_id", id, "error", "mailbox storage unavailable")
	}
}

// Each direct recipient is attempted independently; an earlier refusal must
// never suppress unrelated recipients or authorize retry of an accepted one.
func (s *Server) finishNativeDirectSend(w http.ResponseWriter, r *http.Request, sendCtx context.Context, sender sso.NativeOutbound, mailboxID, id string, first sso.NativeOutboundResult, sendErr error, hasSent bool, warning string) {
	accepted := make([]bool, first.Deliveries)
	accepted[0] = first.Accepted
	errs := make([]error, first.Deliveries)
	errs[0] = sendErr
	saved := first.SentSaved
	queued := false
	for sequence := 1; sequence < first.Deliveries; sequence++ {
		if sendCtx.Err() != nil {
			break
		}
		result, err := sender.Submit(sendCtx, mailboxID, id, sequence)
		errs[sequence] = err
		accepted[sequence] = result.Accepted
		queued = queued || result.Queued
		saved = saved || result.SentSaved
	}
	// A background worker may have won a follow-on claim. Its durable receipt
	// still counts even when this caller could not acquire that same claim.
	statuses, filed, statusErr := sender.Status(r.Context(), mailboxID, id)
	if statusErr == nil {
		saved = saved || filed
		for _, status := range statuses {
			if status.State == "accepted" && status.Sequence < len(accepted) {
				accepted[status.Sequence] = true
			}
		}
	}
	confirmed := 0
	for _, yes := range accepted {
		if yes {
			confirmed++
		}
	}
	if confirmed > 0 && !saved && hasSent {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		saved = sender.FileSent(ctx, mailboxID, id) == nil
		cancel()
	}
	status := http.StatusOK
	response := map[string]any{"ok": accepted[0], "outboxId": id, "sentSaved": saved, "deliveryMode": "per-recipient", "deliveriesConfirmed": confirmed, "deliveriesTotal": first.Deliveries}
	waiting, refused, unsure := openDeliveries(statuses, errs)
	switch {
	case confirmed == first.Deliveries, refused == first.Deliveries:
	case waiting == first.Deliveries:
		warning = joinWarnings(warning, queuedAllText)
	default:
		warning = joinWarnings(warning, openText(waiting, refused, unsure, statusErr))
	}
	if waiting > 0 {
		response["ok"], response["queued"] = true, true
	} else if !accepted[0] {
		status = http.StatusServiceUnavailable
		response["error"] = unsureText
		if refused == first.Deliveries {
			response["error"] = refusedMailText
		} else if refused > 0 && unsure == 0 && statusErr == nil {
			response["error"] = refusedSomeText
		}
	}
	if refused > 0 && confirmed > 0 {
		s.tellRefused(r, sender, mailboxID, id)
	}
	if confirmed > 0 && !saved && hasSent {
		warning = joinWarnings(warning, "Sent filing remains pending; do not resend to repair Sent")
	}
	response["warning"] = warning
	if queued {
		response["queued"] = true
		response["message"] = "Some recipients are queued until outside sending capacity is available; other recipients may already have received this message."
	}
	writeJSON(w, status, withCalendarReplyAck(r, response))
}

// outboundJob normalizes deliveries and freezes the request's sender authority
// beside them; it answers and reports false when a delivery cannot be sent.
func outboundJob(w http.ResponseWriter, ac AuthContext, u users.User, from string, deliveries []mailbox.OutboundDelivery, sent []byte, enrollment bool, generation *uint64, expiresAt int64) (mailbox.OutboundJob, bool) {
	if len(deliveries) == 0 {
		http.Error(w, "no native deliveries supplied", http.StatusBadRequest)
		return mailbox.OutboundJob{}, false
	}
	for i := range deliveries {
		raw, err := mailmsg.NormalizeSMTPMessage(deliveries[i].Raw)
		if err != nil {
			http.Error(w, "native message cannot be submitted; correct the MIME size or line formatting", http.StatusBadRequest)
			return mailbox.OutboundJob{}, false
		}
		deliveries[i].Raw = raw
	}
	job := mailbox.OutboundJob{From: from, Deliveries: deliveries, Sent: sent, DeviceID: ac.DeviceID, DeviceWitness: ac.DeviceWitness, NativeSendEpoch: ac.NativeSendEpoch, PGPRevision: u.PGPRevision, Account: u.ID, RequiresEnrollment: enrollment, ExpiresAt: expiresAt}
	if generation != nil {
		job.MaterialGeneration = *generation
	} else if u.PGPKeyring != nil && !enrollment {
		job.MaterialGeneration = u.PGPKeyring.MaterialGeneration
	}
	return job, true
}

// nativeFrom resolves the requested From to an active ledger address of the
// sending mailbox a (empty means that mailbox's primary address). Outbound rechecks it, with its
// generation, under the authority fence.
func (s *Server) nativeFrom(a sso.NativeAssignment, requested string) (string, bool, error) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested == "" || requested == a.Address {
		return a.Address, true, nil
	}
	// A plus-tagged From (a reply to user+tag@) is its base address's to use,
	// unless the owner refuses plus addresses; a masked one only while live.
	x, tagged, err := s.ssoLifecycle.NativeAddressFor(requested)
	if err != nil || x.Mailbox != a.Owner.Mailbox || x.State != "active" {
		return requested, false, err
	}
	// postmaster@ and abuse@ on an organisation's own domain, which the account holder gets
	// without having such an address, only receive.
	base := requested
	if tagged {
		base = sso.PlusBase(requested)
	}
	if sso.VisibleAddress(x.Key()) != base {
		return requested, false, nil
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(a.UserID()))
	if err != nil {
		return requested, false, err
	}
	return requested, !settings.RefusesAddress(x.Address, tagged, time.Now()), nil
}

// maskedFrom reports whether from, which nativeFrom allowed for a, is a masked address.
func (s *Server) maskedFrom(a sso.NativeAssignment, from string) (bool, error) {
	if from == a.Address {
		return false, nil
	}
	x, _, err := s.ssoLifecycle.NativeAddressFor(from)
	if err != nil {
		return false, err
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(a.UserID()))
	if err != nil {
		return false, err
	}
	_, masked := settings.Masked(x.Address)
	return masked, nil
}

// refuseNativeFrom answers an unusable From; it reports whether it wrote.
func (s *Server) refuseNativeFrom(w http.ResponseWriter, a sso.NativeAssignment, requested string) (string, bool) {
	from, allowed, err := s.nativeFrom(a, requested)
	if err != nil {
		http.Error(w, "native mailbox unavailable; preserve mail and repair account authority", http.StatusServiceUnavailable)
		return "", true
	}
	if !allowed {
		http.Error(w, "From must be an active address of your mailbox", http.StatusForbidden)
		return "", true
	}
	return from, false
}

// The diagnostics response contains state only, never decrypted intent or device credentials.
func (s *Server) handleNativeOutboxStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !s.nativeMail {
		http.Error(w, "native outbox requires native mail mode", http.StatusNotFound)
		return
	}
	id := r.PathValue("id")
	if len(id) != 36 || !fsutil.SafePathComponent(id) {
		http.Error(w, "invalid outbox id", http.StatusBadRequest)
		return
	}
	statuses, sentSaved, err := s.nativeOutbound().Status(r.Context(), cmp.Or(ac.Mailbox, ac.UserID), id)
	if err != nil {
		http.Error(w, "native outbox unavailable; retain mail and repair storage before resubmitting", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"outboxId": id, "deliveries": statuses, "sentSaved": sentSaved})
}

// outboundFiles is the file rule for u as clients get it, from snap if that has it: files may go
// to localDomains only, and while allowed is false to nobody. granted means outside mail before a
// payment: Drive's public links are closed then, so clients don't point to them. Absent where
// there is no rule: external IMAP/SMTP accounts, and servers without outbound checks.
func (s *Server) outboundFiles(ctx context.Context, u users.User, snap *meSnapshot) (map[string]any, bool) {
	if scan, err := config.OutboundScanning(); err != nil || !scan.Enabled || u.NativeMailboxSource == "" {
		return nil, false
	}
	var local []string
	var warmup, granted bool
	var err error
	if snap != nil && snap.hasFilePolicy {
		local, warmup, granted, err = snap.localDomains, snap.outboundWarmup, snap.outboundGranted, snap.filePolicyErr
	} else {
		local, warmup, err = sso.FilePolicy(ctx, s.nativeDomains, s.orgGate(), u.OrgID)
		if err == nil && !warmup && u.OrgID != "" {
			var org tenancy.Org
			org, err = s.orgGate().ServedOrg(ctx, u.OrgID)
			granted = org.Granted()
		}
	}
	if err != nil && !s.multiTenant() {
		return nil, false
	}
	if err != nil { // without a rule the client would allow files
		local, warmup = []string{}, true
	}
	files := map[string]any{"localDomains": local, "allowed": !warmup}
	if granted && !warmup {
		files["granted"] = true
	}
	return files, true
}

// filesRefused applies the links-only file rule to recipients the server can see.
func (s *Server) filesRefused(ctx context.Context, org string, recipients []string) error {
	c, err := config.OutboundScanning()
	if err != nil {
		return outboundscan.ErrPending
	}
	if !c.Enabled {
		return nil
	}
	local, warmup, err := sso.FilePolicy(ctx, s.nativeDomains, s.orgGate(), org)
	if err != nil {
		return err
	}
	if warmup {
		return outboundscan.ErrWarmupFiles
	}
	if outboundscan.Outside(recipients, local) {
		return outboundscan.ErrFiles
	}
	return nil
}

func writeSafetyRefusal(w http.ResponseWriter, err error) {
	if sso.Refused(err) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "code": "send_safety", "ok": false})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "not sent: safety checks are temporarily unavailable; try again shortly", "ok": false})
}

// nativeSendErrorReason maps an unconfirmed native send error to a bounded
// static token for instance logs, never exposing provider text, paths or PII.
func nativeSendErrorReason(err error) string {
	switch {
	case errors.Is(err, mailmsg.ErrDomainRelay):
		return "domain_relay"
	case errors.Is(err, sso.ErrNativeDomain):
		return "domain_proof"
	case errors.Is(err, sso.ErrNativeRestoreHold):
		return "restore_hold"
	case errors.Is(err, sso.ErrCustomerDomainWaits): // these two are also held and stale
		return "customer_domain_waits"
	case errors.Is(err, sso.ErrCustomerDomainGone):
		return "customer_domain_gone"
	case sso.Temporary(err): // a failed read is also a provisioning error
		return "unavailable"
	case errors.Is(err, sso.ErrNativeOutboundStale):
		return "stale_authority"
	case errors.Is(err, sso.ErrNativeProvisioning):
		return "provisioning"
	case errors.Is(err, sso.ErrNativeOutboundHeld):
		return "held"
	case errors.Is(err, sso.ErrNativeOutboundSuppressed):
		return "suppressed"
	case errors.Is(err, mailbox.ErrCapacity):
		return "capacity"
	case errors.Is(err, mailbox.ErrOutbound):
		return "outbox_storage"
	default:
		return "unconfirmed"
	}
}
