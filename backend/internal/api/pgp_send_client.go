package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

// maxClientCiphertextBytes bounds one send-pgp request body.
//
// A request carries every delivery group's ciphertext plus the Sent copy, and
// each copy repeats the attachments in full, so this is larger than the
// inbound message cap it used to match. The browser derives its attachment
// budget from both figures (encryptedAttachmentBudget in pgpClient.ts): every
// copy must still fit mailmsg.MaxInboundMessageBytes or the recipient's server
// refuses it, and all copies together must fit here. Change one, change both.
const maxClientCiphertextBytes = 64 << 20

// clientEncryptedSendRequest is a send whose PGP work already happened in
// the browser. Each delivery is a complete RFC 3156 PGP/MIME message and the
// SMTP recipients it goes to; the server relays them and does not (cannot)
// look inside.
type clientEncryptedSendRequest struct {
	From string `json:"from"`
	// Subject is accepted and IGNORED. The real subject lives inside the
	// ciphertext as a protected header, both for the deliveries and now for the
	// Sent copy, so this server has no use for it and no business receiving it.
	// The field stays only so an older client's request still parses; the
	// current client sends the placeholder. Do not start reading it.
	Subject string `json:"subject"`
	// Deliveries are pre-encrypted. Multiple entries exist so BCC recipients
	// each get their own ciphertext and never appear in each other's
	// encryption headers — the same split buildPGPDeliveries makes
	// server-side.
	Deliveries []clientEncryptedDelivery `json:"deliveries"`
	// To/CC/BCC are the plaintext address lists, used only for the Sent-folder
	// copy and for logging. They are not trusted as the SMTP envelope: that
	// comes from each delivery's own Recipients.
	To  []string `json:"to"`
	CC  []string `json:"cc"`
	BCC []string `json:"bcc"`
	// SentCopy is the complete PGP/MIME message to store in the Sent folder,
	// encrypted by the browser to the sender's own key.
	//
	// Storing the plaintext body here instead — mirroring the server-side path's
	// habit of saving Sent unencrypted — quietly undoes the whole arrangement on a
	// client-custody account: the deliveries are ciphertext the server cannot read,
	// and then the same message arrives beside them in the clear, with its real
	// subject, on every send.
	SentCopy string `json:"sentCopy"`
	// SentCopyEncrypted asserts that SentCopy is that ciphertext rather than a
	// plaintext body. A copy that does not claim it is not stored — see
	// sentCopyDraft.
	SentCopyEncrypted bool   `json:"sentCopyEncrypted"`
	Mode              string `json:"mode"`
	// MaterialGeneration is the keyring generation the client encrypted and
	// signed with. Required on a converted account; see requireCurrentGeneration.
	MaterialGeneration *uint64 `json:"materialGeneration,omitempty"`
	// SendAt (RFC 3339) schedules the send. Every delivery must already be
	// dated then, and DraftCopy (buildEncryptedDraft) is what returns to Drafts
	// if it cannot go out.
	SendAt    string `json:"sendAt,omitempty"`
	DraftCopy string `json:"draftCopy,omitempty"`
	// SendDelay asks for the user's Send delay, held like a scheduled send
	// but dated when Send was pressed (unchecked, as for an immediate send);
	// it needs DraftCopy too.
	SendDelay bool `json:"sendDelay,omitempty"`
	sendAt    time.Time
	delayed   bool
	// ReplyToMessageID and ReplyToMailbox thread a reply exactly as on
	// /api/mail/send: the server reads the original and adds the outer
	// In-Reply-To and References to every delivery and the Sent copy.
	ReplyToMessageID string `json:"replyToMessageId,omitempty"`
	ReplyToMailbox   string `json:"replyToMailbox,omitempty"`
	// Signed says whether the client signed the deliveries, which this server
	// can't see inside ciphertext. Mail from a masked address must say false.
	Signed *bool `json:"signed,omitempty"`
}

type clientEncryptedDelivery struct {
	Recipients []string `json:"recipients"`
	Ciphertext string   `json:"ciphertext"`
}

// handleMailSendPGP delivers messages the browser encrypted and signed itself,
// for accounts whose PGP key is end-to-end protected.
//
// The server's role here is deliberately reduced to an SMTP relay for its own
// user: it holds the mailbox credentials the browser must not, and none of the
// key material it would need to produce or inspect these ciphertexts. That
// asymmetry is the whole design — see users.User's PGP block.
func (s *Server) handleMailSendPGP(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}

	if refuseOtherSession(w, r, ac) {
		return
	}
	var req clientEncryptedSendRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxClientCiphertextBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if len(req.Deliveries) == 0 {
		http.Error(w, "no deliveries supplied", http.StatusBadRequest)
		return
	}

	// Shape first, sender second. Every delivery is checked for well-formedness
	// before any of them is sent — a malformed delivery at index 3 discovered
	// only after 0, 1 and 2 went out is a partial send the caller cannot undo —
	// and this pass needs no IMAP config, so a malformed request still costs no
	// config read and no SMTP connection.
	prepared := make([]mailmsg.PreparedSMTPMessage, len(req.Deliveries))
	var all []string
	seenRecipients := map[string]bool{}
	for i, delivery := range req.Deliveries {
		if !s.asciiRecipients(w, delivery.Recipients) {
			return
		}
		recipients, rerr := parseDeliveryRecipients(delivery.Recipients)
		if rerr != nil {
			http.Error(w, fmt.Sprintf("delivery %d: %s", i, rerr), http.StatusBadRequest)
			return
		}
		if len(recipients) == 0 || strings.TrimSpace(delivery.Ciphertext) == "" {
			continue
		}
		// A batch is one message for quota purposes. Distinct Bcc groups are
		// allowed, but no recipient may receive that message more than once.
		for _, recipient := range recipients {
			key := strings.ToLower(recipient)
			if seenRecipients[key] {
				http.Error(w, "recipient appears in multiple delivery groups", http.StatusBadRequest)
				return
			}
			seenRecipients[key] = true
		}
		all = append(all, recipients...)
		if len(all) > s.recipientLimit() {
			http.Error(w, "too many recipients", http.StatusUnprocessableEntity)
			return
		}
		if err := validateClientDeliveryShape(strings.TrimSpace(delivery.Ciphertext)); err != nil {
			http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusBadRequest)
			return
		}
		normalized, normalizeErr := mailmsg.PrepareSMTPMessage([]byte(strings.TrimSpace(delivery.Ciphertext)))
		if normalizeErr != nil {
			http.Error(w, fmt.Sprintf("delivery %d: %s", i, normalizeErr), http.StatusBadRequest)
			return
		}
		prepared[i] = normalized
	}
	if len(all) == 0 {
		http.Error(w, "no deliveries supplied", http.StatusBadRequest)
		return
	}
	// The copies kept in Sent and Drafts carry no name outside the encryption
	// either; a Sent copy that is not ciphertext is dropped later (sentCopyDraft).
	keptSent := req.SentCopy
	if !req.SentCopyEncrypted {
		keptSent = ""
	}
	for _, c := range []struct{ label, raw string }{{"sentCopy", keptSent}, {"draftCopy", req.DraftCopy}} {
		if err := checkCopyName(c.raw); err != nil {
			http.Error(w, c.label+": "+err.Error(), http.StatusForbidden)
			return
		}
	}
	if !s.preflightHostedRecipients(w, r, all) {
		return
	}
	inReplyTo, references, ok := s.replyThreadingFor(w, r, strings.TrimSpace(req.ReplyToMessageID), strings.TrimSpace(req.ReplyToMailbox))
	if !ok {
		return
	}
	if inReplyTo != "" {
		for i, delivery := range req.Deliveries {
			raw := strings.TrimSpace(delivery.Ciphertext)
			if raw == "" {
				continue
			}
			threaded, err := threadClientMessage(raw, inReplyTo, references)
			if err != nil {
				http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusBadRequest)
				return
			}
			req.Deliveries[i].Ciphertext = threaded
			if prepared[i], err = mailmsg.PrepareSMTPMessage([]byte(threaded)); err != nil {
				http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusBadRequest)
				return
			}
		}
		// Refused before anything is delivered, so Sent never disagrees with
		// what the recipients got.
		if sent := strings.TrimSpace(req.SentCopy); sent != "" {
			threaded, err := threadClientMessage(sent, inReplyTo, references)
			if err != nil {
				http.Error(w, "sentCopy: "+err.Error(), http.StatusBadRequest)
				return
			}
			req.SentCopy = threaded
		}
	}
	var delay time.Duration
	if req.SendDelay && req.SendAt == "" {
		var err error
		if delay, err = s.sendDelay(ac.UserID); err != nil {
			http.Error(w, "your send delay setting could not be read; nothing was sent", http.StatusServiceUnavailable)
			return
		}
	}
	if req.SendAt != "" || delay > 0 {
		if msg := validateScheduledPGP(&req, time.Now(), delay); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
	}

	u, userErr := s.users.Get(ac.UserID)
	if userErr != nil {
		http.Error(w, "user unavailable", http.StatusInternalServerError)
		return
	}
	if !s.requireCurrentGeneration(w, ac, req.MaterialGeneration, u) {
		return
	}

	a, native, admissionErr := s.nativeMailboxAssignment(r.Context(), ac.UserID, ac.Mailbox)
	if admissionErr != nil {
		http.Error(w, "native mailbox unavailable; preserve mail and repair account authority", http.StatusServiceUnavailable)
		return
	}
	if native {
		from, refused := s.refuseNativeFrom(w, a, req.From)
		if refused {
			return
		}
		masked, err := s.maskedFrom(a, from)
		if err != nil {
			http.Error(w, "address settings unreadable; nothing was sent", http.StatusServiceUnavailable)
			return
		}
		personal, name := personalFrom(true, a, ac.UserID, from, ""), s.senderName(ac.UserID)
		deliveries := []mailbox.OutboundDelivery{}
		for i, delivery := range req.Deliveries {
			recipients, _ := parseDeliveryRecipients(delivery.Recipients)
			raw := strings.TrimSpace(delivery.Ciphertext)
			if len(recipients) == 0 || raw == "" {
				continue
			}
			if s.encryptedOnly() {
				raw = string(outboundscan.WithoutNames([]byte(raw)))
			}
			if err := validateDeliveryFrom(raw, from); err != nil {
				http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusForbidden)
				return
			}
			if masked && !unsignedDelivery(raw, req.Signed) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": maskedSignedMessage, "code": "masked_sender_signed"})
				return
			}
			if s.refuseDeliveryName(w, r, ac.UserID, i, raw, personal, name) {
				return
			}
			deliveries = append(deliveries, mailbox.OutboundDelivery{Recipients: recipients, Raw: []byte(raw)})
		}
		if s.encryptedOnly() {
			req.SentCopy, req.DraftCopy = string(outboundscan.WithoutNames([]byte(req.SentCopy))), string(outboundscan.WithoutNames([]byte(req.DraftCopy)))
			keptSent = string(outboundscan.WithoutNames([]byte(keptSent)))
		}
		for _, kept := range []string{strings.TrimSpace(keptSent), strings.TrimSpace(req.DraftCopy)} {
			if !masked || kept == "" {
				continue
			}
			if !unsignedDelivery(kept, req.Signed, "Bcc") || validateDeliveryFrom(kept, from) != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": maskedCopyMessage, "code": "masked_sender_signed"})
				return
			}
		}
		if err := s.requireMemberEncryption(r.Context(), ac, "send-pgp", deliveries); refuseMemberEncryption(w, err, false) {
			return
		}
		storedSent, storedDraft := "", ""
		if draft, want := sentCopyDraft(req); want {
			storedSent = string(draft.Raw)
		}
		if !req.sendAt.IsZero() {
			storedDraft = strings.TrimSpace(req.DraftCopy)
		}
		if !s.savedCopySealed("send-pgp", storedSent, storedDraft) {
			writeEncryptionRequired(w, savedCopyReadableMessage, []string{}, false)
			return
		}
		var sent []byte
		warning := ""
		if draft, want := sentCopyDraft(req); want {
			sent = draft.Raw
		} else if strings.TrimSpace(req.SentCopy) != "" {
			warning = "Sent copy was refused because it was not encrypted; reload this client before sending again"
		}
		if !req.sendAt.IsZero() {
			s.scheduleClientPGP(w, r, ac, u, req, true, from, "", deliveries, sent, nil)
			return
		}
		if !s.admitSend(w, r.Context(), ac.UserID, all) {
			return
		}
		s.finishNativeSend(w, r, ac, u, from, deliveries, sent, true, req.MaterialGeneration, 0, warning)
		return
	}
	payload, exists, err := s.outboundMailConfig(ac.UserID)
	if err != nil {
		outboundConfigError(w, err)
		return
	}
	if !exists {
		http.Error(w, "mail account is not configured", http.StatusBadRequest)
		return
	}
	smtpHost, smtpPort, addr, err := mailmsg.ResolveSMTPTarget(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	accountAddr := strings.TrimSpace(payload.Username)
	headerFrom, envelopeFrom, status, msg := s.resolveSendFrom(accountAddr, req.From, func() (*sendas.Store, error) {
		return s.sendAsFor(r)
	})
	if status != 0 {
		http.Error(w, msg, status)
		return
	}

	personal, name := personalFrom(false, sso.NativeAssignment{}, ac.UserID, headerFrom, accountAddr), s.senderName(ac.UserID)
	if alias, err := mail.ParseAddress(headerFrom); err == nil && alias.Name != "" {
		// A send-as alias keeps its own display name, as it does today.
		personal, name = true, alias.Name
	}
	// Now that the authorized From is known, bind every delivery's own From to
	// it. This is the check whose absence let the endpoint relay a fully
	// caller-chosen From — DKIM-aligned on a shared smarthost — straight past
	// the send-as authorization resolveMailFrom exists to enforce.
	for i, delivery := range req.Deliveries {
		ciphertext := strings.TrimSpace(delivery.Ciphertext)
		if ciphertext == "" {
			continue
		}
		if err := validateDeliveryFrom(ciphertext, headerFrom); err != nil {
			http.Error(w, fmt.Sprintf("delivery %d: %s", i, err), http.StatusForbidden)
			return
		}
		if s.refuseDeliveryName(w, r, ac.UserID, i, ciphertext, personal, name) {
			return
		}
	}

	groups := make([]smtpGroup, 0, len(req.Deliveries))
	raw := make([]mailbox.OutboundDelivery, 0, len(req.Deliveries))
	for i, delivery := range req.Deliveries {
		recipients, _ := parseDeliveryRecipients(delivery.Recipients)
		ciphertext := strings.TrimSpace(delivery.Ciphertext)
		if len(recipients) == 0 || ciphertext == "" {
			continue
		}
		groups = append(groups, smtpGroup{recipients: recipients, msg: prepared[i]})
		raw = append(raw, mailbox.OutboundDelivery{Recipients: recipients, Raw: []byte(ciphertext)})
	}
	// Only an encrypted Sent copy is stored; see sentCopyDraft.
	draft, wantSent := sentCopyDraft(req)
	var sentCopy *imapadapter.DraftMessage
	if wantSent {
		sentCopy = &draft
	}
	if !req.sendAt.IsZero() {
		s.scheduleClientPGP(w, r, ac, u, req, false, envelopeFrom, sanitizeHeaderValue(payload.Username), raw, nil, sentCopy)
		return
	}
	if !s.admitSend(w, r.Context(), ac.UserID, all) {
		return
	}
	account := smtpAccount{host: smtpHost, port: smtpPort, addr: addr, username: payload.Username, password: payload.Password}
	failed, saved, sendErr := s.deliverIMAP(r.Context(), ac.UserID, account, envelopeFrom, groups, sentCopy)
	if sendErr != nil {
		s.logger.Error("client-encrypted mail send failed", "error_kind", mailmsg.SMTPErrorKind(sendErr))
		writeMailSendError(w, sendErr)
		return
	}

	sentSaved := true
	warning := ""
	if !wantSent && strings.TrimSpace(req.SentCopy) != "" {
		// The client sent something, and it was not ciphertext. Delivery
		// already succeeded, so this is not worth failing the request over —
		// but the copy is dropped rather than stored, and the user is told.
		sentSaved = false
		warning = "email sent, but the Sent copy was not saved: reload the page to update this client"
		s.logger.Error("client-encrypted send: refused an unencrypted sent copy", "user_id", ac.UserID)
	}
	if wantSent && !saved {
		sentSaved = false
		warning = "email sent but could not be saved to Sent folder"
	}
	warning = joinWarnings(warning, partialDeliveryWarning(failed, len(req.Deliveries)-1, 0, 0))
	s.logger.Info("client-encrypted mail send completed",
		"user_id", ac.UserID, "deliveries", strconv.Itoa(len(req.Deliveries)), "failed", strconv.Itoa(failed))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sentSaved": sentSaved, "warning": warning})
}

// smtpAccount is the caller's own SMTP submission target and credentials.
type smtpAccount struct {
	host               string
	port               int
	addr               string
	username, password string
}

type smtpGroup struct {
	recipients []string
	msg        mailmsg.PreparedSMTPMessage
}

// deliverIMAP relays each group over the account's own SMTP, then appends sent
// (when given) to Sent. The first group is the hard-error send, so the caller
// learns the account or relay is broken before anything else goes out; later
// ones are per-Bcc and best effort, counted in failed. Shared by send-pgp and
// the scheduled-send sweeper.
func (s *Server) deliverIMAP(ctx context.Context, userID string, a smtpAccount, from string, groups []smtpGroup, sent *imapadapter.DraftMessage) (failed int, sentSaved bool, err error) {
	for i, g := range groups {
		sendErr := mailmsg.SMTPDeliverPrepared(a.host, a.port, a.addr, a.username, a.password, from, g.recipients, g.msg)
		// Accepted, then the session failed at QUIT: delivered, so the blind
		// copies and the Sent copy still follow.
		if sendErr == nil || errors.Is(sendErr, mailmsg.ErrSMTPAcceptedThenFailed) {
			continue
		}
		if i == 0 {
			return 0, false, sendErr
		}
		failed++
		s.logger.Error("client-encrypted bcc send failed", "recipient_count", strconv.Itoa(len(g.recipients)), "error_kind", mailmsg.SMTPErrorKind(sendErr))
	}
	if sent == nil {
		return failed, false, nil
	}
	mailClient, err := s.userMailClient(userID)
	if err == nil {
		err = mailClient.SaveSent(ctx, *sent)
	}
	if err != nil {
		s.logger.Error("client-encrypted send: save-sent failed", "error", err.Error())
		return failed, false, nil
	}
	return failed, true, nil
}

// validateScheduledPGP checks a scheduled client-encrypted send, or one held
// for delay, and records its time; it returns the refusal, or "" when the
// request can be scheduled.
func validateScheduledPGP(req *clientEncryptedSendRequest, now time.Time, delay time.Duration) string {
	// A held send goes out after the delay, dated by the browser when Send was
	// pressed; like an immediate send its Date is not checked against this
	// clock. A scheduled one must be dated at its send time.
	at := now.Add(delay)
	if delay == 0 {
		var err error
		if at, err = parseSendAt(req.SendAt, now); err != nil {
			return err.Error()
		}
	}
	// A draft needs a To; Bcc-only mail could not be returned to Drafts.
	if len(req.To) == 0 {
		return "scheduled mail needs a To recipient"
	}
	if validatePGPMimeDeliveryShape(strings.TrimSpace(req.DraftCopy)) != nil {
		return "scheduled mail needs an encrypted draftCopy; reload this client"
	}
	for i, delivery := range req.Deliveries {
		ciphertext := strings.TrimSpace(delivery.Ciphertext)
		if ciphertext == "" || delay > 0 {
			continue
		}
		hdr, err := deliveryHeaders(ciphertext)
		if err != nil {
			return fmt.Sprintf("delivery %d: %s", i, err)
		}
		date, err := mail.ParseDate(hdr.Get("Date"))
		if err != nil || date.Sub(at).Abs() > time.Minute {
			return fmt.Sprintf("delivery %d: Date must be the scheduled send time", i)
		}
	}
	req.sendAt, req.delayed = at, delay > 0
	return ""
}

// parseDeliveryRecipients trims, de-duplicates and *validates* each envelope
// recipient.
//
// The non-PGP send path runs its recipients through parseRecipientList; this
// one only trimmed and de-duplicated, so unparseable strings reached
// client.Rcpt. Two send paths disagreeing about what an address is is the kind
// of gap that grows teeth later, so they now agree.
func parseDeliveryRecipients(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, r := range in {
		raw := strings.TrimSpace(r)
		if raw == "" {
			continue
		}
		parsed, err := mail.ParseAddress(raw)
		if err != nil {
			return nil, errors.New("invalid recipient address")
		}
		key := strings.ToLower(parsed.Address)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, parsed.Address)
	}
	return out, nil
}

// requiredDeliveryHeaders are the RFC 5322 headers a delivery must carry.
//
// SMTPDeliver relays these bytes verbatim — it does not synthesize headers —
// so whatever the client sends is the entire message as far as the receiving
// MTA is concerned. Date is included because a message without one is
// non-conformant and gets stamped by a relay (or not at all) rather than
// reflecting when the sender actually sent it.
var requiredDeliveryHeaders = []string{"From:", "To:", "Subject:", "Date:"}

// forbiddenDeliveryHeaders are trace/authentication headers only a receiving
// MTA may legitimately add. A client that supplies them is asserting a
// delivery history that did not happen — and an Authentication-Results line
// forged here is exactly what the anti-phishing scan and the send-as
// verification both read elsewhere.
var forbiddenDeliveryHeaders = []string{"Received", "Authentication-Results", "Return-Path", "Bcc"}

// validateClientDeliveryShape accepts what the browser may hand this relay
// for delivery: an RFC 3156 multipart/encrypted message, or a multipart/signed
// one whose two parts and detached signature parse. A signed-only message is
// plaintext to this server by nature; it is still refused everywhere the
// server would STORE the bytes for the account (drafts, the Sent copy), which
// keep validatePGPMimeDeliveryShape.
// threadClientMessage puts a reply's In-Reply-To and References at the top of
// a browser-built message. Outer headers sit outside the PGP/MIME signature
// and ciphertext, so nothing the recipient verifies changes. A message that
// already names its own refuses, rather than carrying two answers.
func threadClientMessage(raw, inReplyTo string, references []string) (string, error) {
	hdr, err := deliveryHeaders(raw)
	if err != nil {
		return "", err
	}
	if len(hdr["In-Reply-To"]) > 0 || len(hdr["References"]) > 0 {
		return "", errors.New("already carries In-Reply-To or References; send replyToMessageId only")
	}
	eol := "\n"
	if strings.Contains(raw, "\r\n") {
		eol = "\r\n"
	}
	head := "In-Reply-To: " + inReplyTo + eol
	if len(references) > 0 {
		head += "References: " + strings.Join(references, eol+" ") + eol
	}
	return head + raw, nil
}

func validateClientDeliveryShape(delivery string) error {
	hdr, err := deliveryHeaders(delivery)
	if err != nil {
		return err
	}
	mediaType, params := deliveryMediaType(hdr)
	if strings.EqualFold(mediaType, "multipart/signed") {
		if !strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-signature") {
			return errors.New(`signed delivery must carry protocol="application/pgp-signature"`)
		}
		// The same parser the read side trusts: exactly two parts, a
		// conforming boundary, armor in plain sight. Anything looser is what
		// let a third, unsigned part ride under a verified badge elsewhere.
		if _, _, err := pgpmail.ExtractSignedParts([]byte(delivery)); err != nil {
			return errors.New("signed delivery is not a well-formed RFC 3156 multipart/signed message")
		}
		return nil
	}
	return requireEncryptedShape(delivery, mediaType, params)
}

// validatePGPMimeDeliveryShape checks that a message is ciphertext this server
// cannot read, independent of who the caller is, so it can run before any
// per-account state is loaded. Split out from the From binding for exactly
// that reason: a malformed request should cost no IMAP config read and no
// SMTP connection.
func validatePGPMimeDeliveryShape(delivery string) error {
	hdr, err := deliveryHeaders(delivery)
	if err != nil {
		return err
	}
	mediaType, params := deliveryMediaType(hdr)
	return requireEncryptedShape(delivery, mediaType, params)
}

// deliveryMediaType reads the outer Content-Type; a missing or unparseable one
// comes back empty and fails whichever shape check follows.
func deliveryMediaType(hdr textproto.MIMEHeader) (string, map[string]string) {
	if len(hdr["Content-Type"]) == 0 {
		return "", nil
	}
	mediaType, params, err := mime.ParseMediaType(hdr["Content-Type"][0])
	if err != nil {
		return "", nil
	}
	return mediaType, params
}

// requireEncryptedShape is the RFC 3156 multipart/encrypted check, rather than
// "the armor marker appears somewhere". A cleartext body with the marker
// buried in it is not ciphertext.
func requireEncryptedShape(delivery, mediaType string, params map[string]string) error {
	if !strings.EqualFold(mediaType, "multipart/encrypted") ||
		!strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-encrypted") {
		return errors.New(`delivery must be multipart/encrypted with protocol="application/pgp-encrypted"`)
	}
	if !strings.Contains(delivery, "-----BEGIN PGP MESSAGE-----") {
		return errors.New("delivery carries no OpenPGP message")
	}
	return nil
}

// deliveryHeaders parses and checks the header block every client delivery
// must carry, whatever its body shape.
func deliveryHeaders(delivery string) (textproto.MIMEHeader, error) {
	hdr, err := deliveryHeaderFields(delivery)
	if err != nil {
		return nil, err
	}

	var missing []string
	for _, header := range requiredDeliveryHeaders {
		name := textproto.CanonicalMIMEHeaderKey(strings.TrimSuffix(header, ":"))
		if len(hdr[name]) == 0 {
			missing = append(missing, strings.TrimSuffix(header, ":"))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("delivery is missing required header(s): %s", strings.Join(missing, ", "))
	}
	for _, name := range forbiddenDeliveryHeaders {
		if len(hdr[textproto.CanonicalMIMEHeaderKey(name)]) > 0 {
			return nil, fmt.Errorf("delivery must not carry a %s header", name)
		}
	}

	// Exactly one From. Duplicates are refused rather than resolved: which one
	// a receiving MTA honors is not ours to guess, and a second From above a
	// signed one is a standard way to make what a verifier checks and what a
	// reader sees differ.
	if len(hdr["From"]) != 1 {
		return nil, errors.New("delivery must carry exactly one From header")
	}
	if _, err := mail.ParseAddress(hdr["From"][0]); err != nil {
		return nil, errors.New("delivery From header is not a valid address")
	}
	return hdr, nil
}

// parseDeliveryHeaders reads just the header block, normalizing bare-LF line
// endings first so a client that folded with \n is still parseable.
func parseDeliveryHeaders(headerBlock string) (textproto.MIMEHeader, error) {
	normalized := strings.ReplaceAll(strings.ReplaceAll(headerBlock, "\r\n", "\n"), "\n", "\r\n")
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(normalized + "\r\n\r\n")))
	return reader.ReadMIMEHeader()
}

// deliveryHeaderFields parses a client-built message's header block.
func deliveryHeaderFields(delivery string) (textproto.MIMEHeader, error) {
	headerBlock, _, found := strings.Cut(delivery, "\r\n\r\n")
	if !found {
		// Tolerate bare-LF folding from a client that did not use CRLF; the
		// SMTP layer normalizes on the way out.
		headerBlock, _, found = strings.Cut(delivery, "\n\n")
	}
	if !found {
		return nil, errors.New("delivery has no header block: expected RFC 5322 headers followed by a blank line")
	}
	hdr, err := parseDeliveryHeaders(headerBlock)
	if err != nil {
		return nil, fmt.Errorf("delivery headers are not parseable: %w", err)
	}
	return hdr, nil
}

// validateDeliveryFrom binds a delivery's own From header to the address
// resolveMailFrom authorized for this caller — their account address, or a
// verified send-as alias.
//
// Its absence made the endpoint a sender-spoofing relay: handleMailSendPGP
// called resolveMailFrom and discarded its headerFrom return, so the From the
// recipient saw was whatever the caller wrote, relayed verbatim over the
// account's authenticated SMTP session. On a shared organizational smarthost
// that mail is DKIM-aligned and indistinguishable from genuine internal mail —
// and a paired device, which the route table deliberately denies send-as
// management, could produce it.
//
// Shape is assumed already checked by validatePGPMimeDeliveryShape.
func validateDeliveryFrom(delivery, authorizedFrom string) error {
	hdr, err := deliveryHeaderFields(delivery)
	if err != nil {
		return err
	}
	if len(hdr["From"]) != 1 {
		return errors.New("delivery must carry exactly one From header")
	}
	parsedFrom, err := mail.ParseAddress(hdr["From"][0])
	if err != nil {
		return errors.New("delivery From header is not a valid address")
	}
	parsedAuthorized, err := mail.ParseAddress(authorizedFrom)
	if err != nil {
		return errors.New("no authorized From address for this account")
	}
	if !strings.EqualFold(strings.TrimSpace(parsedFrom.Address), strings.TrimSpace(parsedAuthorized.Address)) {
		return errors.New("delivery From is not an address this account may send as")
	}
	return nil
}

const maskedSignedMessage = "Mail from a masked address can't be signed. Turn off Sign, or update this app if it is off; nothing was sent"

const maskedCopyMessage = "The copy to keep of mail from a masked address must be encrypted, unsigned and from that address. Update this app; nothing was sent"

// unsignedDelivery reports whether a client-built message shows nothing but ciphertext and
// an envelope, which may have the headers in more, and the client says it isn't signed.
func unsignedDelivery(raw string, signed *bool, more ...string) bool {
	return signed != nil && !*signed && outboundscan.OnlyCiphertext([]byte(raw), more...)
}

// sentCopyDraft decides what, if anything, to append to the Sent folder for a
// client-custody send, and reports false when nothing should be.
//
// The copy is appended verbatim as Raw. Rebuilding it from Subject/Body would
// wrap an already-complete multipart/encrypted message in a fresh envelope
// (nothing would decrypt it) and would need the real Subject — the very value
// the encryption is hiding. The draft therefore carries the placeholder subject,
// matching what the browser already put in the ciphertext's outer headers.
//
// A copy that does not claim to be encrypted is refused: this server has no key
// for a client-custody account by construction, so accepting cleartext would
// mean doing the one thing the mode promises not to do, on every send. Dropping
// the copy is the lesser harm — the message itself is already delivered, and a
// client that is behind fixes itself on reload.
//
// Recipient lists stay in the clear. SMTP needs them, they are already in the
// request as the envelope, and the Sent folder listing is unusable without them.
func sentCopyDraft(req clientEncryptedSendRequest) (imapadapter.DraftMessage, bool) {
	copyBytes := strings.TrimSpace(req.SentCopy)
	if copyBytes == "" || !req.SentCopyEncrypted {
		return imapadapter.DraftMessage{}, false
	}
	// The flag is the client's claim; the bytes are the evidence. A copy that
	// is not RFC 3156 ciphertext is dropped and the caller warns, so a rolled
	// back or foreign client cannot put plaintext in Sent by asserting it.
	if err := validatePGPMimeDeliveryShape(copyBytes); err != nil {
		return imapadapter.DraftMessage{}, false
	}
	return imapadapter.DraftMessage{
		To:      req.To,
		CC:      req.CC,
		BCC:     req.BCC,
		Subject: pgpmail.OuterPlaceholderSubject,
		Raw:     []byte(req.SentCopy),
	}, true
}
