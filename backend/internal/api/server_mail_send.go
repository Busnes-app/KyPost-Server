// Composing and sending mail: recipient parsing, the PGP recipient plan and
// per-recipient delivery split, From resolution, and the send/draft handlers.
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpdiscovery"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// maxRecipientsPerSend bounds one outbound message's recipient count, well
// above any real send and far below what the 25 MiB body could carry.
const maxRecipientsPerSend = config.SingleRecipientLimit

// countRecipients counts comma-separated entries without allocating a parsed
// list, so an oversized request is refused before any per-address work.
func countRecipients(fields ...string) int {
	n := 0
	for _, f := range fields {
		for _, part := range strings.Split(f, ",") {
			if strings.TrimSpace(part) != "" {
				n++
			}
		}
	}
	return n
}

func parseRecipientList(raw string) ([]string, error) {
	normalized := strings.TrimSpace(strings.ReplaceAll(raw, ";", ","))
	if normalized == "" {
		return []string{}, nil
	}
	addresses, err := mail.ParseAddressList(normalized)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		if addr == nil {
			continue
		}
		clean := strings.TrimSpace(addr.Address)
		if clean == "" {
			continue
		}
		out = append(out, clean)
	}
	return out, nil
}

// decodeMailRequest decodes and validates the shared to/cc/bcc/subject/body/
// mode/attachments JSON body used by both the send and draft-save endpoints.
// On error it returns the client-facing error message alongside the error.
func decodeMailRequest(r *http.Request, limits ...int) (mailRequest, string, error) {
	limit := maxRecipientsPerSend
	if len(limits) == 1 {
		limit = limits[0]
	}
	var raw struct {
		To          string `json:"to"`
		CC          string `json:"cc"`
		BCC         string `json:"bcc"`
		Subject     string `json:"subject"`
		Body        string `json:"body"`
		Mode        string `json:"mode"`
		From        string `json:"from"`
		Attachments []struct {
			Name       string `json:"name"`
			MimeType   string `json:"mimeType"`
			DataBase64 string `json:"dataBase64"`
		} `json:"attachments"`
		Encrypt             bool `json:"encrypt"`
		Sign                bool `json:"sign"`
		AllowPickupFallback bool `json:"allowPickupFallback"`
		// PGPDraft is a complete PGP/MIME message the browser encrypted to
		// the sender's own key. Drafts only; see handleMailDraft.
		PGPDraft string `json:"pgpDraft"`
		// ReplyToMessageID is the list messageId of the message being
		// answered; the server reads its threading headers itself.
		ReplyToMessageID string `json:"replyToMessageId"`
		ReplyToMailbox   string `json:"replyToMailbox"`
		// CalendarReply is an iTIP REPLY (an RSVP) sent as a text/calendar
		// alternative to the body. Send only; drafts ignore it.
		CalendarReply *struct {
			ICS string `json:"ics"`
		} `json:"calendarReply"`
		SendAt    string `json:"sendAt"`
		SendDelay bool   `json:"sendDelay"`
	}
	// Check the declared size before reading, so an oversized send says so.
	// Without this the LimitReader below just truncates the JSON mid-value and
	// the decoder reports a syntax error, which reaches the user as "invalid
	// request" — indistinguishable from malformed JSON, for what is the single
	// most likely reason a send fails.
	if r.ContentLength > maxMailRequestBytes {
		return mailRequest{}, mailTooLargeMessage, errors.New("request body limit exceeded")
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxMailRequestBytes)).Decode(&raw); err != nil {
		// A chunked request declares no length, so the limit above cannot see
		// it and the reader truncates instead. Truncation surfaces as an
		// unexpected EOF, which is far more often an over-cap body than a
		// client that stopped writing valid JSON halfway.
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return mailRequest{}, mailTooLargeMessage, err
		}
		return mailRequest{}, "invalid request", err
	}

	attachments := make([]mailmsg.Attachment, 0, len(raw.Attachments))
	attachmentTotal := 0
	for _, a := range raw.Attachments {
		content, err := base64.StdEncoding.DecodeString(a.DataBase64)
		if err != nil {
			return mailRequest{}, "invalid attachment encoding", err
		}
		attachmentTotal += len(content)
		if attachmentTotal > maxMailAttachmentBytes {
			return mailRequest{}, attachmentsTooLargeMessage,
				errors.New("attachment size limit exceeded")
		}
		attachments = append(attachments, mailmsg.Attachment{
			Name:     a.Name,
			MimeType: a.MimeType,
			Content:  content,
		})
	}

	// Bounded. Key resolution re-reads and re-unmarshals the entire contacts
	// file per address, so an unbounded list made one 25 MiB request into hours
	// of uninterruptible O(addresses x contacts) work that a client disconnect
	// could not stop.
	if n := countRecipients(raw.To, raw.CC, raw.BCC); n > limit {
		return mailRequest{}, "too many recipients", fmt.Errorf("too many recipients: %d (limit %d)", n, limit)
	}

	toList, err := parseRecipientList(raw.To)
	if err != nil || len(toList) == 0 {
		if err == nil {
			err = errors.New("missing to recipient")
		}
		return mailRequest{}, "valid TO recipient is required", err
	}
	ccList, err := parseRecipientList(raw.CC)
	if err != nil {
		return mailRequest{}, "invalid CC recipients", err
	}
	bccList, err := parseRecipientList(raw.BCC)
	if err != nil {
		return mailRequest{}, "invalid BCC recipients", err
	}

	sendAt, err := parseSendAt(raw.SendAt, time.Now())
	if err != nil {
		return mailRequest{}, err.Error(), err
	}

	// A browser-encrypted draft carries no name outside the encryption (checkCopyName).
	if err := checkCopyName(raw.PGPDraft); err != nil {
		return mailRequest{}, "encrypted draft: " + err.Error(), err
	}

	var calendarReplyICS *string
	if raw.CalendarReply != nil {
		calendarReplyICS = &raw.CalendarReply.ICS
	}

	return mailRequest{
		CalendarReplyICS:    calendarReplyICS,
		Subject:             raw.Subject,
		Body:                raw.Body,
		EncodedBody:         base64.StdEncoding.EncodeToString([]byte(raw.Body)),
		Mode:                raw.Mode,
		To:                  toList,
		CC:                  ccList,
		BCC:                 bccList,
		Attachments:         attachments,
		Encrypt:             raw.Encrypt,
		Sign:                raw.Sign,
		AllowPickupFallback: raw.AllowPickupFallback,
		PGPDraft:            strings.TrimSpace(raw.PGPDraft),
		From:                raw.From,
		ReplyToMessageID:    strings.TrimSpace(raw.ReplyToMessageID),
		ReplyToMailbox:      strings.TrimSpace(raw.ReplyToMailbox),
		SendAt:              sendAt,
		SendDelay:           raw.SendDelay,
	}, "", nil
}

// sessionUserParam names the tab's account on a GET the browser makes by
// itself (a link, an image, a download), which can carry no header.
const sessionUserParam = "kypostUser"

// refuseOtherSession answers 409 when the web client names, in X-KyPost-User
// (or, on a GET or HEAD, the kypostUser query parameter), an account other
// than the session's: the tab started this request signed in as someone else
// (another tab changed the cookie), so it must not act as this one. Every
// cookie-session request already passes it in withAuth and withMailAuth.
func refuseOtherSession(w http.ResponseWriter, r *http.Request, ac AuthContext) bool {
	want := r.Header.Get("X-KyPost-User")
	if want == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		want = r.URL.Query().Get(sessionUserParam)
	}
	if want != "" && want != ac.UserID {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "this tab is now signed in as a different account; nothing was sent or changed", "sessionChanged": true})
		return true
	}
	return false
}

func sanitizeHeaderValue(value string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " "))
}

// findKeyedContact looks up email among the store's contacts (case-
// insensitive) and returns the first contact that has a PGP key on file.
func findKeyedContact(store *contacts.Store, email string) (contacts.Contact, bool, error) {
	target := strings.ToLower(strings.TrimSpace(email))
	if target == "" {
		return contacts.Contact{}, false, nil
	}
	all, err := store.List()
	if err != nil {
		return contacts.Contact{}, false, err
	}
	for _, c := range all {
		if c.PGPKey == "" {
			continue
		}
		for _, e := range c.Emails {
			if strings.ToLower(strings.TrimSpace(e.Value)) == target {
				return c, true, nil
			}
		}
	}
	return contacts.Contact{}, false, nil
}

// buildPGPRecipientPlan resolves each recipient's contact PGP key and
// builds a pgpRecipientPlan. Recipients are deduplicated case-insensitively
// across To+CC+BCC combined, keeping only the first occurrence — an address
// listed in both To and BCC is treated as a To recipient.
func buildPGPRecipientPlan(ctx context.Context, toList, ccList, bccList []string, resolver *keyResolver) (pgpRecipientPlan, error) {
	var plan pgpRecipientPlan
	seen := map[string]bool{}

	// The TIER is load-bearing and must not be collapsed away here: tierKeyChanged
	// carries Usable:false, so returning only (Armored, Usable) made a broken pin
	// indistinguishable from a recipient who never had a key.
	resolve := func(recipient string) (armoredKey string, usable bool, changed bool, err error) {
		rk := resolver.resolve(ctx, recipient)
		return rk.Armored, rk.Usable, rk.Tier == tierKeyChanged, rk.Err
	}

	toCC := append(append([]string{}, toList...), ccList...)
	for _, recipient := range toCC {
		lower := strings.ToLower(strings.TrimSpace(recipient))
		if lower == "" || seen[lower] {
			continue
		}
		seen[lower] = true
		key, ok, changed, err := resolve(recipient)
		if err != nil {
			return pgpRecipientPlan{}, err
		}
		switch {
		case ok:
			plan.toCCEmails = append(plan.toCCEmails, recipient)
			plan.toCCKeys = append(plan.toCCKeys, key)
		case changed:
			plan.keyChangedEmails = append(plan.keyChangedEmails, recipient)
		default:
			plan.withoutKeyEmails = append(plan.withoutKeyEmails, recipient)
		}
	}
	for _, recipient := range bccList {
		lower := strings.ToLower(strings.TrimSpace(recipient))
		if lower == "" || seen[lower] {
			continue
		}
		seen[lower] = true
		key, ok, changed, err := resolve(recipient)
		if err != nil {
			return pgpRecipientPlan{}, err
		}
		switch {
		case ok:
			plan.bccEmails = append(plan.bccEmails, recipient)
			plan.bccKeys = append(plan.bccKeys, key)
		case changed:
			plan.keyChangedEmails = append(plan.keyChangedEmails, recipient)
		default:
			plan.withoutKeyEmails = append(plan.withoutKeyEmails, recipient)
		}
	}
	return plan, nil
}

// buildPGPDeliveries encrypts msg once for plan's shared To/CC recipients
// (if any) and once individually for each of plan's BCC recipients, so no
// BCC recipient's key ID ever appears in a ciphertext another recipient can
// inspect. signer is passed straight through to EncryptMIME for every
// delivery (nil if the caller didn't request signing).
func buildPGPDeliveries(msg []byte, plan pgpRecipientPlan, signer *pgpmail.Identity) ([]pgpDelivery, error) {
	var deliveries []pgpDelivery
	if len(plan.toCCEmails) > 0 {
		ciphertext, err := pgpmail.EncryptMIME(msg, plan.toCCKeys, signer)
		if err != nil {
			return nil, fmt.Errorf("encrypt to/cc recipients: %w", err)
		}
		deliveries = append(deliveries, pgpDelivery{Recipients: plan.toCCEmails, Ciphertext: ciphertext})
	}
	for i, recipient := range plan.bccEmails {
		ciphertext, err := pgpmail.EncryptMIME(msg, []string{plan.bccKeys[i]}, signer)
		if err != nil {
			return nil, fmt.Errorf("encrypt bcc recipient %d: %w", i, err)
		}
		deliveries = append(deliveries, pgpDelivery{Recipients: []string{recipient}, Ciphertext: ciphertext})
	}
	return deliveries, nil
}

// encryptedSentCopy wraps an outbound message as a PGP/MIME copy encrypted to
// the sender's own key, for the Sent folder. Returns nil (and no error) when
// there is no key to encrypt to.
//
// Encrypting to recipients does not require a key of your own — handleMailSend
// only insists on one for signing — so selfArmoredPubKey is genuinely optional
// and its absence is not a failure. The caller keeps today's plaintext copy in
// that case; there is nothing better available.
//
// Passing the same signer used for the deliveries keeps the copy's signature
// state matching what went out, so the reader does not report a signed message
// as unsigned in Sent.
func encryptedSentCopy(msg []byte, selfArmoredPubKey string, signer *pgpmail.Identity) ([]byte, error) {
	if strings.TrimSpace(selfArmoredPubKey) == "" {
		return nil, nil
	}
	// EncryptMIME moves the real Subject inside the ciphertext as a protected
	// header and leaves OuterPlaceholderSubject outside, exactly as it does for
	// the deliveries — so the stored copy hides the same things the wire
	// message does.
	return pgpmail.EncryptMIME(msg, []string{selfArmoredPubKey}, signer)
}

// sentCopyForSend returns the PGP/MIME Sent copy for this send, or nil.
//
// Only an encrypted send gets a wrapped copy. Wrapping an unencrypted one would
// lock the sender out of an outbox they never asked to protect, and would put a
// "PGP: encrypted" badge on a message that went out in the clear — the same
// misreporting this fixes, pointing the other way. An unencrypted send
// therefore returns nil with no warning, and the caller appends the delivered
// bytes (plus Bcc) as the readable copy.
//
// For an ENCRYPTED send, nil means no Sent copy is saved at all. It does not
// mean "fall back to the readable one" — see sentCopyDraftForSend.
//
// That fallback used to exist, justified by the observation that a
// server-custody account's key is one this server holds anyway, so a readable
// copy revealed nothing to this server that it could not already read. True,
// and beside the point: the Sent copy is APPENDed to the account's IMAP host,
// which is somebody else's machine and holds no key at all. The body and the
// real Subject of every encrypted message landed there in the clear — the exact
// disclosure the sender ticked a box to prevent. The client-custody path
// (sentCopyDraft, pgp_send_client.go) has always refused to save anything
// rather than save cleartext; this is the same refusal, arrived at late.
//
// Losing the copy is a real cost and is never silent. The second return is a
// warning for the send response, because the user asked for encryption, the
// message DID go out, and a log line they will never read is not their answer.
// finishMailSend also reports sentSaved:false, which the composer already
// renders.
//
// The two failure kinds warn differently because the remedy differs: an encrypt
// failure is something to report, while "you have no key of your own" is fixed
// by generating one.
func (s *Server) sentCopyForSend(userID string, msg []byte, req mailRequest, signer *pgpmail.Identity) ([]byte, string) {
	if !req.Encrypt {
		return nil, ""
	}
	const warning = "This message was sent encrypted, but the copy for your Sent folder could not be encrypted, so it was not saved. Your recipients received the message."
	const noKeyWarning = "This message was sent encrypted. You have no PGP key of your own to encrypt a Sent copy to, so no copy was saved. Generate a key to keep copies of the encrypted mail you send."
	u, err := s.users.Get(userID)
	if err != nil {
		s.logger.Error("sent copy not saved: cannot read account", "error", err.Error())
		return nil, warning
	}
	copyBytes, err := encryptedSentCopy(msg, u.PGPPublicKey, signer)
	if err != nil {
		s.logger.Error("sent copy not saved: encrypt failed", "error", err.Error())
		return nil, warning
	}
	if copyBytes == nil {
		// No key of this account's own. Encrypting to recipients never required
		// one, so nothing FAILED — but there is still no copy, and that is not
		// something to leave the sender to discover.
		s.logger.Info("sent copy not saved: account has no pgp key of its own", "user_id", userID)
		return nil, noKeyWarning
	}
	return copyBytes, ""
}

// joinWarnings combines the send warnings into the single response.warning
// field, dropping empties. A send can produce more than one (undelivered BCC
// ciphertexts plus an unencrypted Sent copy) and the user needs both.
func joinWarnings(warnings ...string) string {
	kept := make([]string, 0, len(warnings))
	for _, w := range warnings {
		if strings.TrimSpace(w) != "" {
			kept = append(kept, w)
		}
	}
	return strings.Join(kept, " ")
}

// sentCopyDraftForSend decides what finishMailSend APPENDs to Sent: the
// prepared copy verbatim, or NOTHING (save=false) when there is none. A Sent
// copy is never rebuilt from request fields: the delivered bytes (plus Bcc)
// carry the delivered Message-ID, Date and From, and an encrypted send's copy
// is ciphertext.
//
// An empty copy on an encrypted send means encryption of the copy failed, or
// the sender has no key of their own, and the only two answers available are
// "save the cleartext" and "save nothing". Saving the cleartext puts the body
// and real Subject of a message the user encrypted onto their IMAP provider's
// disk, which is the disclosure they encrypted to prevent, and it is invisible
// from the composer. Saving nothing loses the record, which is worse for
// bookkeeping and better for the promise the product makes; sentCopyForSend
// warns and finishMailSend reports sentSaved:false. sentCopyDraft on the
// client-custody path (pgp_send_client.go) made the same choice.
//
// Recipient lists stay in the clear: the Sent folder listing is unusable
// without them, and SMTP already carried them.
func sentCopyDraftForSend(toList, ccList, bccList []string, sentCopy []byte) (imapadapter.DraftMessage, bool) {
	if len(sentCopy) == 0 {
		return imapadapter.DraftMessage{}, false
	}
	return imapadapter.DraftMessage{To: toList, CC: ccList, BCC: bccList, Raw: sentCopy}, true
}

// resolveMailFrom decides the From header value handleMailSend should use,
// given the account's own IMAP username (accountAddr — already sanitized
// and confirmed non-empty by the caller) and the client-requested From
// address (requestedFrom, exactly as decoded from the JSON body — not yet
// trimmed or validated).
//
// If requestedFrom is empty, or names the account's own address
// (case-insensitively), it resolves to accountAddr and aliasStoreFn is
// never called — this preserves today's zero-lookup behavior exactly for
// every existing caller (which never sends `from` at all) and for a caller
// that explicitly re-submits their own address.
//
// Otherwise requestedFrom is parsed as an RFC 5322 address, and
// aliasStoreFn (typically s.sendAsFor(r), passed lazily so it's only
// invoked when actually needed) is consulted for a verified alias matching
// it. A verified alias's stored DisplayName is used to format the
// resolved From via mail.Address.String(), so a display name with special
// characters gets properly quoted/encoded.
//
// On success it returns the resolved header-From and envelope-From values
// and status 0. On failure it returns empty values, along with the exact
// HTTP status code and client-facing message handleMailSend should respond
// with — malformed address (400), alias store unavailable (500), or
// address not a verified alias (403).
//
// headerFrom and envelopeFrom MUST be kept separate by every caller:
// headerFrom may carry a display name (RFC 5322 formatted, for the MIME
// From: header) while envelopeFrom is always a bare addr-spec. net/smtp's
// Mail()/SendMail() never parses the from string it's given — it only
// wraps it verbatim as MAIL FROM:<%s> — so passing a display-name-formatted
// or already-angle-bracketed value as the envelope sender produces a
// malformed SMTP command that real servers reject.
func resolveMailFrom(accountAddr, requestedFrom string, aliasStoreFn func() (*sendas.Store, error)) (headerFrom, envelopeFrom string, status int, msg string) {
	requested := strings.TrimSpace(requestedFrom)
	if requested == "" {
		return accountAddr, accountAddr, 0, ""
	}
	parsed, perr := mail.ParseAddress(requested)
	if perr != nil {
		return "", "", http.StatusBadRequest, "invalid from address"
	}
	candidate := strings.ToLower(parsed.Address)
	if strings.EqualFold(candidate, accountAddr) {
		return accountAddr, accountAddr, 0, ""
	}
	aliasStore, aerr := aliasStoreFn()
	if errors.Is(aerr, errSendAsHosted) {
		return "", "", http.StatusForbidden, errSendAsHosted.Error()
	}
	if aerr != nil {
		return "", "", http.StatusInternalServerError, "failed to check send-as aliases"
	}
	alias, ok, ferr := aliasStore.FindVerifiedByEmail(candidate)
	if ferr != nil {
		// Unreadable alias file: a storage fault, not a verdict. Answering 403
		// here would be a guess, and answering from the last good in-memory copy
		// would authorize an alias the account may have deleted.
		return "", "", http.StatusInternalServerError, "failed to check send-as aliases"
	}
	if !ok {
		return "", "", http.StatusForbidden, "the from address is not a verified send-as alias for this account"
	}
	headerFrom = sanitizeHeaderValue((&mail.Address{Name: alias.DisplayName, Address: alias.Email}).String())
	envelopeFrom = sanitizeHeaderValue(alias.Email)
	return headerFrom, envelopeFrom, 0, ""
}

// errSendAsHosted refuses send-as in multi-tenant mode: hosted native mail has
// no user SMTP to verify an alias against, so only the account address sends.
var errSendAsHosted = errors.New("send-as addresses are not available on hosted accounts")

// resolveSendFrom is resolveMailFrom with the hosted rule applied.
func (s *Server) resolveSendFrom(accountAddr, requestedFrom string, aliasStoreFn func() (*sendas.Store, error)) (string, string, int, string) {
	if s.multiTenant() {
		aliasStoreFn = func() (*sendas.Store, error) { return nil, errSendAsHosted }
	}
	return resolveMailFrom(accountAddr, requestedFrom, aliasStoreFn)
}

// composeSend stamps one compose intent and returns the wire bytes, the Sent
// copy source and every envelope recipient. The wire message deliberately omits
// Bcc — a delivered message must not name its blind recipients — while the
// stored copy is the only record the sender has of who they sent to, so it
// carries a Bcc header. Encrypting the wire bytes instead would drop it:
// pgpmail preserves Bcc on the outer envelope but cannot invent a header the
// input never had, and SaveSent ignores DraftMessage.BCC whenever Raw is set.
// Bcc stays on the outer envelope rather than moving inside the ciphertext,
// matching To and Cc; pgpmail's protected headers are deliberately
// Subject-only. Both copies share one Date and Message-ID.
func composeSend(m mailmsg.Message, bcc []string) (wire, sent []byte, recipients []string) {
	m = m.Stamp()
	m.BCC = nil
	wire = m.Build()
	m.BCC = bcc
	return wire, m.Build(), append(append(append([]string{}, m.To...), m.CC...), bcc...)
}

// hostedCalendarAnswer replaces a calendar reply on a hosted server with an answer
// KyPost writes itself: only the organizer gets it, and without files. It returns the
// attendee, who must be the authorised sender.
func hostedCalendarAnswer(req *mailRequest, now time.Time) (attendee string, err error) {
	answer, err := mailmsg.NewCalendarAnswer(req.CalendarReply, req.Subject, now)
	if err != nil {
		return "", err
	}
	organizer, err := asciiAddress(answer.Organizer)
	if err != nil || len(req.To) != 1 || len(req.CC)+len(req.BCC) != 0 || !strings.EqualFold(req.To[0], organizer) {
		return "", errors.New("a calendar reply goes to the organizer of the event only")
	}
	if len(req.Attachments) != 0 {
		return "", errors.New("a calendar reply carries no files")
	}
	req.CalendarReply, req.Subject, req.Body, req.Mode = answer.ICS, answer.Subject, answer.Body, "plain"
	req.EncodedBody = base64.StdEncoding.EncodeToString([]byte(answer.Body))
	return answer.Attendee, nil
}

// calendarReplySentKey marks a request whose message carries a built
// calendarReply part, for the success response.
type calendarReplySentKey struct{}

// withCalendarReplyAck adds "calendarReply": true to a successful send
// response whose message carried the iTIP part. A server that predates the
// field never writes it, which is how a client tells it was ignored.
func withCalendarReplyAck(r *http.Request, resp map[string]any) map[string]any {
	if sent, _ := r.Context().Value(calendarReplySentKey{}).(bool); sent {
		resp["calendarReply"] = true
	}
	return resp
}

// replyThreading reads the threading headers of the message being answered,
// so a client names the message rather than supplying header text. A message
// without a usable Message-ID threads nothing; a reference the mailbox cannot
// resolve refuses the send before anything is delivered.
func replyThreading(ctx context.Context, mailClient imapadapter.Client, reference, mailbox string) (string, []string, int, string) {
	internalID, err := imapadapter.ResolveMessageReference(mailClient, reference)
	uid, convErr := strconv.Atoi(internalID)
	if err != nil || convErr != nil || uid <= 0 || strconv.Itoa(uid) != internalID {
		return "", nil, http.StatusBadRequest, "invalid replyToMessageId; refresh the mailbox"
	}
	if mailbox != "" {
		if err := imapadapter.ValidateMailboxName(mailbox); err != nil {
			return "", nil, http.StatusBadRequest, "invalid replyToMailbox"
		}
	}
	lines, err := mailClient.FetchHeaderFields(ctx, mailbox, []int{uid}, "Message-ID", "References", "In-Reply-To")
	if errors.Is(err, imapadapter.ErrOpenBusy) {
		return "", nil, http.StatusServiceUnavailable, "the message being replied to is very large and the server is busy; nothing was sent, try again shortly"
	}
	if err != nil {
		return "", nil, http.StatusBadGateway, "could not read the message being replied to; nothing was sent"
	}
	got, ok := lines[uid]
	if !ok {
		return "", nil, http.StatusNotFound, "the message being replied to was not found; nothing was sent"
	}
	h := imapadapter.HeaderMap(got)
	all := func(key string) string { return strings.Join(h[key], " ") }
	inReplyTo, references := mailmsg.ReplyThreading(all("Message-Id"), all("References"), all("In-Reply-To"))
	return inReplyTo, references, 0, ""
}

// replyThreadingFor is replyThreading for a send request, shared by send and
// send-pgp so both refuse alike. No reference means no threading; on ok=false
// the response is written.
func (s *Server) replyThreadingFor(w http.ResponseWriter, r *http.Request, reference, mailbox string) (string, []string, bool) {
	if reference == "" {
		return "", nil, true
	}
	mailClient, err := s.mailFor(r)
	if err != nil {
		http.Error(w, "could not open the mailbox holding the message being replied to", http.StatusServiceUnavailable)
		return "", nil, false
	}
	ctx, done := openingMail(r.Context())
	defer done()
	inReplyTo, references, status, msg := replyThreading(ctx, mailClient, reference, mailbox)
	if status != 0 {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", openRetryAfter)
		}
		http.Error(w, msg, status)
		return "", nil, false
	}
	return inReplyTo, references, true
}

func (s *Server) handleMailSend(w http.ResponseWriter, r *http.Request) {
	req, errMsg, err := decodeMailRequest(r, s.recipientLimit())
	if err != nil {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	if !s.asciiRecipients(w, req.To, req.CC, req.BCC) || !s.preflightHostedRecipients(w, r, slices.Concat(req.To, req.CC, req.BCC)) {
		return
	}
	// Send only: drafts ignore calendarReply.
	attendee := ""
	if req.CalendarReplyICS != nil {
		// An RSVP answers now; the organizer's calendar reads a late one as current.
		if !req.SendAt.IsZero() {
			http.Error(w, "calendar replies cannot be scheduled; send them now", http.StatusBadRequest)
			return
		}
		if req.CalendarReply, err = mailmsg.CalendarReply(*req.CalendarReplyICS); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if s.multiTenant() {
			if attendee, err = hostedCalendarAnswer(&req, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
	}
	toList, ccList, bccList := req.To, req.CC, req.BCC

	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if refuseOtherSession(w, r, ac) {
		return
	}
	// The Send delay holds the message as a scheduled one going out at the end
	// of the delay. A calendar reply answers now and a one-time link is mailed
	// at send time, so neither is held; a chosen sendAt is never delayed more.
	if req.SendDelay && req.SendAt.IsZero() && req.CalendarReply == nil && (!req.Encrypt || !req.AllowPickupFallback) {
		delay, err := s.sendDelay(ac.UserID)
		if err != nil {
			http.Error(w, "your send delay setting could not be read; nothing was sent", http.StatusServiceUnavailable)
			return
		}
		if delay > 0 {
			req.SendAt, req.Delayed = time.Now().Add(delay), true
		}
	}
	a, native, admissionErr := s.nativeMailboxAssignment(r.Context(), ac.UserID, ac.Mailbox)
	if admissionErr != nil {
		http.Error(w, "native mailbox unavailable; preserve mail and repair account authority", http.StatusServiceUnavailable)
		return
	}
	var nativeUser users.User
	var payload mailmsg.IMAPConfigPayload
	var smtpHost, addr, accountAddr, headerFrom, envelopeFrom string
	var smtpPort int
	if native {
		from, refused := s.refuseNativeFrom(w, a, req.From)
		if refused {
			return
		}
		nativeUser, err = s.users.Get(ac.UserID)
		if err != nil {
			http.Error(w, "account unavailable", http.StatusServiceUnavailable)
			return
		}
		// The Sent copy of an end-to-end encrypted account is sealed to its key
		// (mailbox.sealOwnCopy); without a usable one nothing goes out. A calendar
		// reply still goes: the event records the answer, and its copy is kept
		// only once it can be sealed.
		if req.CalendarReply == nil && nativeUser.PGPProtection() == users.PGPProtectionClient && processor.OwnCopyKey(nativeUser) != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"error": ownCopyKeyMessage, "keyNeeded": true})
			return
		}
		headerFrom, envelopeFrom = from, from
	} else {
		var exists bool
		payload, exists, err = s.outboundMailConfig(ac.UserID)
		if err != nil {
			outboundConfigError(w, err)
			return
		}
		if !exists {
			http.Error(w, "imap configuration is required before sending", http.StatusBadRequest)
			return
		}

		smtpHost, smtpPort, addr, err = mailmsg.ResolveSMTPTarget(payload)
		if err != nil {
			http.Error(w, "smtp host is not configured", http.StatusBadRequest)
			return
		}

		accountAddr = sanitizeHeaderValue(payload.Username)
		if accountAddr == "" {
			http.Error(w, "imap username is required for sender", http.StatusBadRequest)
			return
		}
		var fromStatus int
		var fromMsg string
		headerFrom, envelopeFrom, fromStatus, fromMsg = s.resolveSendFrom(accountAddr, req.From, func() (*sendas.Store, error) {
			return s.sendAsFor(r)
		})
		if fromStatus != 0 {
			http.Error(w, fromMsg, fromStatus)
			return
		}
	}
	if attendee != "" && !strings.EqualFold(attendee, envelopeFrom) {
		http.Error(w, "a calendar reply answers for the address it is sent from only", http.StatusBadRequest)
		return
	}
	// Mail built here in the clear carries the user's name beside their own
	// primary address; encrypted mail keeps the outer From bare, a send-as
	// alias's display name included.
	if req.Encrypt {
		headerFrom = envelopeFrom
	} else if personalFrom(native, a, ac.UserID, headerFrom, accountAddr) {
		headerFrom = s.withSenderName(ac.UserID, headerFrom)
	}
	autocryptHeader := s.outboundAutocryptHeader(ac.UserID, envelopeFrom)
	// An organizer's calendar server cannot open a PGP-wrapped REPLY, so the
	// RSVP would silently never land.
	if req.CalendarReply != nil && (req.Encrypt || req.Sign) {
		http.Error(w, "calendar replies are sent unencrypted and unsigned; turn off encrypt/sign for this reply", http.StatusBadRequest)
		return
	}

	inReplyTo, references, ok := s.replyThreadingFor(w, r, req.ReplyToMessageID, req.ReplyToMailbox)
	if !ok {
		return
	}

	// A scheduled message is dated when it goes out, a held one when Send was
	// pressed; Stamp keeps a set Date and dates a zero one now.
	date := req.SendAt
	if req.Delayed {
		date = time.Time{}
	}
	msg, sentCopySource, recipients := composeSend(mailmsg.Message{
		Date:        date,
		From:        headerFrom,
		To:          toList,
		CC:          ccList,
		Subject:     req.Subject,
		EncodedBody: req.EncodedBody,
		Mode:        req.Mode,
		Attachments: req.Attachments,
		Autocrypt:   autocryptHeader,
		InReplyTo:   inReplyTo,
		References:  references,
		Calendar:    req.CalendarReply,
	}, bccList)
	if err := s.requireMemberEncryption(r.Context(), ac, "send", []mailbox.OutboundDelivery{{Recipients: recipients}}); err != nil && req.CalendarReply != nil && errors.As(err, new(*encryptionRequired)) {
		writeEncryptionRequired(w, calendarAnswerMessage, recipients, false) // webmail can't send it either
		return
	} else if refuseMemberEncryption(w, err, true) {
		return
	}
	// Links only: refused before the server could encrypt files out of sight.
	if native && (len(req.Attachments) > 0 || req.Mode != "plain" && outboundscan.HTMLFile(req.Body)) {
		if err := s.filesRefused(r.Context(), ac.OrgID, recipients); err != nil {
			writeSafetyRefusal(w, err)
			return
		}
	}

	// Signing on the user's behalf needs a private key this server can open, and
	// no account has one any more: client custody keeps it in the browser, and
	// server custody is retired. Every req.Sign path below therefore RETURNS,
	// which is why nothing downstream carries a signer — the Sent copy and the
	// per-recipient ciphertexts are built unsigned.
	//
	// Refusing loudly rather than falling through matters: sending the message
	// unsigned and unencrypted is the one outcome a user who ticked those boxes
	// must never silently get.
	//
	// Encrypting TO RECIPIENTS deliberately falls through, because it needs only
	// their public keys — an account with no key of its own can still send
	// encrypted mail, and always could.
	if req.Sign || req.Encrypt {
		u := nativeUser
		var uerr error
		if !native {
			u, uerr = s.users.Get(ac.UserID)
		}
		if uerr == nil && u.PGPProtection() == users.PGPProtectionClient {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":            "this account's PGP key is end-to-end protected, so the server cannot sign or encrypt on your behalf",
				"clientSideNeeded": true,
			})
			return
		}
		// Server custody is retired. The key is still openable here — the master
		// key has to stay until every account has migrated — but using it is what
		// made this server able to read the user's mail, so it refuses instead.
		// The key is not lost: migrationMessage names the one endpoint that hands
		// it back.
		if uerr == nil && u.HasServerReadableKey() {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":            serverCustodyMigrationMessage,
				"migrationNeeded":  true,
				"clientSideNeeded": true,
			})
			return
		}
		if req.Sign {
			http.Error(w, "signing requires a pgp identity — generate or import one first", http.StatusBadRequest)
			return
		}
	}
	// schedule freezes this send instead of delivering it. encryptedCopy is the
	// self-encrypted Sent copy, the draft fallback for an encrypted send.
	schedule := func(deliveries []mailbox.OutboundDelivery, nativeSent []byte, sentCopy []byte, encryptedCopy []byte) {
		u, err := s.users.Get(ac.UserID)
		if err != nil {
			http.Error(w, "account unavailable", http.StatusServiceUnavailable)
			return
		}
		draftFrom := ""
		if strings.TrimSpace(req.From) != "" {
			draftFrom = envelopeFrom
		}
		draft, ok := s.scheduledDraft(w, req, u, draftFrom, encryptedCopy)
		if !ok {
			return
		}
		job, ok := outboundJob(w, ac, u, envelopeFrom, deliveries, nativeSent, false, nil, 0)
		if !ok {
			return
		}
		j := scheduledJob{Native: native, Job: job, Username: accountAddr, RequestedFrom: req.From, Draft: draft, Delayed: req.Delayed}
		if sent, save := sentCopyDraftForSend(toList, ccList, bccList, sentCopy); save {
			j.Sent = &sent
		}
		s.scheduleSend(w, r, ac, u, req.SendAt, j, req.Subject, toList)
	}
	if !req.Encrypt {
		if !req.SendAt.IsZero() {
			if native {
				schedule([]mailbox.OutboundDelivery{{Recipients: recipients, Raw: msg}}, sentCopySource, nil, nil)
			} else {
				schedule([]mailbox.OutboundDelivery{{Recipients: recipients, Raw: msg}}, nil, sentCopySource, nil)
			}
			return
		}
		if !s.admitSend(w, r.Context(), ac.UserID, recipients) {
			return
		}
		if req.CalendarReply != nil {
			r = r.WithContext(context.WithValue(r.Context(), calendarReplySentKey{}, true))
		}
		if native {
			s.finishNativeSend(w, r, ac, nativeUser, envelopeFrom, []mailbox.OutboundDelivery{{Recipients: recipients, Raw: msg}}, sentCopySource, false, nil, 0, ownCopyNotice(nativeUser, len(sentCopySource)))
			return
		}
		// Nothing was encrypted, so the Sent copy stays readable; it is these
		// bytes, not a rebuild, so it keeps the delivered Message-ID and From.
		s.finishMailSend(w, r, ac.UserID, smtpHost, smtpPort, addr, payload.Username, payload.Password, envelopeFrom, toList, ccList, bccList, recipients, msg, sentCopySource, "", nil)
		return
	}

	contactsStore, cerr := s.userContactsStore(ac.UserID)
	if cerr != nil {
		writeOpenError(w, "contacts store", cerr)
		return
	}
	discoverySettings, derr := pgpdiscovery.Load(s.userStateDir(ac.UserID))
	if derr != nil {
		http.Error(w, "failed to load pgp discovery settings", http.StatusInternalServerError)
		return
	}
	suppressed, serr := pgpdiscovery.SuppressedSet(s.userStateDir(ac.UserID))
	if serr != nil {
		http.Error(w, "failed to load pgp discovery suppressions", http.StatusInternalServerError)
		return
	}
	resolver := &keyResolver{keyless: s.keyless, store: contactsStore, settings: discoverySettings, discover: req.Encrypt, suppressed: suppressed}
	plan, perr := buildPGPRecipientPlan(r.Context(), toList, ccList, bccList, resolver)
	if perr != nil {
		// Refuse rather than treat unreadable contacts as "these recipients
		// have no key" — that path offers the plaintext pickup fallback.
		writeUnavailable(w)
		return
	}

	// Refuse before any delivery when a recipient has no usable key and the
	// caller did not opt in. The pickup fallback stores this message's
	// plaintext server-side for seven days and mails the link in the clear,
	// so it is a downgrade the sender chooses, not one they discover later.
	//
	// Ordering matters: nothing has been sent at this point, so a client may
	// re-send with allowPickupFallback set once the user confirms, with no
	// risk of a duplicate or half-delivered message.
	// A broken pin is refused outright, and AllowPickupFallback cannot override
	// it. The pickup fallback exists for recipients who have no key; a recipient
	// whose PINNED key stopped matching is the TOFU control reporting that the
	// key served for this address changed, which is the one case where mailing
	// the plaintext in the clear is worst. Telling the sender "no usable PGP key"
	// and offering the fallback — as this endpoint did — actively invites them to
	// downgrade in exactly that situation.
	//
	// The sender's remedy is to verify the new fingerprint out of band and update
	// the contact, not to send anyway.
	if len(plan.keyChangedEmails) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "the PGP key on file for some recipients no longer matches the key now " +
				"published for their address; verify the new fingerprint with them before sending",
			"keyChangedRecipients":    plan.keyChangedEmails,
			"pickupFallbackAvailable": false,
		})
		return
	}
	// The pickup fallback stores plaintext and mails a link at send time;
	// neither belongs in a frozen job.
	// A held send falls through to the ordinary refusals below, whose retry
	// with allowPickupFallback is not held.
	if !req.SendAt.IsZero() && !req.Delayed && len(plan.withoutKeyEmails) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "scheduled mail cannot use one-time links; add recipient PGP keys or send it now", "pickupFallbackAvailable": false})
		return
	}
	if native && len(plan.withoutKeyEmails) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "native pickup notifications require durable pickup reconciliation; add recipient PGP keys before sending", "pickupFallbackAvailable": false})
		return
	}
	if len(plan.withoutKeyEmails) > 0 && !req.AllowPickupFallback {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":                   "some recipients have no usable PGP key; sending them a one-time link stores this message's plaintext on the server for 7 days",
			"keylessRecipients":       plan.withoutKeyEmails,
			"pickupFallbackAvailable": true,
		})
		return
	}
	// Each copy below is as large as the message, and they are all in memory at once.
	if copies := min(len(plan.toCCEmails), 1) + len(plan.bccEmails); copies > 0 {
		size := mailbox.SealedSize(int64(len(msg))) * int64(copies+1) // and Sent
		if native && size > mailbox.MaxOutbound {
			http.Error(w, tooLargeText, http.StatusRequestEntityTooLarge)
			return
		}
		ctx, done := mailbox.Sending(r.Context())
		defer done()
		if err := mailbox.SendingRoom(ctx, size); err != nil {
			if !writeSendBusy(w, err) {
				http.Error(w, notStoredText, http.StatusServiceUnavailable)
			}
			return
		}
		r = r.WithContext(ctx)
	}
	// Charged after every refusal above, which a client answers by sending
	// again; a scheduled send is charged when it goes out.
	if req.SendAt.IsZero() && !s.admitSend(w, r.Context(), ac.UserID, recipients) {
		return
	}

	if len(plan.toCCEmails) == 0 && len(plan.bccEmails) == 0 {
		if !req.AllowPickupFallback {
			http.Error(w, "none of the recipients have a known pgp key — disable encryption or add keys to your contacts first", http.StatusBadRequest)
			return
		}
		// Opted in with nothing to encrypt to: the pickup notifications ARE the
		// entire delivery, so unlike the mixed keyed/keyless path below, their
		// outcome has to be checked before answering, not logged best-effort
		// after. If PAIRING_SECRET is unset, sendPickupNotification fails every
		// recipient immediately (pickup_handlers.go) and nothing goes out at
		// all — answering 200 in that case would silently convert a hard
		// failure into a lie, which is exactly the failure mode a hard 400 used
		// to prevent before this opt-in existed.
		failed := s.sendPickupNotifications(ac.UserID, envelopeFrom, plan.withoutKeyEmails, req.Subject, req.Body, req.Mode, smtpHost, smtpPort, addr, payload.Username, payload.Password)
		total := len(plan.withoutKeyEmails)
		if total > 0 && failed == total {
			http.Error(w, partialDeliveryWarning(0, 0, failed, total), http.StatusBadGateway)
			return
		}
		extraWarning := partialDeliveryWarning(0, 0, failed, total)
		// Passing no recipients is safe — finishMailSend skips SMTP on an empty
		// list and still saves the Sent copy.
		//
		// That copy is encrypted like any other on this path even though the
		// delivery was pickup links rather than PGP: the sender ticked encrypt,
		// and the client-custody path wraps its copy the same way regardless of
		// how many recipients turned out to be keyless. Leaving this one case
		// readable would make the Sent folder's meaning depend on the
		// recipients' key coverage, which the sender cannot see from there.
		sentCopy, copyWarning := s.sentCopyForSend(ac.UserID, sentCopySource, req, nil)
		if !s.finishMailSend(w, r, ac.UserID, smtpHost, smtpPort, addr, payload.Username, payload.Password, envelopeFrom, toList, ccList, bccList, nil, nil, sentCopy, joinWarnings(extraWarning, copyWarning), nil) {
			return
		}
		return
	}

	deliveries, eerr := buildPGPDeliveries(msg, plan, nil)
	if eerr != nil {
		http.Error(w, "failed to encrypt message", http.StatusInternalServerError)
		return
	}

	// deliveries[0] is always the correct hard-error-gated send: buildPGPDeliveries
	// guarantees the shared To/CC ciphertext (if any) comes first, otherwise the
	// first BCC recipient's ciphertext is deliveries[0]. deliveries is guaranteed
	// non-empty here because the branch above already returned early whenever
	// both plan.toCCEmails and plan.bccEmails were empty, so at least one of
	// them is non-empty by the time buildPGPDeliveries runs. Treating index 0
	// uniformly (rather than special-casing on len(plan.toCCEmails) > 0) avoids
	// a BCC-only send picking an empty "main" delivery, which previously let
	// finishMailSend report ok:true via its empty-recipient-list guard before
	// any of the actual best-effort BCC sends had even been attempted.
	if native {
		groups := make([]mailbox.OutboundDelivery, 0, len(deliveries))
		for _, delivery := range deliveries {
			groups = append(groups, mailbox.OutboundDelivery{Recipients: delivery.Recipients, Raw: delivery.Ciphertext})
		}
		sent, copyErr := encryptedSentCopy(sentCopySource, nativeUser.PGPPublicKey, nil)
		warning := ""
		if copyErr != nil || len(sent) == 0 {
			warning = "No encrypted Sent copy could be prepared; no plaintext copy will be saved."
			sent = nil
		}
		if !req.SendAt.IsZero() {
			schedule(groups, sent, nil, sent)
			return
		}
		s.finishNativeSend(w, r, ac, nativeUser, envelopeFrom, groups, sent, false, nil, 0, warning)
		return
	}
	mainRecipients, mainCiphertext := deliveries[0].Recipients, deliveries[0].Ciphertext
	bccDeliveries := deliveries[1:]

	// The remaining deliveries run inside finishMailSend, after the primary
	// send has succeeded and before the response is written. They are still
	// best-effort in the sense that none of them can turn the whole send into a
	// hard error — the keyed recipients above already have the message, so
	// there is nothing to retry wholesale — but "best effort" no longer means
	// "silent". What failed is counted and travels back as response.warning.
	// msg is still the cleartext build here — buildPGPDeliveries encrypted per
	// recipient without touching it — so this wraps the same content the
	// recipients got, to the sender's own key.
	sentCopy, copyWarning := s.sentCopyForSend(ac.UserID, sentCopySource, req, nil)
	if !req.SendAt.IsZero() {
		groups := make([]mailbox.OutboundDelivery, 0, len(deliveries))
		for _, delivery := range deliveries {
			groups = append(groups, mailbox.OutboundDelivery{Recipients: delivery.Recipients, Raw: delivery.Ciphertext})
		}
		schedule(groups, nil, sentCopy, sentCopy)
		return
	}

	// copyWarning rides in as extraWarning; finishMailSend appends whatever the
	// follow-on deliveries report, so the sender gets both.
	s.finishMailSend(w, r, ac.UserID, smtpHost, smtpPort, addr, payload.Username, payload.Password, envelopeFrom, toList, ccList, bccList, mainRecipients, mainCiphertext, sentCopy, copyWarning, func() string {
		bccFailed := 0
		for _, delivery := range bccDeliveries {
			if err := mailmsg.SMTPDeliver(smtpHost, smtpPort, addr, payload.Username, payload.Password, envelopeFrom, delivery.Recipients, delivery.Ciphertext); err != nil && !errors.Is(err, mailmsg.ErrSMTPAcceptedThenFailed) {
				s.logger.Error("bcc pgp send failed", "recipient_count", strconv.Itoa(len(delivery.Recipients)), "error_kind", mailmsg.SMTPErrorKind(err))
				bccFailed++
			}
		}
		pickupFailed := s.sendPickupNotifications(ac.UserID, envelopeFrom, plan.withoutKeyEmails, req.Subject, req.Body, req.Mode, smtpHost, smtpPort, addr, payload.Username, payload.Password)
		return partialDeliveryWarning(bccFailed, len(bccDeliveries), pickupFailed, len(plan.withoutKeyEmails))
	})
}

// SMTP errors include uncertain acceptance and failed teardown after acceptance.
// Counts therefore describe unconfirmed submissions, not proven nondelivery.
func partialDeliveryWarning(bccFailed, bccTotal, pickupFailed, pickupTotal int) string {
	parts := []string{}
	if bccFailed > 0 {
		parts = append(parts, fmt.Sprintf("delivery could not be confirmed for %d of %d blind copies", bccFailed, bccTotal))
	}
	if pickupFailed > 0 {
		parts = append(parts, fmt.Sprintf("delivery could not be confirmed for %d of %d secure links", pickupFailed, pickupTotal))
	}
	return withRetryAdvice(parts)
}

// unconfirmedCopiesWarning is the same for the deliveries after the first of an encrypted or scheduled send.
// To and Cc are split by kind of key, so these are not only blind copies.
// Keep the words "blind copies": KyPost for Linux looks for "blind cop" to warn about Bcc.
func unconfirmedCopiesWarning(failed, total int) string {
	if failed <= 0 {
		return ""
	}
	return withRetryAdvice([]string{fmt.Sprintf("delivery could not be confirmed for %d of %d further copies (To, Cc or blind copies)", failed, total)})
}

func withRetryAdvice(parts []string) string {
	if len(parts) > 0 {
		parts = append(parts, "some may already have arrived; check provider evidence before retrying to avoid duplicates")
	}
	return strings.Join(parts, "; ")
}

// sendPickupNotifications mails a pickup link to every keyless recipient,
// logging each individual failure and returning how many failed. Shared by
// the all-keyless opt-in path and the mixed keyed/keyless path so the two
// call sites can't drift apart on the notification loop's behavior — the two
// differ only in what they do with the failure count: the all-keyless path
// has nothing else to fall back on and must check it, the mixed path already
// delivered to the keyed recipients and treats this as best-effort logging.
func (s *Server) sendPickupNotifications(userID, envelopeFrom string, recipients []string, subject, body, mode, smtpHost string, smtpPort int, addr, smtpUsername, smtpPassword string) int {
	failed := 0
	for i, recipient := range recipients {
		if err := s.sendPickupNotification(userID, envelopeFrom, recipient, subject, body, mode, smtpHost, smtpPort, addr, smtpUsername, smtpPassword); err != nil {
			// Index, not address: this file is the instance-wide log, which
			// GET /api/logs serves to any admin, and an admin has no mailbox
			// access to other users. See log_privacy_test.go.
			s.logger.Error("pickup notification send failed", "recipient_index", strconv.Itoa(i), "error_kind", mailmsg.SMTPErrorKind(err))
			failed++
		}
	}
	return failed
}

// encryptSigner is retired along with server-side signing: handleMailSend
// returns on every req.Sign path, so there is no identity left to pass and the
// call sites pass nil outright. The invariant it enforced — Encrypt=true with
// Sign=false must never produce a signed message, costing the sender
// deniability they did not give up — is now structural rather than checked.
//
// encryptSigner decides which signer identity (if any) should be embedded
// into an encrypted message. Encrypt and Sign are independent per-email
// toggles: an identity being loaded (because Encrypt requires checking
// whether one exists, or because Sign itself was requested) must not imply
// the message gets signed. Only pass a signer through to EncryptMIME when
// the caller explicitly asked to sign — otherwise Encrypt=true, Sign=false
// would silently produce a signed-and-encrypted message whenever the sender
// happens to have a PGP identity configured, costing them deniability they
// never asked to give up.

// A recipient correction is a 422, so proxies do not replace it with a
// branded 502 page and hide the actionable explanation from the sender.
func writeMailSendError(w http.ResponseWriter, err error) {
	var invalid *mailmsg.SMTPInvalidRecipientError
	if errors.As(err, &invalid) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"code": "invalid_recipient", "error": invalid.UserMessage(),
		})
		return
	}
	http.Error(w, "failed to send email: "+err.Error(), http.StatusBadGateway)
}

// finishMailSend sends msg over SMTP to recipients and best-effort saves it
// to the Sent folder, writing the JSON response. Returns false if the send
// itself failed (response already written), so callers with follow-up work
// (e.g. pickup notifications) know not to proceed.
//
// sentCopy is appended verbatim: the delivered bytes plus Bcc for an
// unencrypted send, the PGP/MIME copy for an encrypted one. It is nil for an
// encrypted send whose copy could not be encrypted — in which case nothing is
// appended at all and sentSaved comes back false. A Sent copy is never rebuilt
// from request fields. See sentCopyDraftForSend.
//
// extraWarning is folded into the response's warning field alongside any
// save-to-Sent warning generated here — the all-keyless opt-in path uses it
// to report partial pickup-notification failures the caller would otherwise
// never see; every other caller passes "".
func (s *Server) finishMailSend(w http.ResponseWriter, r *http.Request, userID, smtpHost string, smtpPort int, addr, smtpUsername, smtpPassword, from string, toList, ccList, bccList, recipients []string, msg []byte, sentCopy []byte, extraWarning string, afterPrimary func() string) bool {
	s.logger.Info("mail send requested", "smtp_host", smtpHost, "smtp_port", strconv.Itoa(smtpPort), "recipient_count", strconv.Itoa(len(recipients)))

	if len(recipients) > 0 {
		// Accepted, then the session failed at QUIT: the message is delivered,
		// so a 502 here would invite a retry that duplicates it.
		if sendErr := mailmsg.SMTPDeliver(smtpHost, smtpPort, addr, smtpUsername, smtpPassword, from, recipients, msg); sendErr != nil && !errors.Is(sendErr, mailmsg.ErrSMTPAcceptedThenFailed) {
			s.logger.Error("mail send failed", "smtp_host", smtpHost, "smtp_port", strconv.Itoa(smtpPort), "error_kind", mailmsg.SMTPErrorKind(sendErr))
			writeMailSendError(w, sendErr)
			return false
		}
	}

	warning := extraWarning
	// Follow-on deliveries — per-BCC ciphertexts and pickup links — run here,
	// between the primary send and the answer, and never when the primary send
	// failed above.
	//
	// Both halves of that matter. They used to run after finishMailSend had
	// already written {"ok":true}, so a send whose blind copies all bounced
	// reported success and the sender learned nothing; putting them before the
	// response is what lets their outcome reach the person who pressed Send.
	// Keeping them after the primary send is what stops a 502 — which the
	// composer treats as "nothing went out, try again" — from having quietly
	// delivered half the message first, so the retry duplicates it.
	if afterPrimary != nil {
		if followOn := afterPrimary(); followOn != "" {
			if warning != "" {
				warning += "; "
			}
			warning += followOn
		}
	}
	sentSaved := true
	if draft, saveCopy := sentCopyDraftForSend(toList, ccList, bccList, sentCopy); !saveCopy {
		// An encrypted send with no ciphertext copy. Nothing is appended — see
		// sentCopyDraftForSend — and the reason already travelled here as
		// extraWarning from sentCopyForSend, so this adds no second warning of
		// its own. It must still report sentSaved:false: the composer renders
		// that, and reporting true for a copy that was deliberately not written
		// would be the same lie the plaintext fallback used to tell.
		sentSaved = false
	} else if mailClient, mailErr := s.userMailClient(userID); mailErr != nil {
		// No IMAP client means no APPEND happened either. This used to leave
		// sentSaved true, which reported a copy that was never written.
		sentSaved = false
		if warning != "" {
			warning += "; "
		}
		warning += "email sent but could not be saved to Sent folder"
		s.logger.Error("mail sent but save-sent unavailable", "error", mailErr.Error())
	} else if err := mailClient.SaveSent(r.Context(), draft); err != nil {
		sentSaved = false
		if warning != "" {
			warning += "; "
		}
		warning += "email sent but could not be saved to Sent folder"
		s.logger.Error("mail sent but save-sent failed", "error", err.Error())
	}
	s.logger.Info("mail send completed", "sent_saved", strconv.FormatBool(sentSaved))

	writeJSON(w, http.StatusOK, withCalendarReplyAck(r, map[string]any{"ok": true, "sentSaved": sentSaved, "warning": warning}))
	return true
}

func (s *Server) handleMailDraft(w http.ResponseWriter, r *http.Request) {
	mailClient, err := s.mailFor(r)
	if err != nil {
		if writeMailSourceConflict(w, err) {
			return
		}
		if errors.Is(err, errIMAPNotConfigured) {
			http.Error(w, "imap configuration is required before saving drafts", http.StatusBadRequest)
			return
		}
		http.Error(w, "imap client is not configured", http.StatusServiceUnavailable)
		return
	}
	s.serveDraftSave(w, r, mailClient)
}

func writeDraftNotSaved(w http.ResponseWriter, err error) {
	switch {
	case writeSendBusy(w, err):
	case errors.Is(err, mailmsg.ErrMessageTooLarge):
		http.Error(w, "the message is too large to save", http.StatusRequestEntityTooLarge)
	default:
		http.Error(w, "failed to save draft", http.StatusBadGateway)
	}
}

// serveDraftSave is handleMailDraft after the mail client is resolved, so a
// test can hand it a fake.
func (s *Server) serveDraftSave(w http.ResponseWriter, r *http.Request, mailClient imapadapter.Client) {
	req, errMsg, err := decodeMailRequest(r)
	if err != nil {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}

	// A client-custody draft arrives already encrypted to the sender's own
	// key, so it is appended verbatim like the Sent copy is. The plaintext
	// fields of the same request are ignored: the browser sends the
	// placeholder subject and an empty body, and honouring anything else
	// would store beside the ciphertext the very text it protects. Cc and
	// Bcc are not carried at all: To is already visible in the wrapper, the
	// rest travels only inside the ciphertext.
	if req.PGPDraft != "" {
		raw, ok := s.encryptedDraft(w, "draft", req.PGPDraft, draftReadableMessage)
		if !ok {
			return
		}
		if err := mailClient.SaveDraft(r.Context(), imapadapter.DraftMessage{
			To:      req.To,
			Subject: pgpmail.OuterPlaceholderSubject,
			Raw:     raw,
		}); err != nil {
			writeDraftNotSaved(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Marked Encrypt but not encrypted: never stored readable, whoever holds the
	// key. A request without the field is judged on custody alone, below.
	if req.Encrypt {
		writeEncryptedDraftRequired(w, "this draft is marked Encrypt but is not encrypted, so it was not saved; set up a PGP key of your own or turn off Encrypt")
		return
	}

	// A client-custody account never gets a plaintext draft, whatever the
	// client asked for: the browser encrypts its own, and a native client
	// holding the device key must do the same. Same refusal shape as send.
	// Fail closed: if the account cannot be read, nothing is stored.
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		http.Error(w, "user unavailable", http.StatusInternalServerError)
		return
	}
	if u.PGPProtection() == users.PGPProtectionClient {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":            "this account's PGP key is end-to-end protected, so drafts must be encrypted before they are saved",
			"clientSideNeeded": true,
		})
		return
	}

	from, ok := s.draftFrom(w, r, ac, req.From)
	if !ok {
		return
	}
	if err := mailClient.SaveDraft(r.Context(), readableDraft(req, from)); err != nil {
		writeDraftNotSaved(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// draftFrom authorises the From a client chose for a readable draft as for a send, and
// returns its bare address, or "" when the client named none. false: it wrote the refusal.
func (s *Server) draftFrom(w http.ResponseWriter, r *http.Request, ac AuthContext, requested string) (string, bool) {
	if strings.TrimSpace(requested) == "" {
		return "", true
	}
	a, native, err := s.nativeMailboxAssignment(r.Context(), ac.UserID, ac.Mailbox)
	if err != nil {
		http.Error(w, "native mailbox unavailable; preserve mail and repair account authority", http.StatusServiceUnavailable)
		return "", false
	}
	if native {
		from, refused := s.refuseNativeFrom(w, a, requested)
		return from, !refused
	}
	payload, _, err := s.outboundMailConfig(ac.UserID)
	if err != nil {
		outboundConfigError(w, err)
		return "", false
	}
	_, from, status, msg := s.resolveSendFrom(sanitizeHeaderValue(payload.Username), requested, func() (*sendas.Store, error) {
		return s.sendAsFor(r)
	})
	if status != 0 {
		http.Error(w, msg, status)
		return "", false
	}
	return from, true
}

// readableDraft is req as a draft from the authorised address from. With "" the mail client
// names the account's own.
func readableDraft(req mailRequest, from string) imapadapter.DraftMessage {
	if from == "" {
		return imapadapter.DraftMessage{To: req.To, CC: req.CC, BCC: req.BCC, Subject: req.Subject, Body: req.Body, Mode: req.Mode, Attachments: req.Attachments}
	}
	return imapadapter.DraftMessage{To: req.To, Subject: req.Subject, Raw: mailmsg.Message{
		From: from, To: req.To, CC: req.CC, BCC: req.BCC, Subject: req.Subject, Body: req.Body, Mode: req.Mode, Attachments: req.Attachments,
	}.Build()}
}

// ownCopyKeyMessage refuses a send whose Sent copy could not be kept encrypted.
const ownCopyKeyMessage = "Your encryption key can't be used right now, so this message wasn't sent: its Sent copy couldn't be kept encrypted. Restore or update your key in Settings, Security, then send it again."

// ownCopyNotice tells the sender when their encrypted Sent copy leaves out large
// files to fit (mailbox.sealOwnCopy); the copy names each one.
func ownCopyNotice(u users.User, size int) string {
	if u.PGPProtection() != users.PGPProtectionClient || mailbox.OwnCopyFits(size, mailmsg.MaxInboundMessageBytes) {
		return ""
	}
	return "Sent. The largest files aren't kept in your encrypted Sent copy; it names each one."
}
