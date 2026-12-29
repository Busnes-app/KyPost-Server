package api

import (
	"errors"
	"net/http"
	"strconv"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// handleMailBody returns one message's body, so the inbox list does not have to
// carry every body it will never render.
//
// GET /api/mail/body?mailbox=&messageId=<uid>
//
// The list rows show sender, subject, date and badges; only the opened message
// shows text. Shipping all 500 bodies to render one of them measured 13.3 MiB
// per load against 184 KiB for the same window with bodies=0 — and the SPA
// re-requests that window every 15 seconds. This is the same on-demand shape
// handlePGPPayload and serveAttachmentDownload already use, for the same
// reason.
//
// The server decrypts nothing (see decryptPGPPayload: client custody hands the
// ciphertext back, server custody returns a migration error), so an encrypted
// message has no plaintext body on this side under either mode. The browser
// fetches ciphertext or signed bytes from /api/mail/pgp-payload and renders what
// it verified itself.
//
// pgpEncrypted, pgpSigned and hasAttachments are always answered, true or false:
// a row from search, from before= or woken from snooze may not carry them, and
// they are what tells the client to decrypt or verify, and that it must not take
// an empty body for an empty message.
//
// withMailAuth, not withAuth: a paired device authenticates with per-device
// credentials and no session cookie, and needs this as much as the browser.
func (s *Server) handleMailBody(w http.ResponseWriter, r *http.Request) {
	mailClient, err := s.mailFor(r)
	if err != nil {
		if writeMailSourceConflict(w, err) {
			return
		}
		if errors.Is(err, errIMAPNotConfigured) {
			http.Error(w, "imap configuration is required", http.StatusBadRequest)
			return
		}
		http.Error(w, "imap client is not configured", http.StatusServiceUnavailable)
		return
	}

	mailbox, uid, err := attachmentRequestParams(r, mailClient)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// ponytail: straight to IMAP, no cache read. The mail cache already holds
	// this body whenever the window is warm, but exposing a by-UID getter is
	// only worth it if opening a message measures slow — add mailcache.Store.Body
	// and try it here first if it does.
	contents, err := mailClient.GetMessageBodies(r.Context(), mailbox, []int{uid})
	if writeOpenBusy(w, err) {
		return
	}
	if err != nil {
		s.logger.Error("message body fetch failed", "uid", strconv.Itoa(uid), "error_kind", imapadapter.ErrorKind(err))
		http.Error(w, "failed to fetch message", http.StatusBadGateway)
		return
	}
	content, found := contents[uid]
	if !found {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	if content.Lost {
		writeJSON(w, http.StatusGone, map[string]any{"code": "body_lost", "error": imapadapter.ErrBodyLost.Error()})
		return
	}
	if content.Unavailable {
		s.logger.Error("message body unavailable", "uid", strconv.Itoa(uid))
		http.Error(w, "failed to fetch message", http.StatusBadGateway)
		return
	}
	if content.ParseError {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "message MIME cannot be parsed; original mail retained"})
		return
	}
	if content.TooLarge {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error": "message exceeds the maximum size this server will hold in memory",
		})
		return
	}

	if content.PGPEncryptedPayload != "" {
		ac, _ := authFromContext(r)
		content = s.decryptPGPMessageContent(ac.UserID, content.Sender, content)
	} else if content.PGPSignaturePayload != "" {
		content = s.markSignedOnlyMessageContent(content)
	}
	if !s.stillServed(w, r) {
		return
	}
	answer := map[string]any{
		"body":           content.Body,
		"bodyMode":       content.BodyMode,
		"pgpEncrypted":   content.PGPEncrypted,
		"pgpSigned":      content.PGPSigned,
		"hasAttachments": content.HasAttachments,
	}
	if content.PGPDecryptError != "" {
		answer["pgpDecryptError"] = content.PGPDecryptError
	}
	// Native mail names the addresses it was delivered to, so a reply can
	// answer as a masked address the headers never show (Bcc).
	if content.DeliveredTo != nil {
		answer["deliveredTo"] = content.DeliveredTo
	}
	if content.Receipt != "" {
		answer["receipt"] = content.Receipt
	}
	mailOpened(r.Context(), len(content.Body))
	writeTextJSON(w, http.StatusOK, answer)
}
