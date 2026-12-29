package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handlePGPPayload returns the raw OpenPGP payload for one message, so a
// client holding the private key can decrypt it locally.
//
// GET /api/mail/pgp-payload?mailbox=&messageId=<uid>
//
// This endpoint exists because the inbox DTO cannot carry the ciphertext.
// decryptPGPMessageContent deliberately leaves PGPEncryptedPayload populated
// for client-protected accounts, but inboxEmail has no field for it and
// mailcache.Entry does not persist it, so it was dropped at serialization
// and never reached any client — web included. Adding it to every inbox row
// would be the obvious fix and the wrong one: an armored message can be
// megabytes, and the inbox delta path would carry all of them on every poll.
// Fetching one message's ciphertext on demand, the same way attachments are
// already fetched (see serveAttachmentDownload), keeps the list cheap.
//
// It is withMailAuth, not withAuth: a paired mobile device authenticates with
// per-device credentials and no session cookie, and it needs this exactly as
// much as the browser does.
func (s *Server) handlePGPPayload(w http.ResponseWriter, r *http.Request) {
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
	// The protection gate is applied further down, once this UID's shape is
	// known: it refuses ciphertext, and whether that is what was asked for
	// cannot be decided before the message has been looked at.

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

	contents, err := mailClient.GetMessageBodies(r.Context(), mailbox, []int{uid})
	if writeOpenBusy(w, err) {
		return
	}
	if err != nil {
		s.logger.Error("pgp payload fetch failed", "uid", strconv.Itoa(uid), "error_kind", imapadapter.ErrorKind(err))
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
	if content.TooLarge {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error": "message exceeds the maximum size this server will hold in memory",
		})
		return
	}

	encrypted := strings.TrimSpace(content.PGPEncryptedPayload)
	hasSignature := strings.TrimSpace(content.PGPSignaturePayload) != ""
	if encrypted == "" && !hasSignature {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "message carries no OpenPGP payload"})
		return
	}

	// Only client-protected accounts fetch CIPHERTEXT here. A server-custody
	// account is refused because it has not migrated yet, NOT because the body
	// is available elsewhere: retiring server custody means decryptPGPPayload
	// no longer decrypts for it either, so such an account currently gets
	// neither plaintext nor ciphertext until it completes the migration. Say so
	// and name the way out, rather than asserting a decryption that no longer
	// happens.
	//
	// The gate is narrowed to the encrypted case because it does not reach a
	// signed-only message: there is no ciphertext to widen exposure of, and the
	// signed bytes are the only way to check a signature now that the server
	// does not — under either protection mode.
	if encrypted != "" && u.PGPProtection() != users.PGPProtectionClient {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":           serverCustodyMigrationMessage,
			"migrationNeeded": true,
		})
		return
	}

	// The sender the client will display, and the addr-spec the binding uses.
	// Both are shipped: the client renders one and binds on the other, and it
	// must never re-derive the second from the first. See boundSignerKeysForSender.
	//
	// The two are attacker-separable, not just differently-derived: a From
	// with display name "bob@example.com" and mailbox eve@evil.example
	// renders as `sender = "bob@example.com <eve@evil.example>"` while
	// `resolvedSender` — and therefore signerKeys — correctly binds to
	// eve@evil.example. Showing "sender" as the identity next to a verified
	// badge would credit the display-name text an attacker chose freely, not
	// the mailbox that actually signed. Any UI that renders a verification
	// verdict must key it off resolvedSender, never off sender.
	sender := strings.TrimSpace(content.Sender)
	resolvedSender := senderAddrSpec(sender)

	// signerKeys lets the client verify an embedded signature without a
	// second round trip for the whole address book. Public keys only —
	// nothing here is secret.
	//
	// Each key carries the addresses the address book binds it to, so the
	// client accepts a signature only from a key bound to the sender it is
	// displaying. It used to receive every key it held with no binding at all
	// and re-derive one from the keys' User IDs, which is both forgeable (one
	// key, two self-asserted User IDs) and parser-dependent. Narrowed further
	// here to just this message's sender: the client no longer parses the
	// From header itself at all, so this narrowing IS the binding. See
	// boundSignerKeysForSender.
	// An unreadable address book yields no keys, never the last set this
	// process loaded — see handlePGPBootstrap.
	signerKeys := []boundSignerKey{}
	if contactsStore, cerr := s.userContactsStore(ac.UserID); cerr == nil {
		keys, kerr := boundSignerKeysForSender(contactsStore, resolvedSender)
		if kerr != nil {
			s.logger.Error("could not read contact signer keys", "user_id", ac.UserID, "error", kerr.Error())
		} else {
			signerKeys = keys
		}
	}

	var signedPartBase64, signaturePayload string
	if encrypted == "" && hasSignature {
		signedPart, armoredSignature, err := s.signedOnlyParts(r.Context(), mailClient, mailbox, uid)
		if writeOpenBusy(w, err) {
			return
		}
		if len(signedPart) > 0 && armoredSignature != "" {
			signedPartBase64 = base64.StdEncoding.EncodeToString(signedPart)
			signaturePayload = armoredSignature
		}
	}

	if !s.stillServed(w, r) {
		return
	}

	responseBody := content.Body
	if signedPartBase64 != "" {
		responseBody = ""
	}

	var responseID any = uid // Preserve the legacy IMAP response type.
	if imapadapter.MailSourceIdentity(mailClient) != "imap" {
		responseID = imapadapter.MessageReference(mailClient, strconv.Itoa(uid))
	}
	mailOpened(r.Context(), len(encrypted)+len(signedPartBase64)+len(responseBody))
	writeTextJSON(w, http.StatusOK, map[string]any{
		"messageId":        responseID,
		"mailbox":          mailbox,
		"encryptedPayload": encrypted,
		// The signature and the bytes it covers both come out of the SAME raw
		// fetch. Reading the signature from go-imap's decoded attachment while
		// reading the data from raw bytes would pair two different parses of
		// one message, and a mismatch between them reads to the user as a
		// forged signature.
		"signaturePayload": signaturePayload,
		"signedPartBase64": signedPartBase64,
		// The server's own decoded render, and DELIBERATELY omitted whenever
		// signedPartBase64 carries the same message. Sending both put a 24 MiB
		// message on the wire as a 56 MiB response, on a GET that no rate
		// limiter meters.
		//
		// No client reads it on this path: the web client renders the part it
		// verified, and the only native consumer is an Android branch its own
		// comment marks unreachable. It stays for the encrypted case, where
		// there is no signed part and it is empty by construction anyway.
		"body":           responseBody,
		"signerKeys":     signerKeys,
		"sender":         sender,
		"resolvedSender": resolvedSender,
	})
}

// signedOnlyParts returns the verbatim signed MIME part and the armored
// detached signature for a signed-but-not-encrypted message, by re-fetching
// the message raw.
//
// The raw fetch is the point. Everything else in the read path holds go-imap's
// MIME-parsed, transfer-decoded copy, and a detached signature covers the
// part's transmitted bytes — so a verdict computed from the parsed copy is
// meaningless, which is precisely the bug this replaced. A second IMAP round
// trip buys a signature check that can actually succeed, and it only happens
// when a reader opens a message already known to carry a signature.
//
// Both values empty with no error means "nothing here to verify": the caller
// ships an empty signedPartBase64 and the client shows its could-not-check
// state rather than a failure. The only error is imapadapter.ErrOpenBusy: that message can be
// checked, a little later.
func (s *Server) signedOnlyParts(ctx context.Context, mailClient imapadapter.Client, mailbox string, uid int) (signedPart []byte, armoredSignature string, err error) {
	raw, err := mailClient.FetchRawMessage(ctx, mailbox, uid)
	if errors.Is(err, imapadapter.ErrOpenBusy) {
		return nil, "", err
	}
	if err != nil || len(raw) == 0 {
		s.logger.Info("signed-only raw fetch failed", "uid", strconv.Itoa(uid))
		return nil, "", nil
	}
	part, sig, err := pgpmail.ExtractSignedParts(raw)
	if err != nil {
		return nil, "", nil
	}
	return part, sig, nil
}
