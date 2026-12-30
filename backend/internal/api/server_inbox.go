// Mailbox reading: the inbox DTOs, keyword/tab bucketing, the cache-backed
// delta path (serveInbox), folder management, message actions, and search.
//
// This is the one part of the HTTP surface with real domain logic rather than
// request plumbing, which is why it earns its own file.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

type inboxEmail struct {
	MessageID string `json:"messageId"`
	Sender    string `json:"sender"`
	SentTo    string `json:"sentTo,omitempty"`
	CC        string `json:"cc,omitempty"`
	BCC       string `json:"bcc,omitempty"`
	Subject   string `json:"subject"`
	Body      string `json:"body,omitempty"`
	// Preview is a short plain-text excerpt of Body, sent only with preview=1
	// and only on rows whose body this response already had in hand.
	Preview string `json:"preview,omitempty"`
	// BodyMode is "html" or "plain": which MIME part Body was taken from.
	// Absent means the server does not know (a cache entry written before this
	// field existed, or a body only the client can decrypt), and the client
	// falls back to a conservative sniff. See imapadapter.clientBody.
	BodyMode string `json:"bodyMode,omitempty"`
	Label    string `json:"label,omitempty"`
	// Keywords is every raw IMAP keyword flag on the message (unlike Label,
	// which is just the first one matching an allowlisted tab). Stamped in
	// bucket() alongside Label so every code path that builds an inboxEmail
	// gets it for free.
	Keywords []string `json:"keywords,omitempty"`
	// ReturnedDraft is set on KyPost's own notice that a message wasn't sent: the
	// messageId that message got when it went back to Drafts.
	ReturnedDraft string `json:"returnedDraft,omitempty"`
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	AtUTC         string `json:"atUtc"`
	// WokenAt is when a snoozed message returned to INBOX; clients sort by it
	// in place of AtUTC so the message sits at the top. Absent when not woken.
	WokenAt string `json:"wokenAt,omitempty"`
	// HasAttachments is a warm-path hint for the inbox paperclip badge; see
	// mailcache.Entry.HasAttachments. Absent when false.
	HasAttachments bool `json:"hasAttachments,omitempty"`
	// PGPEncrypted/PGPSigned/PGPVerified/PGPSignerFingerprint/
	// PGPDecryptError mirror imapadapter.MessageContent's PGP fields once
	// decryptPGPMessageContent has run.
	PGPEncrypted         bool   `json:"pgpEncrypted,omitempty"`
	PGPSigned            bool   `json:"pgpSigned,omitempty"`
	PGPVerified          bool   `json:"pgpVerified,omitempty"`
	PGPSignerFingerprint string `json:"pgpSignerFingerprint,omitempty"`
	PGPDecryptError      string `json:"pgpDecryptError,omitempty"`
	// BodyUnavailable is set when the server holds the body but could not read it now or
	// didn't get to it or the row is older than the list (woken from snooze), and the row's PGP
	// fields are unknown too, or when the text is too large for this answer. GET /api/mail/body
	// has it in each of these cases. It is also set for a message that is too large to read or
	// can't be read as mail; that route then says so.
	// BodyLost is set beside it when the body is gone for good.
	BodyUnavailable bool `json:"bodyUnavailable,omitempty"`
	BodyLost        bool `json:"bodyLost,omitempty"`
	// ChangeType is only ever set on a delta (since=) response: "new" (Body
	// populated, client should insert) or "updated" (flags/label changed,
	// Body intentionally empty — the client already has it cached). Absent
	// entirely on classic responses, so old clients see no shape change.
	ChangeType string `json:"changeType,omitempty"`
}

type inboxFolder struct {
	Path      string `json:"path"`
	Deletable bool   `json:"deletable"`
	// Special is the folder's RFC 6154 role ("sent", "drafts", ...) when the
	// server published one, so clients find a localized Sent folder.
	Special string `json:"special,omitempty"`
}

// specialUseLister is implemented by the IMAP client; other sources omit roles.
type specialUseLister interface {
	SpecialUseFolders(ctx context.Context) (map[string]string, error)
}

// specialUseOf returns the client's special-use roles by path, or nil. A failure
// costs only the roles, never the folder list.
func specialUseOf(ctx context.Context, client imapadapter.Client) map[string]string {
	lister, ok := client.(specialUseLister)
	if !ok {
		return nil
	}
	uses, err := lister.SpecialUseFolders(ctx)
	if err != nil {
		return nil
	}
	return uses
}

func mailboxLeaf(path string) string {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return ""
	}
	if idx := strings.LastIndexAny(clean, "/."); idx >= 0 && idx+1 < len(clean) {
		return strings.TrimSpace(clean[idx+1:])
	}
	return clean
}

func mailboxParentPath(path string) string {
	clean := strings.TrimSpace(path)
	idx := strings.LastIndexAny(clean, "/.")
	if idx <= 0 {
		return ""
	}
	return clean[:idx]
}

func isBuiltinMailbox(path string) bool {
	leaf := strings.ToLower(mailboxLeaf(path))
	switch leaf {
	case "inbox", "archive", "drafts", "draft", "sent", "sent items", "spam", "junk", "trash", "deleted items":
		return true
	default:
		return false
	}
}

// isProtectedMailbox is a folder the user may not rename or delete: built-in by
// name, or carrying a special-use role. A failed role lookup protects by name only.
func isProtectedMailbox(ctx context.Context, client imapadapter.Client, path string) bool {
	return isBuiltinMailbox(path) || specialUseOf(ctx, client)[path] != ""
}

func toInboxFolders(paths []string, special map[string]string) []inboxFolder {
	folders := make([]inboxFolder, 0, len(paths))
	for _, folder := range paths {
		clean := strings.TrimSpace(folder)
		if clean == "" {
			continue
		}
		folders = append(folders, inboxFolder{
			Path:      clean,
			Deletable: mailboxParentPath(clean) != "" && !isBuiltinMailbox(clean) && special[clean] == "",
			Special:   special[clean],
		})
	}
	return folders
}

func firstMatchingKeyword(keywords []string, allowed []string) string {
	if len(keywords) == 0 || len(allowed) == 0 {
		return ""
	}
	seen := map[string]string{}
	for _, keyword := range keywords {
		clean := strings.TrimSpace(keyword)
		if clean == "" {
			continue
		}
		seen[strings.ToLower(clean)] = clean
	}
	for _, allowedKeyword := range allowed {
		key := strings.ToLower(strings.TrimSpace(allowedKeyword))
		if key == "" {
			continue
		}
		if matched, ok := seen[key]; ok {
			return matched
		}
	}
	return ""
}

// inboxTab is the tab a message shows in: the first of the account's keywords it carries. The
// store's own notice about sent mail carries none before it is recorded, or after its tab was
// renamed or removed; it then shows in the tab that opens first, not in Uncategorized.
func inboxTab(c imapadapter.Client, keywords, allowed []string) string {
	tab := firstMatchingKeyword(keywords, allowed)
	if tab == "" && len(allowed) > 0 {
		if _, notice := imapadapter.SentMailNotice(c, keywords); notice {
			tab = allowed[0]
		}
	}
	if tab == "" {
		return inboxUncategorizedTab
	}
	return tab
}

// returnedDraft is the reference of the draft a notice is about, or "".
func returnedDraft(c imapadapter.Client, keywords []string) string {
	draft, _ := imapadapter.SentMailNotice(c, keywords)
	if draft == "" {
		return ""
	}
	return imapadapter.MessageReference(c, draft)
}

// collectAllowedKeywords flattens one ACCOUNT's label set into the keyword
// list the inbox tabs are built from. Per-user since labels became per-user:
// building the tabs from the house list would show every account the same
// tabs regardless of the labels its own mail is actually tagged with.
func collectAllowedKeywords(labels config.UserLabelSettings) []string {
	out := []string{}
	seen := map[string]bool{}
	appendKeyword := func(value string) {
		clean := strings.TrimSpace(value)
		if clean == "" {
			return
		}
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, clean)
	}

	for _, label := range labels.Allowlist {
		appendKeyword(label)
	}
	for _, mappedKeywords := range labels.KeywordMappings {
		for _, keyword := range mappedKeywords {
			appendKeyword(keyword)
		}
	}
	return out
}

// inboxCacheMailboxKey normalizes the mailbox query param into a stable
// mailcache window key: empty (account default) is aliased to "INBOX" so
// omitting the param and passing it explicitly share one window — both
// already resolve to the same selected IMAP folder. The raw (possibly
// empty) mailbox string is still passed to mailClient calls unchanged; this
// normalization is cache-key-only.
func inboxCacheMailboxKey(mailbox string) string {
	trimmed := strings.TrimSpace(mailbox)
	if trimmed == "" || strings.EqualFold(trimmed, "INBOX") {
		return "INBOX"
	}
	return trimmed
}

func mailCacheEntryFromOverview(ov imapadapter.Overview) mailcache.Overview {
	return mailcache.Overview{
		UID:      ov.UID,
		Subject:  ov.Subject,
		Sender:   ov.Sender,
		SentTo:   ov.SentTo,
		CC:       ov.CC,
		BCC:      ov.BCC,
		Keywords: ov.Keywords,
		Status:   ov.Status,
		AtUTC:    ov.AtUTC,
	}
}

// inboxSubject returns the subject to display for a message: the real subject
// recovered from an encrypted message's protected headers when present,
// otherwise the plaintext envelope/overview subject (which for an encrypted
// message is pgpmail.OuterPlaceholderSubject).
func inboxSubject(envelopeSubject, protectedSubject string) string {
	if protectedSubject != "" {
		return protectedSubject
	}
	return envelopeSubject
}

// inboxUncategorizedTab is the fallback tab for messages matching none of
// the configured label keywords.
const inboxUncategorizedTab = "Uncategorized"

// buildInboxTabScaffold seeds the tabs/byTab response shape from the
// account's configured label keywords, before any messages are bucketed in
// — shared by handleInbox's no-mail-client empty scaffold and serveInbox's
// populated response, so both start from identical tab ordering.
func buildInboxTabScaffold(allowedKeywords []string) ([]string, map[string][]inboxEmail) {
	tabs := make([]string, 0, len(allowedKeywords)+1)
	byTab := map[string][]inboxEmail{}
	seenTab := map[string]bool{}

	for _, keyword := range allowedKeywords {
		name := strings.TrimSpace(keyword)
		if name == "" {
			continue
		}
		if seenTab[strings.ToLower(name)] {
			continue
		}
		seenTab[strings.ToLower(name)] = true
		tabs = append(tabs, name)
		byTab[name] = []inboxEmail{}
	}

	byTab[inboxUncategorizedTab] = []inboxEmail{}
	return tabs, byTab
}

// maxInboxLimit bounds one inbox page. The SPA asks for 500; the old ceiling of
// 5000 was reachable only by hand and bought nothing but buffered message bodies.
const maxInboxLimit = 500

// inboxCursorFromQuery reads the two different questions `since` answers.
// Conflating them was a bug. Sending `since` AT ALL selects the cursor protocol
// (window diffing, a cursor in the response); whether the RESPONSE is a partial
// delta depends on the cursor's VALUE. since=0 means "I have nothing, send the
// lot" and comes back as a full window — see serveInbox's response.
//
// Its own function because the web client depends on since=0 selecting the
// cursor protocol: that first request is how it obtains a cursor at all.
func inboxCursorFromQuery(r *http.Request) (since int64, cursorSync bool) {
	return parseNonNegativeInt64Query(r, "since"), strings.TrimSpace(r.URL.Query().Get("since")) != ""
}

func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	// Clamped to what the client actually asks for: every row costs memory here and
	// in the answer.
	limit := 500
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= maxInboxLimit {
			limit = v
		}
	}
	mailbox := strings.TrimSpace(r.URL.Query().Get("mailbox"))
	since, cursorSync := inboxCursorFromQuery(r)
	// bodies=0 asks for the list without message bodies, which is the whole
	// screen minus ~99% of its bytes: a 500-message window of ordinary HTML
	// mail measures 13.3 MiB with bodies and 184 KiB without, and the list
	// rows render none of it — only the opened message does, and it fetches
	// its own body from /api/mail/body.
	//
	// Opt-OUT rather than the default, because `body` on this response is
	// wire contract that shipped desktop clients still read. They keep the
	// old payload until they ask for the new one.
	withBodies := strings.TrimSpace(r.URL.Query().Get("bodies")) != "0"
	withPreview := strings.TrimSpace(r.URL.Query().Get("preview")) == "1"

	s.cfgMu.RLock()
	cfg := s.cfg
	s.cfgMu.RUnlock()

	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}

	mailClient, err := s.mailFor(r)
	if err != nil {
		if writeMailSourceConflict(w, err) {
			return
		}
		if !errors.Is(err, errIMAPNotConfigured) {
			http.Error(w, "failed to open mail source; check account state and configuration before retrying", http.StatusServiceUnavailable)
			return
		}
		// No mailbox configured yet — show the empty tab scaffold rather
		// than an error so the page still renders.
		tabs, byTab := buildInboxTabScaffold(collectAllowedKeywords(s.userLabels(ac.UserID)))
		tabs = append(tabs, inboxUncategorizedTab)
		writeJSON(w, http.StatusOK, map[string]any{"tabs": tabs, "byTab": byTab})
		return
	}

	cache, err := s.mailCacheFor(r)
	if err != nil {
		writeOpenError(w, "mail cache", err)
		return
	}

	if present := r.URL.Query().Get("present"); present != "" {
		s.serveInboxPresent(w, r.Context(), mailClient, mailbox, present)
		return
	}
	if before := strings.TrimSpace(r.URL.Query().Get("before")); before != "" {
		s.serveInboxBefore(w, r.Context(), ac.UserID, mailClient, cache, mailbox, before, limit)
		return
	}

	ctx := r.Context()
	if r.URL.Query().Has("version") {
		at := s.inboxVersionAt(ctx, ac, mailClient, mailbox, limit, withBodies, withPreview)
		if at.version != "" && at.version == r.URL.Query().Get("version") && s.listInputsReadable(ac.UserID) {
			writeJSON(w, http.StatusOK, map[string]any{"unchanged": true, "version": at.version})
			return
		}
		ctx = context.WithValue(ctx, inboxVersionKey{}, at)
	}
	s.serveInbox(w, ctx, ac.UserID, mailClient, cache, cfg, mailbox, limit, since, cursorSync, withBodies, withPreview)
}

// serveInboxPresent answers `present=<messageId>,...`: which of those messages
// are still in mailbox. Deltas and snapshots cover the cursor window only, so
// this is how a device learns that mail it paged in or kept after it aged out
// was deleted or moved elsewhere. A reference that no longer resolves is not
// present. An older server ignores the parameter and answers without
// `present`, which a client must read as "cannot tell".
func (s *Server) serveInboxPresent(w http.ResponseWriter, ctx context.Context, mailClient imapadapter.Client, mailbox, raw string) {
	refs := strings.Split(raw, ",")
	if len(refs) > maxInboxLimit {
		http.Error(w, "too many present message references; send at most 500", http.StatusBadRequest)
		return
	}
	byUID := make(map[int]string, len(refs))
	for _, ref := range refs {
		id, err := imapadapter.ResolveMessageReference(mailClient, ref)
		if uid, convErr := strconv.Atoi(id); err == nil && convErr == nil && uid > 0 && strconv.Itoa(uid) == id {
			byUID[uid] = ref
		}
	}
	found, err := imapadapter.PresentUIDs(ctx, mailClient, mailbox, slices.Sorted(maps.Keys(byUID)))
	if err != nil {
		if errors.Is(err, imapadapter.ErrUnsafeMailbox) {
			writeMailboxError(w, err)
			return
		}
		http.Error(w, "failed to check mailbox", http.StatusBadGateway)
		return
	}
	present := make([]string, 0, len(found))
	for _, uid := range found {
		if ref, ok := byUID[uid]; ok {
			present = append(present, ref)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"present": present})
}

// withCachedFlags adds the attachment and PGP flags the cache window already holds to a row
// built from an overview alone, which has none. A row it does not know stays without them:
// absent means "not known", and GET /api/mail/body says it when the message is opened.
// The sender and time guard is mailcache's own, against a reused UID.
func withCachedFlags(known map[int]mailcache.Entry, ov imapadapter.Overview, row inboxEmail) inboxEmail {
	if e, ok := known[ov.UID]; ok && e.From(ov.Sender, ov.AtUTC) {
		row.HasAttachments, row.PGPEncrypted, row.PGPSigned = e.HasAttachments, e.PGPEncrypted, e.PGPSigned
	}
	return row
}

// knownFlags reads that window; a failed read only leaves the flags off.
func (s *Server) knownFlags(cache *mailcache.Store, mailbox string) map[int]mailcache.Entry {
	known, err := cache.ByUID(inboxCacheMailboxKey(mailbox))
	if err != nil {
		s.logger.Error("could not read cached message flags", "error", err.Error())
	}
	return known
}

// serveInboxBefore answers `before=<messageId>`: the next page of mail older
// than that message, newest first. It never touches the cache window or the
// cursor, and carries metadata only (like search): bodies come from
// /api/mail/body when the message is opened, and so do the attachment and PGP
// flags of a message the cache window does not hold.
func (s *Server) serveInboxBefore(w http.ResponseWriter, ctx context.Context, userID string, mailClient imapadapter.Client, cache *mailcache.Store, mailbox, before string, limit int) {
	internalID, err := imapadapter.ResolveMessageReference(mailClient, before)
	uid, convErr := strconv.Atoi(internalID)
	if err != nil || convErr != nil || uid <= 0 || strconv.Itoa(uid) != internalID {
		http.Error(w, "invalid before message reference; refresh the mailbox", http.StatusBadRequest)
		return
	}
	overviews, hasMore, err := mailClient.ListOverviewsBefore(ctx, mailbox, uid, limit)
	if err != nil {
		if errors.Is(err, imapadapter.ErrUnsafeMailbox) {
			writeMailboxError(w, err)
			return
		}
		http.Error(w, "failed to fetch inbox", http.StatusBadGateway)
		return
	}
	allowedKeywords := collectAllowedKeywords(s.userLabels(userID))
	tabs, byTab := buildInboxTabScaffold(allowedKeywords)
	pins, _ := s.wokenPins(ctx, userID, mailbox)
	known := s.knownFlags(cache, mailbox)
	for _, ov := range overviews {
		tab := inboxTab(mailClient, ov.Keywords, allowedKeywords)
		if _, ok := byTab[tab]; !ok {
			byTab[tab] = []inboxEmail{}
			tabs = append(tabs, tab)
		}
		byTab[tab] = append(byTab[tab], withCachedFlags(known, ov, inboxEmail{
			MessageID: imapadapter.MessageReference(mailClient, ov.MessageID),
			Sender:    ov.Sender,
			SentTo:    ov.SentTo,
			CC:        ov.CC,
			BCC:       ov.BCC,
			Subject:   ov.Subject,
			Label:     tab,
			Keywords:  imapadapter.ShownKeywords(ov.Keywords),
			Status:    ov.Status,
			AtUTC:     ov.AtUTC,
			WokenAt:   pinnedAt(pins, ov.UID),

			ReturnedDraft: returnedDraft(mailClient, ov.Keywords),
		}))
	}
	resp := map[string]any{"tabs": append(tabs, inboxUncategorizedTab), "byTab": byTab, "hasMore": hasMore}
	if len(overviews) > 0 {
		resp["nextBefore"] = imapadapter.MessageReference(mailClient, overviews[len(overviews)-1].MessageID)
	}
	writeJSON(w, http.StatusOK, resp)
}

// maxInboxTexts bounds the texts of one inbox answer, counted as JSON.
const maxInboxTexts = 12 << 20

// maxInboxAnswer is what the rows of an answer may take with their texts, counted the same
// way: our apps read at most 16 MiB. Rows that need more without a text go without texts.
const maxInboxAnswer = 15 << 20

// textRoom is what the texts of an answer may take beside the rest of its rows.
func textRoom(rows ...[]mailcache.Entry) int {
	room := maxInboxAnswer
	for _, e := range slices.Concat(rows...) {
		room -= 2 << 10 // the names of the fields, the preview and what has a fixed size
		for _, field := range []string{e.Subject, e.PGPProtectedSubject, e.Sender, e.SentTo, e.CC, e.BCC} {
			room -= mailcache.EncodedSize(field)
		}
		for _, keyword := range e.Keywords {
			room -= 2 * (mailcache.EncodedSize(keyword) + 3) // once more as the label
		}
	}
	return min(room, maxInboxTexts)
}

// keepTexts takes the texts that don't fit into room out of rows, keeping the newest, and
// returns what is left of it.
func keepTexts(rows []mailcache.Entry, room int) int {
	for i := range slices.Backward(rows) {
		e := &rows[i]
		if e.Body == "" {
			continue
		}
		switch size := mailcache.EncodedSize(e.Body); {
		case size <= room:
			room -= size
		case e.Warm():
			e.MarkLarge()
		default:
			e.Body = "" // read again for this answer
		}
	}
	return room
}

// maxPassedTexts is how many texts that fit into no answer fillLarge reads in vain.
const maxPassedTexts = 4

// fillLarge reads the texts the cache is too small for (mailcache.Entry.BodyLarge) into rows,
// the newest first, until one doesn't fit into room; one that fits into no answer is passed
// over, up to maxPassedTexts of them. Only for an app that asks for texts and previews: it
// shows a message from the list, others ask for a text that is missing. What it reads decides
// what the row says, not only its text: outside servers can give a number to another message.
// others has the UIDs that turned out not to be the message the cache knew; complete says
// whether every text it asked for could be read.
func (s *Server) fillLarge(ctx context.Context, userID string, mailClient imapadapter.Client, mailbox string, rows []mailcache.Entry, room int) (others []int, complete bool, err error) {
	at := map[int]int{}
	var uids []int
	for i, e := range slices.Backward(rows) {
		if e.Body == "" && e.BodyLarge && !e.PGPEncrypted {
			at[e.UID] = i
			uids = append(uids, e.UID)
		}
	}
	if len(uids) == 0 || room <= 0 {
		return nil, true, nil
	}
	complete, passed := true, 0
	ctx, done := listingMail(ctx)
	defer done()
	err = imapadapter.EachBody(ctx, mailClient, mailbox, uids, func(uid int, c imapadapter.MessageContent) bool {
		if c.Unavailable {
			complete = false
			return true // the row stays marked
		}
		c = s.classifyContent(userID, c.Sender, c)
		e, size := &rows[at[uid]], mailcache.EncodedSize(c.Body)
		e.HasAttachments = c.HasAttachments
		other := c.PGPEncrypted || c.PGPSigned != e.PGPSigned || strings.TrimSpace(c.Body) == "" ||
			mailcache.Preview(c.Body, c.BodyMode) != e.Preview
		if other {
			others = append(others, uid)
			fillRow(e, c)
			e.BodyLarge = c.TooLarge || c.ParseError // there is a text, but not for a list
			complete = complete && c.PGPDecryptError == ""
		}
		if size > room {
			if other {
				e.MarkLarge()
			}
			passed++
			return size > maxInboxTexts && passed <= maxPassedTexts
		}
		room -= size
		e.Body, e.BodyMode = c.Body, c.BodyMode
		return true
	})
	return others, complete, err
}

// noText says whether a list has to say that the text of e isn't in it.
func noText(e mailcache.Entry, withBodies bool) bool {
	return e.Unparsed || withBodies && e.Body == "" && e.BodyLarge
}

// classifyContent says what c is besides its text: encrypted, signed, or neither.
func (s *Server) classifyContent(userID, sender string, c imapadapter.MessageContent) imapadapter.MessageContent {
	switch {
	case c.PGPEncryptedPayload != "":
		return s.decryptPGPMessageContent(userID, sender, c)
	case c.PGPSignaturePayload != "":
		return s.markSignedOnlyMessageContent(c)
	}
	return c
}

// fillRow gives e all that reading and classifying its message told.
func fillRow(e *mailcache.Entry, c imapadapter.MessageContent) {
	e.Body, e.BodyMode, e.BodyLarge, e.Preview = c.Body, c.BodyMode, false, ""
	e.Unparsed = c.ParseError && !c.Lost // lost content may come back with a restore
	e.HasAttachments = c.HasAttachments
	e.PGPEncrypted = c.PGPEncrypted
	e.PGPSigned = c.PGPSigned
	e.PGPVerified = c.PGPVerified
	e.PGPSignerFingerprint = c.PGPSignerFingerprint
	e.PGPProtectedSubject = c.PGPProtectedSubject
	e.PGPDecryptError = c.PGPDecryptError
	// The read classified this UID, so the flags above are
	// authoritative. See mailcache.Entry.PGPClassified.
	e.PGPClassified = true
}

// serveInbox contains handleInbox's core logic once a mail client and cache
// store are resolved — split out from handleInbox (which only does
// param/auth/store resolution) so it can be exercised directly in tests
// against a fake imapadapter.Client, without a real IMAP connection.
func (s *Server) serveInbox(w http.ResponseWriter, ctx context.Context, userID string, mailClient imapadapter.Client, cache *mailcache.Store, cfg config.Config, mailbox string, limit int, since int64, cursorSync, withBodies, withPreview bool) {
	native := imapadapter.MailSourceIdentity(mailClient) != "imap"
	// ponytail: fresh full snapshots avoid unscoped numeric cursor collisions.
	// Durable scoped deltas must be qualified before enabling native runtime.
	if native {
		since, cursorSync = 0, true
	}
	// settled stays true while everything the list is made of could be read: only then
	// may the answer carry the version a later request compares (inboxVersionAt).
	labels, settled := s.readUserLabels(userID)
	allowedKeywords := collectAllowedKeywords(labels)
	tabs, byTab := buildInboxTabScaffold(allowedKeywords)

	// bucket appends entry into the tab its keywords match (or
	// Uncategorized), stamping Label and registering any newly-seen tab —
	// shared by every path below (cache-warmed classic and delta) so bucketing
	// stays identical regardless of where the data came from.
	bucket := func(keywords []string, entry inboxEmail) {
		// The single choke point every path below routes through — the cache-warmed
		// classic answer and both halves of the delta — so bodies=0 is one guard
		// rather than three, and cannot drift out of sync
		// with a path added later. The cache warms are built from their own
		// source data, not from this entry, so they still store bodies.
		// Never for encrypted mail, whatever decrypted the body. A text the cache was too
		// small for comes with the preview made from it.
		if !withPreview || entry.PGPEncrypted || entry.PGPDecryptError != "" {
			entry.Preview = ""
		} else if entry.Body != "" {
			entry.Preview = mailcache.Preview(entry.Body, entry.BodyMode)
		}
		if !withBodies {
			entry.Body, entry.BodyMode = "", ""
		}
		if !cursorSync {
			entry.ChangeType = ""
		}
		tab := inboxTab(mailClient, keywords, allowedKeywords)
		if _, ok := byTab[tab]; !ok {
			byTab[tab] = []inboxEmail{}
			if tab != inboxUncategorizedTab {
				tabs = append(tabs, tab)
			}
		}
		entry.Label = tab
		entry.Keywords = imapadapter.ShownKeywords(keywords)
		entry.ReturnedDraft = returnedDraft(mailClient, keywords)
		byTab[tab] = append(byTab[tab], entry)
	}

	cacheKey := inboxCacheMailboxKey(mailbox)

	// Discard any cached signature verdict whose address-book basis has moved.
	//
	// A verdict is derived from the contacts store, so it is only valid while
	// that store's key bindings are unchanged. Comparing generations here covers
	// EVERY contact writer — including mobile sync, CardDAV, vCard import,
	// dedupe, the discovery-suppression button and the daemon's Autocrypt
	// harvest, none of which could call the handler-level invalidation helper,
	// and three of which run in a different process entirely.
	//
	// Fails closed. The generation is what decides whether a cached verdict
	// survives, so if it cannot be confirmed — the store will not open, the
	// file will not read, or the reconciliation will not persist — this request
	// must not serve verdicts computed against an address book it could not
	// check. Dropping the whole window's verdicts costs one body re-fetch per
	// signed message; keeping them shows a green badge for a trust basis the
	// user may already have removed.
	var contactKeyGen int64
	confirmKeyGen := func() error {
		contactsStore, err := s.userContactsStore(userID)
		if err != nil {
			return err
		}
		if contactKeyGen, err = contactsStore.PGPKeyGeneration(); err != nil {
			return err
		}
		return cache.SyncContactKeyGeneration(contactKeyGen)
	}
	if err := confirmKeyGen(); err != nil {
		s.logger.Error("could not reconcile cached PGP verdicts with the address book",
			"user_id", userID, "error", err.Error())
		if ierr := cache.InvalidatePGPVerdicts(); ierr != nil {
			s.logger.Error("could not drop cached PGP verdicts after a failed address-book read",
				"user_id", userID, "error", ierr.Error())
			http.Error(w, "failed to reconcile cached signature verdicts", failed(w, ierr))
			return
		}
		contactKeyGen, settled = 0, false
	}
	// stampKeyGen records the address-book generation a verdict was computed
	// under, so a later change to any contact's key or addresses invalidates it
	// via SyncContactKeyGeneration above.
	stampKeyGen := func(entries []mailcache.Entry) []mailcache.Entry {
		for i := range entries {
			entries[i].ContactKeyGen = contactKeyGen
		}
		return entries
	}

	// forget lets the next list read uids like new messages.
	forget := func(uids []int) {
		if err := cache.ForgetContent(cacheKey, uids); err != nil {
			s.logger.Error("failed to correct mail cache after a read", "error", err.Error())
			settled = false // the next request tries again
		}
	}

	at, versioned := ctx.Value(inboxVersionKey{}).(inboxVersion)
	pins, pinStore := at.pins, at.pinStore
	if !versioned {
		pins, pinStore = s.wokenPins(ctx, userID, mailbox)
	}
	if !cursorSync {
		// Cache-first: if the background poller (or an earlier request)
		// has already warmed a full window of `limit` messages with
		// bodies, serve it with no fetch beyond reconcileWarmInbox's UID
		// probe.
		entries, warmed, err := cache.Snapshot(cacheKey, limit)
		if err != nil {
			http.Error(w, "failed to read mail cache", failed(w, err))
			return
		}
		if warmed && s.reconcileWarmInbox(ctx, userID, mailClient, cache, cacheKey, mailbox, entries, pins) {
			if entries, warmed, err = cache.Snapshot(cacheKey, limit); err != nil {
				http.Error(w, "failed to read mail cache", failed(w, err))
				return
			}
		}
		if warmed {
			room := 0
			if withBodies {
				room = keepTexts(entries, textRoom(entries))
			}
			if withBodies && withPreview {
				others, _, err := s.fillLarge(ctx, userID, mailClient, mailbox, entries, room)
				if err != nil {
					http.Error(w, "failed to fetch inbox", http.StatusBadGateway)
					return
				}
				forget(others)
			}
			for _, e := range entries {
				bucket(e.Keywords, inboxEmail{
					MessageID:            imapadapter.MessageReference(mailClient, e.MessageID),
					Sender:               e.Sender,
					SentTo:               e.SentTo,
					CC:                   e.CC,
					BCC:                  e.BCC,
					Subject:              inboxSubject(e.Subject, e.PGPProtectedSubject),
					Body:                 e.Body,
					Preview:              e.Preview,
					BodyUnavailable:      noText(e, withBodies),
					BodyMode:             e.BodyMode,
					Status:               e.Status,
					AtUTC:                e.AtUTC,
					WokenAt:              pinnedAt(pins, e.UID),
					HasAttachments:       e.HasAttachments,
					PGPEncrypted:         e.PGPEncrypted,
					PGPSigned:            e.PGPSigned,
					PGPVerified:          e.PGPVerified,
					PGPSignerFingerprint: e.PGPSignerFingerprint,
					PGPDecryptError:      e.PGPDecryptError,
				})
			}
			tabs = append(tabs, inboxUncategorizedTab)
			writeJSON(w, http.StatusOK, map[string]any{"tabs": tabs, "byTab": byTab})
			return
		}

		// Cold or partial cache (new user, non-INBOX folder the poller never touches, or
		// fewer entries than requested): read it as below, which warms the cache for the
		// next load, and answer without what only the cursor protocol knows.
		since = 0
	}

	// Delta path: cheap overview fetch (no bodies), diff against the cache,
	// and only pay for a body fetch on genuinely new messages the cache
	// (and the daemon's opportunistic warming) hasn't already seen.
	overviews, err := mailClient.ListOverviews(ctx, mailbox, limit)
	if err != nil {
		http.Error(w, "failed to fetch inbox", http.StatusBadGateway)
		return
	}
	// The pin rides in the cache's metadata, so gaining or losing it reaches
	// cursor clients as an update. Only in-window messages: adding older ones
	// would move the window's floor and misreport aged-out mail as removed.
	live := make([]mailcache.Overview, 0, len(overviews))
	for _, ov := range overviews {
		entry := mailCacheEntryFromOverview(ov)
		if z, ok := pins[ov.UID]; ok {
			entry.WokenAt = wokenAt(z)
			delete(pins, ov.UID)
		}
		live = append(live, entry)
	}

	// The default limit keeps the window the poller warms; any other limit gets
	// its own, so cursor clients asking for different limits do not reset each
	// other. Native answers full snapshots without cursors and keeps one window.
	windowKey := cacheKey
	if limit != maxInboxLimit && !native {
		windowKey = mailcache.WindowKey(cacheKey, limit)
	}
	result, err := cache.Sync(windowKey, limit, live, since)
	if err != nil {
		status := failed(w, err)
		if errors.Is(err, vol.ErrBusy) { // other writers were faster at every try
			status = documentStatus(w, err, status)
		}
		http.Error(w, "failed to sync mail cache", status)
		return
	}
	// A keyword change made in another IMAP client surfaces here and nowhere
	// else; New as well as Updated, since a message relabelled on a phone before
	// this caller first saw it arrives as New.
	// Sorter state is the primary's; extra mailbox IDs would collide in it.
	if !selectedExtraMailbox(ctx) {
		s.learnFromSyncedKeywords(ctx, userID, cacheKey, append(slices.Clone(result.New), result.Updated...))
	}

	// pins now holds only out-of-window messages; woken is those of them still in INBOX.
	// Native answers full snapshots, so they are listed afresh every time. Without
	// attachment and PGP flags: /api/mail/body says them when one is opened.
	var woken []mailcache.Entry
	for uid, z := range pins {
		var ov imapadapter.Overview
		found := false
		if len(overviews) >= limit {
			if !native {
				continue // IMAP renumbers on wake; an older pin is just old now
			}
			if ov, found, err = imapadapter.OverviewByID(ctx, mailClient, mailbox, uid); err != nil {
				settled = false
				continue
			}
		}
		if !found {
			if pinStore.DropSnooze(z.MessageID) != nil { // left INBOX
				settled = false // the next list tries again
			}
			continue
		}
		if readableLater(imapadapter.MessageContent{}, ov.Subject) {
			settled = false
		}
		woken = append(woken, mailcache.Entry{
			UID: ov.UID, MessageID: ov.MessageID, Sender: ov.Sender, SentTo: ov.SentTo, CC: ov.CC, BCC: ov.BCC,
			Subject: ov.Subject, Keywords: ov.Keywords, Status: ov.Status, AtUTC: ov.AtUTC, WokenAt: wokenAt(z),
		})
	}

	// room is what the texts of this answer may still take.
	room := textRoom(result.New, result.Updated, woken)
	cold := map[int]int{}
	needBodies := make([]int, 0, len(result.New))
	if withBodies {
		room = keepTexts(result.New, room)
	}
	for i, e := range slices.Backward(result.New) { // the newest first, their texts are kept
		// Entry.Warm, not an empty body: the daemon poller writes a body but never looks
		// for PGP content, and its entries must be classified before they are served.
		if !e.Warm() {
			cold[e.UID] = i
			needBodies = append(needBodies, e.UID)
		}
	}
	// contents is what was read, without the texts.
	contents := map[int]imapadapter.MessageContent{}
	if len(needBodies) > 0 {
		// The signature verdict is bound to the claimed sender, so the body fetched
		// by UID has to be paired back up with the deterministic binding address
		// the same UID's overview carries — see signerKeysForSender.
		//
		// Sourced from `overviews` (this call's live imapadapter.Overview slice),
		// not from result.New/mailcache.Overview: SenderBindingAddress is not part
		// of mailcache's persisted Entry shape, and a window entry carried forward
		// unchanged since before this field existed would silently resolve to "".
		// The live overview fetched above is always current.
		senderByUID := make(map[int]string, len(overviews))
		for _, ov := range overviews {
			senderByUID[ov.UID] = ov.SenderBindingAddress
		}
		// Attach the freshly fetched bodies back onto the cache (metadata
		// is unchanged from what Sync just stored, so this only warms
		// Body/HasAttachments without bumping Rev) so a subsequent
		// classic-path load doesn't re-fetch them live.
		warmEntries := make([]mailcache.Entry, 0, len(needBodies))
		kept := 0
		reading, done := listingMail(ctx)
		defer done()
		err := imapadapter.EachBody(reading, mailClient, mailbox, needBodies, func(uid int, c imapadapter.MessageContent) bool {
			c = s.classifyContent(userID, senderByUID[uid], c)
			e := &result.New[cold[uid]]
			// Same rule as mailcache.Upsert: a client-protected message is
			// classified correctly AND bodyless, so the body cannot be the
			// only sentinel. A failed decrypt stays uncached.
			// Check payload directly — the IMAP layer already decided bodyless
			// means PGPEncrypted, so re-deriving from flags duplicates that
			// decision. TrimSpace mirrors pgp_client_read.go:88.
			// One that can't be parsed is marked (fillRow), so lists don't read it again.
			ok := (c.ParseError && !c.Lost) || strings.TrimSpace(c.Body) != "" || (strings.TrimSpace(c.PGPEncryptedPayload) != "" && c.PGPDecryptError == "")
			if ok {
				if withBodies {
					room += mailcache.EncodedSize(e.Body) // replaced now
				}
				fillRow(e, c)
				// The cache would only drop a text over its limits, so it isn't held until
				// then; the row of the answer keeps it as long as there is room.
				warm, size := *e, mailcache.EncodedSize(c.Body)
				if size > mailcache.MaxText || kept+size > mailcache.MaxTexts {
					warm.MarkLarge()
				} else {
					kept += size
				}
				warmEntries = append(warmEntries, warm)
				switch {
				case !withBodies:
					*e = warm
				case size > room:
					e.MarkLarge()
				default:
					room -= size
				}
			}
			c.Body, c.PGPEncryptedPayload, c.PGPSignaturePayload = "", "", ""
			contents[uid] = c
			return true
		})
		done()
		if err != nil {
			http.Error(w, "failed to fetch inbox", http.StatusBadGateway)
			return
		}
		if len(warmEntries) > 0 {
			// Bodies are kept once per mailbox, in the base window.
			if err := cache.Upsert(cacheKey, stampKeyGen(warmEntries)); err != nil {
				s.logger.Error("failed to warm mail cache from delta fetch", "error", err.Error())
				settled = false // the next request tries again
			}
		}
	}
	if withBodies && withPreview {
		others, complete, err := s.fillLarge(ctx, userID, mailClient, mailbox, result.New, room)
		if err != nil {
			http.Error(w, "failed to fetch inbox", http.StatusBadGateway)
			return
		}
		forget(others)
		settled = settled && complete
	}

	for _, e := range result.New {
		body := e.Body
		bodyMode := e.BodyMode
		hasAttachments := e.HasAttachments
		pgpEncrypted, pgpSigned, pgpVerified := e.PGPEncrypted, e.PGPSigned, e.PGPVerified
		pgpSignerFingerprint := e.PGPSignerFingerprint
		pgpProtectedSubject := e.PGPProtectedSubject
		pgpDecryptError := e.PGPDecryptError
		if body == "" && !e.Warm() {
			if c, ok := contents[e.UID]; ok {
				bodyMode = c.BodyMode
				hasAttachments = c.HasAttachments
				pgpEncrypted = c.PGPEncrypted
				pgpSigned = c.PGPSigned
				pgpVerified = c.PGPVerified
				pgpSignerFingerprint = c.PGPSignerFingerprint
				pgpProtectedSubject = c.PGPProtectedSubject
				pgpDecryptError = c.PGPDecryptError
			}
		}
		c, asked := contents[e.UID]
		unread := !asked && slices.Contains(needBodies, e.UID) // the read ended before it
		if unread {
			body, bodyMode = "", "" // whether it is signed isn't known, so it isn't shown yet
		}
		// A body or subject that could not be read or opened just now may be there next time.
		if unread || readableLater(c, e.Subject) {
			settled = false
		}
		bucket(e.Keywords, inboxEmail{
			MessageID:            imapadapter.MessageReference(mailClient, e.MessageID),
			Sender:               e.Sender,
			SentTo:               e.SentTo,
			CC:                   e.CC,
			BCC:                  e.BCC,
			Subject:              inboxSubject(e.Subject, pgpProtectedSubject),
			Body:                 body,
			Preview:              e.Preview,
			BodyMode:             bodyMode,
			Status:               e.Status,
			AtUTC:                e.AtUTC,
			WokenAt:              e.WokenAt,
			HasAttachments:       hasAttachments,
			PGPEncrypted:         pgpEncrypted,
			PGPSigned:            pgpSigned,
			PGPVerified:          pgpVerified,
			PGPSignerFingerprint: pgpSignerFingerprint,
			PGPDecryptError:      pgpDecryptError,
			// Too large or not readable as mail is for good, so the answer keeps its version;
			// GET /api/mail/body says which.
			BodyUnavailable: unread || c.Unavailable || c.TooLarge || c.ParseError || noText(e, withBodies),
			BodyLost:        c.Lost,
			ChangeType:      "new",
		})
	}
	for _, e := range result.Updated {
		bucket(e.Keywords, inboxEmail{
			MessageID:            imapadapter.MessageReference(mailClient, e.MessageID),
			Sender:               e.Sender,
			SentTo:               e.SentTo,
			CC:                   e.CC,
			BCC:                  e.BCC,
			Subject:              inboxSubject(e.Subject, e.PGPProtectedSubject),
			Status:               e.Status,
			AtUTC:                e.AtUTC,
			WokenAt:              e.WokenAt,
			HasAttachments:       e.HasAttachments,
			PGPEncrypted:         e.PGPEncrypted,
			PGPSigned:            e.PGPSigned,
			PGPVerified:          e.PGPVerified,
			PGPSignerFingerprint: e.PGPSignerFingerprint,
			ChangeType:           "updated",
		})
	}
	for _, e := range woken {
		bucket(e.Keywords, inboxEmail{
			MessageID:  imapadapter.MessageReference(mailClient, e.MessageID),
			Sender:     e.Sender,
			SentTo:     e.SentTo,
			CC:         e.CC,
			BCC:        e.BCC,
			Subject:    e.Subject,
			Status:     e.Status,
			AtUTC:      e.AtUTC,
			WokenAt:    e.WokenAt,
			ChangeType: "new",
			// Outside the window only the row was read.
			BodyUnavailable: withBodies,
		})
	}
	if !cursorSync {
		tabs = append(tabs, inboxUncategorizedTab)
		writeJSON(w, http.StatusOK, map[string]any{"tabs": tabs, "byTab": byTab})
		return
	}

	references := func(rs []mailcache.Removal) []string {
		out := make([]string, 0, len(rs))
		for _, e := range rs {
			out = append(out, imapadapter.MessageReference(mailClient, e.MessageID))
		}
		return out
	}

	cursor := result.Cursor
	if native {
		cursor = 0
	}
	tabs = append(tabs, inboxUncategorizedTab)
	resp := map[string]any{
		"tabs":  tabs,
		"byTab": byTab,
		// What this response IS, not which path built it. A since=0 caller has
		// no cursor to diff against, so mailcache.Sync classifies the entire
		// window as New and every entry above carries a body: that is a full
		// snapshot, and saying otherwise denied the client the one thing only a
		// snapshot can express — which messages are NOT there any more. Pruning
		// against it is how a client recovers a removal it never received.
		"delta":  since > 0 && !result.Reset,
		"cursor": cursor,
		// removed: left the mailbox (delete it). agedOut: fell below a full
		// window and still exists (keep it). Old clients ignore agedOut.
		"removed": references(result.Removed),
		"agedOut": references(result.AgedOut),
		// hasMore: new mail may lie below this window; page it with
		// before=nextBefore until reaching a message the client holds.
		"hasMore": result.HasMore,
	}
	if result.HasMore {
		oldest := overviews[0]
		for _, ov := range overviews {
			if ov.UID < oldest.UID {
				oldest = ov
			}
		}
		resp["nextBefore"] = imapadapter.MessageReference(mailClient, oldest.MessageID)
	}
	// A delta leaves rows of the client's list as they were, so it names none either.
	if settled && since == 0 && at.version != "" {
		resp["version"] = at.version
	}
	writeJSON(w, http.StatusOK, resp)
}

// writeMailboxError distinguishes a folder name this server refused to send
// (imapadapter.ErrUnsafeMailbox — the caller's input is bad, 400) from one the
// IMAP server itself rejected (502). Both used to be 502, which told a user who
// typed a folder name containing a stray control character that their mail
// provider was at fault.
// reconcileWarmInbox drops messages expunged on the server from a warm cache
// window before the classic path serves it. The poller only Upserts, which
// never removes, so without this an expunged UID was served until the cache
// file was deleted (#449). One UID SEARCH decides; only when a served UID is
// gone does it pay for envelopes and Sync the base window, carrying the woken
// pins so unchanged entries keep their Rev. A probe failure serves the cache
// as before. Reports whether the window was rewritten.
func (s *Server) reconcileWarmInbox(ctx context.Context, userID string, mailClient imapadapter.Client, cache *mailcache.Store, cacheKey, mailbox string, served []mailcache.Entry, pins map[int]state.Snooze) bool {
	lister, ok := mailClient.(interface {
		ListUIDs(ctx context.Context, mailbox string, limit int) ([]int, error)
	})
	if !ok {
		return false
	}
	uids, err := lister.ListUIDs(ctx, mailbox, maxInboxLimit)
	if err != nil {
		s.logger.Error("failed to check warm mail cache against the server", "user_id", userID, "error_kind", imapadapter.ErrorKind(err))
		return false
	}
	// Below the newest maxInboxLimit UIDs a message aged out, not expunged; it
	// is still on the server and the poller's next Upsert moves the window on.
	full := len(uids) >= maxInboxLimit
	if !slices.ContainsFunc(served, func(e mailcache.Entry) bool {
		_, found := slices.BinarySearch(uids, e.UID)
		return !found && (!full || e.UID >= uids[0])
	}) {
		return false
	}
	overviews, err := mailClient.ListOverviews(ctx, mailbox, maxInboxLimit)
	if err != nil {
		s.logger.Error("failed to reconcile warm mail cache", "user_id", userID, "error_kind", imapadapter.ErrorKind(err))
		return false
	}
	live := make([]mailcache.Overview, 0, len(overviews))
	for _, ov := range overviews {
		entry := mailCacheEntryFromOverview(ov)
		entry.WokenAt = pinnedAt(pins, ov.UID)
		live = append(live, entry)
	}
	if _, err := cache.Sync(cacheKey, maxInboxLimit, live, 0); err != nil {
		s.logger.Error("failed to reconcile warm mail cache", "user_id", userID, "error", err.Error())
		return false
	}
	return true
}

func writeMailboxError(w http.ResponseWriter, err error) {
	if errors.Is(err, imapadapter.ErrUnsafeMailbox) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Error(w, err.Error(), http.StatusBadGateway)
}

func (s *Server) handleInboxFolders(w http.ResponseWriter, r *http.Request) {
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
	serveInboxFolders(w, r, mailClient)
}

func serveInboxFolders(w http.ResponseWriter, r *http.Request, mailClient imapadapter.Client) {
	switch r.Method {
	case http.MethodGet:
		parent := strings.TrimSpace(r.URL.Query().Get("parent"))

		folders, err := mailClient.ListSubfolders(r.Context(), parent)
		if err != nil {
			http.Error(w, "failed to fetch inbox folders", http.StatusBadGateway)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"parent":  parent,
			"folders": toInboxFolders(folders, specialUseOf(r.Context(), mailClient)),
		})
	case http.MethodPost:
		var req struct {
			Parent string `json:"parent"`
			Name   string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		parent := strings.TrimSpace(req.Parent)
		name := strings.TrimSpace(req.Name)
		if name == "" {
			http.Error(w, "folder name is required", http.StatusBadRequest)
			return
		}

		folder, err := mailClient.CreateFolder(r.Context(), parent, name)
		if err != nil {
			writeMailboxError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"parent": parent,
			"name":   name,
			"folder": folder,
		})
	case http.MethodPut:
		var req struct {
			Folder string `json:"folder"`
			Name   string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		folder := strings.TrimSpace(req.Folder)
		name := strings.TrimSpace(req.Name)
		if folder == "" || name == "" {
			http.Error(w, "folder and name are required", http.StatusBadRequest)
			return
		}
		if isProtectedMailbox(r.Context(), mailClient, folder) {
			http.Error(w, "built-in folders cannot be renamed", http.StatusBadRequest)
			return
		}
		if mailboxParentPath(folder) == "" {
			http.Error(w, "folder must have a parent mailbox", http.StatusBadRequest)
			return
		}

		renamed, err := mailClient.RenameFolder(r.Context(), folder, name)
		if err != nil {
			writeMailboxError(w, err)
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"folder":  folder,
			"renamed": renamed,
			"parent":  mailboxParentPath(renamed),
		})
	case http.MethodDelete:
		folder := strings.TrimSpace(r.URL.Query().Get("folder"))
		if folder == "" {
			http.Error(w, "folder is required", http.StatusBadRequest)
			return
		}
		if isProtectedMailbox(r.Context(), mailClient, folder) {
			http.Error(w, "built-in folders cannot be deleted", http.StatusBadRequest)
			return
		}
		if mailboxParentPath(folder) == "" {
			http.Error(w, "folder must have a parent mailbox", http.StatusBadRequest)
			return
		}
		if err := mailClient.DeleteFolder(r.Context(), folder); err != nil {
			writeMailboxError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"folder": folder,
			"parent": mailboxParentPath(folder),
		})
	}
}

// maxInboxActionIDs bounds one batch action request.
//
// The 1 MiB body limit is not a bound on work: a message id is a handful of
// bytes, so a single body carries tens of thousands of them, and each one is a
// separate IMAP command issued serially against the account's one cached
// client. meterAccountWrite bounds how many requests an account makes, not how
// much upstream work one request performs. A client with more than this to act
// on pages it, exactly as the mobile-sync push does.
const maxInboxActionIDs = 500

// setLabelIn labels a message in the folder it was listed from. An IMAP UID
// belongs to its folder, so the default-folder ApplyLabel would change another
// message; a native id is global, so its ApplyLabel already finds the message.
func setLabelIn(ctx context.Context, c imapadapter.Client, mailbox, id, label string, add bool) error {
	if f, ok := c.(interface {
		LabelIn(ctx context.Context, mailbox, id, label string, add bool) error
	}); ok {
		return f.LabelIn(ctx, mailbox, id, label, add)
	}
	if add {
		return c.ApplyLabel(ctx, id, label)
	}
	return c.RemoveLabel(ctx, id, label)
}

func (s *Server) handleInboxActions(w http.ResponseWriter, r *http.Request) {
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

	var req struct {
		Action        string   `json:"action"`
		MessageIDs    []string `json:"messageIds"`
		Mailbox       string   `json:"mailbox"`
		TargetMailbox string   `json:"targetMailbox"`
		Keyword       string   `json:"keyword"`
		WakeAt        string   `json:"wakeAt"`
		Due           string   `json:"due"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	mailbox := strings.TrimSpace(req.Mailbox)
	targetMailbox := strings.TrimSpace(req.TargetMailbox)
	keyword := strings.TrimSpace(req.Keyword)
	switch action {
	case "delete", "archive", "spam", "read", "unread", "move", "label", "unlabel", "snooze", "flag", "unflag":
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
		return
	}
	var wakeAt int64
	var snoozeStore *state.Store
	if action == "snooze" {
		if wakeAt, err = parseWakeAt(strings.TrimSpace(req.WakeAt), time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if snoozeStore, err = s.mailStateFor(r); err != nil {
			writeOpenError(w, "user state", err)
			return
		}
	}
	due := strings.TrimSpace(req.Due)
	if _, err := time.Parse(time.DateOnly, due); due != "" && (action != "flag" || err != nil) {
		http.Error(w, "due must be a YYYY-MM-DD date on flag", http.StatusBadRequest)
		return
	}
	// Flags follow into KyCalendar tasks when the user takes part (docs/KYCALENDAR.md, Tasks).
	var taskUser *users.User
	tasks := map[string]string{}
	ac, _ := authFromContext(r)
	if action == "flag" || action == "unflag" {
		taskUser = s.flagTaskUser(ac.UserID)
	}
	if action == "move" && targetMailbox == "" {
		http.Error(w, "targetMailbox is required for move action", http.StatusBadRequest)
		return
	}
	if (action == "label" || action == "unlabel") && keyword == "" {
		http.Error(w, "keyword is required for label/unlabel action", http.StatusBadRequest)
		return
	}
	// The adapter refuses an unsafe keyword or mailbox on its own — that is the
	// boundary that matters (the poller applies keywords too). Checking here as
	// well is only about the status code: without it every message in the batch
	// would come back as an individual 502-shaped failure, which reads as "your
	// mail server is broken" rather than "that keyword isn't valid".
	if action == "label" || action == "unlabel" {
		if err := imapadapter.ValidateKeyword(keyword); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	for _, name := range []string{mailbox, targetMailbox} {
		if strings.TrimSpace(name) == "" {
			continue
		}
		if err := imapadapter.ValidateMailboxName(name); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	uniqueIDs := make([]string, 0, len(req.MessageIDs))
	seen := map[string]bool{}
	for _, messageID := range req.MessageIDs {
		clean := strings.TrimSpace(messageID)
		if clean == "" {
			continue
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		uniqueIDs = append(uniqueIDs, clean)
	}
	if len(uniqueIDs) == 0 {
		http.Error(w, "at least one messageId is required", http.StatusBadRequest)
		return
	}
	if len(uniqueIDs) > maxInboxActionIDs {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error":         "too many messageIds in one request",
			"maxMessageIds": maxInboxActionIDs,
		})
		return
	}

	type inboxActionFailure struct {
		MessageID string `json:"messageId"`
		Error     string `json:"error"`
	}
	// One sync budget for the entire batch, including Subject lookups. Local mailbox
	// actions and marks continue after it expires or the first peer failure.
	taskCtx, cancelTasks := r.Context(), func() {}
	if taskUser != nil {
		taskCtx, cancelTasks = context.WithTimeout(taskCtx, flagTaskTimeout)
	}
	defer cancelTasks()
	failures := make([]inboxActionFailure, 0)
	processed := 0
	var labelled []string
	internalIDs := make([]string, len(uniqueIDs))
	errs := make([]error, len(uniqueIDs))
	for i, messageID := range uniqueIDs {
		internalIDs[i], errs[i] = imapadapter.ResolveMessageReference(mailClient, messageID)
	}
	// Before anything is snoozed: a busy server answers for the whole request, which the
	// caller then repeats as it was.
	snoozeIDs := make([]string, len(uniqueIDs))
	if action == "snooze" {
		for i, err := range errs {
			if err != nil || r.Context().Err() != nil {
				continue
			}
			if snoozeIDs[i], errs[i] = snoozeID(r.Context(), mailClient, internalIDs[i], mailbox); writeOpenBusy(w, errs[i]) {
				return
			}
		}
	}
	// One call for the whole batch where the client can (one IMAP command per
	// UID set, one native admission). label, unlabel and snooze stay per
	// message.
	batch, _ := mailClient.(imapadapter.InboxBatcher)
	if action == "label" || action == "unlabel" || action == "snooze" {
		batch = nil
	}
	if batch != nil {
		var at []int
		var refs []string
		for i, err := range errs {
			if err == nil {
				at, refs = append(at, i), append(refs, internalIDs[i])
			}
		}
		if len(refs) > 0 {
			for j, err := range batch.ApplyInboxActions(r.Context(), refs, action, mailbox, targetMailbox) {
				errs[at[j]] = err
			}
		}
	}
	for i, messageID := range uniqueIDs {
		// A cancelled request must stop taking the client's operation lock.
		// The adapter's own ctx check only fails the one call, which this
		// loop records as a per-message failure and carries on, so without
		// this the whole batch still contends with the poller for a caller
		// that has already gone away.
		if r.Context().Err() != nil {
			break
		}
		internalID, err := internalIDs[i], errs[i]
		if batch == nil && err == nil {
			// label/unlabel call the dedicated keyword methods directly;
			// ApplyInboxAction has no keyword parameter.
			switch action {
			case "label", "unlabel":
				err = setLabelIn(r.Context(), mailClient, mailbox, internalID, keyword, action == "label")
			case "snooze":
				err = snoozeMessage(r.Context(), mailClient, snoozeStore, internalID, snoozeIDs[i], mailbox, wakeAt)
			default:
				err = mailClient.ApplyInboxAction(r.Context(), internalID, action, mailbox, targetMailbox)
			}
		}
		if err != nil {
			failures = append(failures, inboxActionFailure{MessageID: messageID, Error: err.Error()})
			continue
		}
		processed++
		if action == "flag" || action == "unflag" {
			uid, _ := strconv.Atoi(internalID)
			outcome := s.flagTask(taskCtx, ac.UserID, taskUser, mailClient, ac.Mailbox, mailbox, messageID, uid, action == "flag", due)
			if taskUser != nil || outcome == "failed" {
				tasks[messageID] = outcome
			}
			if outcome == "failed" {
				cancelTasks()
			}
		}
		if action == "label" {
			labelled = append(labelled, internalID)
		}
	}
	// Labelling a message is how a user tells the sorter it was wrong. Sorter
	// state is the primary's inbox; extra mailbox IDs and other folders' UIDs
	// would collide in it.
	inbox := mailbox == "" || strings.EqualFold(mailbox, "INBOX")
	if ac, ok := authFromContext(r); ok && len(labelled) > 0 && ac.Mailbox == "" && inbox {
		s.learnFromLabelAction(r.Context(), ac.UserID, keyword, labelled)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            len(failures) == 0,
		"action":        action,
		"processed":     processed,
		"failed":        failures,
		"targetMailbox": targetMailbox,
		"tasks":         tasks,
	})
}

func (s *Server) handleMailSearch(w http.ResponseWriter, r *http.Request) {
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

	q := r.URL.Query().Get("q")
	if strings.TrimSpace(q) == "" {
		http.Error(w, "q parameter is required", http.StatusBadRequest)
		return
	}

	field := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("field")))
	if field == "" {
		field = "all"
	}
	if field != "subject" && field != "sender" && field != "from" && field != "body" && field != "all" {
		http.Error(w, "invalid field parameter", http.StatusBadRequest)
		return
	}

	// Empty is the account's configured folder, as on every other mail route:
	// a hit's UID must name the message the follow-up body/action calls open.
	mailbox := strings.TrimSpace(r.URL.Query().Get("mailbox"))

	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if limitStr != "" {
		if parsed, err := strconv.Atoi(limitStr); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	if limit > 200 {
		limit = 200
	}

	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	allowedKeywords := collectAllowedKeywords(s.userLabels(ac.UserID))

	var results []imapadapter.Overview
	answer := map[string]any{}
	cut := false // more is left, but there is no key to go on with
	if native, ok := mailClient.(continuingSearch); ok {
		points := s.searchPointsFor(ac, mailClient, mailbox, field, q)
		run, runErr := native.SearchFrom(r.Context(), mailbox, field, q, limit, points.point(r.URL.Query().Get("continue")))
		results, err = run.Found, runErr
		refs := func(ids []int64) []string {
			out := []string{}
			for _, id := range ids {
				out = append(out, imapadapter.MessageReference(mailClient, strconv.FormatInt(id, 10)))
			}
			return out
		}
		if len(run.Lost) > 0 {
			answer["lostNotSearched"] = len(run.Lost)
			answer["lost"] = refs(run.Lost)
		}
		if len(run.TooLarge) > 0 {
			answer["tooLarge"] = refs(run.TooLarge)
		}
		if next := points.text(run.Next); next != "" {
			answer["continue"] = next
		} else {
			cut = run.Next != nil
		}
		if run.Continued {
			answer["continued"] = true
			answer["gone"] = refs(run.Gone)
		}
	} else {
		results, err = mailClient.SearchMessages(r.Context(), mailbox, field, q, limit, 0)
	}
	if errors.Is(err, imapadapter.ErrSearchBusy) {
		w.Header().Set("Retry-After", "2")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	incomplete := errors.Is(err, imapadapter.ErrIncomplete) || cut
	if err != nil && !errors.Is(err, imapadapter.ErrIncomplete) {
		http.Error(w, fmt.Sprintf("search failed: %v", err), http.StatusServiceUnavailable)
		return
	}

	// Convert Overview to inboxEmail wire format, mirroring handleInbox's label-bucketing
	out := make([]any, 0, len(results))
	var known map[int]mailcache.Entry
	if cache, err := s.mailCacheFor(r); err == nil {
		known = s.knownFlags(cache, mailbox)
	}
	for _, overview := range results {
		out = append(out, withCachedFlags(known, overview, inboxEmail{
			MessageID:     imapadapter.MessageReference(mailClient, overview.MessageID),
			Subject:       overview.Subject,
			Sender:        overview.Sender,
			SentTo:        overview.SentTo,
			CC:            overview.CC,
			BCC:           overview.BCC,
			Label:         inboxTab(mailClient, overview.Keywords, allowedKeywords),
			Keywords:      imapadapter.ShownKeywords(overview.Keywords),
			ReturnedDraft: returnedDraft(mailClient, overview.Keywords),
			Status:        overview.Status,
			AtUTC:         overview.AtUTC,
		}))
	}

	answer["results"] = out
	if incomplete {
		answer["incomplete"] = true
	}
	writeJSON(w, http.StatusOK, answer)
}
