// Package mailcache caches per-mailbox IMAP overview metadata (UIDs, flags,
// envelope headers, and opportunistically a message's body) so a polling
// client doesn't force a full live IMAP fetch on every call to GET
// /api/inbox, and so only genuinely-new messages need an expensive body
// fetch. IMAP remains the source of truth for message content; a cache miss
// always falls back to a live fetch (see api.handleInbox).
//
// Unlike backend/internal/contacts, a Store here is not a permanent record:
// it represents "the current top-N window" for a given mailbox, which
// churns by nature — a message falling out of the window isn't a deletion,
// just a loss of visibility (it aged out, moved, or really was deleted; from
// a polling client's view those are indistinguishable and equally
// unimportant).
//
// What a departure does need is to be *deliverable more than once*: a client
// mirrors this window locally, so a departure it never receives is one it can
// never infer. Each is therefore retained as an identity-only mailcache.Removal
// stamped with a Rev, capped at maxRemovals and dropped if the UID returns —
// a bounded delivery buffer, not an audit log, and it holds no message content.
package mailcache

import (
	"strconv"
	"strings"
)

// Entry is one cached message's metadata (and, opportunistically, body) for
// a mailbox window.
// PGPVerdictSchema is the version of the signature-binding rules a cached
// PGPVerified/PGPSigned/PGPSignerFingerprint was computed under. BUMP IT
// whenever that binding changes.
//
// There was no version and no invalidation hook anywhere in this package, and
// Sync explicitly carries the verdict forward while the delta branch serves it
// with no body fetch and no re-verification. So a verdict survived the upgrade
// that was written to correct it: the fix did not apply retroactively to the
// artifacts it existed for, and a reader looking at a message in the 5,000-entry
// window still saw the green badge the old rules produced.
//
// 3 fixes the input to that same address-book anchor: the sender fed to
// signerKeysForSender for a message with a multi-mailbox From used to be
// e.From.String(), which go-imap renders from a map with no fixed iteration
// order — a coin flip on every fetch of the same UID (measured 175/25 across
// 200 renders). A well-formed multi-address rendering already resolved to no
// keys on its own (senderAddrSpec's mail.ParseAddressList rejects a From
// naming more than one address), so the affected population is narrower: the
// flip only lands a verdict when the rendering instead defeats
// ParseAddressList and senderAddrSpec's angle-addr fallback
// (LastIndex("<")...) credits whichever mailbox happened to render last. A
// verdict cached under schema 2 for such a message may have verified against
// that fallback's pick, not a resolved single sender. 2 is the address-book
// anchor itself: a key verifies for the
// addresses its CONTACT carries, checked against that contact's TOFU pin. 1
// was the any-User-ID binding, forgeable with a second self-asserted User ID.
// 0 is "written before this field existed", i.e. also 1 or earlier.
// 4 retires server-side verdicts on signed-only mail entirely. Entries written
// under 3 can carry a PGPSignerFingerprint from a verification that compared a
// detached signature against go-imap's decoded body — bytes the signature never
// covered. The rules that produced them no longer exist, so they are cleared
// rather than served.
const PGPVerdictSchema = 4

type Entry struct {
	UID int `json:"uid"`

	// MessageID mirrors the existing (pre-existing) wire convention used by
	// GET /api/inbox and POST /api/inbox/actions: strconv.Itoa(UID), not the
	// RFC822 Message-ID header. Kept here so callers can round-trip the
	// wire identity without recomputing it.
	MessageID string   `json:"messageId"`
	Subject   string   `json:"subject"`
	Sender    string   `json:"sender"`
	SentTo    string   `json:"sentTo,omitempty"`
	CC        string   `json:"cc,omitempty"`
	BCC       string   `json:"bcc,omitempty"`
	Keywords  []string `json:"keywords,omitempty"`
	Status    string   `json:"status"`
	AtUTC     string   `json:"atUtc"`
	// WokenAt is when a snoozed message came back to INBOX (RFC3339), which
	// pins it to the top. Set by the inbox handler, never by the poller.
	WokenAt string `json:"wokenAt,omitempty"`

	// Rev is the window's monotonic sequence value as of this entry's most
	// recent metadata change (creation or a flag/label/subject change).
	Rev int64 `json:"rev"`

	// FirstRev is the Rev this UID was first added to the window with, and
	// never changes afterward. It is what distinguishes "New" from
	// "Updated" in a SyncResult: an entry is new *to a caller whose cursor
	// was `since`* only if FirstRev > since, regardless of whether Rev has
	// also advanced past since (which happens on every field change, since
	// Rev is bumped again).
	FirstRev int64 `json:"firstRev"`

	// Body is populated only via the daemon's opportunistic warm path
	// (Store.Upsert, called from the poller) — the live overview-sync path
	// (Store.Sync, fed by imapadapter.ListOverviews) never sets or clears
	// it, since overviews deliberately skip body content. Empty means "not
	// warmed yet, fetch live if needed," never "empty message."
	Body string `json:"body,omitempty"`

	// BodyLarge says the message has a text that is too large to be kept here (limits.go):
	// Body is empty, the message counts as warmed, and whoever needs the text reads it from
	// the mailbox. Preview is then the text's preview, which a list could not make any more;
	// it is empty while Body is here.
	BodyLarge bool   `json:"bodyLarge,omitempty"`
	Preview   string `json:"preview,omitempty"`

	// Unparsed says the message was read and can't be parsed, so there is no text to be had:
	// it counts as warmed and no list reads it again. It is no part of the text, so it is kept
	// where no text may be.
	Unparsed bool `json:"unparsed,omitempty"`

	// BodyMode says which MIME part Body came from ("html" or "plain"), and
	// follows the same warm-path-only rule as Body itself. Empty means not
	// warmed yet, or written before this field existed; the client falls back to
	// a conservative sniff there rather than mis-rendering an entry inherited
	// from an older cache file.
	BodyMode string `json:"bodyMode,omitempty"`

	// HasAttachments follows the same warm-path-only rule as Body: the poller
	// sets it from the full GetEmails parse it already performs, while the
	// overview-sync path leaves it false (overviews carry no attachment
	// info). False therefore means "no attachments, or not warmed yet" — a
	// client that needs certainty calls GET /api/mail/attachments.
	HasAttachments bool `json:"hasAttachments,omitempty"`

	// PGPEncrypted/PGPSigned/PGPVerified/PGPSignerFingerprint follow the
	// same warm-path-only rule as Body/HasAttachments: set by
	// internal/api's decrypt step when it warms the cache, absent
	// otherwise.
	PGPEncrypted         bool   `json:"pgpEncrypted,omitempty"`
	PGPSigned            bool   `json:"pgpSigned,omitempty"`
	PGPVerified          bool   `json:"pgpVerified,omitempty"`
	PGPSignerFingerprint string `json:"pgpSignerFingerprint,omitempty"`

	// PGPVerdictSchema is the version of the signature-binding rules the
	// three fields above were computed under. Entries stamped with anything
	// else have their verdict — and their warm body, so the next read
	// recomputes rather than showing nothing — dropped when the file is
	// loaded. See PGPVerdictSchema (the constant).
	PGPVerdictSchemaVersion int `json:"pgpVerdictSchema,omitempty"`
	// PGPClassified records that the writer actually LOOKED for PGP content.
	//
	// Two processes write this cache. The API classifies — it calls
	// pgpDetectSignature and the envelope sniffer. The daemon poller cannot:
	// fetchUnreadPage never calls either, and imapadapter.Message carries no
	// signature field to copy. Without this flag a poller write, which always
	// has a body for signed-only mail, was indistinguishable from the API
	// saying "no signature here" — so it erased the marker on a 90-second tick.
	//
	// That is worse than a dropped badge. PGPSigned is the sole trigger for the
	// browser's signature verification, so erasing it turns the check off
	// silently and makes a signed message look identical to an unsigned one.
	PGPClassified bool `json:"pgpClassified,omitempty"`
	// ContactKeyGen is the contacts store's PGP key generation at the moment
	// this verdict was computed.
	//
	// A signature verdict is derived from the address book, so it is only valid
	// while the address book's key bindings are unchanged. Recording the
	// generation lets a reader discard a verdict whose basis has moved, whichever
	// of the eleven contact write paths moved it — including the three in the
	// daemon process, which cannot reach the API's invalidation helper at all.
	ContactKeyGen int64 `json:"contactKeyGen,omitempty"`

	// PGPProtectedSubject is the real subject recovered from a decrypted
	// message's protected headers, warm-path-only like the other PGP fields.
	// Deliberately NOT part of entryMeta: Subject stays the plaintext
	// envelope/overview subject so Sync's overview diffing doesn't churn Rev
	// on every poll; internal/api substitutes this value into the response
	// subject instead.
	PGPProtectedSubject string `json:"pgpProtectedSubject,omitempty"`

	// PGPBodyOmitted records that a classifying writer found this message
	// encrypted and that the server, by design, holds no plaintext for it:
	// the browser fetches the ciphertext on open. It is the one case where
	// an empty Body means "nothing to warm, ever" rather than "not warmed
	// yet", so Snapshot counts such an entry as warm. Without it one
	// encrypted message made the whole mailbox read cold on every load.
	//
	// Set only from a classified write with no decrypt error, stamped with
	// PGPVerdictSchema like a verdict, and reached by every invalidation
	// sweep (rules version, contact key generation, explicit), so any of
	// them forces the next read back through the live path.
	PGPBodyOmitted bool `json:"pgpBodyOmitted,omitempty"`

	// PGPDecryptError is the transient outcome of the caller's decrypt
	// ATTEMPT, not durable state — hence `json:"-"`, unlike every other
	// field here.
	//
	// It exists so Upsert can tell two bodyless cases apart. A
	// client-protected message is encrypted and bodyless because the server
	// deliberately does not decrypt it, and its classification is a stable
	// fact worth caching. A FAILED decrypt is also encrypted and bodyless,
	// and may be transient, so caching it would make one bad moment stick
	// until the entry rolls out of the window. Without this field the two
	// are indistinguishable at the Upsert boundary and the guard cannot
	// honour that distinction.
	//
	// Never written into a stored entry: it is read by the guard and
	// discarded. Persisting it would be the stale-error bug in a different
	// place.
	PGPDecryptError string `json:"-"`
}

// Overview is the caller-supplied live snapshot for one message, sourced
// from imapadapter.ListOverviews. mailcache deliberately does not import
// adapters/imap, mirroring contacts staying free of HTTP/IMAP concerns.
type Overview struct {
	UID      int
	Subject  string
	Sender   string
	SentTo   string
	CC       string
	BCC      string
	Keywords []string
	Status   string
	AtUTC    string
	WokenAt  string
}

// SyncResult is what changed for a caller whose last known cursor was
// `since`, computed by reconciling a mailbox window against a freshly
// fetched live snapshot.
type SyncResult struct {
	// New is messages whose UID is new to a caller at `since` — the caller
	// must body-fetch these (no cached Body can be assumed authoritative
	// for a client that has never seen the UID, even if the daemon
	// happened to warm it).
	New []Entry
	// Updated is messages the caller already knows about (FirstRev <=
	// since) whose metadata changed since — flag/label-only, no body
	// needed.
	Updated []Entry
	// Removed is messages that left the window, filtered by the caller's
	// cursor exactly like New/Updated: every removal stamped with a Rev
	// greater than `since`, not merely the ones this particular call
	// observed. See Removal and Store.Sync. Messages that only aged out of
	// the bottom of a full window are in AgedOut instead.
	Removed []Removal
	// AgedOut is messages pushed below a full window by newer mail. They
	// still exist; a client keeps them. Same cursor filtering as Removed.
	AgedOut []Removal
	// Cursor is the window's new high-water Rev.
	Cursor int64
	// Reset means `since` was not a cursor this window issued, so the result
	// was computed as for since=0: a full window, not a delta.
	Reset bool
	// HasMore means the oldest message in a full window is new to the caller,
	// so newer-than-cursor mail may lie below the window: page it with
	// before= from the oldest live message.
	HasMore bool
}

// Removal is a message that left the window, retained so it can be reported to
// every caller that has not yet acknowledged it rather than only to whichever
// one happened to poll first.
//
// It deliberately carries identity and nothing else. A removal is retained on
// disk, and the whole point of the message being gone is that we should not
// still be holding its subject, sender, or body — see Store.Sync.
type Removal struct {
	UID int `json:"uid"`
	// MessageID is the wire identity, same convention as Entry.MessageID.
	MessageID string `json:"messageId"`
	// Rev is the window sequence value at which the removal was observed,
	// which is what makes it comparable against a caller's cursor.
	Rev int64 `json:"rev"`
	// AgedOut marks a message that fell below a full window rather than one
	// that left the mailbox.
	AgedOut bool `json:"agedOut,omitempty"`
}

// WindowKey is the Sync window for mailboxKey at a non-default limit. Each
// limit keeps its own window and cursor, so a 50-message client and a
// 500-message client no longer reset each other's comparison state. The NUL
// separator cannot occur in a mailbox name (ValidateMailboxName refuses
// control characters).
func WindowKey(mailboxKey string, limit int) string {
	return mailboxKey + "\x00" + strconv.Itoa(limit)
}

// windowMailbox strips a WindowKey suffix.
func windowMailbox(key string) string {
	mailbox, _, _ := strings.Cut(key, "\x00")
	return mailbox
}

// entryMeta is the subset of fields Entry and Overview share, used to
// compare "did this message's metadata change" without going through
// entryFromOverview (which allocates a full Entry, more than a comparison
// needs).
type entryMeta struct {
	Subject  string
	Sender   string
	SentTo   string
	CC       string
	BCC      string
	Status   string
	AtUTC    string
	WokenAt  string
	Keywords []string
}

func (m entryMeta) equal(o entryMeta) bool {
	return same(m.Subject, o.Subject) &&
		same(m.Sender, o.Sender) &&
		same(m.SentTo, o.SentTo) &&
		same(m.CC, o.CC) &&
		same(m.BCC, o.BCC) &&
		m.Status == o.Status &&
		m.AtUTC == o.AtUTC &&
		m.WokenAt == o.WokenAt &&
		sameKeywords(m.Keywords, o.Keywords)
}

func (e Entry) meta() entryMeta {
	return entryMeta{
		Subject:  e.Subject,
		Sender:   e.Sender,
		SentTo:   e.SentTo,
		CC:       e.CC,
		BCC:      e.BCC,
		Status:   e.Status,
		AtUTC:    e.AtUTC,
		WokenAt:  e.WokenAt,
		Keywords: e.Keywords,
	}
}

func (o Overview) meta() entryMeta {
	return entryMeta{
		Subject:  o.Subject,
		Sender:   o.Sender,
		SentTo:   o.SentTo,
		CC:       o.CC,
		BCC:      o.BCC,
		Status:   o.Status,
		AtUTC:    o.AtUTC,
		WokenAt:  o.WokenAt,
		Keywords: o.Keywords,
	}
}

func overviewMetaEqual(a Entry, b Overview) bool {
	return a.meta().equal(b.meta())
}

func entryMetaEqual(a, b Entry) bool {
	return a.meta().equal(b.meta())
}

func entryFromOverview(ov Overview) Entry {
	return Entry{
		UID:       ov.UID,
		MessageID: strconv.Itoa(ov.UID),
		Subject:   ov.Subject,
		Sender:    ov.Sender,
		SentTo:    ov.SentTo,
		CC:        ov.CC,
		BCC:       ov.BCC,
		Keywords:  append([]string{}, ov.Keywords...),
		Status:    ov.Status,
		AtUTC:     ov.AtUTC,
		WokenAt:   ov.WokenAt,
	}
}
