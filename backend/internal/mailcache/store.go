package mailcache

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/maphash"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// maxWindowEntries bounds how many entries a single mailbox window retains,
// mirroring GET /api/inbox's own max `limit` (server.go's `v <= 5000`
// check) — an old, actively-polled mailbox's cache can't grow unbounded
// across months of daemon ticks.
const maxWindowEntries = 5000

// maxRemovals bounds how many departed UIDs a window remembers, so the retained
// list stays a delivery buffer for clients that are briefly behind rather than a
// permanent tombstone log of everything a mailbox ever deleted. A client whose
// cursor falls off the back of it is far enough behind that its own periodic
// since=0 full resync is the honest repair, not an ever-growing list here.
const maxRemovals = 1000

// mailboxWindow is one mailbox's cached "current top-N" view.
type mailboxWindow struct {
	// Limit is the `limit` last used by Store.Sync to populate this window.
	// Store.Upsert never sets it — the daemon has no notion of a window
	// size, it just merges in whatever unread mail it found. A Sync call
	// whose limit differs from the stored value discards prior comparison
	// state (see Store.Sync).
	Limit   int     `json:"limit,omitempty"`
	Seq     int64   `json:"seq"`
	Entries []Entry `json:"entries"`
	// Removals are UIDs that have left the window, newest-Rev last, capped at
	// maxRemovals. Retained so a removal can be reported to every caller whose
	// cursor predates it — see Store.Sync.
	Removals []Removal `json:"removals,omitempty"`
	// Base is Seq when the window was created; a cursor at or below it
	// was issued by another (possibly evicted) window. LastUsed orders limit
	// windows for eviction.
	Base     int64 `json:"base,omitempty"`
	LastUsed int64 `json:"lastUsed,omitempty"`
}

// windowEpoch is a new window's starting sequence. Random, so a cursor issued
// by any other window — another limit, an evicted one, or one in a cache file
// that was lost — is at or below Base or above Seq of this one, and resets,
// except with negligible probability. Below 2^52 so cursors stay exact as
// JavaScript numbers with room to grow.
func windowEpoch() int64 {
	return 1<<40 + rand.Int64N(1<<52-1<<41)
}

// maxLimitWindows caps the WindowKey windows kept per mailbox; the least
// recently synced is evicted, and its clients get a full window next time.
const maxLimitWindows = 3

// Store is one user's mail metadata cache, persisted as mailcache.json
// alongside contacts.json/state.json/decisions.json in the user's state
// directory. The api and daemon processes share no memory, so every read
// and mutation re-reads the file from disk first, mirroring
// contacts.Store's convention.
type Store struct {
	mu              sync.Mutex
	baseDir         string
	mailboxes       map[string]*mailboxWindow
	omitBodies      bool
	sourceIdentity  string
	referencePrefix string
	sealed          map[int]sealedSubject
	// loaded says the in-memory state is what the document held when it was read, and
	// sum is that document's hash; persistLocked clears it before any write lands.
	loaded   bool
	sum      uint64
	docRev   int64
	document *vol.Document
}

type mailCacheFile struct {
	ReferencePrefix string                    `json:"referencePrefix,omitempty"`
	SourceIdentity  string                    `json:"sourceIdentity,omitempty"`
	OmitBodies      bool                      `json:"omitBodies,omitempty"`
	Mailboxes       map[string]*mailboxWindow `json:"mailboxes"`
	Sealed          map[int]sealedSubject     `json:"sealed,omitempty"`
}

// sealedTTL is how long a sealed message's subject stays pinned: longer than a sync that
// read the message's overview before it was sealed can take to write it back.
const sealedTTL = 15 * time.Minute

// sealedSubject pins the subject cached for a message sealed in place until Until.
type sealedSubject struct {
	Subject string `json:"subject"`
	Until   int64  `json:"until"`
}

func New(baseDir string) (*Store, error) {
	s := &Store{baseDir: baseDir, mailboxes: map[string]*mailboxWindow{}}
	s.document = vol.OpenDocument(s.path())
	if err := s.document.Mkdir(0o755); err != nil {
		return nil, err
	}
	if err := vol.Retry(s.load); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) path() string {
	return filepath.Join(s.baseDir, "mailcache.json")
}

func (s *Store) load() error {
	if err := s.readDiskLocked(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.persistLocked()
}

func (s *Store) applyFile(cf mailCacheFile) {
	if cf.Mailboxes == nil {
		cf.Mailboxes = map[string]*mailboxWindow{}
	}
	dropStaleVerdicts(cf.Mailboxes)
	s.mailboxes = cf.Mailboxes
	s.omitBodies = cf.OmitBodies
	s.sourceIdentity = cf.SourceIdentity
	s.referencePrefix = cf.ReferencePrefix
	s.sealed = cf.Sealed
}

// dropStaleVerdicts clears every cached signature verdict that was computed
// under an older version of the binding rules.
//
// Here, at the single point where the file becomes in-memory state, so both
// Snapshot and Sync see the cleaned window and no caller has to remember.
//
// The warm Body goes with the verdict, deliberately. Body is what makes a read
// serve from cache instead of re-fetching, so leaving it would mean the entry
// never re-verifies and the badge silently stays absent forever; dropping it
// costs one IMAP fetch and gets a verdict under the current rules.
func dropStaleVerdicts(mailboxes map[string]*mailboxWindow) {
	for _, w := range mailboxes {
		if w == nil {
			continue
		}
		for i := range w.Entries {
			if w.Entries[i].PGPVerdictSchemaVersion == PGPVerdictSchema {
				continue
			}
			if !w.Entries[i].PGPSigned && !w.Entries[i].PGPVerified && w.Entries[i].PGPSignerFingerprint == "" && !w.Entries[i].PGPBodyOmitted {
				continue
			}
			clearPGPVerdict(&w.Entries[i])
		}
	}
}

func clearPGPVerdict(e *Entry) {
	e.PGPSigned = false
	e.PGPVerified = false
	e.PGPSignerFingerprint = ""
	e.PGPVerdictSchemaVersion = 0
	e.PGPBodyOmitted = false
	e.Body = ""
	e.BodyMode = ""
	e.BodyLarge, e.Preview, e.Unparsed = false, "", false
}

// InvalidatePGPVerdicts drops every cached signature verdict for this user, in
// every mailbox.
//
// Called when the address book changes a PGP key, because the address book is
// what the verdict is anchored to: removing or replacing a contact's key — the
// obvious remediation after discovering a forged badge — otherwise left the
// old verdict standing for every message already in the 5,000-entry window,
// so remediating the contact did not remediate the mail.
//
// Coarse on purpose. A verdict does not record which contact produced it, and
// the alternative is a per-message re-verification pass over the window; the
// cost of being coarse is one body re-fetch per signed message, on an action a
// user takes rarely.
func (s *Store) InvalidatePGPVerdicts() error {
	return vol.Retry(func() error { return s.attemptInvalidatePGPVerdicts() })
}

func (s *Store) attemptInvalidatePGPVerdicts() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}
	changed := false
	for _, w := range s.mailboxes {
		if w == nil {
			continue
		}
		for i := range w.Entries {
			e := &w.Entries[i]
			if !e.PGPSigned && !e.PGPVerified && e.PGPSignerFingerprint == "" && !e.PGPBodyOmitted {
				continue
			}
			clearPGPVerdict(e)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.persistLocked()
}

// ForgetContent drops what the cache knows of the content of uids, so that they are read and
// classified again. For numbers that turned out to name another message than the cache knew.
func (s *Store) ForgetContent(mailboxKey string, uids []int) error {
	if len(uids) == 0 {
		return nil
	}
	return vol.Retry(func() error { return s.attemptForgetContent(mailboxKey, uids) })
}

func (s *Store) attemptForgetContent(mailboxKey string, uids []int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}
	win := s.mailboxes[mailboxKey]
	if win == nil {
		return nil
	}
	for i := range win.Entries {
		if e := &win.Entries[i]; slices.Contains(uids, e.UID) {
			clearPGPVerdict(e)
			e.PGPEncrypted, e.PGPClassified, e.PGPProtectedSubject = false, false, ""
		}
	}
	return s.persistLocked()
}

// refreshFromDiskLocked re-reads mailcache.json into memory. Its error is
// never discarded: entries carry PGP signature verdicts and warm bodies, so an
// in-memory copy served after a failed re-read is a message body and a trust
// badge this process can no longer confirm. Unchanged bytes skip the decode:
// they decode to the state already in memory.
func (s *Store) refreshFromDiskLocked() error {
	if err := s.readDiskLocked(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

var sumSeed = maphash.MakeSeed()

func (s *Store) readDiskLocked() error {
	if s.document.IsTable() && s.loaded && s.docRev > 0 {
		rev, _, err := s.document.TableRevision(context.Background())
		if err == nil && rev == s.docRev {
			return nil
		}
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, os.ErrNotExist) {
			s.applyFile(mailCacheFile{})
			s.loaded = false
			s.docRev = 0
			return os.ErrNotExist
		}
		if err != nil {
			return err
		}
	}
	b, err := s.document.ReadWithin(context.Background(), maxDocument)
	if errors.Is(err, vol.ErrTooLarge) {
		// Written before the limits, or by an older server beside this one. It is treated as
		// lost, never loaded: the next list builds the window again and replaces it. Only
		// omitBodies outlives it.
		s.applyFile(mailCacheFile{OmitBodies: omitsBodies(b)})
		s.loaded, s.sum = true, 0
		s.docRev = s.document.Revision()
		return nil
	}
	if errors.Is(err, os.ErrNotExist) && s.document.IsTable() {
		s.applyFile(mailCacheFile{})
		s.loaded = false
		s.docRev = 0
	}
	if err != nil {
		return err
	}
	sum := maphash.Bytes(sumSeed, b)
	if s.loaded && sum == s.sum {
		s.docRev = s.document.Revision()
		return nil
	}
	var cf mailCacheFile
	if err := json.Unmarshal(b, &cf); err != nil {
		return err
	}
	s.applyFile(cf)
	s.loaded, s.sum = true, sum
	s.docRev = s.document.Revision()
	return nil
}

// omitsBodies reads omitBodies from the first bytes of a document, where it stands before
// the messages. When they don't tell, as for a sealed document, the answer is true: fewer
// texts are kept than may be, never more.
func omitsBodies(head []byte) bool {
	d := json.NewDecoder(bytes.NewReader(head))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return true
	}
	for {
		key, err := d.Token()
		if err != nil {
			return true
		}
		if key == "mailboxes" {
			return false
		}
		value, err := d.Token()
		if err != nil {
			return true
		}
		if key == "omitBodies" {
			return value != false
		}
		if _, ok := value.(string); !ok {
			return true
		}
	}
}

func (s *Store) persistLocked() error {
	s.loaded = false
	s.docRev = 0
	now := time.Now().Unix()
	for uid, p := range s.sealed {
		if p.Until < now {
			delete(s.sealed, uid)
		}
	}
	// Whoever writes, a sealed message's entry keeps only its sealed subject: a sync
	// that read it before the seal cannot bring the plaintext subject back.
	for _, win := range s.mailboxes {
		for i, e := range win.Entries {
			if p, ok := s.sealed[e.UID]; ok {
				win.Entries[i].Subject, win.Entries[i].Body, win.Entries[i].PGPProtectedSubject = p.Subject, "", ""
				win.Entries[i].BodyLarge, win.Entries[i].Preview, win.Entries[i].Unparsed = false, "", false
			}
		}
	}
	for key, win := range s.mailboxes {
		// Bodies live once, in the base window; limit windows borrow them.
		if s.omitBodies || windowMailbox(key) != key {
			for i := range win.Entries {
				win.Entries[i].Body = ""
				win.Entries[i].BodyLarge, win.Entries[i].Preview = false, ""
				win.Entries[i].PGPProtectedSubject = ""
			}
		}
	}
	for key, win := range s.mailboxes {
		for i := range win.Entries {
			if windowMailbox(key) != key {
				win.Entries[i].Unparsed = false // borrowed as well
			}
			win.Entries[i].shorten()
		}
	}
	s.limitTexts()
	b, err := s.encodeLocked()
	if err != nil {
		return err
	}
	return s.document.Write(b)
}

// Snapshot returns up to limit cached entries for mailboxKey (the limit
// most recent by UID) and whether it's safe to serve a request from this
// snapshot alone with zero IMAP calls: the window must hold at least limit
// entries and every one of the returned entries must be warm (Entry.Warm) and
// have its whole fields (Entry.Shortened).
// Read-only; never mutates the store.
//
// A failed disk re-read is an error, not an empty window. Entries carry warm
// bodies and cached signature verdicts, so serving whatever this process last
// managed to load would present a stale body — and a badge computed against an
// address book generation that can no longer be checked — as current.
func (s *Store) Snapshot(mailboxKey string, limit int) ([]Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshFromDiskLocked(); err != nil {
		return nil, false, err
	}

	if limit <= 0 {
		return nil, false, nil
	}
	win := s.mailboxes[mailboxKey]
	if win == nil || len(win.Entries) < limit {
		if win == nil {
			return nil, false, nil
		}
		return append([]Entry{}, win.Entries...), false, nil
	}

	start := len(win.Entries) - limit
	out := append([]Entry{}, win.Entries[start:]...)
	for _, e := range out {
		// An encrypted message the server does not decrypt has no body to
		// warm and never will; its classification is what the client needs.
		//
		// A body is not enough. The daemon poller writes a body but never looks
		// for PGP content, so serving its entry as warm reported "not signed"
		// for a message nobody had examined — and since PGPSigned is the sole
		// trigger for the browser's signature verification, that silently
		// turned the check off rather than merely dropping a badge. Report the
		// window cold so the caller does a live fetch and classifies.
		// Nor does a list go out with the mark of a long field.
		if !e.Warm() || e.Shortened() {
			return out, false, nil
		}
	}
	return out, true, nil
}

// ByUID returns the entries of mailboxKey's base window, for lists that are built outside it.
// Read-only.
func (s *Store) ByUID(mailboxKey string) (map[int]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshFromDiskLocked(); err != nil {
		return nil, err
	}
	out := map[int]Entry{}
	if win := s.mailboxes[windowMailbox(mailboxKey)]; win != nil {
		for _, e := range win.Entries {
			out[e.UID] = e
		}
	}
	return out, nil
}

// syncPause bounds the random pauses between the tries of a Sync: at most 20, 40, 80 and 160 ms.
const syncPause = 10 * time.Millisecond

// Sync reconciles mailboxKey's cached window against a freshly fetched live
// overview snapshot (the current top-`limit` from IMAP, source of truth),
// replacing the stored window, and returns the delta relevant to a caller whose
// last known cursor was `since` (0 = everything).
//
// New/Updated are computed from the current, post-sync window filtered by
// FirstRev/Rev against since — not from what changed in this specific call — so
// a second poller with an older cursor still correctly receives entries that
// were bumped by a different caller's earlier Sync.
//
// Removed is retained, for the same reason New/Updated are cursor-filtered
// rather than call-local: a removal observed against this call's own prior
// window is only ever observable ONCE, because this call then replaces that
// window. Reporting just that set handed the removal to whichever caller polled
// first and told every other one nothing — a second device, or a retry after a
// response that never reached the client, could not learn of it at any later
// point. Mail deleted on the web stayed in that client's inbox indefinitely.
//
// So each departure is stamped with its own Rev and kept (identity only, capped
// at maxRemovals), and Removed is every retained removal with Rev > since. A UID
// that returns to the window drops its retained removal.
//
// A departure below the oldest live UID of a full window aged out (AgedOut);
// any other departure left the mailbox (Removed). A message deleted in the same
// poll that pushes it out of a full window is reported as aged out.
//
// A since above the window's Seq or at/below its Base was not issued by it (a
// new WindowKey, an evicted window, a lost cache file): Reset is set and the
// result is computed as for since=0. A new window starts at a random
// windowEpoch, so a cursor from any other window cannot look current to it.
//
// If limit differs from the window's stored Limit, the prior window is discarded
// without computing Removed (a limit change invalidates window comparability)
// and every live entry is reported as New.
func (s *Store) Sync(mailboxKey string, limit int, live []Overview, since int64) (SyncResult, error) {
	var result0 SyncResult
	most := syncPause
	retryErr := vol.Retry(func() error {
		if most > syncPause {
			// Nothing is held here, neither s.mu nor a connection. Without the pause two
			// replicas that met once meet again at every try.
			time.Sleep(rand.N(most))
		}
		most *= 2
		var callErr error
		result0, callErr = s.attemptSync(mailboxKey, limit, live, since)
		return callErr
	})
	return result0, retryErr
}

func (s *Store) attemptSync(mailboxKey string, limit int, live []Overview, since int64) (SyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return SyncResult{}, err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return SyncResult{}, err
	}

	windowExisted := s.mailboxes[mailboxKey] != nil
	win := s.windowLocked(mailboxKey)
	limitWindow := windowMailbox(mailboxKey) != mailboxKey
	dirty := !windowExisted || !s.loaded
	if limitWindow {
		dirty = true
	}
	reset := since > win.Seq || (since > 0 && since <= win.Base)
	if reset {
		since = 0
	}

	resetWindow := win.Limit != 0 && win.Limit != limit
	if resetWindow || win.Limit != limit {
		dirty = true
	}

	prevByUID := make(map[int]Entry, len(win.Entries))
	if !resetWindow {
		for _, e := range win.Entries {
			prevByUID[e.UID] = e
		}
	}
	prevEntries := win.Entries

	next := make([]Entry, 0, len(live))
	liveUIDs := make(map[int]bool, len(live))
	liveByUID := make(map[int]Overview, len(live))
	full := len(live) >= limit
	minLive := 0

	for _, ov := range live {
		liveUIDs[ov.UID] = true
		liveByUID[ov.UID] = ov
		if minLive == 0 || ov.UID < minLive {
			minLive = ov.UID
		}
		prev, existed := prevByUID[ov.UID]
		switch {
		case !existed:
			dirty = true
			win.Seq++
			e := entryFromOverview(ov)
			e.Rev = win.Seq
			e.FirstRev = win.Seq
			next = append(next, e)
		case !overviewMetaEqual(prev, ov):
			dirty = true
			win.Seq++
			e := entryFromOverview(ov)
			e.Rev = win.Seq
			e.FirstRev = prev.FirstRev
			// This branch runs precisely BECAUSE the envelope differs, and it
			// cannot distinguish "same message, flag flipped" from "this UID now
			// names a DIFFERENT message". Nothing here tracks UIDVALIDITY — the
			// IMAP value whose entire purpose is to announce that UIDs were
			// renumbered — so after a mailbox is deleted and recreated, restored
			// from backup, or migrated between providers, carrying the warm
			// state forward grafted one message's body and signature verdict
			// onto another message's envelope.
			//
			// A flag flip changes neither the sender nor the timestamp, so
			// requiring both to match separates the two cases without plumbing
			// UIDVALIDITY through the adapter. When they differ, treat the UID
			// as a new message: no body, no verdict, re-fetched on next read.
			if !prev.From(ov.Sender, ov.AtUTC) {
				next = append(next, e)
				continue
			}
			e.Body, e.BodyLarge, e.Preview, e.Unparsed = prev.Body, prev.BodyLarge, prev.Preview, prev.Unparsed
			// Overviews carry no attachment info, so preserve the warmed
			// flag across a metadata-only change (same rule as Body) — else
			// the paperclip badge would flicker off on every flag change.
			e.HasAttachments = prev.HasAttachments
			// PGPEncrypted/PGPSigned/PGPVerified/PGPSignerFingerprint follow
			// the same warm-path-only rule as Body/HasAttachments (see
			// Entry's doc comment) — overviews carry no PGP info either, so
			// preserve them across a metadata-only change or the PGP badge
			// would reset to zero-values on every read/label flip.
			e.PGPEncrypted = prev.PGPEncrypted
			e.PGPSigned = prev.PGPSigned
			e.PGPVerified = prev.PGPVerified
			e.PGPSignerFingerprint = prev.PGPSignerFingerprint
			// Carry the schema stamp with the verdict it describes. Without
			// this, Sync launders an old verdict into an unstamped entry and
			// dropStaleVerdicts can no longer tell it apart from a current one.
			e.PGPVerdictSchemaVersion = prev.PGPVerdictSchemaVersion
			e.PGPProtectedSubject = prev.PGPProtectedSubject
			// Same rule; preserved alongside Body, or a flag flip strips the
			// render mode off a body that is still there.
			e.BodyMode = prev.BodyMode
			next = append(next, e)
		default:
			next = append(next, prev)
		}
	}

	sort.Slice(next, func(i, j int) bool { return next[i].UID < next[j].UID })

	// A UID that is back in the window is not removed, whatever an earlier call
	// concluded. Dropping its retained removal first is what stops us handing a
	// client the same message as New and as Removed in one response.
	retained := win.Removals[:0]
	for _, r := range win.Removals {
		if !liveUIDs[r.UID] {
			retained = append(retained, r)
		}
	}
	if len(retained) != len(win.Removals) {
		dirty = true
	}
	win.Removals = retained

	if !resetWindow {
		for _, e := range prevEntries {
			if liveUIDs[e.UID] {
				continue
			}
			dirty = true
			// Stamped with its own Rev so it can be compared against a caller's
			// cursor. Identity only: see Removal.
			win.Seq++
			win.Removals = append(win.Removals, Removal{UID: e.UID, MessageID: e.MessageID, Rev: win.Seq, AgedOut: full && e.UID < minLive})
		}
	}
	if len(win.Removals) > maxRemovals {
		dirty = true
		win.Removals = slices.Clone(win.Removals[len(win.Removals)-maxRemovals:])
	}

	if !dirty && len(s.sealed) > 0 {
		now := time.Now().Unix()
		for _, p := range s.sealed {
			if p.Until < now {
				dirty = true
				break
			}
		}
		if !dirty {
			for _, e := range next {
				if p, ok := s.sealed[e.UID]; ok && (!same(e.Subject, p.Subject) || e.Body != "" || e.BodyLarge || e.Unparsed || e.PGPProtectedSubject != "") {
					dirty = true
					break
				}
			}
		}
	}

	win.Entries = next
	win.Limit = limit
	if dirty {
		if err := s.persistLocked(); err != nil {
			return SyncResult{}, err
		}
	}

	result := SyncResult{Cursor: win.Seq, Reset: reset}
	for _, r := range win.Removals {
		switch {
		case r.Rev <= since:
		case r.AgedOut:
			result.AgedOut = append(result.AgedOut, r)
		default:
			result.Removed = append(result.Removed, r)
		}
	}
	// next is UID-ascending, so next[0] is the oldest live message.
	result.HasMore = since > 0 && full && len(next) > 0 && next[0].FirstRev > since
	for _, e := range next {
		if e.Rev <= since {
			continue
		}
		if limitWindow {
			e = withBaseWarmth(s.mailboxes, mailboxKey, e)
		}
		if e.Shortened() {
			e.refill(liveByUID[e.UID], s.sealed[e.UID].Subject)
		}
		if e.FirstRev > since {
			result.New = append(result.New, e)
		} else {
			result.Updated = append(result.Updated, e)
		}
	}
	return result, nil
}

// withBaseWarmth fills a limit-window entry's body and classification from
// the base window, which holds each body once (the poller and API warm it), so
// a limit window neither stores nor re-fetches bodies. The sender/timestamp
// guard keeps a reused UID from borrowing another message's state.
func withBaseWarmth(mailboxes map[string]*mailboxWindow, key string, e Entry) Entry {
	base := mailboxes[windowMailbox(key)]
	if base == nil {
		return e
	}
	i, found := slices.BinarySearchFunc(base.Entries, e.UID, func(b Entry, uid int) int { return b.UID - uid })
	if !found || !base.Entries[i].From(e.Sender, e.AtUTC) {
		return e
	}
	b := base.Entries[i]
	e.BodyLarge, e.Preview, e.Unparsed = b.BodyLarge, b.Preview, b.Unparsed
	e.Body, e.BodyMode, e.HasAttachments, e.PGPProtectedSubject = b.Body, b.BodyMode, b.HasAttachments, b.PGPProtectedSubject
	e.PGPEncrypted, e.PGPSigned, e.PGPVerified, e.PGPSignerFingerprint = b.PGPEncrypted, b.PGPSigned, b.PGPVerified, b.PGPSignerFingerprint
	e.PGPClassified, e.PGPBodyOmitted, e.PGPVerdictSchemaVersion, e.ContactKeyGen = b.PGPClassified, b.PGPBodyOmitted, b.PGPVerdictSchemaVersion, b.ContactKeyGen
	return e
}

// windowLocked returns mailboxKey's window, creating it at a fresh windowEpoch
// (evicting an old limit window if needed) so no prior cursor looks current.
func (s *Store) windowLocked(mailboxKey string) *mailboxWindow {
	now := time.Now().UnixNano()
	if win := s.mailboxes[mailboxKey]; win != nil {
		win.LastUsed = now
		return win
	}
	win := &mailboxWindow{Seq: windowEpoch(), LastUsed: now}
	win.Base = win.Seq
	if mailbox := windowMailbox(mailboxKey); mailbox != mailboxKey {
		s.evictLimitWindowLocked(mailbox)
	}
	s.mailboxes[mailboxKey] = win
	return win
}

// evictLimitWindowLocked drops the least recently synced limit window of
// mailbox once it holds maxLimitWindows, to make room for a new one.
func (s *Store) evictLimitWindowLocked(mailbox string) {
	var keys []string
	for key := range s.mailboxes {
		if key != mailbox && windowMailbox(key) == mailbox {
			keys = append(keys, key)
		}
	}
	for len(keys) >= maxLimitWindows {
		oldest := 0
		for i, key := range keys {
			if s.mailboxes[key].LastUsed < s.mailboxes[keys[oldest]].LastUsed {
				oldest = i
			}
		}
		delete(s.mailboxes, keys[oldest])
		keys = append(keys[:oldest], keys[oldest+1:]...)
	}
}

// warmBody is the Body to persist for in.
//
// A decrypted OpenPGP body is never written: this cache is plain JSON on disk
// (see Store.path), so storing the plaintext of a message someone took the
// trouble to encrypt recreates at rest exactly the exposure the encryption was
// for — and does so for every encrypted message the owner has ever received,
// which is a larger disclosure than the sealed private key beside it.
//
// The PGP flags are still stored: clients need them to render the badge, and
// callers already read an empty Body as "not warmed yet, fetch live if needed"
// rather than "empty message" (see Entry.Body).
//
// Snapshot still counts such an entry as warm, through PGPBodyOmitted: the
// server never decrypts (client custody is the only mode; server custody
// returns a migration error, which is a decrypt error and so never sets the
// flag), so an encrypted row served from cache with no body and no
// pgpDecryptError is exactly what the live path emits for it too.
//
// A Sent body is never written either: that folder holds every message the owner
// has ever sent, in plaintext, on the disk of a server whose claim for
// client-custody mail is that it cannot read that mail — and under client
// custody the pickup-link notice lands there carrying the key to a message the
// server is otherwise storing as ciphertext. Sent is opened far less often than
// the inbox, so the cost is one live fetch on a rare path.
//
// Enforced here rather than at the two internal/api call sites so a future third
// caller cannot bypass it, and so the caller's own response entry keeps the body
// it just fetched: "never stored" is not "never sent to its owner". The same goes
// for OmitBodies.
func warmBody(mailboxKey string, in Entry) string {
	if in.PGPEncrypted || isSentMailbox(windowMailbox(mailboxKey)) {
		return ""
	}
	return redactPickupLinkFragments(in.Body)
}

// setText gives e the text of in, or its mark and preview, by the same rule. That in can't be
// parsed is no text, so it is always taken over.
func (e *Entry) setText(mailboxKey string, in Entry) {
	e.Body, e.BodyMode = warmBody(mailboxKey, in), in.BodyMode
	e.BodyLarge, e.Preview, e.Unparsed = false, "", in.Unparsed
	if in.BodyLarge && in.Body == "" && !in.PGPEncrypted && !isSentMailbox(windowMailbox(mailboxKey)) {
		e.BodyLarge, e.Preview = true, in.Preview
	}
}

// bodyOmitted says whether in is an encrypted message the server holds no
// plaintext for: classified by the API, encrypted, and not a failed decrypt
// (which is transient and must stay cold so it is retried).
func bodyOmitted(in Entry) bool {
	return in.PGPClassified && in.PGPEncrypted && in.PGPDecryptError == ""
}

// sentMailboxLeaf matches the last path component of a Sent folder across the
// naming conventions in the wild: "Sent", "Sent Items", "Sent Messages",
// "[Gmail]/Sent Mail", "INBOX.Sent". Deliberately a prefix match on the leaf
// rather than a substring match on the whole name, so a user folder called
// "Consent forms" or a parent named "Sent/Archive-2019" is not caught by
// accident.
func isSentMailbox(mailboxKey string) bool {
	leaf := mailboxKey
	if i := strings.LastIndexAny(leaf, "/."); i >= 0 {
		leaf = leaf[i+1:]
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(leaf)), "sent")
}

// pickupLinkFragment matches the URL-fragment key of a pickup link this server
// itself emitted. The character class stops at quotes and angle brackets so an
// HTML href is redacted without swallowing its closing quote and turning the
// cached body into broken markup.
var pickupLinkFragment = regexp.MustCompile(`(/pickup/[^\s"'<>]*#)[^\s"'<>]+`)

// redactPickupLinkFragments removes the AES key from any client-sealed pickup
// link in a body about to be persisted.
//
// The pickup link's whole security claim is that the key lives only in the URL
// fragment, which browsers never transmit, so the server storing the ciphertext
// cannot read it — see pickup_client_sealed.go, which states the key "is never
// written to disk". The notice carrying that link is ordinary unencrypted mail,
// so without this it was cached verbatim onto the same volume as the ciphertext
// and the claim was simply false.
//
// Not caching Sent bodies (above) covers the sender. This covers the case that
// does not: a recipient on this same instance, whose INBOX the poller warms.
//
// Content matching is unavoidable here — every cache write originates from an
// IMAP read, so the server has no memory that a message was a pickup notice by
// the time it caches it. The pattern is this server's own URL shape rather than
// arbitrary content, and a miss is no worse than the status quo it replaces.
func redactPickupLinkFragments(body string) string {
	// Cheap guard: the overwhelming majority of mail has no pickup link, and
	// this runs on every cached body.
	if !strings.Contains(body, "/pickup/") {
		return body
	}
	return pickupLinkFragment.ReplaceAllString(body, "${1}[redacted]")
}

// Upsert merges freshly-known entries into mailboxKey's window without inferring
// removals: unlike Sync, the caller (the background poller, which only ever sees
// UNSEEN-since-checkpoint INBOX mail) never has the full window in view, so
// absence from entries must never be treated as "message gone". New UID ->
// append, stamp Rev/FirstRev. Existing UID with changed metadata -> update
// fields, stamp Rev (FirstRev untouched). Existing UID with a newly-available
// Body -> attach it without bumping Rev, since a cached body becoming available
// is not a change a polling client needs to be told about. Trims the window to
// maxWindowEntries by evicting the lowest-UID entries beyond the cap.
func (s *Store) Upsert(mailboxKey string, entries []Entry) error {
	return vol.Retry(func() error { return s.attemptUpsert(mailboxKey, entries) })
}

func (s *Store) attemptUpsert(mailboxKey string, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}

	win := s.windowLocked(mailboxKey)

	byUID := make(map[int]int, len(win.Entries))
	for i, e := range win.Entries {
		byUID[e.UID] = i
	}

	for _, in := range entries {
		// Stamp the rules this verdict was produced under, so a later change
		// to the binding invalidates it rather than replaying it. Only where
		// there IS a verdict: an entry carrying none must not be stamped, or
		// dropStaleVerdicts would have nothing to recognize later.
		// A body-omitted row is stamped too: its warmth is a cached
		// classification, and the stamp is what lets dropStaleVerdicts and
		// the key-generation sweep revoke it like any other verdict.
		if in.PGPSigned || in.PGPVerified || in.PGPSignerFingerprint != "" || bodyOmitted(in) {
			in.PGPVerdictSchemaVersion = PGPVerdictSchema
		}
		idx, ok := byUID[in.UID]
		if !ok {
			win.Seq++
			e := in
			e.setText(mailboxKey, in)
			e.PGPBodyOmitted = bodyOmitted(in)
			e.Rev = win.Seq
			e.FirstRev = win.Seq
			// PGPDecryptError is a transient signal for this Upsert call's
			// guard, not durable state (see its doc comment in mailcache.go).
			// The persistence guarantee is the json:"-" tag: persistLocked
			// strips it before it ever reaches disk, and every Store method
			// reloads from disk first, so no caller of Snapshot or Sync can
			// observe it regardless of this line. `e := in` above did copy
			// it into the in-memory window entry, though, so this clear is
			// belt-and-braces for that in-memory copy — it protects a
			// same-process reader of win.Entries that bypasses a fresh
			// disk round trip, not Snapshot itself.
			e.PGPDecryptError = ""
			win.Entries = append(win.Entries, e)
			byUID[e.UID] = len(win.Entries) - 1
			continue
		}

		// Start from the stored entry (keeps Rev/FirstRev/Body unless
		// overwritten below) so an Upsert call that only refreshes body
		// content, or only some fields, never regresses the rest.
		updated := win.Entries[idx]
		in.WokenAt = updated.WokenAt // the inbox handler owns the pin
		changed := !entryMetaEqual(updated, in)
		updated.Subject, updated.Sender, updated.SentTo = in.Subject, in.Sender, in.SentTo
		updated.CC, updated.BCC = in.CC, in.BCC
		updated.Keywords, updated.Status, updated.AtUTC = in.Keywords, in.Status, in.AtUTC
		// The body is the sentinel for a freshly fetched message, but it is NOT
		// the only evidence of a correct classification. A client-protected
		// message is encrypted AND bodyless by design — the server deliberately
		// does not decrypt it — so gating on the body alone filtered the flags
		// out of exactly the messages end-to-end custody exists for, and the
		// phone cached them as ordinary mail.
		//
		// A decrypt FAILURE also leaves an empty body, and that half of the
		// original reasoning still holds: it may be transient, so it stays
		// uncached and retryable. Hence the error must be empty too.
		classified := in.PGPEncrypted && in.PGPDecryptError == ""
		if in.Body != "" || in.BodyLarge || in.Unparsed || classified {
			// A message classified as encrypted has no text here; one that is still stored under
			// its number, or its mark and preview, was another message's.
			if in.Body != "" || in.BodyLarge || in.Unparsed || bodyOmitted(in) {
				// setText, not in.Body: a decrypted OpenPGP body is never
				// persisted. Assigning it here also clears any plaintext an
				// older build already wrote for this UID.
				updated.setText(mailboxKey, in)
			}
			// Only a writer that actually classified may overwrite the PGP
			// fields. The poller has a body for every signed-only message but
			// never looks for a signature, so adopting its zeroes erased the
			// API's marker on every tick — and PGPSigned is the sole trigger
			// for the browser's verification, so that silently turned the
			// check off rather than merely dropping a badge.
			if in.PGPClassified || !updated.PGPClassified {
				updated.PGPBodyOmitted = bodyOmitted(in)
				updated.PGPEncrypted = in.PGPEncrypted
				updated.PGPSigned = in.PGPSigned
				updated.PGPVerified = in.PGPVerified
				updated.PGPSignerFingerprint = in.PGPSignerFingerprint
				updated.PGPProtectedSubject = in.PGPProtectedSubject
				updated.PGPClassified = in.PGPClassified
				// The stamp travels with the verdict it describes, INSIDE the
				// same guard. Without this the existing-UID branch kept a zero
				// version alongside a fresh verdict, and dropStaleVerdicts
				// discarded both on the very next load — which is the
				// production ordering, since the poller creates the entry
				// before the API warms the verdict into it. Leaving the stamp
				// outside the guard reintroduced exactly that: the poller wrote
				// version 0 over a preserved marker and the next load cleared
				// it anyway.
				updated.PGPVerdictSchemaVersion = in.PGPVerdictSchemaVersion
				updated.ContactKeyGen = in.ContactKeyGen
			}
		}
		// The poller's attachment flag is authoritative for ordinary mail,
		// unlike Body which uses "" as its sentinel. Not for an encrypted row:
		// the poller counts the armor parts, and the live path reports none,
		// so a warm encrypted row must say none too.
		if updated.PGPBodyOmitted {
			updated.HasAttachments = false
		} else {
			updated.HasAttachments = in.HasAttachments
		}
		if changed {
			win.Seq++
			updated.Rev = win.Seq
		}
		win.Entries[idx] = updated
	}

	sort.Slice(win.Entries, func(i, j int) bool { return win.Entries[i].UID < win.Entries[j].UID })
	if len(win.Entries) > maxWindowEntries {
		win.Entries = win.Entries[len(win.Entries)-maxWindowEntries:]
	}

	return s.persistLocked()
}

// OmitBodies disables plaintext body persistence at the shared sink, including
// writes from another process. It remains enabled after incoming encryption is
// turned off: switching off future encryption must not restore plaintext copies.
func (s *Store) OmitBodies() error {
	return vol.Retry(func() error { return s.attemptOmitBodies() })
}

func (s *Store) attemptOmitBodies() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}
	s.omitBodies = true
	return s.persistLocked()
}

// Remove drops a replaced UID from every limit window of mailbox (every window
// when mailbox is "") and retains its removal for delta clients.
// PinSealed pins uid's cached subject to subject for sealedTTL, in every window: the
// message was just sealed in place, and its old subject must not be cached again.
func (s *Store) PinSealed(uid int, subject string) error {
	return vol.Retry(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		release, err := s.document.Lock()
		if err != nil {
			return err
		}
		defer release()
		if err := s.refreshFromDiskLocked(); err != nil {
			return err
		}
		if s.sealed == nil {
			s.sealed = map[int]sealedSubject{}
		}
		s.sealed[uid] = sealedSubject{Subject: subject, Until: time.Now().Add(sealedTTL).Unix()}
		return s.persistLocked()
	})
}

func (s *Store) Remove(mailbox string, uid int) error {
	return vol.Retry(func() error { return s.attemptRemove(mailbox, uid) })
}

func (s *Store) attemptRemove(mailbox string, uid int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}
	changed := false
	for key, win := range s.mailboxes {
		if win == nil || (mailbox != "" && windowMailbox(key) != mailbox) {
			continue
		}
		for i, e := range win.Entries {
			if e.UID == uid {
				win.Seq++
				win.Removals = append(win.Removals, Removal{UID: uid, MessageID: strconv.Itoa(uid), Rev: win.Seq})
				if len(win.Removals) > maxRemovals {
					win.Removals = win.Removals[len(win.Removals)-maxRemovals:]
				}
				win.Entries = append(win.Entries[:i], win.Entries[i+1:]...)
				changed = true
				break
			}
		}
	}
	if !changed {
		return nil
	}
	return s.persistLocked()
}

// ErrMailSource refuses cache reuse across mail source identities. The binding
// is immutable until a migration defines cache/checkpoint/client resets.
var ErrMailSource = errors.New("mail cache belongs to another source; restore the original source or use a reviewed migration; source switching is disabled")

func (s *Store) CheckMailSource(source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshFromDiskLocked(); err != nil {
		return err
	}
	return s.checkMailSource(source)
}
func (s *Store) checkMailSource(source string) error {
	if source != "imap" {
		hash, err := hex.DecodeString(strings.TrimPrefix(source, "native:"))
		if !strings.HasPrefix(source, "native:") || err != nil || len(hash) != 32 {
			return errors.New("invalid mail source identity")
		}
	}
	if s.sourceIdentity != "" {
		if s.sourceIdentity != source {
			return ErrMailSource
		}
		return nil
	}
	if source != "imap" && len(s.mailboxes) != 0 {
		return ErrMailSource
	}
	return nil
}
func (s *Store) BindMailSource(source string) error {
	return vol.Retry(func() error { return s.attemptBindMailSource(source) })
}

func (s *Store) attemptBindMailSource(source string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err = s.refreshFromDiskLocked(); err != nil {
		return err
	}
	if err = s.checkMailSource(source); err != nil {
		return err
	}
	if s.sourceIdentity == source {
		return nil
	}
	s.sourceIdentity = source
	return s.persistLocked()
}

// BindMessageReferencePrefix discards rebuildable windows when native wire
// identity changes. Preserve source and body-omission policy across every writer.
// Call before cache use, after authoritative account/source admission.
func (s *Store) BindMessageReferencePrefix(prefix string) error {
	return vol.Retry(func() error { return s.attemptBindMessageReferencePrefix(prefix) })
}

func (s *Store) attemptBindMessageReferencePrefix(prefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err = s.refreshFromDiskLocked(); err != nil {
		return err
	}
	if !strings.HasPrefix(s.sourceIdentity, "native:") || prefix == "" {
		return ErrMailSource
	}
	if s.referencePrefix == prefix {
		return nil
	}
	s.referencePrefix = prefix
	s.mailboxes = map[string]*mailboxWindow{}
	return s.persistLocked()
}

// BindSource checks and binds source (and for native sources, reference prefix)
// in one pass. When the cache is already bound to the same source and prefix,
// it verifies the current revision without acquiring the write lock or persisting.
func (s *Store) BindSource(source, prefix string) error {
	s.mu.Lock()
	err := s.refreshFromDiskLocked()
	if err == nil {
		err = s.checkMailSource(source)
	}
	if err == nil && source != "imap" && prefix == "" {
		err = ErrMailSource
	}
	if err == nil && s.sourceIdentity == source && (source == "imap" || s.referencePrefix == prefix) {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return vol.Retry(func() error { return s.attemptBindSource(source, prefix) })
}

func (s *Store) attemptBindSource(source, prefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, err := s.document.Lock()
	if err != nil {
		return err
	}
	defer release()
	if err = s.refreshFromDiskLocked(); err != nil {
		return err
	}
	if err = s.checkMailSource(source); err != nil {
		return err
	}
	if source != "imap" && prefix == "" {
		return ErrMailSource
	}
	changed := false
	if s.sourceIdentity != source {
		s.sourceIdentity = source
		changed = true
	}
	if source != "imap" && s.referencePrefix != prefix {
		s.referencePrefix = prefix
		s.mailboxes = map[string]*mailboxWindow{}
		changed = true
	}
	if !changed {
		return nil
	}
	return s.persistLocked()
}
