package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"sync"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/groups"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// withBookMember admits a hosted member's browser. An export-only session may only read.
func (s *Server) withBookMember(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuth(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := authContextFromContext(r.Context())
		sess, _, ok := s.sessionOf(r)
		if !ok || !ac.SSOSession || ac.ExportOnly && r.Method != http.MethodGet || sess.SSOAppAdmin || sess.SSO.Subject == "" {
			http.Error(w, "hosted member session required", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	})
}

// Native requests never use ambient web credentials or the short-lived setup token.
// withMailAuth checks device expiry, logout, active membership, assignment and write quotas.
func (s *Server) withNativeBookMember(next http.HandlerFunc) http.HandlerFunc {
	member := s.withMailAuth(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := authFromContext(r)
		if ac.DeviceID == "" || ac.bookSubject == "" || ac.OrgID == "" || ac.OrgID == s.staffOrg {
			writeNativeError(w, http.StatusForbidden, "native_book_required")
			return
		}
		user, err := s.users.Get(ac.UserID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		if !user.Active || user.Paused || user.Role == users.RoleAdmin || user.OrgID != ac.OrgID || user.SSOSub != ac.bookSubject {
			writeNativeError(w, http.StatusForbidden, "native_book_required")
			return
		}
		next(w, r)
	})
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.nativeSignInReady() {
			http.NotFound(w, r)
			return
		}
		if len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values(headerDeviceID)) != 1 || len(r.Header.Values(headerDeviceSecret)) != 1 {
			writeNativeError(w, http.StatusUnauthorized, "device_credentials_required")
			return
		}
		member(w, r)
	}
}

// Bound snapshots and native photo transfers through the last response write. Two tabs can
// load one account concurrently while leaving room for other members.
type bookReadSlots struct {
	mu     sync.Mutex
	owners [4]string
}

func (slots *bookReadSlots) acquire(user string) func() {
	slots.mu.Lock()
	defer slots.mu.Unlock()
	free, active := -1, 0
	for i, owner := range slots.owners {
		switch owner {
		case "":
			free = i
		case user:
			active++
		}
	}
	if free < 0 || active >= 2 {
		return nil
	}
	slots.owners[free] = user
	return func() {
		slots.mu.Lock()
		slots.owners[free] = ""
		slots.mu.Unlock()
	}
}

func (s *Server) reserveBookTransfer(w http.ResponseWriter, user string) func() {
	release := s.bookReads.acquire(user)
	if release == nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many address book transfers", http.StatusTooManyRequests)
	}
	return release
}

func (s *Server) handleContactBook(w http.ResponseWriter, r *http.Request) {
	ac, _ := authFromContext(r)
	subject := ac.bookSubject
	native := ac.DeviceID != ""
	if !native {
		sess, _, ok := s.sessionOf(r)
		if !ok {
			http.Error(w, "session changed", http.StatusUnauthorized)
			return
		}
		subject = sess.SSO.Subject
	}
	if r.Method == http.MethodGet || native {
		release := s.reserveBookTransfer(w, ac.UserID)
		if release == nil {
			return
		}
		defer release()
	}
	store, err := s.contactsFor(r)
	empty := errors.Is(err, fs.ErrNotExist) // exportOnlyFinds
	if err != nil && !empty {
		http.Error(w, "contacts unavailable", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	var frozen *groups.Store
	if r.Method == http.MethodGet || native {
		var snap contacts.Snapshot
		if !empty {
			snap, err = store.Snapshot()
		}
		if err != nil && !empty {
			http.Error(w, "contacts unavailable", documentStatus(w, err, http.StatusInternalServerError))
			return
		}
		var legacyGroups []groups.Group
		if snap.Book == nil {
			gs, err := s.groupsFor(r)
			if err == nil {
				frozen = gs
				legacyGroups, err = gs.List()
			}
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				http.Error(w, "contact groups unavailable", documentStatus(w, err, http.StatusInternalServerError))
				return
			}
		}
		// Hosted legacy groups are frozen. Only web migration may retire them, after
		// a successful revision change. Seal checks the same revision under the store lock.
		if native {
			if len(snap.Legacy) != 0 || len(legacyGroups) != 0 {
				writeNativeError(w, http.StatusConflict, "web_migration_required")
				return
			}
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(struct {
					Revision int64                `json:"revision"`
					Book     *contacts.SealedBook `json:"book"`
					Subject  string               `json:"subject"`
					Org      string               `json:"org"`
				}{snap.Revision, snap.Book, subject, ac.OrgID})
				return
			}
		} else {
			// Skip writeJSON's extra marshal and gzip pass for encrypted books.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Groups []groups.Group `json:"groups,omitempty"`
				contacts.Snapshot
				Subject string `json:"subject"`
				Org     string `json:"org"`
			}{legacyGroups, snap, subject, ac.OrgID})
			return
		}
	}
	var input struct {
		Subject  string              `json:"subject"`
		Org      string              `json:"org"`
		Revision *int64              `json:"revision"`
		Book     contacts.SealedBook `json:"book"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || input.Org != ac.OrgID || input.Subject != subject || input.Revision == nil || *input.Revision < 0 || len(input.Book.Envelope) < 33 || input.Book.Envelope[0] != 1 || len(input.Book.Index) > 100000 || len(input.Book.Photos) > contacts.MaxContactsPerUser {
		http.Error(w, "invalid encrypted address book or upload exceeds 32 MiB", http.StatusBadRequest)
		return
	}
	for _, entry := range input.Book.Index {
		if len(entry.Tag) != 32 || !validPrimary(entry.Primary) {
			http.Error(w, "invalid address tag", http.StatusBadRequest)
			return
		}
	}
	// Staging can temporarily hold both generations. Only the encrypted
	// generation may survive publication, bounded independently of the old one.
	used, err := s.contactPhotoBytesUsed(ac.UserID)
	if err != nil || (used > encryptedPhotoBudget && !s.bookPhotosFit(ac.UserID, input.Book.Photos)) {
		http.Error(w, "could not verify contact photo quota", http.StatusConflict)
		return
	}
	if native {
		if frozen == nil {
			err = store.SealNative(*input.Revision, input.Book, nil)
		} else {
			err = frozen.WithEmptyLegacy(func(guard *vol.Document) error {
				return store.SealNative(*input.Revision, input.Book, guard)
			})
			if errors.Is(err, groups.ErrLegacyGroups) || errors.Is(err, contacts.ErrLegacyContacts) {
				writeNativeError(w, http.StatusConflict, "web_migration_required")
				return
			}
		}
	} else {
		err = store.Seal(*input.Revision, input.Book)
	}
	if errors.Is(err, contacts.ErrBookConflict) {
		http.Error(w, "contacts changed, reload and retry", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "could not save contacts", documentStatus(w, err, http.StatusInternalServerError))
		return
	}
	// Hosted mode has no plaintext group writers. Retire the frozen legacy
	// group document only after the encrypted snapshot is durable.
	if !native {
		if gs, err := s.groupsFor(r); err != nil || gs.RetireLegacy() != nil {
			s.logger.Warn("legacy group cleanup deferred")
		}
	}
	if err = s.sweepContactPhotos(r.Context(), ac.UserID); err != nil {
		s.logger.Warn("contact photo sweep deferred")
	}
	s.markPhotoStorageDirty(ac.UserID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

const encryptedPhotoBudget = maxContactPhotoBytesPerUser + 64*contacts.MaxContactsPerUser

func (s *Server) bookPhotosFit(userID string, refs []string) bool {
	remaining := encryptedPhotoBudget
	seen := make(map[string]bool)
	for _, ref := range refs {
		if seen[ref] {
			continue
		}
		if !encryptedPhotoName.MatchString(ref) {
			return false
		}
		body, err := vol.OpenDocument(s.userContactPhotoPath(userID, ref)).Read()
		if err != nil || len(body) > remaining {
			return false
		}
		remaining -= len(body)
		seen[ref] = true
	}
	return true
}

func validPrimary(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	if len(raw) > 16384 || raw[0] != 0xc6 {
		return false
	}
	reader := bytes.NewReader(raw)
	p, err := packet.Read(reader)
	key, ok := p.(*packet.PublicKey)
	if err != nil || !ok || key.IsSubkey || reader.Len() != 0 {
		return false
	}
	var canonical bytes.Buffer
	return key.Serialize(&canonical) == nil && bytes.Equal(canonical.Bytes(), raw)
}

func (s *Server) confirmBookKey(w http.ResponseWriter, r *http.Request) {
	ac, _ := authFromContext(r)
	if s.confirmActor(w, r, ac.UserID, "") {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

var encryptedPhotoName = regexp.MustCompile(`^[a-f0-9]{64}\.enc$`)

func (s *Server) bookPhoto(w http.ResponseWriter, r *http.Request) {
	ac, _ := authFromContext(r)
	if ac.DeviceID != "" {
		release := s.reserveBookTransfer(w, ac.UserID)
		if release == nil {
			return
		}
		defer release()
	}
	if r.Method == http.MethodGet {
		ref := r.PathValue("ref")
		if !encryptedPhotoName.MatchString(ref) {
			http.NotFound(w, r)
			return
		}
		body, err := vol.OpenDocument(s.userContactPhotoPath(ac.UserID, ref)).Read()
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil { // the photo may be there: an export must not leave it out as lost
			http.Error(w, "contact photo unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string][]byte{"envelope": body})
		return
	}
	var input struct {
		Envelope  []byte `json:"envelope"`
		Migration bool   `json:"migration"`
		Restart   bool   `json:"restart"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	d.DisallowUnknownFields()
	const limit = maxContactPhotoBytes + 64
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || len(input.Envelope) < 33 || len(input.Envelope) > limit || input.Envelope[0] != 1 {
		http.Error(w, "invalid encrypted photo", http.StatusBadRequest)
		return
	}
	if ac.DeviceID != "" && (input.Migration || input.Restart) {
		writeNativeError(w, http.StatusForbidden, "web_migration_required")
		return
	}
	if input.Migration {
		store, err := s.contactsFor(r)
		if err != nil {
			http.Error(w, "contacts unavailable", http.StatusServiceUnavailable)
			return
		}
		snap, err := store.Snapshot()
		if err != nil || snap.Book != nil || len(snap.Legacy) == 0 {
			http.Error(w, "reload contacts before migrating", http.StatusConflict)
			return
		}
		if input.Restart && store.SweepPhotos(r.Context()) != nil {
			http.Error(w, "cannot reclaim interrupted photo uploads", http.StatusServiceUnavailable)
			return
		}
	}
	// Both migration and replacement can stage a second generation. The
	// organization grant still covers every byte, including recent orphans.
	stage := func() (string, error) {
		return s.storePhotoBytes(ac.UserID, input.Envelope, "enc", limit, 2*encryptedPhotoBudget)
	}
	ref, err := stage()
	if !input.Migration && (errors.Is(err, vol.ErrDirectoryFull) || errors.Is(err, mailbox.ErrPoolFull)) {
		// A full directory can prevent the next save that would normally
		// reclaim expired uploads. Sweep outside the directory writer lock.
		if s.sweepContactPhotos(r.Context(), ac.UserID) != nil {
			http.Error(w, "cannot reclaim interrupted photo uploads", http.StatusServiceUnavailable)
			return
		}
		s.markPhotoStorageDirty(ac.UserID)
		ref, err = stage()
	}
	if err != nil {
		http.Error(w, "could not stage encrypted photo, check available storage", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ref": ref})
}

func (s *Server) discardBookPhotos(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Refs []string `json:"refs"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || len(input.Refs) == 0 || len(input.Refs) > contacts.MaxContactsPerUser {
		http.Error(w, "invalid photo references", http.StatusBadRequest)
		return
	}
	store, err := s.contactsFor(r)
	if err == nil {
		err = store.DiscardPhotos(r.Context(), input.Refs)
	}
	if errors.Is(err, vol.ErrPath) {
		http.Error(w, "invalid photo reference", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "could not discard staged photos", http.StatusServiceUnavailable)
		return
	}
	ac, _ := authFromContext(r)
	s.markPhotoStorageDirty(ac.UserID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
