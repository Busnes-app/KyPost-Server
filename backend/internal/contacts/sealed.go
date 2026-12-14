package contacts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

var sealedPhotoName = regexp.MustCompile(`^[a-f0-9]{64}\.enc$`)

var ErrSealed = errors.New("address book requires client encryption")
var ErrBookConflict = errors.New("address book changed")
var ErrLegacyContacts = errors.New("legacy contacts require web migration")

// SealedBook replaces the legacy rows in the same versioned document. Only the
// client can authenticate the index against the encrypted records.
type SealedBook struct {
	Photos   []string       `json:"photos,omitempty"`
	Envelope []byte         `json:"envelope"`
	Index    []AddressEntry `json:"index"`
}

type AddressEntry struct {
	Tag     []byte `json:"tag"`
	Primary []byte `json:"primary,omitempty"`
}

type Snapshot struct {
	Revision int64       `json:"revision"`
	Book     *SealedBook `json:"book"`
	Legacy   []Contact   `json:"legacy,omitempty"`
}

func (s *Store) Snapshot() (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshFromDiskLocked(); err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{Revision: s.seq, Book: s.sealed}
	for _, c := range s.contacts {
		if !c.Deleted {
			snap.Legacy = append(snap.Legacy, c)
		}
	}
	return snap, nil
}

// Replace at exactly the revision the browser opened. A concurrent import,
// mobile write or second browser must never be silently overwritten.
func (s *Store) Seal(expected int64, book SealedBook) error {
	return vol.Retry(func() error { return s.seal(expected, book, false, nil) })
}

// SealNative never replaces frozen address data. Migration belongs to webmail.
func (s *Store) SealNative(expected int64, book SealedBook, guard *vol.Document) error {
	if guard == nil {
		return vol.Retry(func() error { return s.seal(expected, book, true, nil) })
	}
	return s.seal(expected, book, true, guard)
}

func (s *Store) seal(expected int64, book SealedBook, native bool, guard *vol.Document) error {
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
	if native {
		if !s.hosted || (s.sealed == nil && guard == nil) {
			return ErrBookConflict
		}
		for _, c := range s.contacts {
			if !c.Deleted {
				return ErrLegacyContacts
			}
		}
	}
	if s.seq != expected {
		return ErrBookConflict
	}
	next := contactsFile{Seq: s.seq + 1, GCHighWaterRev: s.seq + 1, PGPKeyGen: s.pgpKeyGen + 1, Sealed: &book, Contacts: []Contact{}}
	refs := make([]string, 0, len(book.Photos))
	for _, name := range book.Photos {
		if !sealedPhotoName.MatchString(name) {
			return vol.ErrPath
		}
		path := filepath.Join(s.baseDir, "contact-photos", name)
		if !s.document.IsTable() {
			if _, err := os.Stat(path); err != nil {
				return err
			}
		}
		refs = append(refs, path)
	}
	body, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = s.document.WriteGuarded(body, refs, guard); err != nil {
		return err
	}
	s.applyFile(next)
	return nil
}

// NewHosted freezes existing rows until the member migrates them. Neither
// discovery nor an older writer may add server-readable contacts.
func NewHosted(baseDir string) (*Store, error) {
	s, err := New(baseDir)
	if err != nil {
		return nil, err
	}
	s.hosted = true
	return s, nil
}
