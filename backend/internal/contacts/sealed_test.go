package contacts

import (
	"bytes"
	"context"
	"errors"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSealReplacesLegacyOnlyAfterCompleteUpload(t *testing.T) {
	dir := t.TempDir()
	old, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := old.Upsert(Contact{FormattedName: "Sensitive", Notes: "personal", IsSelf: true})
	if err != nil {
		t.Fatal(err)
	}
	hosted, err := NewHosted(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := hosted.List(); err != nil || len(rows) != 0 {
		t.Fatal("legacy rows available to hosted mail", err)
	}
	if _, found, err := hosted.GetSelf(); err != nil || found {
		t.Fatal("hosted QR exchange exposed a legacy card", err)
	}
	if _, err := hosted.Upsert(c); !errors.Is(err, ErrSealed) {
		t.Fatal("plaintext write", err)
	}
	ref := strings.Repeat("a", 64) + ".enc"
	book := SealedBook{Envelope: []byte("ciphertext"), Photos: []string{ref}}
	if err = hosted.Seal(c.Rev, book); err == nil {
		t.Fatal("published missing photo")
	}
	snap, err := hosted.Snapshot()
	if err != nil || len(snap.Legacy) != 1 || snap.Book != nil {
		t.Fatal("lost legacy rows", err)
	}
	photos := filepath.Join(dir, "contact-photos")
	if err = os.MkdirAll(photos, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"old.png", ref} {
		if err = os.WriteFile(filepath.Join(photos, name), []byte("photo"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = hosted.SealNative(c.Rev, book, vol.OpenDocument(filepath.Join(dir, "groups.json"))); !errors.Is(err, ErrLegacyContacts) {
		t.Fatal("native upload replaced unmigrated data", err)
	}
	if err = hosted.Seal(c.Rev, book); err != nil {
		t.Fatal(err)
	}
	if err = hosted.Seal(c.Rev, book); !errors.Is(err, ErrBookConflict) {
		t.Fatal("stale save", err)
	}
	if _, err = old.Upsert(c); !errors.Is(err, ErrSealed) {
		t.Fatal("daemon wrote plaintext", err)
	}
	if err = hosted.SweepPhotos(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(photos, ref)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(photos, "old.png")); !os.IsNotExist(err) {
		t.Fatal("unreferenced photo survived")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "contacts.json"))
	if err != nil || bytes.Contains(raw, []byte("Sensitive")) || bytes.Contains(raw, []byte("personal")) {
		t.Fatal("plaintext remained", err)
	}
	fresh, err := NewHosted(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fresh.Snapshot()
	if err != nil || got.Book == nil || !bytes.Equal(got.Book.Envelope, book.Envelope) || len(got.Legacy) != 0 {
		t.Fatal("reopen failed", err)
	}
}

func TestHostedStagingSurvivesConcurrentSweep(t *testing.T) {
	t.Run("files", func(t *testing.T) { checkStaging(t, t.TempDir()) })
	t.Run("table", func(t *testing.T) {
		_, _, dir := tablePhotoStores(t)
		checkStaging(t, filepath.Dir(dir))
	})
}

func checkStaging(t *testing.T, dir string) {
	s, err := NewHosted(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.Repeat("b", 64) + ".enc"
	photo := vol.OpenDocument(filepath.Join(dir, "contact-photos", ref))
	if err := photo.Mkdir(0700); err != nil {
		t.Fatal(err)
	}
	if err := photo.Replace([]byte("encrypted")); err != nil {
		t.Fatal(err)
	}
	book := SealedBook{Envelope: []byte("book")}
	if err := s.Seal(snap.Revision, book); err != nil {
		t.Fatal(err)
	}
	if err := s.SweepPhotos(t.Context()); err != nil {
		t.Fatal(err)
	}
	book.Photos = []string{ref}
	if err := s.Seal(snap.Revision+1, book); err != nil {
		t.Fatal("lost pending upload", err)
	}
	aborted := strings.Repeat("a", 64) + ".enc"
	pending := strings.Repeat("c", 64) + ".enc"
	for _, name := range []string{aborted, pending} {
		if err := vol.OpenDocument(filepath.Join(dir, "contact-photos", name)).Replace([]byte("staged")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DiscardPhotos(t.Context(), []string{aborted, "../bad"}); !errors.Is(err, vol.ErrPath) {
		t.Fatal("accepted invalid reference", err)
	}
	if _, err := vol.OpenDocument(filepath.Join(dir, "contact-photos", aborted)).Read(); err != nil {
		t.Fatal("invalid discard partially applied", err)
	}
	if err := s.DiscardPhotos(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DiscardPhotos(t.Context(), []string{aborted, ref, aborted, strings.Repeat("d", 64) + ".enc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vol.OpenDocument(filepath.Join(dir, "contact-photos", aborted)).Read(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("discarded upload survived", err)
	}
	if _, err := vol.OpenDocument(filepath.Join(dir, "contact-photos", pending)).Read(); err != nil {
		t.Fatal("unrelated upload removed", err)
	}
	after := time.Now().Add(time.Hour)
	if err := s.sweepPhotos(t.Context(), after); err != nil {
		t.Fatal(err)
	}
	if _, err := photo.Read(); err != nil {
		t.Fatal("removed published photo", err)
	}
	book.Photos = nil
	if err := s.Seal(snap.Revision+2, book); err != nil {
		t.Fatal(err)
	}
	if err := s.sweepPhotos(t.Context(), after); err != nil {
		t.Fatal(err)
	}
	if _, err := photo.Read(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired orphan survived", err)
	}
}
