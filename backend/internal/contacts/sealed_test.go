package contacts

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
