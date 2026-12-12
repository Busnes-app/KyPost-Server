package contacts

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// photoSweepSnapshot is a test hook after the reference snapshot.
var photoSweepSnapshot func()

// SweepPhotos reclaims unreferenced photos. Self-hosted file installs keep
// their existing API file sweep.
func (s *Store) SweepPhotos(ctx context.Context) error {
	return vol.Retry(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.document.IsTable() {
			release, err := s.document.Lock()
			if err != nil {
				return err
			}
			defer release()
		}
		if err := s.refreshFromDiskLocked(); err != nil {
			return err
		}
		referenced := map[string]bool{}
		for _, c := range s.contacts {
			if !c.Deleted && c.PhotoRef != "" {
				referenced[c.PhotoRef] = true
			}
		}
		if s.sealed != nil {
			for _, ref := range s.sealed.Photos {
				referenced[ref] = true
			}
		}
		if photoSweepSnapshot != nil {
			photoSweepSnapshot()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := filepath.Join(s.baseDir, "contact-photos")
		names, err := vol.ListFiles(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			if referenced[name] {
				continue
			}
			if !s.document.IsTable() {
				if err := vol.RemoveFile(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				continue
			}
			photo := vol.OpenDocument(filepath.Join(dir, name))
			if _, err := photo.Read(); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			if err := photo.RemoveIfUnchanged(s.document); err != nil {
				return err
			}
		}
		return nil
	})
}
