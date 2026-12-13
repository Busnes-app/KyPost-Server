package contacts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// photoSweepSnapshot is a test hook after the reference snapshot.
var photoSweepSnapshot func()

// SweepPhotos reclaims unreferenced photos. Self-hosted file installs keep
// their existing API file sweep.
func (s *Store) SweepPhotos(ctx context.Context) error {
	return s.sweepPhotos(ctx, time.Now())
}

func (s *Store) sweepPhotos(ctx context.Context, now time.Time) error {
	return s.reclaimPhotos(ctx, now, nil)
}

// DiscardPhotos rolls back only the named encrypted uploads. A response
// can be lost after publication, so live references always take priority.
func (s *Store) DiscardPhotos(ctx context.Context, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	selected := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if !sealedPhotoName.MatchString(ref) {
			return vol.ErrPath
		}
		selected[ref] = true
	}
	return s.reclaimPhotos(ctx, time.Time{}, selected)
}

func (s *Store) reclaimPhotos(ctx context.Context, now time.Time, discard map[string]bool) error {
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
		if !s.document.IsTable() {
			release, err := vol.OpenDocument(dir).Lock()
			if err != nil {
				return err
			}
			defer release()
		}
		// Only volume entries supply path components. A discard request
		// selects from this account's listing, never from client paths.
		names, err := vol.ListFiles(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			if referenced[name] || (discard != nil && !discard[name]) {
				continue
			}
			photo := vol.OpenDocument(filepath.Join(dir, name))
			// Keep pending encrypted uploads across concurrent saves and
			// migration retries. The normal directory and org limits still apply.
			if sealedPhotoName.MatchString(name) {
				modified, err := photo.ObserveModified(ctx)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return err
				}
				if discard == nil && now.Sub(modified) < 30*time.Minute {
					continue
				}
			} else if s.document.IsTable() {
				if _, err := photo.ReadContext(ctx); errors.Is(err, os.ErrNotExist) {
					continue
				} else if err != nil {
					return err
				}
			}
			if !s.document.IsTable() {
				if err := vol.RemoveFile(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				continue
			}
			if err := photo.RemoveIfUnchanged(s.document); err != nil {
				return err
			}
		}
		return nil
	})
}
