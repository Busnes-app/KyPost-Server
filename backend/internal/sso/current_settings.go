package sso

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// WithCurrentSettings serializes an authority commit with Save in every
// process. Load remains lock-free to avoid settings/directory lock inversion.
// The callback must not reenter settings mutations or perform network I/O.
func (s *Store) WithCurrentSettings(ctx context.Context, action func(context.Context, SSOSettings) error) error {
	return s.withCurrentSettings(ctx, false, action)
}

// withCurrentSettingsShared is WithCurrentSettings for sends and local deliveries, which only
// read the settings: in table mode they run beside each other, and still exclude Save and
// WithCurrentSettings. PostgreSQL queues later ones behind a waiting writer, so sends cannot
// starve it. The callback must not call either of those two: a shared holder cannot upgrade.
// A settings file keeps its exclusive lock.
func (s *Store) withCurrentSettingsShared(ctx context.Context, action func(context.Context, SSOSettings) error) error {
	return s.withCurrentSettings(ctx, true, action)
}

func (s *Store) withCurrentSettings(ctx context.Context, shared bool, action func(context.Context, SSOSettings) error) error {
	if action == nil {
		return ErrNativeProvisioning
	}
	if vol.OpenDocument(s.path).IsTable() {
		return s.withSettingsFence(ctx, shared, func(owned context.Context) error {
			s.loads.Add(1)
			var settings SSOSettings
			doc := vol.OpenDocument(s.path)
			read := doc.Read
			if shared {
				read = func() ([]byte, error) {
					ctx, end := HeldRead(owned)
					defer end()
					return doc.ReadContext(ctx)
				}
			}
			raw, err := read()
			if errors.Is(err, os.ErrNotExist) {
				settings.AutoProvision = true
			} else if err == nil {
				err = json.Unmarshal(raw, &settings)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return action(owned, settings)
		})
	}
	release, err := fsutil.LockFileContext(ctx, s.path)
	if err != nil {
		return err
	}
	defer release()
	s.loads.Add(1)
	return action(ctx, s.loadUnlocked())
}

// The instance store already exists in table mode. Opening it read-only gives
// the fence its logical namespace without creating state or changing authority.
func (s *Store) withSettingsFence(ctx context.Context, shared bool, action func(context.Context) error) error {
	open := func() (*state.Store, error) { return state.OpenReadOnly(s.stateDir, dbbackend.SameTurn(ctx)) }
	if shared {
		open = func() (*state.Store, error) {
			read, end := HeldRead(ctx)
			defer end()
			return state.OpenReadOnly(s.stateDir, read)
		}
	}
	root, err := open()
	if err != nil {
		return err
	}
	defer root.Close()
	return root.WithFences(ctx, []state.Fence{{Name: vol.FenceSSO, Shared: shared}}, func(owned context.Context) error {
		err := action(owned)
		if err == nil && owned.Err() != nil {
			return context.Cause(owned)
		}
		return err
	})
}
