package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// WithNativeForwardingAccess takes the domain, directory, and user fences. Only local work belongs
// inside these fences; the challenge sender runs after the durable commit.
func (s *LifecycleStore) WithNativeForwardingAccess(ctx context.Context, stateDir, configDir string, settingsStore *Store, domainsStore *NativeDomainStore, accounts *users.Store, owner, destination string, action func(context.Context, string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ctx, release, err := vol.Lock(ctx, filepath.Join(configDir, NativeDomainsFile), vol.FenceNativeDomains, vol.Shared)
	if err != nil {
		return err
	}
	defer release()
	ctx, releaseDirectory, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer releaseDirectory()
	read, end := context.WithTimeout(ctx, HeldReadWait)
	defer end()
	if err := requireNativeRestoreReleased(read, stateDir); err != nil {
		return err
	}
	restore, _, err := s.restoreReleaseRecord(read, stateDir)
	if err != nil {
		return err
	}
	settings, err := settingsStore.LoadStrict(read)
	if Temporary(err) {
		return err
	}
	if err != nil {
		return ErrNativeProvisioning
	}
	domains, err := domainsStore.ReadSetContext(read)
	if Temporary(err) {
		return err
	}
	if err != nil || !settings.Enabled || domains.Issuer != settings.IssuerURL {
		return ErrNativeProvisioning
	}
	ids := []string{owner}
	var target NativeAddress
	if destination != "" {
		// Not to an organisation's own domain, whether or not it has the address: the answer
		// must not tell. ponytail: a member can't forward inside the organisation there either.
		if live, err := s.live(read, AddressDomain(destination)); err != nil {
			return err
		} else if len(live) > 0 {
			return ingress.ErrForwardDestination
		}
		target, _, err = s.NativeAddressForContext(read, strings.ToLower(destination))
		if err != nil {
			return err
		}
		if target.Address != "" || domains.Known(AddressDomain(destination)) {
			proof := domains.Domains[AddressDomain(destination)]
			if !proof.Established || proof.VerifiedUntil <= time.Now().Unix() || target.State != "active" || target.Mailbox == owner {
				return ingress.ErrForwardDestination
			}
			ids = append(ids, target.Mailbox)
		}
	}
	return s.withNativeMailAccessHeld(ctx, stateDir, settings.IssuerURL, accounts, ids, func(ctx context.Context, current map[string]NativeAssignment) error {
		source := current[owner]
		if source.UserID() != owner || !domains.Domains[AddressDomain(source.Address)].Established {
			return ingress.ErrForwardDestination
		}
		dest := current[target.Mailbox]
		if target.Mailbox != "" && dest.UserID() == owner {
			return ingress.ErrForwardDestination
		}
		parts := []any{restore.Epoch, source.Owner, source.Source, source.Revision, destination, target.Address, target.Generation, dest.Owner, dest.Source, dest.Revision}
		raw, err := json.Marshal(parts)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(raw)
		return action(ctx, hex.EncodeToString(hash[:]))
	})
}
