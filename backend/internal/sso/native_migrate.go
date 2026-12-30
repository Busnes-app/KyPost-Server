package sso

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// NativeMigrationCopySuffix marks the preserved version-1 sources.
const NativeMigrationCopySuffix = ".v1-migrated"

// nativeMigrationStep lets tests stop the migration after a step, as a crash would.
var nativeMigrationStep = func(int) error { return nil }

// MigrateNative converts version-1 native domain, ledger and relay files to
// version 2 in place, under domain -> directory -> users locks. Every output
// derives only from the preserved *.v1-migrated copies and is overwritten, so
// a crash, or a v1 binary that rewrote v1 files in between, converges on
// re-run. The tombstone is written last; once present this is a no-op. It
// grants no authority and leaves a restore hold in place.
func MigrateNative(ctx context.Context, configDir, relayKeyPath string) (bool, error) {
	tombstone, _, err := legacyNativeDomain(configDir)
	if err != nil || tombstone {
		return false, err
	}
	sources := []string{legacyNativeDomainFile, nativeProvisioningFile, "native-relay.json"}
	if !anyExists(configDir, sources) {
		return false, nil // fresh install or never configured: starts in v2
	}
	for _, lock := range []string{NativeDomainsFile, "sso-lifecycle.json", "users.json"} {
		release, err := fsutil.LockFileContext(ctx, filepath.Join(configDir, lock))
		if err != nil {
			return false, err
		}
		defer release()
	}
	if tombstone, _, err = legacyNativeDomain(configDir); err != nil || tombstone {
		return false, err
	}
	// 1. Preserve every source that still holds version-1 data.
	for _, name := range sources {
		if err := preserveNativeSource(configDir, name, relayKeyPath); err != nil {
			return false, fmt.Errorf("preserve %s: %w", name, err)
		}
	}
	if err := nativeMigrationStep(1); err != nil {
		return false, err
	}
	copyOf := func(name string) ([]byte, bool, error) {
		raw, err := os.ReadFile(filepath.Join(configDir, name+NativeMigrationCopySuffix))
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return raw, err == nil, err
	}
	domainRaw, hasDomain, err := copyOf(legacyNativeDomainFile)
	if err != nil {
		return false, err
	}
	ledgerRaw, hasLedger, err := copyOf(nativeProvisioningFile)
	if err != nil {
		return false, err
	}
	relayRaw, hasRelay, err := copyOf("native-relay.json")
	if err != nil {
		return false, err
	}
	if !hasDomain {
		if hasLedger || hasRelay {
			return false, errors.New("version-1 ledger or relay without a mail domain; restore a consistent backup")
		}
		// Only v2 files: Configure crashed between the set and the tombstone.
		// Finish it so a v1 binary cannot configure a domain behind the set.
		if _, err := os.Lstat(filepath.Join(configDir, NativeDomainsFile)); err == nil {
			return false, writeNativeDomainTombstone(context.Background(), configDir)
		}
		return false, nil
	}
	// Validate every copy before the first output write.
	domain, err := parseLegacyNativeDomain(domainRaw)
	if err != nil {
		return false, fmt.Errorf("native-domain.json: %w", err)
	}
	life := NewLifecycleStore(configDir).staged() // writes the v2 files
	var ledger nativeAssignments
	if hasLedger {
		if ledger, err = life.migratedNativeLedger(ledgerRaw); err != nil {
			return false, fmt.Errorf("native-provisioning.json: %w", err)
		}
	}
	if hasRelay {
		if err := nativeRelayCopyMatches(relayKeyPath, relayRaw, domain); err != nil {
			return false, fmt.Errorf("native-relay.json: %w", err)
		}
	}
	// 2. Domain set.
	store := NewNativeDomainStore(configDir)
	set := nativeDomainSet{Version: 1, Issuer: domain.Issuer, Domains: map[string]nativeDomainProof{domain.Domain: {domain.Token, domain.ExpiresAt, domain.Established, domain.VerifiedUntil}}, Retired: []string{}}
	if err := fsutil.PersistJSONFile(store.path, set); err != nil {
		return false, err
	}
	if err := nativeMigrationStep(2); err != nil {
		return false, err
	}
	// 3. Ledger, or an empty one when a domain exists without a ledger (any
	// v2 ledger already here is this migration's own empty one).
	if !hasLedger {
		ledger = nativeAssignments{Accounts: map[string]NativeAssignment{}}
	}
	if err := life.saveNative(ledger); err != nil {
		return false, fmt.Errorf("native-provisioning.json: %w", err)
	}
	if err := nativeMigrationStep(3); err != nil {
		return false, err
	}
	// 4. Relay, keeping Generation so queued and retrying jobs stay valid.
	if hasRelay {
		if err := migrateNativeRelay(filepath.Join(configDir, "native-relay.json"), relayKeyPath, relayRaw); err != nil {
			return false, fmt.Errorf("native-relay.json: %w", err)
		}
	}
	if err := nativeMigrationStep(4); err != nil {
		return false, err
	}
	// 5. Tombstone last.
	return true, writeNativeDomainTombstone(context.Background(), configDir)
}

// nativeLimitsStep lets tests stop MigrateNativeLimits after the ledger write.
var nativeLimitsStep = func() error { return nil }

// ErrNativeMailboxLimits: the ledger holds the configured limits but the
// named mailboxes could not take them; only those stay refused.
var ErrNativeMailboxLimits = errors.New("these mailboxes could not take the configured limits and stay refused until the cause is fixed and the service restarted; every other mailbox works")

// MigrateNativeLimits gives every native mailbox, primary and extra, the
// deployment's limits, under domain -> directory -> users locks. The ledger is
// written first and is the source of truth; mailbox.ConvergeLimits then brings
// each published mailbox's mailbox.db and native-mailbox.json to it. Every
// step is idempotent, so a run that died anywhere, or a quota changed since,
// completes on the next. A quota below a mailbox's usage refuses its new mail
// and keeps what it holds. A failed mailbox is reported; the others converge.
// Locks wait at most a minute; the work gets a minute plus two seconds per
// mailbox, at most 30 minutes.
func MigrateNativeLimits(ctx context.Context, configDir string, limits mailbox.Limits) (bool, error) {
	if !anyExists(configDir, []string{nativeProvisioningFile}) {
		return false, nil
	}
	lockCtx, cancelLocks := context.WithTimeout(ctx, time.Minute)
	defer cancelLocks()
	for _, lock := range []string{NativeDomainsFile, "sso-lifecycle.json", "users.json"} {
		release, err := fsutil.LockFileContext(lockCtx, filepath.Join(configDir, lock))
		if err != nil {
			return false, err
		}
		defer release()
	}
	life := NewLifecycleStore(configDir)
	f, err := life.loadNative()
	if err != nil {
		return false, err
	}
	changed := false
	for key, a := range f.Accounts {
		if a.Limits != limits {
			a.Limits = limits
			f.Accounts[key], changed = a, true
		}
	}
	for id, m := range f.stored.Mailboxes {
		if m.Kind == "extra" && m.Limits != limits {
			m.Limits = limits
			f.stored.Mailboxes[id], changed = m, true
		}
	}
	if changed {
		if err := life.saveNative(f); err != nil {
			return false, fmt.Errorf("native-provisioning.json: %w", err)
		}
	}
	if err := nativeLimitsStep(); err != nil {
		return changed, err
	}
	all := f.mailboxes()
	ctx, cancel := context.WithTimeout(ctx, min(time.Minute+2*time.Second*time.Duration(len(all)), 30*time.Minute))
	defer cancel()
	var failed []error
	for _, a := range all {
		wrote, err := mailbox.ConvergeLimits(ctx, a.Dir(a.StateRoot), a.Owner, limits)
		if err != nil {
			failed = append(failed, fmt.Errorf("mailbox %s: %w", a.Owner.Mailbox, err))
		}
		changed = changed || wrote
	}
	if len(failed) > 0 {
		return changed, fmt.Errorf("%w: %w", ErrNativeMailboxLimits, errors.Join(failed...))
	}
	return changed, nil
}

// ConvergeNativeLimits is MigrateNativeLimits for the shared_v2 layout, where the running
// service does it: one mailbox after another under its own hold of the directory fence, which
// admission and directory events wait for. The ledger is written last, so a mailbox it lists
// at limits is done and an interrupted pass goes on with the rest. On today's layout it does
// nothing. It returns how many mailboxes it changed.
func (s *LifecycleStore) ConvergeNativeLimits(ctx context.Context, limits mailbox.Limits) (changed int, err error) {
	if shared, err := dbbackend.ServesShared(ctx); err != nil || !shared {
		return 0, err
	}
	var differ []string
	err = s.authority().View(ctx, func(r authorityReader) error {
		f, _, err := r.Snapshot()
		for id, m := range f.stored.Mailboxes {
			if m.Limits != limits {
				differ = append(differ, id)
			}
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	var failed []error
	for _, id := range differ {
		if err := ctx.Err(); err != nil {
			return changed, err
		}
		if err := s.convergeNativeLimits(ctx, id, limits); err != nil {
			failed = append(failed, fmt.Errorf("mailbox %s: %w", id, err))
			continue
		}
		changed++
	}
	return changed, errors.Join(failed...)
}

func (s *LifecycleStore) convergeNativeLimits(ctx context.Context, id string, limits mailbox.Limits) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ctx, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	var a NativeAssignment
	err = s.authority().View(ctx, func(r authorityReader) (err error) {
		var ok bool
		if a, _, ok, err = r.Mailbox(id); err == nil && !ok {
			err = ErrNativeProvisioning
		}
		return err
	})
	if err != nil || a.Limits == limits {
		return err
	}
	if _, err := mailbox.ConvergeLimits(ctx, a.Dir(a.StateRoot), a.Owner, limits); err != nil {
		return err
	}
	if err := nativeLimitsStep(); err != nil {
		return err
	}
	return s.authority().Update(ctx, func(w authorityWriter) error {
		_, m, ok, err := w.Mailbox(id)
		if err != nil || !ok {
			return cmp.Or(err, ErrNativeProvisioning)
		}
		m.Limits = limits
		if err := w.SetInitialized(); err != nil {
			return err
		}
		return w.PutMailbox(id, m)
	})
}

func anyExists(dir string, names []string) bool {
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// preserveNativeSource re-copies a source while it holds version-1 data and
// keeps the existing copy once the source has been converted or tombstoned.
func preserveNativeSource(configDir, name, relayKeyPath string) error {
	path := filepath.Join(configDir, name)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		// Migration never deletes a source, so a copy without one is left over
		// from an earlier upgrade (e.g. a rollback restore into old volumes).
		// Using it would resurrect state, such as relay credentials, that the
		// restored backup does not contain.
		if _, err := os.Lstat(path + NativeMigrationCopySuffix); err == nil {
			return fmt.Errorf("%s is missing but %s%s is left over from an earlier migration; move that copy aside and restart", name, name, NativeMigrationCopySuffix)
		}
		return nil
	}
	if err != nil {
		return err
	}
	version := 0
	switch name {
	case legacyNativeDomainFile:
		version = 1 // checked by the caller: not the tombstone
	case nativeProvisioningFile:
		var head struct {
			Version int `json:"version"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return err
		}
		version = head.Version
	default:
		key, err := cryptutil.LoadKey(relayKeyPath)
		if err != nil {
			return mailmsg.ErrDomainRelay
		}
		if _, version, err = mailmsg.DecodeDomainRelay(raw, key); err != nil {
			return err
		}
	}
	if version != 1 {
		return nil
	}
	return fsutil.AtomicWriteFile(path+NativeMigrationCopySuffix, raw, 0600)
}

// migratedNativeLedger converts the version-1 copy. Each primary address
// generation is later seeded from the subject's directory revision, which bounds
// every route and binding generation v1 wrote, so older pending bindings still
// quarantine and current ones still import. Administrator subjects that already
// hold a mailbox get legacyMixedUse. A ledger behind an unset initialization
// fence was refused by v1 and must not gain authority here.
func (s *LifecycleStore) migratedNativeLedger(raw []byte) (nativeAssignments, error) {
	f, version, err := parseNativeLedger(raw, true)
	if err != nil || version != 1 {
		return nativeAssignments{}, ErrNativeProvisioning
	}
	lifecycle, err := s.load()
	if err != nil {
		return nativeAssignments{}, err
	}
	if !lifecycle.NativeProvisioningInitialized {
		return nativeAssignments{}, ErrNativeProvisioning
	}
	for key, a := range f.Accounts {
		d := lifecycle.Directory[key]
		a.LegacyMixedUse = d.Resource != nil && HasAdminRole(d.Resource.Roles)
		f.Accounts[key] = a
	}
	return f, nil
}

// nativeRelayCopyMatches refuses a relay copy bound to another domain or issuer.
func nativeRelayCopyMatches(keyPath string, raw []byte, domain NativeDomain) error {
	key, err := cryptutil.LoadKey(keyPath)
	if err != nil {
		return mailmsg.ErrDomainRelay
	}
	relay, version, err := mailmsg.DecodeDomainRelay(raw, key)
	if err != nil || version != 1 || !slices.Equal(relay.Domains, []string{domain.Domain}) || relay.Issuer != domain.Issuer {
		return mailmsg.ErrDomainRelay
	}
	return nil
}

// migrateNativeRelay rewrites the relay only when its content would change, so
// a re-run leaves the sealed bytes untouched.
func migrateNativeRelay(path, keyPath string, v1 []byte) error {
	key, err := cryptutil.LoadKey(keyPath)
	if err != nil {
		return mailmsg.ErrDomainRelay
	}
	relay, version, err := mailmsg.DecodeDomainRelay(v1, key)
	if err != nil || version != 1 {
		return mailmsg.ErrDomainRelay
	}
	if current, version, err := mailmsg.ReadDomainRelayAnyVersion(path, keyPath); err == nil && version == 2 && current.Equal(relay) {
		return nil
	}
	sealed, err := mailmsg.SealDomainRelay(relay, key)
	if err != nil {
		return err
	}
	return fsutil.AtomicWriteFile(path, sealed, 0600)
}

// WriteNativeV1ForTest rewrites the current native files exactly as a v1
// binary stored them, so migration and backup tests can start from v1 state.
func WriteNativeV1ForTest(configDir, relayKeyPath string) error {
	if !testing.Testing() {
		panic("version-1 native fixture outside tests")
	}
	d, err := NewNativeDomainStore(configDir).Read()
	if err != nil {
		return err
	}
	life := NewLifecycleStore(configDir)
	f, err := life.loadNative()
	if err != nil {
		return err
	}
	// A v1 binary kept the lifecycle as JSON and had no database.
	lifecycle, err := life.load()
	if err != nil {
		return err
	}
	db := filepath.Join(configDir, NativeAuthorityFile)
	dropAuthorityHandle(db)
	if dbbackend.Postgres() {
		if err := dbbackend.RemoveFileForTest(db); err != nil {
			return err
		}
	}
	for _, path := range []string{db, db + "-wal", db + "-shm", life.nativePath()} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := fsutil.PersistJSONFile(life.path, lifecycle); err != nil {
		return err
	}
	relayPath := filepath.Join(configDir, "native-relay.json")
	relay, version, err := mailmsg.ReadDomainRelayAnyVersion(relayPath, relayKeyPath)
	if err != nil {
		return err
	}
	if version != 0 {
		key, err := cryptutil.LoadKey(relayKeyPath)
		if err != nil {
			return err
		}
		plain, err := json.Marshal(map[string]any{"version": 1, "generation": relay.Generation, "domain": relay.Domains[0], "issuer": relay.Issuer, "host": relay.Host, "port": relay.Port, "smtpUsername": relay.Username, "smtpPassword": relay.Password})
		if err != nil {
			return err
		}
		envelope, err := cryptutil.Seal(plain, key)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(envelope)
		if err != nil {
			return err
		}
		if err := fsutil.AtomicWriteFile(relayPath, raw, 0600); err != nil {
			return err
		}
	}
	if err := fsutil.PersistJSONFile(filepath.Join(configDir, nativeProvisioningFile), map[string]any{"version": 1, "accounts": f.Accounts}); err != nil {
		return err
	}
	if err := fsutil.PersistJSONFile(filepath.Join(configDir, legacyNativeDomainFile), d); err != nil {
		return err
	}
	return os.Remove(filepath.Join(configDir, NativeDomainsFile))
}
