package sso

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const NativeRestoreHoldFile = "native-restore-hold.json"

var ErrNativeRestoreHold = errors.New("native mail is held after restore; preserve storage and reconcile current identity, DNS and receiver evidence before resuming workers")

// RequireNativeRestoreReleased refuses even an unreadable or malformed hold.
// There is no automatic release: restored evidence cannot authorize live mail.
func RequireNativeRestoreReleased(stateRoot string) error {
	return requireNativeRestoreReleased(context.Background(), stateRoot)
}

func requireNativeRestoreReleased(ctx context.Context, stateRoot string) error {
	exists, err := vol.ExistsContext(ctx, filepath.Join(stateRoot, NativeRestoreHoldFile))
	if err != nil {
		return fmt.Errorf("native restore marker check failed: %w", err)
	}
	if exists {
		return ErrNativeRestoreHold
	}
	return nil
}

// FenceRestoredNativeTokens is only for exclusive, stopped restore staging.
// Qualification proves historical ownership, not current access or hold release.
func (s *LifecycleStore) FenceRestoredNativeTokens(stateRoot string, accounts []users.User) error {
	s = s.staged() // v1/v2 or v3 staging; a v3 write leaves no WAL
	return s.update(func(w authorityWriter) error {
		if _, err := nativeRecoveryEpoch(stateRoot); err != nil {
			return err
		}
		if _, err := s.ValidateNativeSnapshot(stateRoot, accounts); err != nil {
			return err
		}
		return s.raiseRestoredTokenFences(w, false)
	})
}

// FenceRestoredTokens is the same fence on a restored PostgreSQL authority that no other
// process uses, where fence-restored-database has set the hold. It covers every person of
// the cell: staff may have no mailbox.
func (s *LifecycleStore) FenceRestoredTokens() error {
	return s.update(func(w authorityWriter) error { return s.raiseRestoredTokenFences(w, true) })
}

func (s *LifecycleStore) raiseRestoredTokenFences(w authorityWriter, everyone bool) error {
	f, err := w.Lifecycle()
	if err != nil {
		return err
	}
	// Every published ledger account, including one users.json does not
	// list: allocation can publish its reserved subject later.
	ledger, _, err := s.loadNativeLedger(true)
	if err != nil {
		return err
	}
	// Include every timestamp the verifier could have admitted before this
	// fence, including its 30-second future skew and the current second.
	cutoff := time.Now().Unix() + 31
	changed := false
	raise := func(key string, d DirectoryState) {
		if d.RevokedBefore < cutoff {
			d.RevokedBefore = cutoff
			f.Directory[key] = d
			changed = true
		}
	}
	for key, a := range ledger.Accounts {
		if a.Source == "" {
			continue
		}
		d, ok := f.Directory[key]
		if !ok {
			return ErrNativeProvisioning
		}
		raise(key, d)
	}
	if everyone {
		for key, d := range f.Directory {
			raise(key, d)
		}
	}
	if !changed {
		return nil
	}
	return w.PutLifecycle(f)
}

// ValidateNativeSnapshot checks historical local consistency, never live access.
// All storage reads use stateRoot, not the ledger's original absolute StateRoot.
// It must not create storage, acknowledge preparations or rewrite reservations.
func (s *LifecycleStore) ValidateNativeSnapshot(stateRoot string, accounts []users.User) (bool, error) {
	// Snapshots may predate migration: accept version-1 and version-2 files,
	// and the v3 database beside its stubs.
	lifecycle, f, ledgerVersion, err := s.historicalAuthority()
	if err != nil {
		return true, err
	}
	native := lifecycle.NativeProvisioningInitialized
	// A malformed release floor would silently stop fencing its subject.
	for k, floor := range lifecycle.ReleaseFloors {
		issuer, subject, ok := strings.Cut(k, "\x00")
		if !ok || !directoryIdentifier(issuer) || !nativeRecoveryIdentifier(subject) || floor.Revision <= 0 {
			return true, ErrNativeProvisioning
		}
	}
	byID := map[string]users.User{}
	bySubject := map[string]users.User{}
	for _, u := range accounts {
		if u.NativeMailboxIssuer != "" || u.NativeMailboxSource != "" {
			native = true
			if !fsutil.SafePathComponent(u.ID) || u.NativeMailboxIssuer == "" || u.NativeMailboxSource == "" || u.SSOSub == "" {
				return true, ErrNativeProvisioning
			}
			a, ok := f.Accounts[directoryKey(u.NativeMailboxIssuer, u.SSOSub)]
			if !ok || a.Owner.Mailbox != u.ID || a.Owner.Issuer != u.NativeMailboxIssuer || a.Owner.Subject != u.SSOSub || a.Source != u.NativeMailboxSource {
				return true, ErrNativeProvisioning
			}
		}
		if prior, ok := byID[u.ID]; ok && (prior.NativeMailboxSource != "" || u.NativeMailboxSource != "") {
			return true, ErrNativeProvisioning
		}
		byID[u.ID] = u
		subject := strings.TrimSpace(u.SSOSub)
		if prior, ok := bySubject[subject]; subject != "" && ok && (prior.NativeMailboxSource != "" || u.NativeMailboxSource != "") {
			return true, ErrNativeProvisioning
		}
		if subject != "" {
			bySubject[subject] = u
		}
	}
	ids, addresses := map[string]bool{}, map[string]bool{}
	root := ""
	domains, domainFormat, err := HistoricalNativeDomains(filepath.Dir(s.path))
	if err != nil {
		return native, err
	}
	// An account-less v2 or v3 ledger without a domain is Configure's crash window
	// (ledger before set); it carries no authority, so it must not fail backups.
	configureCrashWindow := domainFormat == 0 && ledgerVersion >= 2 && len(f.Accounts) == 0
	if !configureCrashWindow && !NativeSnapshotFormatsConsistent(domainFormat, ledgerVersion) {
		return true, ErrNativeProvisioning
	}
	for key, a := range f.Accounts {
		native = true
		if key != directoryKey(a.Owner.Issuer, a.Owner.Subject) || !directoryIdentifier(a.Owner.Issuer) || !directoryIdentifier(a.Owner.Subject) || !fsutil.SafePathComponent(a.Owner.Mailbox) || ids[a.Owner.Mailbox] || !filepath.IsAbs(a.StateRoot) || filepath.Clean(a.StateRoot) != a.StateRoot || root != "" && root != a.StateRoot || !limitsInBounds(a.Limits) || !a.hrReservation() && (a.Revision <= 0 || a.Digest == "") {
			return true, ErrNativeProvisioning
		}
		if a.Status != "pending" && a.Status != "applied" && a.Status != "failed" {
			return true, ErrNativeProvisioning
		}
		ids[a.Owner.Mailbox], root = true, a.StateRoot
		d, ok := lifecycle.Directory[key]
		if a.hrReservation() {
			// Reserved addresses are recoverable, never published authority.
			if byID[a.Owner.Mailbox].ID != "" || bySubject[a.Owner.Subject].ID != "" {
				return true, ErrNativeProvisioning
			}
			if _, err := os.Lstat(filepath.Join(stateRoot, "users", a.Owner.Mailbox)); !errors.Is(err, os.ErrNotExist) {
				return true, ErrNativeProvisioning
			}
		}
		if !ok && !a.hrReservation() || ok && (d.Resource == nil || d.Resource.ID != a.Owner.Subject || d.Resource.Active == nil || *d.Resource.Active != d.Active || a.Revision > d.Revision || a.Revision == d.Revision && (a.Digest != d.Digest || a.DesiredActive != d.Active) || a.LegacyMixedUse && directoryDemoted(*d.Resource)) {
			return true, ErrNativeProvisioning
		}
		if ok {
			revision, err := d.Resource.Revision("user.updated")
			if err != nil || revision != d.Revision {
				return true, ErrNativeProvisioning
			}
		}
		if domains.Issuer != a.Owner.Issuer || domainFormat == 0 {
			return true, ErrNativeProvisioning
		}
		if a.Address != "" {
			// Validate the ledger's address itself, independent of the directory profile.
			address, err := nativeAddress(a.Address, AddressDomain(a.Address))
			if err != nil || address != a.Address || addresses[address] || !domains.Known(AddressDomain(address)) {
				return true, ErrNativeProvisioning
			}
			addresses[address] = true
		}
		if u, ok := byID[a.Owner.Mailbox]; ok && a.Source != "" && (u.NativeMailboxIssuer != a.Owner.Issuer || u.SSOSub != a.Owner.Subject || u.NativeMailboxSource != a.Source) {
			return true, ErrNativeProvisioning
		}
		manifest := filepath.Join(stateRoot, "users", a.Owner.Mailbox, "native-mailbox.json")
		manifestPresent, manifestErr := vol.Exists(manifest)
		err = manifestErr
		if err == nil && !manifestPresent {
			err = os.ErrNotExist
		}
		if a.Source != "" || err == nil {
			source, err := mailbox.ValidatePreparedAccount(stateRoot, a.Owner, a.Address, a.Limits)
			if err != nil || a.Source != "" && source != a.Source {
				return true, ErrNativeProvisioning
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	// The limits are the mailbox's own: it can have passed to an account with others.
	// Extra mailboxes belong to a published native user's subject, live under
	// $STATE/mailboxes with a mail-only state.db and match their manifest.
	for id, m := range f.stored.Mailboxes {
		if m.Kind != "extra" {
			continue
		}
		a, _, ok := f.mailbox(id)
		owner, published := byID[a.UserID()]
		_, subject, _ := strings.Cut(m.account(), "\x00")
		if !ok || !strings.HasPrefix(id, extraMailboxPrefix) || !fsutil.SafePathComponent(id) || ids[id] || byID[id].ID != "" || !published || owner.NativeMailboxSource == "" || owner.SSOSub != subject || a.StateRoot != root || !limitsInBounds(a.Limits) || a.Address == "" {
			return true, ErrNativeProvisioning
		}
		ids[id] = true
		dir := filepath.Join(stateRoot, nativeMailboxesDir, id)
		manifestPresent, err := vol.Exists(filepath.Join(dir, "native-mailbox.json"))
		if err == nil && !manifestPresent {
			err = os.ErrNotExist
		}
		if a.Source == "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
		source, err := mailbox.ValidatePreparedMailbox(filepath.Dir(dir), a.Owner, a.Address, a.Limits)
		if err != nil || a.Source != "" && source != a.Source || mailOnlyState(filepath.Join(dir, "state.db")) != nil {
			return true, ErrNativeProvisioning
		}
	}
	// Every ledger address, alias or reserved included, is canonical and on a
	// domain in the set, retired or not.
	for address := range f.stored.Addresses {
		if validCustomKey(address) {
			continue // on an organisation's own domain, which this set never holds
		}
		if canonical, err := nativeAddress(address, AddressDomain(address)); err != nil || canonical != address || !domains.Known(AddressDomain(address)) {
			return true, ErrNativeProvisioning
		}
	}
	// Find complete orphan preparations, including a missing ledger/lifecycle
	// pair, under both mailbox roots; placement is checked per database below.
	for _, parent := range []string{"users", nativeMailboxesDir} {
		entries, err := os.ReadDir(filepath.Join(stateRoot, parent))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return native, err
		}
		for _, entry := range entries {
			if parent == nativeMailboxesDir {
				native = true
			}
			if !entry.IsDir() {
				continue
			}
			known := ids[entry.Name()]
			manifestPresent, manifestErr := vol.Exists(filepath.Join(stateRoot, parent, entry.Name(), "native-mailbox.json"))
			if manifestErr == nil && !manifestPresent {
				manifestErr = os.ErrNotExist
			}
			if manifestErr == nil && !known {
				return true, ErrNativeProvisioning
			}
			if manifestErr != nil && !errors.Is(manifestErr, os.ErrNotExist) {
				return native, manifestErr
			}
			_, dbErr := os.Lstat(filepath.Join(stateRoot, parent, entry.Name(), "mailbox/mailbox.db"))
			if dbErr == nil && (!known || manifestErr != nil) {
				return true, ErrNativeProvisioning
			}
			if dbErr != nil && !errors.Is(dbErr, os.ErrNotExist) {
				return native, dbErr
			}
		}
	}
	err = filepath.WalkDir(stateRoot, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		switch entry.Name() {
		case "mailbox.db":
			native = true
			rel, err := filepath.Rel(stateRoot, path)
			parts := strings.Split(filepath.ToSlash(rel), "/")
			if err != nil || len(parts) != 4 || parts[0] != "users" && parts[0] != nativeMailboxesDir || parts[2] != "mailbox" || !ids[parts[1]] || strings.HasPrefix(parts[1], extraMailboxPrefix) != (parts[0] == nativeMailboxesDir) {
				return ErrNativeProvisioning
			}
		case "ingress.db":
			native = true
			if !lifecycle.NativeProvisioningInitialized {
				return ErrNativeProvisioning
			}
			return validateNativeReceiving(path, f, ledgerVersion)
		}
		return nil
	})
	if err != nil {
		return native, err
	}
	return native, nil
}

// Receiving routes and frozen envelopes remain historical ownership evidence.
// Expired leases/routes are preserved; fresh authority is a hold-release gate.
// Version-2 routes and bindings are checked against the address history (a
// route can lag a reassignment, so it is historical too); version 1 had only
// primary addresses keyed to the directory revision.
func validateNativeReceiving(path string, f nativeAssignments, ledgerVersion int) error {
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ErrNativeProvisioning
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs}).String()+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	// Tombstones answer replays; a reshaped table could not. Absent predates archival.
	var archived string
	if err := db.QueryRow(`SELECT COALESCE(group_concat(name||' '||type,','),'') FROM pragma_table_info('archived')`).Scan(&archived); err != nil {
		return err
	}
	if archived != "" && archived != ingress.ArchivedColumns {
		return ErrNativeProvisioning
	}
	var orphaned int
	if err := db.QueryRow(`SELECT count(*) FROM deliveries d WHERE d.state!='staged' AND NOT EXISTS(SELECT 1 FROM bindings b WHERE b.gateway=d.gateway AND b.id=d.id)`).Scan(&orphaned); err != nil {
		return err
	}
	if orphaned != 0 {
		return ErrNativeProvisioning
	}
	if err := db.QueryRow(`SELECT count(*) FROM bindings b WHERE NOT EXISTS(SELECT 1 FROM deliveries d WHERE b.gateway=d.gateway AND b.id=d.id)`).Scan(&orphaned); err != nil {
		return err
	}
	if orphaned != 0 {
		return ErrNativeProvisioning
	}
	rows, err := db.Query(`SELECT issuer,subject,mailbox,address,generation FROM routes UNION ALL SELECT issuer,subject,mailbox,address,generation FROM bindings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var issuer, subject, mailboxID, address string
		var generation int64
		if err := rows.Scan(&issuer, &subject, &mailboxID, &address, &generation); err != nil {
			return err
		}
		a, ok := f.Accounts[directoryKey(issuer, subject)]
		if ledgerVersion != 1 {
			a, _, ok = f.mailbox(mailboxID)
		}
		if !ok || a.Owner.Issuer != issuer || a.Owner.Subject != subject || a.Owner.Mailbox != mailboxID || a.Source == "" || generation <= 0 {
			return ErrNativeProvisioning
		}
		if x, known := f.stored.Addresses[address]; ledgerVersion == 1 && a.Address != address || ledgerVersion != 1 && (!known || !x.heldBy(mailboxID, generation)) {
			return ErrNativeProvisioning
		}
	}
	return rows.Err()
}

// mailOnlyState refuses an extra mailbox state.db holding any device,
// pairing, subscriber or notification row: those belong to the primary.
func mailOnlyState(path string) error {
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: abs}).String()+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var rows int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM native_devices)+(SELECT count(*) FROM notifications)+(SELECT count(*) FROM pull_notifications)+(SELECT count(*) FROM meta WHERE key='subscriber_id')`).Scan(&rows); err != nil {
		return err
	}
	if rows != 0 {
		return ErrNativeProvisioning
	}
	return nil
}

func limitsInBounds(l mailbox.Limits) bool {
	return l.MessageBytes > 0 && l.MessageBytes <= mailmsg.MaxInboundMessageBytes && l.PayloadBytes >= l.MessageBytes && l.Records > 0
}
