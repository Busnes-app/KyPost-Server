package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/recoveryclient"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// discardJSONAuthorityCommit deletes any leftover live-volume JSON authority
// commit marker from staged backup/restore directories so a marker never
// crosses backup/restore boundaries or mutates restored authority files.
func discardJSONAuthorityCommit(dir string) error {
	p := filepath.Join(dir, "config", sso.JSONAuthorityCommitFile)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func nativeSnapshot(dir string) (bool, error) {
	if err := discardJSONAuthorityCommit(dir); err != nil {
		return true, err
	}
	release, err := documentSnapshot(dir, true)
	if err != nil {
		return true, err
	}
	defer release()
	// Snapshots may predate migration, so domain and relay accept both formats.
	relay, relayVersion, err := mailmsg.ReadDomainRelayAnyVersion(filepath.Join(dir, "config/native-relay.json"), filepath.Join(dir, "private/native-relay.key"))
	if err != nil {
		return true, err
	}
	hasRelay := relayVersion != 0
	if hasRelay {
		// Live relay domains are configured, never retired; retired relay
		// domains stay within the domain set's history.
		domains, domainFormat, err := sso.HistoricalNativeDomains(filepath.Join(dir, "config"))
		configured := func(d string) bool { _, ok := domains.Domains[d]; return ok }
		if err != nil || !sso.NativeSnapshotFormatsConsistent(domainFormat, relayVersion) || domains.Issuer != relay.Issuer || !every(relay.Domains, configured) || !every(relay.RetiredDomains, domains.Known) {
			return true, mailmsg.ErrDomainRelay
		}
	}
	var doc struct {
		Users []users.User `json:"users"`
	}
	raw, err := snapshotAccountBytes(dir)
	usersErr := err
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return true, err
		}
	}
	if err := validateDocumentSnapshot(dir); err != nil {
		return true, err
	}
	native, err := sso.NewLifecycleStore(filepath.Join(dir, "config")).ValidateNativeSnapshot(filepath.Join(dir, "state"), doc.Users)
	if native && usersErr != nil {
		return true, usersErr
	}
	if err != nil {
		return true, err
	}
	qualified := native
	native = native || hasRelay
	err = filepath.WalkDir(filepath.Join(dir, "state"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && snapshotDatabase(entry.Name()) {
			// tenancy.db is the org side store: a multi install is native, and held, by its ledger.
			if entry.Name() != "state.db" && entry.Name() != tenancy.File && entry.Name() != volumes.File {
				native = true
				if !qualified {
					return sso.ErrNativeProvisioning
				}
			}
			if !integrityOK(path) {
				return errors.New("restored SQLite integrity check failed; preserve staging files")
			}
			if entry.Name() == "mailbox.db" {
				key, _ := cryptutil.LoadKey(filepath.Join(dir, "private/native-relay.key"))
				if _, err := mailbox.ValidateOutboundSnapshot(context.Background(), path, key, relay); err != nil {
					return err
				}
			}

		}
		return nil
	})
	return native, err
}

func every(values []string, ok func(string) bool) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return !ok(v) })
}

// Validate the collected bytes, not live files that can change during collection.
// staged maps capsule paths of bulk mail snapshots to their files on disk.
func validateNativePayload(ctx context.Context, files []recoveryclient.File, staged map[string]string, scratch string) error {
	native := len(staged) > 0
	for _, f := range files {
		switch filepath.Base(f.Path) {
		case ingress.BlocksFile:
			if _, err := ingress.ParseBlocks(f.Data); err != nil {
				return fmt.Errorf("refusing to seal %s: %w", f.Path, err)
			}
		case volumes.File, "native-provisioning.json", sso.NativeAuthorityFile, sso.NativeDomainsFile, "native-mailbox.json", "mailbox.db", "ingress.db", "native-relay.json":
			native = true
		case "sso-lifecycle.json":
			var doc struct {
				Initialized bool `json:"nativeProvisioningInitialized"`
			}
			if err := json.Unmarshal(f.Data, &doc); err != nil {
				return err
			}
			native = native || doc.Initialized
		case "users.json":
			var doc struct {
				Users []users.User `json:"users"`
			}
			if err := json.Unmarshal(f.Data, &doc); err != nil {
				return err
			}
			for _, u := range doc.Users {
				native = native || u.NativeMailboxIssuer != "" || u.NativeMailboxSource != ""
			}
		}
	}
	if !native {
		return nil
	}
	dir, err := os.MkdirTemp(scratch, "native-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Validate ownership metadata, relay ciphertext/key and database snapshots.
		base := filepath.Base(f.Path)
		if base != "users.json" && base != "sso-lifecycle.json" && base != "native-domain.json" && base != sso.NativeDomainsFile && base != "native-provisioning.json" && base != "native-mailbox.json" && base != "native-relay.json" && base != "native-relay.key" && base != "documents.key" && base != "imap-config.key" && base != "pickup-store.key" && !snapshotDatabase(base) {
			continue
		}
		path := filepath.Join(dir, f.Path)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(path, f.Data, 0600); err != nil {
			return err
		}
	}
	// Validators open databases read-only, so a link stands in for a multi-GB copy.
	for rel, src := range staged {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := os.Link(src, path); err != nil {
			return err
		}
	}
	_, err = nativeSnapshot(dir)
	if err != nil {
		return fmt.Errorf("native backup ownership check failed; stop services and reconcile storage before exporting: %w", err)
	}
	return nil
}

// recordQualification is replaced only by tests that fail the last stage alone.
var recordQualification = (*sso.LifecycleStore).RecordNativeRestoreQualification

// beginRestoreHold holds native mail under a new epoch and removes what an earlier recovery
// left, so from here nothing can be released until every later stage has succeeded. The hold
// comes first and with an epoch no marker can match: a crash after any write leaves native
// mail refused. before, for tests, is called ahead of each write.
func beginRestoreHold(stateDir string, before func(string) error) error {
	// A hold persists even when ownership validation fails. Fresh external
	// reconciliation, not old backup evidence, must authorize its future release.
	hold := func(epoch string) error {
		body, _ := json.MarshalIndent(map[string]any{"version": 1, "epoch": epoch, "reason": "restore_requires_identity_domain_receiver_reconciliation"}, "", "  ")
		return vol.OpenDocument(filepath.Join(stateDir, sso.NativeRestoreHoldFile)).Replace(body)
	}
	remove := func(name string) func() error {
		return func() error {
			if err := vol.RemoveFile(filepath.Join(stateDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
	}
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"hold", func() error { return hold("") }},
		// The qualification marker exists only once this run's stages all succeed.
		{"earlier qualification", remove(sso.NativeRestoreQualificationFile)},
		// A released marker's epoch would outlive this hold.
		{"earlier release", remove(sso.NativeRestoreReleasedFile)},
		{"epoch", func() error {
			epoch, err := fsutil.NewUUIDv4()
			if err != nil {
				return err
			}
			return hold(epoch)
		}},
	} {
		if before != nil {
			if err := before(step.name); err != nil {
				return err
			}
		}
		if err := step.run(); err != nil {
			return fmt.Errorf("native restore hold (%s) failed; preserve the restored data and keep workers stopped: %w", step.name, err)
		}
	}
	return nil
}

// QuarantineNativeRestore is post-decryption product validation. It never
// opens a capsule or handles shares. Leave all restored data intact on failure.
func QuarantineNativeRestore(dir string) (bool, error) {
	if err := discardJSONAuthorityCommit(dir); err != nil {
		return true, err
	}
	release, err := documentSnapshot(dir, true)
	if err != nil {
		return true, err
	}
	defer release()
	path := filepath.Join(dir, "state", sso.NativeRestoreHoldFile)
	prior, priorErr := vol.Exists(path)
	if err := beginRestoreHold(filepath.Join(dir, "state"), nil); err != nil {
		return true, err
	}
	native, checkErr := nativeSnapshot(dir)
	if checkErr != nil {
		return true, fmt.Errorf("restored native data is unqualified; keep workers stopped and preserve the staging files for reconciliation: %w", checkErr)
	}
	// Old queue and profile data are fenced before either restore path publishes.
	if err := fenceRestoredForwarding(dir); err != nil {
		return true, fmt.Errorf("cannot fence restored forwarding; keep workers stopped and preserve staging: %w", err)
	}
	if err := fenceRestoredLinkedAccounts(dir); err != nil {
		return true, fmt.Errorf("cannot revoke restored devices and app passwords; keep workers stopped and preserve staging: %w", err)
	}
	if !native && priorErr == nil && !prior {
		doc := vol.OpenDocument(path)
		if err := vol.RemoveFile(path); err != nil {
			return true, err
		}
		return false, doc.SyncDir()
	}
	if err := filepath.WalkDir(filepath.Join(dir, "state"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && entry.Name() == "mailbox.db" {
			return quarantineRestoredOutbox(path)
		}
		return nil
	}); err != nil {
		return true, fmt.Errorf("cannot quarantine restored outgoing work; keep workers stopped and preserve staging: %w", err)
	}
	// Before the token fence: its cutoff is then later than createdAt by construction.
	createdAt := time.Now()
	if err := fenceRestoredNativeAccounts(dir); err != nil {
		return true, fmt.Errorf("cannot fence restored native references/credentials; keep workers stopped and preserve staging: %w", err)
	}
	if err := recordQualification(sso.NewLifecycleStore(filepath.Join(dir, "config")), filepath.Join(dir, "state"), createdAt); err != nil {
		return true, fmt.Errorf("cannot record native restore qualification; keep workers stopped and preserve staging: %w", err)
	}
	return true, nil
}

// quarantineRestoredOutbox runs only after whole-snapshot qualification and hold
// persistence. It preserves ciphertext, claims, accepted/Sent and ambiguous
// evidence. Each database commits atomically; partial multi-store failure keeps
// the whole restore unpublished and held, and retry is idempotent.
func quarantineRestoredOutbox(path string) (err error) {
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	location := url.URL{Scheme: "file", Path: absolute}
	db, err := sql.Open("sqlite", location.String()+"?mode=rw&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	var tables int
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('outbox','outbox_deliveries')").Scan(&tables); err != nil || tables == 0 {
		return err
	}
	if tables != 2 {
		return mailbox.ErrOutbound
	}
	return mailbox.QuarantineRestoredOutbox(db)
}

// restoredAccounts is the restored account list. A missing users.json publishes nobody.
func restoredAccounts(dir string) ([]users.User, error) {
	var doc struct {
		Users []users.User `json:"users"`
	}
	raw, err := snapshotAccountBytes(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &doc)
	return doc.Users, err
}

// fenceRestoredLinkedAccounts removes the devices, notification targets and CardDAV app
// password of every account that signs in through KyIdentity, with or without a native
// mailbox: KyIdentity may have ended its access after the backup. A local account keeps
// them (docs/RESTORE.md), and so does one whose link is revoked and that has a password of
// its own: it signs in locally. It runs on every restore: such accounts exist without native
// mail. The install's own state directory can hold a single-user state.json, which the first
// start copies to an administrator who has none: it loses them with that administrator.
func fenceRestoredLinkedAccounts(dir string) error {
	accounts, err := restoredAccounts(dir)
	if err != nil {
		return err
	}
	heir, inherited := users.LegacyHeir(accounts), false
	for _, u := range accounts {
		if u.SSOSub == "" || (u.SSOLinkRevoked() && u.HasLocalCredential()) {
			continue
		}
		inherited = inherited || u.ID == heir.ID
		if !fsutil.SafePathComponent(u.ID) {
			return fmt.Errorf("account %q has no usable ID", u.ID)
		}
		if err := state.NoteRestoredPhones(context.Background(), filepath.Join(dir, "state"), filepath.Join(dir, "state/users", u.ID), u.ID, time.Now()); err != nil {
			return fmt.Errorf("account %s: %w", u.ID, err)
		}
		if err := state.FenceRestoredDevices(filepath.Join(dir, "state/users", u.ID)); err != nil {
			return fmt.Errorf("account %s: %w", u.ID, err)
		}
		if err := removeCardDAVPassword(dir, u.ID); err != nil {
			return err
		}
	}
	if !inherited {
		return nil
	}
	return state.StripRestoredDevices(filepath.Join(dir, "state"))
}

func removeCardDAVPassword(dir, userID string) error {
	if err := vol.RemoveFile(filepath.Join(dir, "config/users", userID, "carddav-auth.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// fenceRestoredNativeAccounts runs after historical qualification. The whole
// restore stays held and unpublished if any mailbox mutation fails.
func fenceRestoredNativeAccounts(dir string) error {
	accounts, err := restoredAccounts(dir) // may be empty: the ledger still drives the fences
	if err != nil {
		return err
	}
	life := sso.NewLifecycleStore(filepath.Join(dir, "config"))
	// Every published ledger mailbox, owner in users.json or not: allocation
	// reuses a reserved ID, so an unpublished one must not keep old references.
	mailboxes, err := life.NativeRestoreMailboxes(filepath.Join(dir, "state"))
	if err != nil {
		return err
	}
	for id, m := range mailboxes {
		if err := mailbox.RotateRestoredMessageReferences(filepath.Join(m.Dir, "mailbox/mailbox.db"), m.Source); err != nil {
			return fmt.Errorf("mailbox %s: %w", id, err)
		}
		// Extra mailboxes hold mail only; devices and CardDAV belong to the primary.
		if !m.Primary {
			continue
		}
		if slices.ContainsFunc(accounts, func(u users.User) bool { return u.ID == id }) {
			if err := state.NoteRestoredPhones(context.Background(), filepath.Join(dir, "state"), m.Dir, id, time.Now()); err != nil {
				return fmt.Errorf("mailbox %s: %w", id, err)
			}
		}
		if err := revokeRestoredDeviceCredentials(filepath.Join(m.Dir, "state.db"), m.Source); err != nil {
			return fmt.Errorf("mailbox %s: %w", id, err)
		}
		if err := removeCardDAVPassword(dir, id); err != nil {
			return err
		}
	}
	return life.FenceRestoredNativeTokens(filepath.Join(dir, "state"), accounts)
}

// Revoke notification targets and outstanding stateless pairing tokens together.
// Fresh pairing is required after recovery; mail and wrapped key material stay
// intact. No schema initialization/migration or native-to-IMAP adoption occurs.
func revokeRestoredDeviceCredentials(path, source string) (err error) {
	if err := dbbackend.SQLiteOnly(path); err != nil {
		return err
	}
	if !strings.HasPrefix(source, "native:") {
		return state.ErrMailSource
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	location := url.URL{Scheme: "file", Path: absolute}
	db, err := sql.Open("sqlite", location.String()+"?mode=rw&_txlock=immediate&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var storedSource string
	if err := tx.QueryRow("SELECT value FROM meta WHERE key='mail_source'").Scan(&storedSource); err != nil {
		return err
	}
	if storedSource != source {
		return state.ErrMailSource
	}
	if err := state.RevokeRestoredDevices(tx); err != nil {
		return err
	}
	if err := state.StripRestoredDevices(filepath.Dir(absolute)); err != nil {
		return err
	}
	return tx.Commit()
}
