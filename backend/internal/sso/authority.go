package sso

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// authorityStore holds native authority: the directory lifecycle and the
// native ledger. Every call reads current committed state; nothing decoded
// survives a call. Write callers hold the directory fence.
type authorityStore interface {
	// View runs fn on one consistent read snapshot.
	View(ctx context.Context, fn func(authorityReader) error) error
	// Update runs fn as one write; see jsonAuthority for its file order.
	Update(ctx context.Context, fn func(authorityWriter) error) error
}

type authorityReader interface {
	Initialized() (bool, error)
	Directory(issuer, subject string) (DirectoryState, bool, error)
	// ReleaseFloor is the subject's restore release floor, if it has one.
	ReleaseFloor(issuer, subject string) (NativeReleaseFloor, bool, error)
	// Account is the subject's primary mailbox: account, mailbox and primary address.
	Account(issuer, subject string) (NativeAssignment, bool, error)
	// Mailbox resolves a primary or extra mailbox; see nativeAssignments.mailbox.
	Mailbox(id string) (NativeAssignment, nativeLedgerMailbox, bool, error)
	Address(address string) (nativeLedgerAddress, bool, error) // with history
	// Lifecycle is the whole lifecycle record: logouts, sign-ons, directory,
	// events, floors, recovery and release. Each call returns a copy (see
	// lifecycleFile.clone), so a caller's edits reach later reads only by
	// PutLifecycle.
	Lifecycle() (lifecycleFile, error)
	Snapshot() (nativeAssignments, map[string]DirectoryState, error) // cold paths only
	// OwnerMailboxes is the account whose primary mailbox is userID, with its
	// mailboxes and their addresses (history aside); empty when there is none.
	OwnerMailboxes(userID string) (nativeAssignments, error)
	// Mailboxes is every mailbox sorted by ID, Addresses nil: a discovery
	// read (outbox, extra-mailbox polling), never admission.
	Mailboxes() ([]NativeMailbox, error)
	// Passed lists the mailboxes whose hand-over still owes something (nativeLedgerMailbox.Passed).
	Passed() ([]string, error)
	// Logouts is the accepted-logout records alone (the login-time check).
	Logouts() (map[string]LogoutEvent, error)
	// Change is the publication mark for the Cloudflare routing table: it
	// grows with every committed mailbox or address change.
	Change() (int64, error)
	// Check is the whole-store validation (section 4).
	Check() error
}

type authorityWriter interface {
	authorityReader
	// SetInitialized starts every ledger write: the flag precedes the ledger.
	// It refuses after PutLifecycle, which would be written after it.
	SetInitialized() error
	// PutAccount takes the stored ledger key, directoryKey(issuer, subject)
	// for a v2 ledger; a migrating v1 ledger keeps its legacy keys byte for byte.
	PutAccount(key string, a nativeLedgerAccount) error
	PutMailbox(id string, m nativeLedgerMailbox) error
	PutAddress(address string, x nativeLedgerAddress) error
	PutLifecycle(l lifecycleFile) error
	// MarkRoutesPending writes these addresses' routes inactive after the ledger.
	// It needs the ledger: one put in this Update, or the stored one already read.
	MarkRoutesPending(inactive map[string]int64) error
}

func (s *LifecycleStore) authority() authorityStore { return storeAuthority{s} }

// update is one authority write under the directory lock.
func (s *LifecycleStore) update(fn func(authorityWriter) error) error {
	release, err := s.LockDirectory()
	if err != nil {
		return err
	}
	defer release()
	return s.authority().Update(context.Background(), fn)
}

// jsonAuthority serves authority from sso-lifecycle.json and, beside it,
// native-provisioning.json: the v1/v2 files, which only offline stores
// (restore staging, migrate-native) and a fresh install's reads use. A
// transaction reads each file at most once, on first use, so a
// lifecycle-only call never fails on the ledger.
//
// Update writes in persistNative's order, under the caller's flock: the
// initialization flag (at once, so a later failure leaves the fence set),
// then the ledger, then inactive routes, then the lifecycle. A route failure
// skips the lifecycle write, as applyDirectory did.
// ponytail: the ledger written is exactly the records put in this Update, as
// persistNative wrote its whole rendered ledger, so writers put every record
// (writeNative). Reads inside an Update see the committed files, except that
// after PutLifecycle the lifecycle reads (Lifecycle, Directory, Initialized,
// Snapshot's directory) see the put record. Ledger puts are never read back.
//
// loadNative reads the lifecycle bytes before the ledger, so the decoded
// ledger is never older than the lifecycle it is checked against.
type jsonAuthority struct{ path string }

// JSONAuthorityCommitFile is the live-volume commit marker used by jsonAuthority
// to make paired native-provisioning.json and sso-lifecycle.json writes crash-atomic.
// It never crosses backups or restores (excluded at collection, discarded on restore).
const JSONAuthorityCommitFile = ".sso-authority-commit.json"

const jsonAuthorityCommitMACInfo = "kypost:sso:json-authority-commit-mac"

type jsonAuthorityCommit struct {
	PrevLedgerSHA256 string `json:"prevLedgerSha256,omitempty"`
	PrevLifeSHA256   string `json:"prevLifeSha256,omitempty"`
	Ledger           []byte `json:"ledger,omitempty"`
	Life             []byte `json:"life,omitempty"`
	MAC              string `json:"mac,omitempty"`
}

// jsonAuthorityAfterLedgerWriteHook is a test seam called in jsonAuthority.Update
// after native-provisioning.json is persisted and before sso-lifecycle.json is
// persisted, to verify crash/error recovery via the commit marker.
var jsonAuthorityAfterLedgerWriteHook func() error

func fileSHA256Hex(path string) (string, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), true, nil
}

func bytesSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isJSONObject(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' && json.Valid(trimmed)
}

// jsonAuthorityCommitMACKey derives a per-install HMAC key from totp-secret.key
// in SECRET_DIR (outside CONFIG_DIR) mixed with PAIRING_SECRET when configured
// in the environment (outside both the volume and backups). When create is true
// (used by jsonAuthority.Update), it calls LoadOrCreateKey so crash-atomicity
// is always active even before NewServer runs; recovery passes create=false so
// read paths never create key material.
func jsonAuthorityCommitMACKey(create bool) ([]byte, error) {
	keyPath := config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")
	var (
		master []byte
		err    error
	)
	if create {
		master, err = cryptutil.LoadOrCreateKey(keyPath)
	} else {
		master, err = cryptutil.LoadKey(keyPath)
	}
	if err != nil {
		return nil, err
	}
	var salt []byte
	if envSecret := strings.TrimSpace(os.Getenv("PAIRING_SECRET")); envSecret != "" {
		salt = []byte(envSecret)
	}
	return hkdf.Key(sha256.New, master, salt, jsonAuthorityCommitMACInfo, 32)
}

func computeJSONAuthorityCommitMAC(key []byte, lifePath string, rec jsonAuthorityCommit) []byte {
	mac := hmac.New(sha256.New, key)
	writeField := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write(b)
	}
	writeField([]byte(filepath.Clean(lifePath)))
	writeField([]byte(rec.PrevLedgerSHA256))
	writeField([]byte(rec.PrevLifeSHA256))
	writeField(rec.Ledger)
	writeField(rec.Life)
	return mac.Sum(nil)
}

func directoryStateIsAdmin(d DirectoryState) bool {
	return d.Resource != nil && HasAdminRole(d.Resource.Roles)
}

// jsonAuthorityCommitLifecycleMonotonic enforces deliberate fail-closed
// defence-in-depth monotonicity on live-volume recovery: recovery never lowers
// RevokedBefore, never weakens revisions or floors, never drops an existing
// directory fence, and never moves any user to a more permissive state
// (re-enabling an inactive subject or escalating a non-admin to admin).
//
// This rejection of more-permissive transitions (such as a rehire or admin
// promotion) during crash recovery is intentional: crash-marker replay must
// never grant or restore access on its own. If a crash interrupts a rehire or
// promotion between ledger and lifecycle writes, dropping the marker leaves
// the narrower access state intact until KyIdentity's idempotent webhook retry
// re-applies the event and converges both files.
func jsonAuthorityCommitLifecycleMonotonic(cur, next lifecycleFile) bool {
	if cur.NativeProvisioningInitialized && !next.NativeProvisioningInitialized {
		return false
	}
	for k, curDir := range cur.Directory {
		nextDir, ok := next.Directory[k]
		if !ok {
			return false
		}
		if nextDir.Revision < curDir.Revision {
			return false
		}
		if nextDir.RevokedBefore < curDir.RevokedBefore {
			return false
		}
		// Deliberately fail closed on more-permissive transitions; KyIdentity
		// retries interrupted rehire/promotion deliveries idempotently.
		if !curDir.Active && nextDir.Active {
			return false
		}
		if !directoryStateIsAdmin(curDir) && directoryStateIsAdmin(nextDir) {
			return false
		}
	}
	for k, curFloor := range cur.RecoveryFloors {
		if next.RecoveryFloors[k] < curFloor {
			return false
		}
	}
	for k, curFloor := range cur.ReleaseFloors {
		nextFloor, ok := next.ReleaseFloors[k]
		if !ok || nextFloor.Revision < curFloor.Revision {
			return false
		}
		if nextFloor.Revision == curFloor.Revision && !curFloor.Active && nextFloor.Active {
			return false
		}
	}
	return true
}

func removeJSONAuthorityCommit(commitPath string) error {
	if err := os.Remove(commitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fsutil.SyncDir(filepath.Dir(commitPath))
}

func dropJSONAuthorityCommit(commitPath, reason string) error {
	slog.Warn("sso: dropped json authority commit marker", "reason", reason)
	return removeJSONAuthorityCommit(commitPath)
}

// recoverJSONAuthorityCommit finishes an authenticated, monotonic, interrupted
// two-file JSON authority commit on the live volume recorded in
// .sso-authority-commit.json before any reader, retry, or migration inspects
// either file. Markers with a missing/invalid MAC, mismatched pre-images,
// non-monotonic security state, or leftover beside v3 authority are logged and
// deleted without modifying authority files.
func recoverJSONAuthorityCommit(lifePath string) error {
	dir := filepath.Dir(lifePath)
	commitPath := filepath.Join(dir, JSONAuthorityCommitFile)
	raw, err := os.ReadFile(commitPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// v3 authority owns the directory; never let a leftover v2 commit marker
	// overwrite v3 stubs.
	if _, err := os.Lstat(filepath.Join(dir, NativeAuthorityFile)); err == nil {
		return dropJSONAuthorityCommit(commitPath, "v3_present")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ledgerPath := filepath.Join(dir, nativeProvisioningFile)
	if ok, _ := jsonStub(lifePath, lifecycleStubV3); ok {
		return dropJSONAuthorityCommit(commitPath, "v3_stub_present")
	}
	if ok, _ := jsonStub(ledgerPath, ledgerStubV3); ok {
		return dropJSONAuthorityCommit(commitPath, "v3_stub_present")
	}
	var rec jsonAuthorityCommit
	if err := json.Unmarshal(raw, &rec); err != nil || !isJSONObject(rec.Ledger) || !isJSONObject(rec.Life) || rec.MAC == "" {
		return dropJSONAuthorityCommit(commitPath, "malformed")
	}
	macKey, err := jsonAuthorityCommitMACKey(false)
	if err != nil {
		// Fail closed whenever the MAC key cannot be loaded (including
		// os.ErrNotExist, such as an unmounted SECRET_DIR) and keep the marker
		// intact so crash-atomicity is never silently dropped.
		return err
	}
	gotMAC, err := hex.DecodeString(rec.MAC)
	if err != nil || !hmac.Equal(gotMAC, computeJSONAuthorityCommitMAC(macKey, lifePath, rec)) {
		return dropJSONAuthorityCommit(commitPath, "mac_invalid")
	}
	diskLedgerHash, ledgerExists, err := fileSHA256Hex(ledgerPath)
	if err != nil {
		return err
	}
	diskLifeHash, lifeExists, err := fileSHA256Hex(lifePath)
	if err != nil {
		return err
	}
	postLedgerHash := bytesSHA256Hex(rec.Ledger)
	postLifeHash := bytesSHA256Hex(rec.Life)
	matchesPreOrPost := func(diskHash string, diskExists bool, prevHash, postHash string) bool {
		if diskExists && diskHash == postHash {
			return true
		}
		if prevHash == "" {
			return !diskExists
		}
		return diskExists && diskHash == prevHash
	}
	if !matchesPreOrPost(diskLedgerHash, ledgerExists, rec.PrevLedgerSHA256, postLedgerHash) ||
		!matchesPreOrPost(diskLifeHash, lifeExists, rec.PrevLifeSHA256, postLifeHash) {
		return dropJSONAuthorityCommit(commitPath, "stale_preimage")
	}
	var nextLife lifecycleFile
	if err := decodeLifecycle(rec.Life, &nextLife); err != nil {
		return dropJSONAuthorityCommit(commitPath, "invalid_lifecycle")
	}
	if lifeExists {
		curRaw, err := os.ReadFile(lifePath)
		if err != nil {
			return err
		}
		var curLife lifecycleFile
		if err := decodeLifecycle(curRaw, &curLife); err != nil {
			return dropJSONAuthorityCommit(commitPath, "unreadable_current_lifecycle")
		}
		if !jsonAuthorityCommitLifecycleMonotonic(curLife, nextLife) {
			return dropJSONAuthorityCommit(commitPath, "non_monotonic")
		}
	}
	if !ledgerExists || diskLedgerHash != postLedgerHash {
		if err := fsutil.AtomicWriteFile(ledgerPath, rec.Ledger, 0o600); err != nil {
			return err
		}
	}
	if !lifeExists || diskLifeHash != postLifeHash {
		if err := fsutil.AtomicWriteFile(lifePath, rec.Life, 0o600); err != nil {
			return err
		}
	}
	return removeJSONAuthorityCommit(commitPath)
}

type jsonAuthorityTx struct {
	path string

	lifeRead, lifeAbsent bool
	lifeRaw              []byte
	lifeReadErr          error

	lifeLoaded bool
	life       lifecycleFile
	lifeErr    error

	ledgerRead, ledgerExists bool
	ledgerRaw                []byte
	ledgerErr                error

	nativeLoaded bool
	native       nativeAssignments
	nativeErr    error

	ledger    *nativeLedger
	routes    bool
	inactive  map[string]int64
	lifeDirty bool
}

func (a jsonAuthority) View(_ context.Context, fn func(authorityReader) error) error {
	if err := recoverJSONAuthorityCommit(a.path); err != nil {
		return err
	}
	return fn(&jsonAuthorityTx{path: a.path})
}

func (a jsonAuthority) Update(ctx context.Context, fn func(authorityWriter) error) error {
	if err := recoverJSONAuthorityCommit(a.path); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t := &jsonAuthorityTx{path: a.path}
	if err := fn(t); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ledgerPath := filepath.Join(filepath.Dir(a.path), nativeProvisioningFile)
	if t.ledger != nil && t.lifeDirty {
		ledgerBytes, err := json.MarshalIndent(*t.ledger, "", "  ")
		if err != nil {
			return err
		}
		lifeBytes, err := json.MarshalIndent(t.life, "", "  ")
		if err != nil {
			return err
		}
		if t.routes {
			root := ""
			for _, m := range t.ledger.Mailboxes {
				root = m.StateRoot // all mailboxes share it
			}
			if err := deactivateRoutes(root, t.inactive); err != nil {
				if lerr := fsutil.AtomicWriteFile(ledgerPath, ledgerBytes, 0o600); lerr != nil {
					return lerr
				}
				return err
			}
		}
		commitPath := filepath.Join(filepath.Dir(a.path), JSONAuthorityCommitFile)
		macKey, err := jsonAuthorityCommitMACKey(true)
		if err != nil {
			return err
		}
		prevLedgerHash, _, err := fileSHA256Hex(ledgerPath)
		if err != nil {
			return err
		}
		prevLifeHash, _, err := fileSHA256Hex(a.path)
		if err != nil {
			return err
		}
		rec := jsonAuthorityCommit{
			PrevLedgerSHA256: prevLedgerHash,
			PrevLifeSHA256:   prevLifeHash,
			Ledger:           ledgerBytes,
			Life:             lifeBytes,
		}
		rec.MAC = hex.EncodeToString(computeJSONAuthorityCommitMAC(macKey, a.path, rec))
		if err := fsutil.PersistJSONFile(commitPath, rec); err != nil {
			return err
		}
		if err := fsutil.AtomicWriteFile(ledgerPath, ledgerBytes, 0o600); err != nil {
			return err
		}
		if jsonAuthorityAfterLedgerWriteHook != nil {
			if err := jsonAuthorityAfterLedgerWriteHook(); err != nil {
				return err
			}
		}
		if err := fsutil.AtomicWriteFile(a.path, lifeBytes, 0o600); err != nil {
			return err
		}
		return removeJSONAuthorityCommit(commitPath)
	}
	if t.ledger != nil {
		if err := fsutil.PersistJSONFile(ledgerPath, *t.ledger); err != nil {
			return err
		}
	}
	if t.routes {
		l := t.ledger
		if l == nil {
			l = &t.native.stored
		}
		root := ""
		for _, m := range l.Mailboxes {
			root = m.StateRoot // all mailboxes share it
		}
		if err := deactivateRoutes(root, t.inactive); err != nil {
			return err
		}
	}
	if t.lifeDirty {
		return fsutil.PersistJSONFile(a.path, t.life)
	}
	return nil
}

func (t *jsonAuthorityTx) readLifecycle() error {
	if !t.lifeRead {
		t.lifeRead = true
		t.lifeRaw, t.lifeReadErr = os.ReadFile(t.path)
		if errors.Is(t.lifeReadErr, os.ErrNotExist) {
			t.lifeAbsent, t.lifeReadErr = true, nil
		}
	}
	return t.lifeReadErr
}

// Lifecycle decodes the whole file as LifecycleStore.load always did, once,
// and hands out copies.
func (t *jsonAuthorityTx) Lifecycle() (lifecycleFile, error) {
	if !t.lifeLoaded {
		t.lifeLoaded = true
		f := lifecycleFile{}
		err := t.readLifecycle()
		if err == nil && !t.lifeAbsent {
			err = decodeLifecycle(t.lifeRaw, &f)
		}
		f.ensureMaps()
		t.life, t.lifeErr = f, err
	}
	return t.life.clone(), t.lifeErr
}

func (t *jsonAuthorityTx) Initialized() (bool, error) {
	life, err := t.Lifecycle()
	return life.NativeProvisioningInitialized, err
}

func (t *jsonAuthorityTx) Directory(issuer, subject string) (DirectoryState, bool, error) {
	life, err := t.Lifecycle()
	d, ok := life.Directory[directoryKey(issuer, subject)]
	return d, ok, err
}

func (t *jsonAuthorityTx) ReleaseFloor(issuer, subject string) (NativeReleaseFloor, bool, error) {
	life, err := t.Lifecycle()
	floor, ok := life.ReleaseFloors[directoryKey(issuer, subject)]
	return floor, ok, err
}

// readLedger is the format check and the ledger bytes it read.
func (t *jsonAuthorityTx) readLedger() error {
	if !t.ledgerRead {
		t.ledgerRead = true
		t.ledgerRaw, t.ledgerExists, t.ledgerErr = v2NativeFormat(filepath.Dir(t.path))
	}
	return t.ledgerErr
}

// loadNative is the old LifecycleStore.loadNative. It reads the lifecycle
// bytes, then the ledger once, and reports errors in the old order: format,
// lifecycle, ledger.
func (t *jsonAuthorityTx) loadNative() (nativeAssignments, error) {
	if !t.nativeLoaded {
		t.nativeLoaded = true
		_ = t.readLifecycle() // its error is reported by Lifecycle below
		if t.nativeErr = t.readLedger(); t.nativeErr == nil {
			var life lifecycleFile
			if life, t.nativeErr = t.Lifecycle(); t.nativeErr == nil {
				readErr := error(nil)
				if !t.ledgerExists {
					readErr = os.ErrNotExist
				}
				t.native, _, t.nativeErr = decodeNativeLedger(t.ledgerRaw, readErr, life, false)
			}
		}
	}
	return t.native, t.nativeErr
}

func (t *jsonAuthorityTx) Account(issuer, subject string) (NativeAssignment, bool, error) {
	f, err := t.loadNative()
	a, ok := f.Accounts[directoryKey(issuer, subject)]
	return a, ok, err
}

func (t *jsonAuthorityTx) Mailbox(id string) (NativeAssignment, nativeLedgerMailbox, bool, error) {
	f, err := t.loadNative()
	if err != nil {
		return NativeAssignment{}, nativeLedgerMailbox{}, false, err
	}
	a, m, ok := f.mailbox(id)
	return a, m, ok, nil
}

func (t *jsonAuthorityTx) Address(address string) (nativeLedgerAddress, bool, error) {
	f, err := t.loadNative()
	x, ok := f.stored.Addresses[address]
	return x, ok, err
}

// Snapshot copies the maps, so a caller's edits reach the files only by puts.
func (t *jsonAuthorityTx) Snapshot() (nativeAssignments, map[string]DirectoryState, error) {
	f, err := t.loadNative()
	f.Accounts = maps.Clone(f.Accounts)
	f.stored.Accounts = maps.Clone(f.stored.Accounts)
	f.stored.Mailboxes = maps.Clone(f.stored.Mailboxes)
	f.stored.Addresses = maps.Clone(f.stored.Addresses)
	return f, maps.Clone(t.life.Directory), err
}

func (t *jsonAuthorityTx) OwnerMailboxes(string) (nativeAssignments, error) { return t.loadNative() }

func (t *jsonAuthorityTx) Mailboxes() ([]NativeMailbox, error) {
	f, err := t.loadNative()
	if err != nil {
		return nil, err
	}
	mailboxes := nativeMailboxes(f, func(string) bool { return true })
	for i := range mailboxes {
		mailboxes[i].Addresses = nil
	}
	return mailboxes, nil
}

// Passed: the JSON ledger has no hand-overs.
func (t *jsonAuthorityTx) Passed() ([]string, error) { return nil, nil }

func (t *jsonAuthorityTx) Change() (int64, error) { return 0, nil }

func (t *jsonAuthorityTx) Logouts() (map[string]LogoutEvent, error) {
	life, err := t.Lifecycle()
	return life.Logouts, err
}

func (t *jsonAuthorityTx) Check() error {
	_, err := t.loadNative()
	return err
}

// errAuthorityOrder is a writer calling the transaction out of its order.
var errAuthorityOrder = errors.New("sso: authority transaction used out of order")

func (t *jsonAuthorityTx) SetInitialized() error {
	if t.lifeDirty {
		return errAuthorityOrder // the flag would be written before the put lifecycle
	}
	life, err := t.Lifecycle()
	if err != nil {
		return err
	}
	if t.ledger == nil {
		t.ledger = &nativeLedger{Version: 2, AddressGenerations: true, Accounts: map[string]nativeLedgerAccount{}, Mailboxes: map[string]nativeLedgerMailbox{}, Addresses: map[string]nativeLedgerAddress{}}
	}
	if life.NativeProvisioningInitialized {
		return nil
	}
	t.life.NativeProvisioningInitialized = true
	// Write the file as read plus the flag, never edits not yet put.
	fresh := lifecycleFile{}
	if !t.lifeAbsent {
		if err = decodeLifecycle(t.lifeRaw, &fresh); err != nil {
			return err
		}
	}
	fresh.ensureMaps()
	fresh.NativeProvisioningInitialized = true
	return fsutil.PersistJSONFile(t.path, fresh)
}

func (t *jsonAuthorityTx) pending() (*nativeLedger, error) {
	if t.ledger == nil {
		return nil, ErrNativeProvisioning // a ledger write starts with SetInitialized
	}
	return t.ledger, nil
}

func (t *jsonAuthorityTx) PutAccount(key string, a nativeLedgerAccount) error {
	l, err := t.pending()
	if err == nil {
		l.Accounts[key] = a
	}
	return err
}

func (t *jsonAuthorityTx) PutMailbox(id string, m nativeLedgerMailbox) error {
	l, err := t.pending()
	if err == nil {
		l.Mailboxes[id] = m
	}
	return err
}

func (t *jsonAuthorityTx) PutAddress(address string, x nativeLedgerAddress) error {
	l, err := t.pending()
	if err == nil {
		l.Addresses[address] = x
	}
	return err
}

// PutLifecycle replaces the whole record, flag included, as the old writers did.
func (t *jsonAuthorityTx) PutLifecycle(l lifecycleFile) error {
	t.lifeRead, t.lifeLoaded, t.lifeErr = true, true, nil
	t.life, t.lifeDirty = l.clone(), true
	return nil
}

func (t *jsonAuthorityTx) MarkRoutesPending(inactive map[string]int64) error {
	if t.ledger == nil && (!t.nativeLoaded || t.nativeErr != nil) {
		return errAuthorityOrder // no ledger to find the routes' state root in
	}
	t.routes, t.inactive = true, inactive
	return nil
}
