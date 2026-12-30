package mailbox

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

var ErrPreparation = errors.New("native account preparation conflicts with existing state; preserve account data and reconcile provisioning")

const preparationFile = "native-mailbox.json"

type preparedAccount struct {
	Owner   Owner  `json:"owner"`
	Address string `json:"address"`
	Limits  Limits `json:"limits"`
	Source  string `json:"source"`
}

// PrepareAccount creates storage only, never routing or ready-to-receive state.
// The caller must prove a NEW local account's verified issuer/subject ownership,
// domain authority and unique primary address. It is not an account migration.
// Publication atomically includes an empty mailbox and prebound account state;
// retry validates existing files without adopting legacy/recreated databases.
func PrepareAccount(stateRoot string, owner Owner, address string, limits Limits) (string, error) {
	return PrepareAccountContext(context.Background(), stateRoot, owner, address, limits)
}

// PrepareAccountContext cancels lock contention and checks cancellation before
// publication. Blocking disk calls remain a separate deployment qualification.
func PrepareAccountContext(ctx context.Context, stateRoot string, owner Owner, address string, limits Limits) (string, error) {
	return prepareAccountContext(ctx, filepath.Join(stateRoot, "users"), owner, address, limits, true, publishPreparedAccount)
}

// PrepareAccountStorageContext builds the storage of an account that does not exist yet. In
// table mode both schemas stay pending, so no open and no backup finds them, and a repeated
// call builds them anew: nobody has used them. FinishAccountContext makes them usable once
// the accounts row is committed. In file mode it behaves identically to PrepareAccountContext.
func PrepareAccountStorageContext(ctx context.Context, stateRoot string, owner Owner, address string, limits Limits) (string, error) {
	return prepareAccountContext(ctx, filepath.Join(stateRoot, "users"), owner, address, limits, false, publishPreparedAccount)
}

// FinishAccountContext makes the storage of an account that exists usable: in table mode it
// settles the schemas and writes native-mailbox.json, in file mode there is nothing left to
// do but the check. source is the account's own; storage with another one, or none, is an
// error and never built, because the account's mail may have been in it.
func FinishAccountContext(ctx context.Context, stateRoot string, owner Owner, address string, limits Limits, source string) (string, error) {
	if !fsutil.SafePathComponent(owner.Mailbox) || source == "" {
		return "", ErrPreparation
	}
	target := filepath.Join(stateRoot, "users", owner.Mailbox)
	doc := vol.OpenDocument(filepath.Join(target, preparationFile))
	if !dbbackend.Postgres() || !doc.IsTable() {
		got, err := ValidatePreparedAccount(stateRoot, owner, address, limits)
		if err == nil && got != source {
			err = ErrPreparation
		}
		return got, err
	}
	ctx, release, err := vol.Lock(ctx, target, vol.FenceMailbox+owner.Mailbox, vol.Exclusive)
	if err != nil {
		return "", err
	}
	defer release()
	_, err = doc.Read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	published := err == nil
	org, shared, err := ownerTenant(ctx, owner)
	if err != nil {
		return "", err
	}
	if !shared {
		if err = dbbackend.Settle(ctx, preparedTargets(target)...); err != nil {
			return "", err
		}
	}
	var got string
	switch {
	case published:
		got, err = preparedSource(target, owner, address, limits)
	case shared:
		got, err = preparedShared(ctx, org, owner, limits)
	default:
		got, err = validatePreparedDatabases(target, owner, limits)
	}
	if err != nil {
		return "", err
	}
	if got != source {
		return "", ErrPreparation
	}
	if !published {
		if err = vol.PersistJSON(doc, preparedAccount{owner, address, limits, source}); err != nil {
			return "", fmt.Errorf("%w: %v", ErrPreparation, err)
		}
	}
	return source, ctx.Err()
}

// preparedTargets are the databases of the mailbox directory target.
func preparedTargets(target string) []string {
	return []string{filepath.Join(target, "state.db"), filepath.Join(target, "mailbox", "mailbox.db")}
}

// PrepareMailboxContext prepares a mailbox under parent ($STATE_DIR/mailboxes
// for extra mailboxes). Its state.db is created like an account's but holds
// mail state only; callers never write device or notification rows to it.
func PrepareMailboxContext(ctx context.Context, parent string, owner Owner, address string, limits Limits) (string, error) {
	return prepareAccountContext(ctx, parent, owner, address, limits, true, publishPreparedAccount)
}

// root is the parent directory the mailbox is published into.
func prepareAccountContext(ctx context.Context, root string, owner Owner, address string, limits Limits, writeManifest bool, publish func(string, string) error) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	a, err := mail.ParseAddress(address)
	if !fsutil.SafePathComponent(owner.Mailbox) || err != nil || a.Address != address {
		return "", ErrPreparation
	}
	target := filepath.Join(root, owner.Mailbox)
	if org, shared, err := ownerTenant(ctx, owner); err != nil {
		return "", err
	} else if shared {
		return prepareAccountShared(ctx, root, org, owner, address, limits, writeManifest)
	}
	if doc := vol.OpenDocument(filepath.Join(target, preparationFile)); dbbackend.Postgres() && doc.IsTable() {
		return prepareAccountTable(ctx, root, target, doc, owner, address, limits, writeManifest)
	}
	if err = os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	ctx, release, err := vol.Lock(ctx, target, vol.FenceMailbox+owner.Mailbox, vol.Exclusive)
	if err != nil {
		return "", err
	}
	defer release()
	if _, err = os.Lstat(target); err == nil {
		if dbbackend.Postgres() {
			// A published directory is complete: settle what a crash left pending.
			if err = dbbackend.Settle(ctx, preparedTargets(target)...); err != nil {
				return "", err
			}
		}
		return preparedSource(target, owner, address, limits)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// A crash leaves the stage behind: empty-mail preparation, never a live mailbox.
	// sso.SweepAbandonedStages removes it.
	stage, err := os.MkdirTemp(root, stagePrefix)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if dbbackend.Postgres() {
		// The stage's schemas, unless published under the target's names.
		defer func() { _ = dbbackend.Remove(context.WithoutCancel(ctx), stage) }()
	}
	store, err := Open(filepath.Join(stage, "mailbox"), owner, limits)
	if err != nil {
		return "", err
	}
	client, err := NewClient(store, address)
	if err != nil {
		_ = store.Close()
		return "", err
	}
	source := client.MailSourceIdentity()
	if err = store.Close(); err != nil {
		return "", err
	}
	account := filepath.Join(stage, "account")
	st, err := state.NewNative(account, source)
	if err != nil {
		return "", err
	}
	if err = st.Close(); err != nil {
		return "", err
	}
	if err = os.Rename(filepath.Join(stage, "mailbox"), filepath.Join(account, "mailbox")); err != nil {
		return "", err
	}
	for _, path := range []string{filepath.Join(account, "state.db"), filepath.Join(account, "mailbox", "mailbox.db")} {
		if dbbackend.Postgres() {
			break
		}
		file, e := os.Open(path)
		if e != nil {
			return "", e
		}
		e = fsutil.Sync(file)
		closeErr := file.Close()
		if e != nil {
			return "", e
		}
		if closeErr != nil {
			return "", closeErr
		}
	}
	if err = fsutil.PersistJSONFile(filepath.Join(account, preparationFile), preparedAccount{owner, address, limits, source}); err != nil {
		return "", err
	}
	if err = fsutil.SyncDir(account); err != nil {
		return "", err
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if dbbackend.Postgres() {
		// The schemas move to the target's names, pending, in one transaction; the
		// directory is published; then they settle. A crash before publication leaves
		// pending schemas the next attempt replaces, one after it a published directory
		// whose retry settles them (preparedSource), as a published SQLite directory is
		// complete.
		targets := preparedTargets(target)
		err = dbbackend.Stage(ctx, map[string]string{
			filepath.Join(stage, "account", "state.db"):   targets[0],
			filepath.Join(stage, "mailbox", "mailbox.db"): targets[1],
		}, nil, publishSchemasStep)
		if err == nil {
			if err = publish(account, target); err != nil {
				err = errors.Join(err, dbbackend.Unstage(context.WithoutCancel(ctx), nil, targets...))
			} else {
				err = dbbackend.Settle(context.WithoutCancel(ctx), targets...)
			}
		}
	} else {
		err = publish(account, target)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPreparation, err)
	}
	if err = fsutil.SyncDir(root); err != nil {
		return "", err
	}
	return source, nil
}

// prepareAccountTable publishes a mailbox in table mode: schemas are created under a
// logical stage prefix, staged under the target names, published by writing
// native-mailbox.json to the documents table, and settled. Nothing is created on disk.
// When writeManifest is false (AllocateNativeAccount before the accounts row commits), the
// schemas stay pending and FinishAccountContext does the rest. A pending leftover is
// replaced; settled schemas without a manifest, as earlier versions left them, are reused.
func prepareAccountTable(ctx context.Context, root, target string, doc *vol.Document, owner Owner, address string, limits Limits, writeManifest bool) (string, error) {
	ctx, release, err := vol.Lock(ctx, target, vol.FenceMailbox+owner.Mailbox, vol.Exclusive)
	if err != nil {
		return "", err
	}
	defer release()
	targets := preparedTargets(target)
	if _, err = doc.Read(); err == nil {
		if err = dbbackend.Settle(ctx, targets...); err != nil {
			return "", err
		}
		return preparedSource(target, owner, address, limits)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if source, valErr := validatePreparedDatabases(target, owner, limits); valErr == nil {
		if writeManifest {
			if err = vol.PersistJSON(doc, preparedAccount{owner, address, limits, source}); err != nil {
				return "", fmt.Errorf("%w: %v", ErrPreparation, err)
			}
		}
		return source, nil
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", err
	}
	stage := filepath.Join(root, stagePrefix+id)
	defer func() { _ = dbbackend.Remove(context.WithoutCancel(ctx), stage) }()
	store, err := Open(filepath.Join(stage, "mailbox"), owner, limits)
	if err != nil {
		return "", err
	}
	client, err := NewClient(store, address)
	if err != nil {
		_ = store.Close()
		return "", err
	}
	source := client.MailSourceIdentity()
	if err = store.Close(); err != nil {
		return "", err
	}
	account := filepath.Join(stage, "account")
	st, err := state.NewNative(account, source)
	if err != nil {
		return "", err
	}
	if err = st.Close(); err != nil {
		return "", err
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	var guard dbbackend.DropGuard
	if filepath.Base(root) == "users" {
		guard = noAccount(filepath.Dir(root), owner.Mailbox)
	}
	err = dbbackend.Stage(ctx, map[string]string{
		filepath.Join(stage, "account", "state.db"):   targets[0],
		filepath.Join(stage, "mailbox", "mailbox.db"): targets[1],
	}, guard, publishSchemasStep)
	if err == nil && writeManifest {
		if err = vol.PersistJSON(doc, preparedAccount{owner, address, limits, source}); err != nil {
			err = errors.Join(err, dbbackend.Unstage(context.WithoutCancel(ctx), guard, targets...))
		} else {
			err = dbbackend.Settle(context.WithoutCancel(ctx), targets...)
		}
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPreparation, err)
	}
	return source, nil
}

// prepareAccountShared is prepareAccountTable serving shared_v2: the
// mailbox's rows commit in one transaction (PrepareShared), so nothing is
// staged, and a retry after a crash finds them or creates them. Without
// writeManifest FinishAccountContext publishes them once the account exists.
func prepareAccountShared(ctx context.Context, root, org string, owner Owner, address string, limits Limits, writeManifest bool) (string, error) {
	target := filepath.Join(root, owner.Mailbox)
	doc := vol.OpenDocument(filepath.Join(target, preparationFile))
	if !doc.IsTable() {
		return "", fmt.Errorf("%w: the shared_v2 layout keeps volume documents in tables", ErrPreparation)
	}
	ctx, release, err := vol.Lock(ctx, target, vol.FenceMailbox+owner.Mailbox, vol.Exclusive)
	if err != nil {
		return "", err
	}
	defer release()
	if _, err = doc.Read(); err == nil {
		// Published: its rows exist or are lost, and lost mail is never replaced by an empty mailbox.
		return preparedSource(target, owner, address, limits)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	primary := filepath.Base(root) == "users"
	source, err := PrepareShared(ctx, org, owner, limits, primary)
	if errors.Is(err, ErrPreparation) && !writeManifest {
		// No account exists yet, so an earlier attempt's mailbox is unused and takes today's limits.
		wrote, convergeErr := ConvergeLimitsShared(ctx, org, owner, limits)
		if convergeErr != nil {
			return "", convergeErr
		}
		if wrote {
			source, err = PrepareShared(ctx, org, owner, limits, primary)
		}
	}
	if err != nil || !writeManifest {
		return source, err
	}
	if err = vol.PersistJSON(doc, preparedAccount{owner, address, limits, source}); err != nil {
		return "", fmt.Errorf("%w: %v", ErrPreparation, err)
	}
	return source, nil
}

// stagePrefix starts the name of every preparation's private directory.
const stagePrefix = ".native-prepare-"

// Stages lists the preparation stages under parent, directories and schemas alike. One
// exists while its preparation runs, or after a crash.
func Stages(ctx context.Context, parent string) ([]string, error) {
	names := map[string]bool{}
	entries, err := os.ReadDir(parent)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagePrefix) {
			names[e.Name()] = true
		}
	}
	if dbbackend.Postgres() {
		held, err := dbbackend.DirsUnder(ctx, parent, stagePrefix)
		if err != nil {
			return nil, err
		}
		for _, name := range held {
			names[name] = true
		}
	}
	out := make([]string, 0, len(names))
	for _, name := range slices.Sorted(maps.Keys(names)) {
		out = append(out, filepath.Join(parent, name))
	}
	return out, nil
}

// RemoveStage deletes one of Stages. The caller excludes running preparations; ctx is the
// one its fence gave it.
func RemoveStage(ctx context.Context, stage string) error {
	if !strings.HasPrefix(filepath.Base(stage), stagePrefix) {
		return ErrPreparation
	}
	return removePreparation(ctx, stage)
}

// HasPreparation reports whether any storage of account id exists, published or not. An
// error means unknown, never none. Serving shared_v2 there is none to discard: what an
// attempt left behind is an empty mailbox's rows, which the next one takes over.
func HasPreparation(stateRoot, id string) (bool, error) {
	target := filepath.Join(stateRoot, "users", id)
	if _, err := os.Lstat(target); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if !dbbackend.Postgres() {
		return false, nil
	}
	for _, path := range preparedTargets(target) {
		if found, err := dbbackend.Exists(path); err != nil || found {
			return found, err
		}
	}
	return false, nil
}

// DiscardPreparation deletes the storage of account id. The caller proves that no account
// has the ID, that no source was ever acknowledged for it (so no mail reached it), and that
// no preparation runs. In table mode that proof may be out of date by the time this deletes,
// so only pending schemas go, and the deleting transaction asks for the account once more.
func DiscardPreparation(ctx context.Context, stateRoot, id string) error {
	if !fsutil.SafePathComponent(id) {
		return ErrPreparation
	}
	target := filepath.Join(stateRoot, "users", id)
	ctx, release, err := vol.Lock(ctx, target, vol.FenceMailbox+id, vol.Exclusive)
	if err != nil {
		return err
	}
	defer release()
	if dbbackend.Postgres() && vol.OpenDocument(filepath.Join(target, preparationFile)).IsTable() {
		return dbbackend.Unstage(ctx, noAccount(stateRoot, id), preparedTargets(target)...)
	}
	return removePreparation(ctx, target)
}

// noAccount refuses to drop storage once an account has id (table mode).
// users.Store.HoldPreparedStorage is the account transaction's side.
func noAccount(stateRoot, id string) dbbackend.DropGuard {
	return func(ctx context.Context, tx *sql.Tx) error {
		schema, _, err := dbbackend.SchemaName(filepath.Join(stateRoot, volumes.File))
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+dbbackend.QuoteIdent(schema)+`.accounts WHERE id=?`, id).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("%w: the storage has an account", ErrPreparation)
		}
		return nil
	}
}

func removePreparation(ctx context.Context, dir string) error {
	if dbbackend.Postgres() {
		if err := dbbackend.Remove(ctx, dir); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// validatePreparedDatabases opens existing settled state.db and mailbox.db read-only
// and verifies their schema, owner, limits, namespace, reference generation and source
// binding, without reading native-mailbox.json.
func validatePreparedDatabases(dir string, owner Owner, limits Limits) (string, error) {
	stateDB, _, err := openHeld(context.Background(), filepath.Join(dir, "state.db"))
	if err != nil {
		return "", err
	}
	defer stateDB.Close()
	mailDB, _, err := openHeld(context.Background(), filepath.Join(dir, "mailbox", "mailbox.db"))
	if err != nil {
		return "", err
	}
	defer mailDB.Close()
	var source string
	var storedOwner Owner
	var namespace string
	if stateDB.pg && mailDB.pg {
		if source, err = checkPreparedStatePG(context.Background(), stateDB); err != nil {
			return "", ErrPreparation
		}
		if storedOwner, namespace, err = checkPreparedMailPG(context.Background(), mailDB, owner, limits); err != nil {
			return "", ErrPreparation
		}
	} else {
		var tables int
		if e := stateDB.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('backup_audit','meta','processed','decisions','notifications','native_devices','pull_notifications','deferrals','sorter_predictions','sorter_corrections')").Scan(&tables); e != nil || tables != 10 {
			return "", ErrPreparation
		}
		if err = stateDB.QueryRow("SELECT value FROM meta WHERE key='mail_source'").Scan(&source); err != nil || source == "" {
			return "", ErrPreparation
		}
		if err = mailDB.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('identity','namespace','incoming_replacements','folders','labels','messages','receipts','changes','usage')").Scan(&tables); err != nil || tables != 9 {
			return "", ErrPreparation
		}
		var storedLimits Limits
		if err = mailDB.QueryRow("SELECT issuer,subject,mailbox,message_bytes,payload_bytes,records FROM identity WHERE id=1").Scan(&storedOwner.Issuer, &storedOwner.Subject, &storedOwner.Mailbox, &storedLimits.MessageBytes, &storedLimits.PayloadBytes, &storedLimits.Records); err != nil || storedOwner != owner || storedLimits != limits {
			return "", ErrPreparation
		}
		if err = mailDB.QueryRow("SELECT token FROM namespace WHERE id=1").Scan(&namespace); err != nil || namespace == "" {
			return "", ErrPreparation
		}
		if _, err = referenceGenerationOn(mailDB, mailDB.pg); err != nil {
			return "", ErrPreparation
		}
	}
	client := &Client{store: &Store{owner: storedOwner, namespace: namespace}}
	if client.MailSourceIdentity() != source {
		return "", ErrPreparation
	}
	return source, nil
}

// publishSchemasStep runs before the Postgres publication commits; tests fail it.
var publishSchemasStep = func() error { return nil }

// ValidatePreparedAccount checks published preparation without recreating any
// missing state. A provisioner with an acknowledged source must use this on
// repair; PrepareAccount would legitimately create a new directory if absent.
func ValidatePreparedAccount(stateRoot string, owner Owner, address string, limits Limits) (string, error) {
	if !fsutil.SafePathComponent(owner.Mailbox) {
		return "", ErrPreparation
	}
	return ValidatePreparedMailbox(filepath.Join(stateRoot, "users"), owner, address, limits)
}

// ValidatePreparedMailbox is ValidatePreparedAccount under an explicit parent.
func ValidatePreparedMailbox(parent string, owner Owner, address string, limits Limits) (string, error) {
	if !fsutil.SafePathComponent(owner.Mailbox) {
		return "", ErrPreparation
	}
	return preparedSource(filepath.Join(parent, owner.Mailbox), owner, address, limits)
}

// Check before any constructor: constructors create missing schemas/identities.
// Read-only opens reject incomplete state without silently initializing it.
func preparedSource(dir string, owner Owner, address string, limits Limits) (string, error) {
	p := &Prepared{dir: dir}
	defer p.Close()
	source, err := p.check(context.Background(), owner, address, limits)
	if err != nil {
		return "", err
	}
	// A successful retry also repairs a lost acknowledgement of the parent sync.
	if !vol.OpenDocument(filepath.Join(dir, preparationFile)).IsTable() {
		if err = fsutil.SyncDir(filepath.Dir(dir)); err != nil {
			return "", err
		}
	}
	return source, nil
}

// Prepared keeps a prepared mailbox's state.db and mailbox.db open read-only,
// so per-operation admission re-runs every preparation check on these handles
// instead of reopening both databases. Each check also requires both paths to
// still name the files the handles opened.
type Prepared struct {
	mu                  sync.Mutex // an open client's checks run concurrently under a shared fence
	dir                 string
	state, mail         *heldDB
	stateFile, mailFile os.FileInfo
	// The last native-mailbox.json bytes decoded and their decoding; a check
	// decodes again only when the bytes it reads differ. Guarded by mu.
	raw     []byte
	decoded preparedAccount
	// Guarded by heldAdmissions: the last pooled admission, for the idle
	// close, and the admissions checking p now plus open clients holding it.
	used  time.Time
	users int
}

// ValidatePreparedMailbox is the package function; for p's own mailbox it
// reuses p's handles. A nil p or another mailbox uses checkHeld.
func (p *Prepared) ValidatePreparedMailbox(ctx context.Context, parent string, owner Owner, address string, limits Limits) (string, error) {
	dir, err := filepath.Abs(filepath.Join(parent, owner.Mailbox))
	if err != nil || !fsutil.SafePathComponent(owner.Mailbox) {
		return ValidatePreparedMailbox(parent, owner, address, limits)
	}
	if p != nil && dir == p.dir {
		source, err := p.check(ctx, owner, address, limits)
		heldAdmissions.Lock()
		if heldAdmissions.m[dir] == p { // a client's check keeps its pool entry fresh, or evicts it
			if err != nil {
				delete(heldAdmissions.m, dir)
			} else {
				p.used = time.Now()
			}
		}
		heldAdmissions.Unlock()
		return source, err
	}
	return checkHeld(ctx, dir, owner, address, limits)
}

// MaxHeldAdmissions is the bound the api and daemon pass to
// HoldAdmissionHandles: a quarter of this process's memory limit at 512 KiB a
// mailbox. A held mailbox measured about 420 KiB and 6 descriptors; past the
// bound a mailbox reopens and re-parses both databases on every admission,
// which took a quarter of the api's CPU at 2,000 accounts with 1,024 held.
func MaxHeldAdmissions() int { return heldBound(memoryLimit()) }

// heldBound keeps at least 1,024 (a 2 GiB limit) and at most 32,768, about
// 200,000 descriptors (Go raises the soft descriptor limit to the hard one).
func heldBound(limit int) int { return min(max(limit/4/(512<<10), 1024), 32768) }

// LimitMemory makes the garbage collector work harder once this process uses three quarters of
// its container's memory limit. Without it the heap may grow to twice what is in use, and a few
// large messages read at once end a busy server that has 512 MiB. GOMEMLIMIT overrides it.
func LimitMemory() {
	if n := cgroupLimit(); n > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(int64(n) / 4 * 3)
	}
}

// cgroupLimit is this process's cgroup v2 memory.max in bytes, 0 without one.
func cgroupLimit() int {
	raw, _ := os.ReadFile("/proc/self/cgroup")
	for line := range strings.Lines(string(raw)) {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			limit, _ := os.ReadFile(filepath.Join("/sys/fs/cgroup", path, "memory.max"))
			if n, err := strconv.Atoi(strings.TrimSpace(string(limit))); err == nil {
				return n
			}
		}
	}
	return 0
}

// memoryLimit is cgroupLimit, else the machine's memory, in bytes; 0 if neither can be read.
func memoryLimit() int {
	if n := cgroupLimit(); n > 0 {
		return n
	}
	raw, _ := os.ReadFile("/proc/meminfo")
	var kib int
	_, _ = fmt.Sscanf(string(raw), "MemTotal: %d kB", &kib)
	return kib << 10
}

// heldIdle closes a held mailbox after 5–10 minutes without an admission:
// longer than a scan interval (90 s by default), short enough that an
// offboarded mailbox's deleted files are released.
const heldIdle = 5 * time.Minute

// heldAdmissions holds Prepared handles between admissions, one per mailbox.
// Admissions without a client and clients opened while it is held share it
// (checks serialize on its mu). A passed check keeps it, a refused one drops
// it; it closes once it is out of the map and no admission or client uses it.
var heldAdmissions = struct {
	sync.Mutex
	max   int
	m     map[string]*Prepared
	timer *time.Timer
}{m: map[string]*Prepared{}}

// HoldAdmissionHandles lets this process hold up to max mailboxes between
// admissions (0, the default, holds none) and closes those held now. It is
// for long-running processes; short commands run with few descriptors.
func HoldAdmissionHandles(max int) {
	var unused []*Prepared
	heldAdmissions.Lock()
	heldAdmissions.max = max
	for _, p := range heldAdmissions.m {
		if p.users == 0 {
			unused = append(unused, p)
		}
	}
	heldAdmissions.m = map[string]*Prepared{}
	heldAdmissions.Unlock()
	for _, p := range unused {
		p.Close()
	}
}

// checkHeld is the full check with this process's held handles for dir, if
// any. A handle opened here repairs a lost parent sync, as preparedSource
// does; a held one did so when it opened (the #571 rule). A failed check
// drops the handles from the pool, so the next admission reopens.
func checkHeld(ctx context.Context, dir string, owner Owner, address string, limits Limits) (string, error) {
	p, opened := useHeld(dir)
	source, err := p.check(ctx, owner, address, limits)
	if err == nil && opened && !vol.OpenDocument(filepath.Join(dir, preparationFile)).IsTable() {
		err = fsutil.SyncDir(filepath.Dir(dir))
	}
	if err != nil {
		dropHeld(p)
		return "", err
	}
	heldAdmissions.Lock()
	holdAdmission(p)
	heldAdmissions.Unlock()
	releaseHeld(p)
	return source, nil
}

// dropHeld ends a use whose check refused: p leaves the pool.
func dropHeld(p *Prepared) {
	heldAdmissions.Lock()
	if heldAdmissions.m[p.dir] == p {
		delete(heldAdmissions.m, p.dir)
	}
	heldAdmissions.Unlock()
	releaseHeld(p)
}

// useHeld returns dir's held Prepared, or a new one, for one more user;
// releaseHeld ends that use.
func useHeld(dir string) (p *Prepared, opened bool) {
	heldAdmissions.Lock()
	defer heldAdmissions.Unlock()
	if p = heldAdmissions.m[dir]; p == nil {
		p, opened = &Prepared{dir: dir}, true
	}
	p.users++
	return p, opened
}

// releaseHeld closes p once it is out of the pool and unused.
func releaseHeld(p *Prepared) {
	heldAdmissions.Lock()
	p.users--
	if p.users < 0 {
		heldAdmissions.Unlock()
		panic("mailbox: held handles released twice")
	}
	unused := p.users == 0 && heldAdmissions.m[p.dir] != p
	heldAdmissions.Unlock()
	if unused {
		p.Close()
	}
}

// holdAdmission keeps p unless the bound is reached or the mailbox already
// has an entry; the caller holds heldAdmissions.
func holdAdmission(p *Prepared) bool {
	if old := heldAdmissions.m[p.dir]; old != nil || len(heldAdmissions.m) >= heldAdmissions.max {
		if old == p {
			p.used = time.Now()
		}
		return old == p
	}
	p.used = time.Now()
	heldAdmissions.m[p.dir] = p
	if heldAdmissions.timer == nil {
		heldAdmissions.timer = time.AfterFunc(heldIdle, closeIdleAdmissions)
	}
	return true
}

// closeIdleAdmissions drops the mailboxes not admitted for heldIdle and
// closes those no client or admission uses.
func closeIdleAdmissions() {
	var idle []*Prepared
	heldAdmissions.Lock()
	for dir, p := range heldAdmissions.m {
		if time.Since(p.used) >= heldIdle {
			if p.users == 0 {
				idle = append(idle, p)
			}
			delete(heldAdmissions.m, dir)
		}
	}
	heldAdmissions.timer = nil
	if len(heldAdmissions.m) > 0 {
		heldAdmissions.timer = time.AfterFunc(heldIdle, closeIdleAdmissions)
	}
	heldAdmissions.Unlock()
	for _, p := range idle {
		p.Close()
	}
}

// Close releases the handles.
func (p *Prepared) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, db := range []*heldDB{p.state, p.mail} {
		if db != nil {
			db.Close()
		}
	}
}

// heldDB prepares each check query once per handle. SQLite re-prepares a
// statement itself after a schema change and every run reads the file anew,
// so only the parse is reused, never a value.
type heldDB struct {
	*sql.DB
	mu    sync.Mutex
	stmts map[string]*sql.Stmt
	pg    bool // a Postgres schema, not a file
}

func (h *heldDB) QueryRow(query string, args ...any) *sql.Row {
	return h.QueryRowContext(context.Background(), query, args...)
}

func (h *heldDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	h.mu.Lock()
	s := h.stmts[query]
	h.mu.Unlock()
	if s == nil {
		var err error
		if s, err = h.PrepareContext(ctx, query); err != nil {
			return h.DB.QueryRowContext(ctx, query, args...) // reports the error on Scan
		}
		h.mu.Lock()
		if old := h.stmts[query]; old != nil {
			_ = s.Close()
			s = old
		} else {
			h.stmts[query] = s
		}
		h.mu.Unlock()
	}
	return s.QueryRowContext(ctx, args...)
}

func (h *heldDB) Close() {
	h.mu.Lock()
	for _, s := range h.stmts {
		_ = s.Close()
	}
	h.mu.Unlock()
	_ = h.DB.Close()
}

// check opens the handles on first use, recording each file before its first
// connection; a file still in place after the queries is the one they read.
func (p *Prepared) check(ctx context.Context, owner Owner, address string, limits Limits) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	dir := p.dir
	path := filepath.Join(dir, preparationFile)
	document := vol.OpenDocument(path)
	if !document.IsTable() {
		for _, path := range []string{dir, filepath.Join(dir, "mailbox")} {
			info, err := os.Lstat(path)
			if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
				return "", ErrPreparation
			}
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
			return "", ErrPreparation
		}
	}
	raw, err := document.ReadContext(ctx)
	if err != nil {
		return "", err
	}
	if len(raw) > 8192 {
		return "", ErrPreparation
	}
	if p.raw == nil || !bytes.Equal(raw, p.raw) {
		var decoded preparedAccount
		if err = json.Unmarshal(raw, &decoded); err != nil {
			return "", ErrPreparation
		}
		p.raw, p.decoded = raw, decoded
	}
	pa := p.decoded
	if pa.Owner != owner || pa.Address != address || pa.Limits != limits {
		return "", ErrPreparation
	}
	if org, shared, err := ownerTenant(ctx, owner); err != nil {
		return "", err
	} else if shared {
		source, err := preparedShared(ctx, org, owner, limits)
		if err == nil && source != pa.Source {
			err = ErrPreparation
		}
		if err != nil {
			return "", err
		}
		return source, nil
	}
	statePath, mailPath := filepath.Join(dir, "state.db"), filepath.Join(dir, "mailbox", "mailbox.db")
	if p.state == nil {
		if p.state, p.stateFile, err = openHeld(ctx, statePath); err != nil {
			return "", err
		}
		if p.mail, p.mailFile, err = openHeld(ctx, mailPath); err != nil {
			return "", err
		}
	}
	if p.state.pg && p.mail.pg {
		source, err := checkPreparedStatePG(ctx, p.state)
		if err != nil {
			return "", err
		}
		if source != pa.Source {
			return "", ErrPreparation
		}
		storedOwner, namespace, err := checkPreparedMailPG(ctx, p.mail, owner, limits)
		if err != nil {
			return "", err
		}
		client := &Client{store: &Store{owner: storedOwner, namespace: namespace}}
		if client.MailSourceIdentity() != source {
			return "", ErrPreparation
		}
		return source, nil
	}
	var tables int
	if e := p.state.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('backup_audit','meta','processed','decisions','notifications','native_devices','pull_notifications','deferrals','sorter_predictions','sorter_corrections')").Scan(&tables); e != nil || tables != 10 {
		return "", ErrPreparation
	}
	var source string
	if err = p.state.QueryRow("SELECT value FROM meta WHERE key='mail_source'").Scan(&source); err != nil || source != pa.Source {
		return "", ErrPreparation
	}
	db := p.mail
	if err = db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('identity','namespace','incoming_replacements','folders','labels','messages','receipts','changes','usage')").Scan(&tables); err != nil || tables != 9 {
		return "", ErrPreparation
	}
	var storedOwner Owner
	var storedLimits Limits
	var namespace string
	if err = db.QueryRow("SELECT issuer,subject,mailbox,message_bytes,payload_bytes,records FROM identity WHERE id=1").Scan(&storedOwner.Issuer, &storedOwner.Subject, &storedOwner.Mailbox, &storedLimits.MessageBytes, &storedLimits.PayloadBytes, &storedLimits.Records); err != nil || storedOwner != owner || storedLimits != limits {
		return "", ErrPreparation
	}
	if err = db.QueryRow("SELECT token FROM namespace WHERE id=1").Scan(&namespace); err != nil || namespace == "" {
		return "", ErrPreparation
	}
	if _, err = referenceGenerationOn(db, db.pg); err != nil {
		return "", ErrPreparation
	}
	client := &Client{store: &Store{owner: storedOwner, namespace: namespace}}
	if client.MailSourceIdentity() != source {
		return "", ErrPreparation
	}
	for _, f := range []struct {
		path string
		info os.FileInfo
	}{{statePath, p.stateFile}, {mailPath, p.mailFile}} {
		if info, err := os.Lstat(f.path); err != nil || !os.SameFile(info, f.info) {
			return "", ErrPreparation
		}
	}
	return source, nil
}

const (
	pgStateCheckSQL = `SELECT
 (SELECT count(*) FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r','p')
  AND relname IN ('backup_audit','meta','processed','decisions','notifications','native_devices','pull_notifications','deferrals','sorter_predictions','sorter_corrections')),
 value
FROM meta WHERE key='mail_source'`

	pgMailCheckSQL = `SELECT
 (SELECT count(*) FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r','p')
  AND relname IN ('identity','namespace','incoming_replacements','folders','labels','messages','receipts','changes','usage')),
 i.issuer,i.subject,i.mailbox,i.message_bytes,i.payload_bytes,i.records,
 n.token,
 (SELECT count(*) FROM reference_generation),
 coalesce((SELECT min(token) FROM reference_generation),''),
 coalesce((SELECT min(id) FROM reference_generation),0)
FROM identity i JOIN namespace n ON n.id=i.id WHERE i.id=1`
)

// preparationUnread is the refusal when a check could not read. Only a temporary cause is
// kept, so that a caller out of time or connections tries again instead of refusing for good.
func preparationUnread(err error) error {
	for _, temporary := range []error{dbbackend.ErrPoolWait, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, temporary) {
			return fmt.Errorf("%w: %w", ErrPreparation, err)
		}
	}
	return ErrPreparation
}

func checkPreparedStatePG(ctx context.Context, db *heldDB) (string, error) {
	var tables int
	var source string
	if err := db.QueryRowContext(ctx, pgStateCheckSQL).Scan(&tables, &source); err != nil {
		return "", preparationUnread(err)
	}
	if tables != 10 || source == "" {
		return "", ErrPreparation
	}
	return source, nil
}

func validPGSchemaIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

// PreparedPGTablesSQL checks all ten required state.db tables ($1) and all
// nine required mailbox.db tables ($2) in pg_class using a single constant SQL
// statement reusable across all schemas. Joining pg_namespace directly avoids
// repeated STABLE to_regnamespace evaluations under generic plans.
const PreparedPGTablesSQL = `SELECT
 (SELECT count(*) FROM pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid
  WHERE n.nspname = $1 AND c.relkind IN ('r','p')
    AND c.relname = ANY(ARRAY['backup_audit','meta','processed','decisions','notifications','native_devices','pull_notifications','deferrals','sorter_predictions','sorter_corrections'])),
 (SELECT count(*) FROM pg_namespace n JOIN pg_class c ON c.relnamespace = n.oid
  WHERE n.nspname = $2 AND c.relkind IN ('r','p')
    AND c.relname = ANY(ARRAY['identity','namespace','incoming_replacements','folders','labels','messages','receipts','changes','usage']))`

// PreparedPGContentSQL builds a flat LIMIT 2 content check query across
// verified stateSchema and mailSchema (executed with QueryExecModeSimpleProtocol
// so per-schema SQL never pollutes PostgreSQL's prepared-statement cache).
// Inner-joining reference_generation fails closed when the row is absent, and
// returning up to 2 rows detects extra reference_generation rows (>1) without
// an aggregate subquery.
func PreparedPGContentSQL(stateSchema, mailSchema string) (string, bool) {
	if !validPGSchemaIdent(stateSchema) || !validPGSchemaIdent(mailSchema) {
		return "", false
	}
	return `SELECT (SELECT value FROM "` + stateSchema + `".meta WHERE key='mail_source'),
 i.issuer,i.subject,i.mailbox,i.message_bytes,i.payload_bytes,i.records,
 n.token, rg.id, rg.token
FROM "` + mailSchema + `".identity i
JOIN "` + mailSchema + `".namespace n ON n.id=i.id
JOIN "` + mailSchema + `".reference_generation rg ON true
WHERE i.id=1 LIMIT 2`, true
}

// PreparedPGCheck holds the live PostgreSQL fields verified by ValidatePreparedPGResult.
type PreparedPGCheck struct {
	StateTables  int
	MailTables   int
	Source       string
	StoredOwner  Owner
	StoredLimits Limits
	Namespace    string
	RefCount     int
	RefToken     string
	RefID        int
}

// ValidatePreparedPGResult checks decoded native-mailbox.json bytes and live
// PostgreSQL table/content readings against expected owner, address, and limits.
func ValidatePreparedPGResult(rawDoc []byte, got PreparedPGCheck, owner Owner, address string, limits Limits) (string, error) {
	if len(rawDoc) == 0 || len(rawDoc) > 8192 || got.StateTables != 10 || got.MailTables != 9 {
		return "", ErrPreparation
	}
	var pa preparedAccount
	if err := json.Unmarshal(rawDoc, &pa); err != nil {
		return "", ErrPreparation
	}
	if pa.Owner != owner || pa.Address != address || pa.Limits != limits || pa.Source == "" {
		return "", ErrPreparation
	}
	if got.Source == "" || got.Source != pa.Source || got.StoredOwner != owner || got.StoredLimits != limits || got.Namespace == "" {
		return "", ErrPreparation
	}
	if got.RefCount != 1 || got.RefID != 1 || !validReferenceGeneration(got.RefToken) {
		return "", ErrPreparation
	}
	client := &Client{store: &Store{owner: got.StoredOwner, namespace: got.Namespace}}
	if client.MailSourceIdentity() != got.Source {
		return "", ErrPreparation
	}
	return got.Source, nil
}

func checkPreparedMailPG(ctx context.Context, db *heldDB, owner Owner, limits Limits) (Owner, string, error) {
	var tables int
	var storedOwner Owner
	var storedLimits Limits
	var namespace string
	var refCount, refID int
	var refToken string
	if err := db.QueryRowContext(ctx, pgMailCheckSQL).Scan(
		&tables,
		&storedOwner.Issuer, &storedOwner.Subject, &storedOwner.Mailbox,
		&storedLimits.MessageBytes, &storedLimits.PayloadBytes, &storedLimits.Records,
		&namespace, &refCount, &refToken, &refID,
	); err != nil {
		return Owner{}, "", preparationUnread(err)
	}
	if tables != 9 {
		return Owner{}, "", ErrPreparation
	}
	if storedOwner != owner || storedLimits != limits || namespace == "" {
		return Owner{}, "", ErrPreparation
	}
	if refCount != 1 || refID != 1 || !validReferenceGeneration(refToken) {
		return Owner{}, "", ErrPreparation
	}
	return storedOwner, namespace, nil
}

func openHeld(ctx context.Context, path string) (*heldDB, os.FileInfo, error) {
	var info os.FileInfo
	var err error
	pg, err := dbbackend.Held(path)
	if err != nil {
		return nil, nil, err
	}
	if !pg {
		if info, err = os.Lstat(path); err != nil {
			return nil, nil, ErrPreparation
		}
	}
	db, err := openReadOnlyContext(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	return &heldDB{DB: db, stmts: map[string]*sql.Stmt{}, pg: pg}, info, nil
}

// openSQLite opens an existing regular database file, never creating one.
// A path the Postgres catalog holds opens its schema instead, read-only for mode=ro.
func openSQLite(path, query string) (*sql.DB, error) {
	return openSQLiteContext(context.Background(), path, query)
}

func openSQLiteContext(ctx context.Context, path, query string) (*sql.DB, error) {
	if pg, err := dbbackend.Held(path); err != nil {
		return nil, err
	} else if pg {
		db, err := dbbackend.Open(path, dbbackend.Options{ReadOnly: strings.Contains(query, "mode=ro"), Context: ctx})
		if err != nil {
			return nil, preparationUnread(err)
		}
		return db, nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, ErrPreparation
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: query}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// Another process's open or close of the same idle database holds its lock
// briefly; wait as writers do instead of reporting the mailbox unprepared.
func openReadOnly(path string) (*sql.DB, error) {
	return openReadOnlyContext(context.Background(), path)
}

func openReadOnlyContext(ctx context.Context, path string) (*sql.DB, error) {
	return openSQLiteContext(ctx, path, "mode=ro&_pragma=busy_timeout(5000)")
}

// ReadUsage reads the usage counters of the mailbox database in dir without
// a writer, for admission and display.
func ReadUsage(dir string) (Usage, error) { return ReadUsageContext(context.Background(), dir) }

// ReadUsageContext is ReadUsage within ctx, for a caller that holds a fence.
func ReadUsageContext(ctx context.Context, dir string) (Usage, error) {
	path := filepath.Join(dir, "mailbox.db")
	if org, id, shared, err := dbbackend.Tenant(ctx, path); err != nil {
		return Usage{}, err
	} else if shared {
		return ReadUsageShared(ctx, org, id)
	}
	db, err := openReadOnlyContext(ctx, path)
	if err != nil {
		return Usage{}, err
	}
	defer func() { _ = db.Close() }()
	var u Usage
	err = db.QueryRowContext(ctx, "SELECT payload_bytes,records FROM usage WHERE id=1").Scan(&u.Bytes, &u.Records)
	return u, err
}

// readUsageBatchSize bounds the schemas read in one ReadUsageMany PostgreSQL transaction.
// Each schema's usage table and primary key take two relation locks plus catalog locks,
// keeping every transaction well below PostgreSQL's default max_locks_per_transaction (64).
const readUsageBatchSize = 20

// readUsageBatchHook, when set by tests, runs inside each ReadUsageMany batch transaction
// right after its query so tests can inspect pg_locks before rollback releases them.
var readUsageBatchHook func(ctx context.Context, tx *sql.Tx) error

// ReadUsageMany reads the usage counters for many mailbox directories across bounded
// read-only PostgreSQL transactions (one transaction per batch so relation locks never
// accumulate across batches), returning dir -> Usage for every directory resolved in the
// catalog. Directories absent from the map (SQLite, missing, pending, purged, or a broken
// schema) must be read individually with ReadUsage so each org fails closed on its own.
func ReadUsageMany(ctx context.Context, dirs []string) (map[string]Usage, error) {
	if !dbbackend.Postgres() || len(dirs) == 0 {
		return nil, nil
	}
	paths := make([]string, 0, len(dirs))
	byPath := make(map[string]string, len(dirs))
	for _, d := range dirs {
		p := filepath.Join(d, "mailbox.db")
		if _, dup := byPath[p]; dup {
			continue
		}
		paths = append(paths, p)
		byPath[p] = d
	}
	out := make(map[string]Usage, len(paths))
	var firstErr error
	for len(paths) > 0 {
		batchPaths := paths[:min(len(paths), readUsageBatchSize)]
		paths = paths[len(batchPaths):]
		err := dbbackend.ReadOnlySchemas(ctx, batchPaths, Kind, func(tx *sql.Tx, schemas map[string]string) error {
			type entry struct {
				dir    string
				schema string
			}
			entries := make([]entry, 0, len(schemas))
			for _, p := range batchPaths {
				if s, ok := schemas[p]; ok {
					entries = append(entries, entry{dir: byPath[p], schema: s})
				}
			}
			if len(entries) == 0 {
				return nil
			}
			var b strings.Builder
			for i, e := range entries {
				if i > 0 {
					b.WriteString(" UNION ALL ")
				}
				b.WriteString("SELECT ")
				b.WriteString(strconv.Itoa(i))
				b.WriteString(", payload_bytes, records FROM ")
				b.WriteString(dbbackend.QuoteIdent(e.schema))
				b.WriteString(".usage WHERE id=1")
			}
			rows, err := tx.QueryContext(ctx, b.String())
			if err != nil {
				return err
			}
			for rows.Next() {
				var idx int
				var u Usage
				if err := rows.Scan(&idx, &u.Bytes, &u.Records); err != nil {
					rows.Close()
					return err
				}
				if idx >= 0 && idx < len(entries) {
					out[entries[idx].dir] = u
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if readUsageBatchHook != nil {
				return readUsageBatchHook(ctx, tx)
			}
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				return out, err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return out, firstErr
}

// convergeUnpublished is ConvergeLimits for a mailbox shared_v2 prepared whose document
// FinishAccountContext has still to write. One without rows, or purged, has nothing to converge.
func convergeUnpublished(ctx context.Context, owner Owner, limits Limits) (bool, error) {
	org, shared, err := dbbackend.OwnerTenant(ctx, owner.Issuer, owner.Subject)
	if errors.Is(err, dbbackend.ErrNotFound) || errors.Is(err, dbbackend.ErrPurged) {
		return false, nil
	}
	if err != nil || !shared {
		return false, err
	}
	wrote, err := ConvergeLimitsShared(ctx, org, owner, limits)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return wrote, err
}

// convergeStep lets tests stop ConvergeLimits between its two writes, as a
// crash would.
var convergeStep = func() error { return nil }

// ConvergeLimits sets the durable limits of the published mailbox at dir to
// limits, which the caller's ledger already records: the mailbox.db identity
// first, native-mailbox.json last, so a file at the target proves both are.
// Any earlier value is replaced, so an interrupted run, or one for a quota
// changed since, completes on the next. A directory never published (no
// preparation file) has nothing to converge but the rows shared_v2 may already
// hold for it. Reports whether it wrote.
func ConvergeLimits(ctx context.Context, dir string, owner Owner, limits Limits) (bool, error) {
	if !limits.valid() || !fsutil.SafePathComponent(owner.Mailbox) || filepath.Base(dir) != owner.Mailbox {
		return false, ErrPreparation
	}
	path := filepath.Join(dir, preparationFile)
	doc := vol.OpenDocument(path)
	if !doc.IsTable() {
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
	}
	ctx, release, err := vol.Lock(ctx, dir, vol.FenceMailbox+owner.Mailbox, vol.Exclusive)
	if err != nil {
		return false, err
	}
	defer release()
	if !doc.IsTable() {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
			return false, ErrPreparation
		}
	}
	raw, err := doc.Read()
	if errors.Is(err, os.ErrNotExist) {
		return convergeUnpublished(ctx, owner, limits)
	}
	if err != nil {
		return false, err
	}
	if len(raw) > 8192 {
		return false, ErrPreparation
	}
	var p preparedAccount
	if err = json.Unmarshal(raw, &p); err != nil || p.Owner != owner {
		return false, ErrPreparation
	}
	if p.Limits == limits {
		return false, nil
	}
	if org, shared, err := ownerTenant(ctx, owner); err != nil {
		return false, err
	} else if shared {
		if _, err := ConvergeLimitsShared(ctx, org, owner, limits); err != nil {
			return false, err
		}
		if err := convergeStep(); err != nil {
			return false, err
		}
		p.Limits = limits
		return true, vol.PersistJSON(doc, p)
	}
	db, err := openSQLite(filepath.Join(dir, "mailbox", "mailbox.db"), "mode=rw&_txlock=immediate&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	result, err := db.ExecContext(ctx, "UPDATE identity SET message_bytes=?,payload_bytes=?,records=? WHERE id=1 AND issuer=? AND subject=? AND mailbox=?", limits.MessageBytes, limits.PayloadBytes, limits.Records, owner.Issuer, owner.Subject, owner.Mailbox)
	if err != nil {
		return false, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false, ErrPreparation
	}
	if err = convergeStep(); err != nil {
		return false, err
	}
	p.Limits = limits
	return true, vol.PersistJSON(doc, p)
}
