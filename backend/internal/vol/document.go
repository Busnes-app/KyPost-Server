package vol

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// A mount is installed during table-mode startup and removed after its users stop.
// Per-host scratch and ordinary single-tenant installs retain their existing file I/O.
type mount struct {
	root   string
	volume Vol
	fence  FenceFunc
}

var mounts struct {
	sync.RWMutex
	entries []*mount
}

// Mount attaches an already opened volume to one physical root. Store constructors
// resolve that root once. The release function affects only this mount.
func Mount(root string, volume Vol) (func(), error) { return MountFenced(root, volume, nil) }

// MountFenced is Mount whose cross-store locks (Lock) are fence's database fences. A mount
// without one (offline capsule staging) keeps the host-local flocks.
func MountFenced(root string, volume Vol, fence FenceFunc) (func(), error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if volume == nil {
		return nil, errors.New("vol: missing mounted volume")
	}
	m := &mount{root: abs, volume: volume, fence: fence}
	mounts.Lock()
	mounts.entries = append(mounts.entries, m)
	mounts.Unlock()
	return func() {
		mounts.Lock()
		defer mounts.Unlock()
		for i, entry := range mounts.entries {
			if entry == m {
				mounts.entries = append(mounts.entries[:i], mounts.entries[i+1:]...)
				return
			}
		}
	}, nil
}

// Document holds one store's chosen volume, path and last-read revision. Its owner
// serializes access within a process, as existing stores do with their mutexes.
type Document struct {
	volume   Vol
	path     string
	file     string
	revision int64
}

func OpenDocument(path string) *Document {
	if m, rel := mounted(path, func(m *mount) bool { return m.volume != nil }); m != nil {
		return &Document{volume: m.volume, path: rel}
	}
	return &Document{volume: File{Dir: filepath.Dir(path)}, path: filepath.Base(path), file: path}
}

// mounted is the newest mount below path that use accepts, with path relative to its root.
func mounted(path string, use func(*mount) bool) (*mount, string) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ""
	}
	mounts.RLock()
	defer mounts.RUnlock()
	for i := len(mounts.entries) - 1; i >= 0; i-- {
		m := mounts.entries[i]
		rel, err := filepath.Rel(m.root, abs)
		if use(m) && err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return m, filepath.ToSlash(rel)
		}
	}
	return nil, ""
}

// Fence names; a per-ID kind's name is its prefix plus the org, user or mailbox ID.
// state.HoldFences takes the kinds in its fixed order.
const (
	FenceOrg              = "fence:org:"
	FenceSettings         = "fence:settings:"
	FenceNativeDomains    = "fence:native-domains"
	FenceSSOLifecycle     = "fence:sso-lifecycle"
	FenceSSODirectoryRead = "fence:sso-directory-read"
	FenceSSOSubject       = "fence:sso-subject:"
	FenceMailbox          = "fence:mailbox:"
	FenceQuota            = "fence:quota:"
	FenceSSO              = "fence:sso"
	FenceBackupOperation  = "fence:backup-operation"
)

// FenceSSOSubjectName returns the opaque per-subject lifecycle fence name for
// (issuer, subject), hashing both so no identifier or delimiter reaches locks.
func FenceSSOSubjectName(issuer, subject string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	return FenceSSOSubject + hex.EncodeToString(sum[:])
}

// FenceFunc holds the named fence (state.HoldFences), returning the context the fenced
// work must use: it is cancelled if the fence is lost.
type FenceFunc func(ctx context.Context, name string, shared bool) (context.Context, func(), error)

// LockMode is the flock a Lock keeps outside a fenced mount.
type LockMode int

const (
	Exclusive         LockMode = iota // fsutil.LockFileContext
	Gated                             // fsutil.LockFileGated
	Shared                            // fsutil.LockFileShared
	ExclusiveExisting                 // fsutil.LockExistingFileContext: never creates the directory
)

// fileLockWait bounds the wait for a file lock whose caller set no WithLockDeadline, as the
// fences bound theirs (state.fenceWait). Longer than theirs: a slow disk is no fault, and here
// one process does everything. A variable so tests can shorten it.
var fileLockWait = 30 * time.Second

// ErrLockWait reports that a file lock was not acquired within the caller's
// WithLockDeadline wait budget, or without one within fileLockWait. Table-mode callers receive state.ErrFenceWait.
var ErrLockWait = errors.New("vol: lock wait timed out")

type lockDeadlineKey struct{}

// WithLockDeadline returns a context carrying an absolute deadline shared across
// every vol.Lock and state.HoldFences acquisition under it. If ctx already carries
// an earlier lock deadline, that earlier deadline is preserved.
func WithLockDeadline(ctx context.Context, deadline time.Time) context.Context {
	if deadline.IsZero() {
		return ctx
	}
	if prev, ok := LockDeadline(ctx); ok && prev.Before(deadline) {
		return ctx
	}
	return context.WithValue(ctx, lockDeadlineKey{}, deadline)
}

// LockDeadline returns the shared lock-acquisition deadline carried by ctx, if any.
func LockDeadline(ctx context.Context) (time.Time, bool) {
	d, ok := ctx.Value(lockDeadlineKey{}).(time.Time)
	return d, ok && !d.IsZero()
}

// Lock holds name's fence when path is under a fenced mount (table mode), shared for a
// Shared mode, and otherwise path's original flock. Use the returned context for the
// fenced work.
func Lock(ctx context.Context, path, name string, mode LockMode) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if m, _ := mounted(path, func(m *mount) bool { return m.fence != nil }); m != nil {
		return m.fence(ctx, name, mode == Shared)
	}
	deadline, hasBudget := LockDeadline(ctx)
	if !hasBudget {
		deadline = time.Now().Add(fileLockWait)
	} else if !time.Now().Before(deadline) {
		return nil, nil, fmt.Errorf("%w: %s", ErrLockWait, name)
	}
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var release func()
	var err error
	switch mode {
	case Gated:
		release, err = fsutil.LockFileGated(waitCtx, path)
	case Shared:
		release, err = fsutil.LockFileShared(waitCtx, path)
	case ExclusiveExisting:
		release, err = fsutil.LockExistingFileContext(waitCtx, path)
	default:
		release, err = fsutil.LockFileContext(waitCtx, path)
	}
	if err != nil {
		if waitCtx.Err() != nil && ctx.Err() == nil {
			return nil, nil, fmt.Errorf("%w: %s", ErrLockWait, name)
		}
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		release()
		return nil, nil, err
	}
	if hasBudget && !time.Now().Before(deadline) {
		release()
		return nil, nil, fmt.Errorf("%w: %s", ErrLockWait, name)
	}
	return ctx, release, nil
}

// Mkdir preserves each file store's original directory mode. Table documents create
// no local directory, even on a replica with empty private roots.
func (d *Document) Mkdir(mode os.FileMode) error {
	if d.file == "" {
		return nil
	}
	return os.MkdirAll(filepath.Dir(d.file), mode)
}

func (d *Document) Read() ([]byte, error) {
	return d.ReadContext(context.Background())
}

func (d *Document) ReadContext(ctx context.Context) ([]byte, error) {
	body, rev, err := d.volume.Read(ctx, d.path)
	if err == nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrTooLarge) {
		d.revision = rev
	}
	return body, err
}

// ReadWithin is ReadContext for a store that can do without a large document: one over
// limit bytes is not loaded and answers ErrTooLarge, with its first bytes when it is a file
// (a sealed body can't be read in part). Its revision is known then, so the next Write
// replaces it.
func (d *Document) ReadWithin(ctx context.Context, limit int64) ([]byte, error) {
	return d.ReadContext(context.WithValue(ctx, readLimitKey{}, limit))
}

// OpenTableUserBytes authenticates and decrypts raw user-owned document bytes
// read directly from the table backing d, reusing the table's key unwrap cache
// and exact AAD binding.
func (d *Document) OpenTableUserBytes(body, wrapped []byte, own, org string) ([]byte, error) {
	tbl, ok := d.volume.(*Table)
	if !ok {
		return nil, errSealed
	}
	return tbl.openUserBytes(d.path, body, wrapped, own, org)
}

func (d *Document) Write(body []byte) error { return d.WriteContext(context.Background(), body) }

// WriteContext is Write within ctx, for the holder of a lock: it waits no longer than ctx, and
// under state.HoldFences' context its connection comes before other callers'. An error can leave
// open whether the document was saved.
func (d *Document) WriteContext(ctx context.Context, body []byte) error {
	if d.file != "" {
		return fsutil.AtomicWriteFile(d.file, body, 0o600)
	}
	rev, err := d.volume.Write(ctx, d.path, body, d.revision)
	if err == nil {
		d.revision = rev
	} else if ctx.Err() != nil && errors.Is(err, sql.ErrTxDone) {
		return ctx.Err() // what database/sql answers once ctx has ended the transaction
	}
	return err
}

// ChangeOwner hands every document under directory d to account to, of the same org: a
// shared mailbox's when it passes to another owner. Files have no owner. Repeatable. With
// check it writes nothing and says whether it could.
func (d *Document) ChangeOwner(ctx context.Context, to string, check bool) error {
	if t, ok := d.volume.(*Table); ok {
		return t.changeOwner(ctx, d.path, to, check)
	}
	return nil
}

func (d *Document) Lock() (func(), error) {
	if d.file != "" {
		return fsutil.LockFile(d.file)
	}
	return func() {}, nil
}

// Retry repeats the entire store operation after a failed CAS. Its next read discards
// the failed attempt's in-memory edits and applies the mutation to the winning version.
func Retry(operation func() error) error {
	for range maxRetries {
		err := operation()
		if !errors.Is(err, ErrStale) {
			return err
		}
	}
	return ErrBusy
}

// LoadJSON preserves file-mode initialization and refresh behavior. A table document
// removed by another replica clears its cache, so an old record cannot remain served.
func LoadJSON[V any](d *Document, apply func(V), onMissing func() error) error {
	return LoadJSONContext(context.Background(), d, apply, onMissing)
}

// LoadJSONContext is LoadJSON within ctx (Document.WriteContext).
func LoadJSONContext[V any](ctx context.Context, d *Document, apply func(V), onMissing func() error) error {
	if d.file != "" {
		return fsutil.LoadJSONFile(d.file, apply, onMissing)
	}
	b, err := d.ReadContext(ctx)
	if errors.Is(err, os.ErrNotExist) {
		if onMissing != nil {
			return onMissing()
		}
		var zero V
		apply(zero)
		return nil
	}
	if err != nil {
		return err
	}
	var value V
	if err := json.Unmarshal(b, &value); err != nil {
		return err
	}
	apply(value)
	return nil
}

func PersistJSON[V any](d *Document, value V) error {
	return PersistJSONContext(context.Background(), d, value)
}

// PersistJSONContext is PersistJSON within ctx (Document.WriteContext).
func PersistJSONContext[V any](ctx context.Context, d *Document, value V) error {
	if d.file != "" {
		return fsutil.PersistJSONFile(d.file, value)
	}
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return d.WriteContext(ctx, b)
}

// Replace applies a whole-document replacement at this attempt's revision.
func (d *Document) Replace(body []byte) error {
	if d.file != "" {
		return d.Write(body)
	}
	return Retry(func() error {
		if _, err := d.Read(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return d.Write(body)
	})
}

// Version distinguishes a shared table revision from a host-local file stamp.
func (d *Document) Version() (revision int64, table bool, err error) {
	if d.file != "" {
		return 0, false, nil
	}
	_, err = d.Read()
	return d.revision, true, err
}

// TableRevision checks for changes without reading the body or granting access to it.
// Callers must still use Read to load and validate changed content. The same query fills in
// the revisions of also, documents of the same table (TableRevisions).
func (d *Document) TableRevision(ctx context.Context, also ...*tableRevision) (revision int64, table bool, err error) {
	t, ok := d.volume.(*Table)
	if !ok {
		return d.Version()
	}
	all := append([]*tableRevision{{root: t.root, path: d.path}}, also...)
	where, args := make([]string, len(all)), make([]any, 0, 2*len(all))
	for i, r := range all {
		if err := CheckPath(r.path); err != nil {
			return 0, true, err
		}
		where[i] = `(root = ? AND path = ?)`
		args = append(args, r.root, r.path)
	}
	rows, err := t.db.QueryContext(ctx, `SELECT root, path, revision FROM documents WHERE `+strings.Join(where, " OR "), args...)
	if err != nil {
		return 0, true, err
	}
	defer rows.Close()
	for rows.Next() {
		var got tableRevision
		if err := rows.Scan(&got.root, &got.path, &got.revision); err != nil {
			return 0, true, err
		}
		for _, r := range all {
			if r.root == got.root && r.path == got.path {
				r.revision = got.revision
			}
		}
	}
	if err := rows.Err(); err != nil {
		return 0, true, err
	}
	if all[0].revision == 0 { // revisions start at 1
		return 0, true, sql.ErrNoRows
	}
	return all[0].revision, true, nil
}

// tableRevision is one document of a table and, once read, its revision.
type tableRevision struct {
	root, path string
	revision   int64
}

// TableRevisions is TableRevision for several documents in one query, 0 for one that does not
// exist. table is false unless every path lies in one documents table.
func TableRevisions(ctx context.Context, paths ...string) (revisions []int64, table bool, err error) {
	var first *Document
	revisions = make([]int64, len(paths))
	also := make([]*tableRevision, len(paths))
	for i, path := range paths {
		d := OpenDocument(path)
		t, ok := d.volume.(*Table)
		if !ok || (first != nil && t.db != first.volume.(*Table).db) {
			return nil, false, nil
		}
		first = cmp.Or(first, d)
		also[i] = &tableRevision{root: t.root, path: d.path}
	}
	if first == nil {
		return revisions, false, nil
	}
	if _, _, err := first.TableRevision(ctx, also...); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, true, err
	}
	for i, r := range also {
		revisions[i] = r.revision
	}
	return revisions, true, nil
}

// Update runs a store's complete read-modify-write callback, retrying a stale CAS.
// Existing file stores retain their original inter-process lock.
func (d *Document) Update(operation func() error) error {
	return Retry(func() error {
		release, err := d.Lock()
		if err != nil {
			return err
		}
		defer release()
		return operation()
	})
}

func (d *Document) IsTable() bool { return d.file == "" }

// Revision returns the document's last observed or committed table revision.
func (d *Document) Revision() int64 { return d.revision }

// ObserveModified records the same incarnation whose timestamp was observed,
// so RemoveIfUnchanged cannot delete a later upload. File callers must hold
// the writer lock across observation and removal.
func (d *Document) ObserveModified(ctx context.Context) (time.Time, error) {
	if d.file != "" {
		info, err := os.Stat(d.file)
		if err != nil {
			return time.Time{}, err
		}
		return info.ModTime(), nil
	}
	t, ok := d.volume.(*Table)
	if !ok || CheckPath(d.path) != nil {
		return time.Time{}, ErrPath
	}
	var rev, millis int64
	err := t.db.QueryRowContext(ctx, "SELECT revision, updated_at FROM documents WHERE root=? AND path=?", t.root, d.path).Scan(&rev, &millis)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, os.ErrNotExist
	}
	if err != nil {
		return time.Time{}, err
	}
	d.revision = rev
	return time.UnixMilli(millis), nil
}
