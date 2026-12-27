package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// NativeRestoreQualificationFile records that every offline restore stage
// completed. Backups never collect it; it binds to one hold epoch.
const NativeRestoreQualificationFile = "native-restore-qualification.json"

// NativeRestoreQualification maps every published native mailbox, primary and
// extra, to the reference generation the restore left it with. CreatedAt
// precedes the restore's token fence (release precondition P7).
type NativeRestoreQualification struct {
	Version   int               `json:"version"`
	Epoch     string            `json:"epoch"`
	CreatedAt time.Time         `json:"createdAt"`
	Mailboxes map[string]string `json:"mailboxes"`
}

// NativeRestoreUnqualifiedError lists every reason release must be refused. Cause says why
// mailboxes could not be read: for the log, not for the answer.
type NativeRestoreUnqualifiedError struct {
	Reasons []string
	Cause   error
}

func (e *NativeRestoreUnqualifiedError) Unwrap() error { return e.Cause }

// errUnvisited is a mailbox nobody has tried to read, because the check stopped before it.
var errUnvisited = errors.New("not looked at")

func (e *NativeRestoreUnqualifiedError) Error() string {
	return "native restore is not qualified for release: " + strings.Join(e.Reasons, "; ")
}

var errQualificationMalformed = errors.New("malformed native restore qualification")

// RecordNativeRestoreQualification is the last QuarantineNativeRestore step, in
// stopped staging after every earlier stage succeeded. createdAt must be taken
// before the token fence, so every fenced RevokedBefore is at least createdAt+31.
func (s *LifecycleStore) RecordNativeRestoreQualification(stateRoot string, createdAt time.Time) error {
	epoch, err := nativeRecoveryEpoch(stateRoot)
	if err != nil {
		return err
	}
	all, err := s.NativeRestoreMailboxes(stateRoot)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	shared, err := sharedMailboxes(ctx)
	if err != nil {
		return err
	}
	q := NativeRestoreQualification{Version: 1, Epoch: epoch, CreatedAt: createdAt.UTC(), Mailboxes: map[string]string{}}
	purged, err := s.purgedMailboxes()
	if err != nil {
		return err
	}
	for id, m := range all {
		// The ledger keeps a purged primary as a tombstone; its database is gone.
		if purged[id] {
			continue
		}
		r, err := inspectPublished(shared, id, m)
		if err != nil {
			return err
		}
		q.Mailboxes[id] = r.Generation
	}
	body, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	return vol.OpenDocument(filepath.Join(stateRoot, NativeRestoreQualificationFile)).Replace(body)
}

func (s *LifecycleStore) purgedMailboxes() (map[string]bool, error) {
	if s.Purged == nil {
		return nil, nil
	}
	return s.Purged()
}

// NativeRestoreQualifiedAt is the marker's time, zero when it is missing or unusable.
func NativeRestoreQualifiedAt(stateRoot string) time.Time {
	q, err := readNativeRestoreQualification(filepath.Join(stateRoot, NativeRestoreQualificationFile))
	if err != nil {
		return time.Time{}
	}
	return q.CreatedAt
}

// sharedMailboxes is every mailbox on the shared_v2 layout by its ID, read at once, and nil on
// today's.
func sharedMailboxes(ctx context.Context) (map[string]mailbox.Restored, error) {
	if on, err := dbbackend.ServesShared(ctx); err != nil || !on {
		return nil, err
	}
	return mailbox.RestoredMailboxesShared(ctx)
}

// inspectPublished is mailbox.InspectRestored of a published mailbox, on either layout.
func inspectPublished(shared map[string]mailbox.Restored, id string, m NativeRestoreMailbox) (r mailbox.Restored, err error) {
	if shared == nil {
		r.Generation, r.Pending, err = mailbox.InspectRestored(filepath.Join(m.Dir, "mailbox/mailbox.db"))
		return r, err
	}
	r, ok := shared[id]
	if !ok {
		return r, fmt.Errorf("mailbox %s: %w", id, dbbackend.ErrNotFound)
	}
	return r, nil
}

// CheckNativeRestoreQualification is read-only. It returns a
// *NativeRestoreUnqualifiedError naming every failed precondition.
func (s *LifecycleStore) CheckNativeRestoreQualification(ctx context.Context, stateRoot string) (NativeRestoreQualification, error) {
	var reasons []string
	epoch, err := nativeRecoveryEpoch(stateRoot)
	if err != nil {
		if held, err := vol.Exists(filepath.Join(stateRoot, NativeRestoreHoldFile)); err == nil && !held {
			reasons = append(reasons, "no native restore hold")
		} else {
			reasons = append(reasons, "native restore hold has no usable epoch")
		}
	}
	q, err := readNativeRestoreQualification(filepath.Join(stateRoot, NativeRestoreQualificationFile))
	marker := err == nil
	switch {
	case errors.Is(err, os.ErrNotExist):
		reasons = append(reasons, "no restore qualification marker: restore again with this version to qualify for release (on a hosted cell: repeat fence-restored-database)")
	case err != nil:
		reasons = append(reasons, "restore qualification marker is malformed")
	case epoch != "" && q.Epoch != epoch:
		reasons = append(reasons, "restore qualification marker belongs to another restore epoch")
	}
	all, ledgerErr := s.NativeRestoreMailboxes(stateRoot)
	if ledgerErr != nil {
		reasons = append(reasons, "native mailbox ledger is unreadable")
	}
	// A purge after the restore removed its mailboxes' storage, and the ledger keeps a
	// primary as a disabled tombstone: only those proven purged leave both sets.
	purged, err := s.purgedMailboxes()
	if err != nil {
		reasons = append(reasons, "purge records are unreadable")
	}
	for id := range purged {
		delete(all, id)
		delete(q.Mailboxes, id)
	}
	// Every mailbox is read once. The install's own state.db says which backend they are on.
	pg, pgErr := dbbackend.Held(filepath.Join(stateRoot, "state.db"))
	read := map[string]mailbox.Restored{}
	unread := map[string]bool{} // tried on Postgres, by live path
	var causes []error
	stopped := false
	if pgErr == nil && pg {
		var err error
		read, err = mailbox.InspectAllRestored(ctx) // one it lacks is named below
		var some *dbbackend.UnreadStores
		if errors.As(err, &some) {
			stopped = some.Stopped
			for _, path := range some.Paths {
				if live, err := filepath.Abs(dbbackend.Store{Path: path}.LivePath()); err == nil {
					unread[live] = true
				}
			}
		} else {
			stopped = err != nil
		}
		if err != nil {
			causes = append(causes, err)
		}
	}
	inspect := func(path string) (mailbox.Restored, error) {
		live, err := filepath.Abs(path)
		if err != nil {
			return mailbox.Restored{}, err
		}
		m, ok := read[live]
		switch {
		case ok:
			return m, nil
		case pg && stopped && !unread[live]:
			return m, errUnvisited
		case pg:
			return m, os.ErrNotExist
		}
		if stopped = stopped || ctx.Err() != nil || len(causes) >= 20; stopped {
			return m, errUnvisited
		}
		if m.Generation, m.Pending, err = mailbox.InspectRestored(path); err == nil {
			read[live] = m
		} else {
			causes = append(causes, fmt.Errorf("%s: %w", filepath.Base(filepath.Dir(filepath.Dir(path))), err))
		}
		return m, err
	}
	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	shared, err := sharedMailboxes(ctx)
	if err != nil {
		reasons, ids = append(reasons, "the mailbox databases cannot be read"), nil
		causes = append(causes, err)
	}
	for _, id := range ids {
		var m mailbox.Restored
		var err error
		if shared != nil {
			m, err = inspectPublished(shared, id, all[id])
		} else {
			m, err = inspect(filepath.Join(all[id].Dir, "mailbox/mailbox.db"))
		}
		recorded, listed := q.Mailboxes[id]
		switch {
		case errors.Is(err, errUnvisited):
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("mailbox %s cannot be read", id))
		case m.Generation == "":
			reasons = append(reasons, fmt.Sprintf("mailbox %s has no reference generation", id))
		case !marker:
		case !listed:
			reasons = append(reasons, fmt.Sprintf("mailbox %s is missing from the qualification marker", id))
		case recorded != m.Generation:
			reasons = append(reasons, fmt.Sprintf("mailbox %s reference generation changed since the restore", id))
		}
	}
	if marker {
		for id := range q.Mailboxes {
			if _, ok := all[id]; !ok && ledgerErr == nil {
				reasons = append(reasons, fmt.Sprintf("qualification marker lists mailbox %s, which the ledger does not publish", id))
			}
		}
	}
	// Every mailbox database, published or not, must hold no sendable work.
	// Only the mailbox trees: backup scratch holds unquarantined copies. On Postgres
	// the mailbox schemas the catalog lists under the trees, never files.
	for _, id := range slices.Sorted(maps.Keys(shared)) {
		if n := shared[id].Pending; n != 0 {
			reasons = append(reasons, fmt.Sprintf("mailbox %s has %d queued or retryable outbound deliveries", id, n))
		}
	}
	if pgErr != nil {
		reasons = append(reasons, "the mailbox databases cannot be listed")
	} else if pg {
		paths, err := dbbackend.StoresUnder(ctx, mailbox.Kind, filepath.Join(stateRoot, "users"), filepath.Join(stateRoot, nativeMailboxesDir))
		if err != nil {
			reasons = append(reasons, "the mailbox databases cannot be listed")
		}
		for _, path := range paths {
			rel, _ := filepath.Rel(stateRoot, path)
			if m, err := inspect(path); err != nil {
				if !errors.Is(err, errUnvisited) {
					reasons = append(reasons, fmt.Sprintf("mailbox database %s cannot be read", rel))
				}
			} else if m.Pending != 0 {
				reasons = append(reasons, fmt.Sprintf("mailbox database %s has %d queued or retryable outbound deliveries", rel, m.Pending))
			}
		}
	}
	for _, tree := range []string{"users", nativeMailboxesDir} {
		if pg || pgErr != nil {
			break
		}
		root := filepath.Join(stateRoot, tree)
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if errors.Is(err, os.ErrNotExist) && path == root {
				return nil
			}
			if err != nil {
				return err
			}
			if entry.IsDir() || entry.Name() != "mailbox.db" {
				return nil
			}
			rel, _ := filepath.Rel(stateRoot, path)
			if !entry.Type().IsRegular() {
				reasons = append(reasons, fmt.Sprintf("mailbox database %s is not a regular file", rel))
			} else if m, err := inspect(path); err != nil {
				if !errors.Is(err, errUnvisited) {
					reasons = append(reasons, fmt.Sprintf("mailbox database %s cannot be read", rel))
				}
			} else if m.Pending != 0 {
				reasons = append(reasons, fmt.Sprintf("mailbox database %s has %d queued or retryable outbound deliveries", rel, m.Pending))
			}
			return nil
		})
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("state/%s cannot be scanned", tree))
		}
	}
	if stopped {
		reasons = append(reasons, "the check stopped before it had read every mailbox: too many can't be read, or its time was over; the log has the cause")
	}
	if len(reasons) != 0 {
		return q, &NativeRestoreUnqualifiedError{Reasons: reasons, Cause: errors.Join(causes...)}
	}
	return q, nil
}

// NativeRestoreMailbox is a published ledger mailbox in a current or restored state root.
type NativeRestoreMailbox struct {
	Dir     string // state/users/<id> or state/mailboxes/<id>
	Source  string
	Primary bool
}

// NativeRestoreMailboxes lists every published ledger mailbox, primary and
// extra, whether or not users.json publishes its owner. Restore fences and the
// qualification marker cover exactly this set.
func (s *LifecycleStore) NativeRestoreMailboxes(stateRoot string) (map[string]NativeRestoreMailbox, error) {
	f, _, err := s.loadNativeLedger(true)
	if err != nil {
		return nil, err
	}
	all := map[string]NativeRestoreMailbox{}
	for _, a := range f.Accounts {
		if a.Source != "" {
			all[a.Owner.Mailbox] = NativeRestoreMailbox{filepath.Join(stateRoot, "users", a.Owner.Mailbox), a.Source, true}
		}
	}
	for id, m := range f.stored.Mailboxes {
		if m.Kind == "extra" && m.Source != "" {
			all[id] = NativeRestoreMailbox{filepath.Join(stateRoot, nativeMailboxesDir, id), m.Source, false}
		}
	}
	for id := range all {
		if !fsutil.SafePathComponent(id) {
			return nil, ErrNativeProvisioning
		}
	}
	return all, nil
}

// maxQualificationBytes holds 10,000 people with several mailboxes each: 84 bytes a mailbox.
const maxQualificationBytes = 4 << 20

func readNativeRestoreQualification(path string) (NativeRestoreQualification, error) {
	var q NativeRestoreQualification
	doc := vol.OpenDocument(path)
	if !doc.IsTable() {
		info, err := os.Lstat(path)
		if err != nil {
			return q, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxQualificationBytes {
			return q, errQualificationMalformed
		}
	}
	body, err := doc.Read()
	if err != nil {
		return q, err
	}
	if len(body) > maxQualificationBytes {
		return q, errQualificationMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(&struct{}{}) != io.EOF || q.Version != 1 || !recoveryEpochPattern.MatchString(q.Epoch) || q.CreatedAt.IsZero() || q.Mailboxes == nil {
		return NativeRestoreQualification{}, errQualificationMalformed
	}
	for id := range q.Mailboxes {
		if !fsutil.SafePathComponent(id) {
			return NativeRestoreQualification{}, errQualificationMalformed
		}
	}
	return q, nil
}
