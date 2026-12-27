package volumes

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

var ownerPurgeHooks struct {
	sync.RWMutex
	next int
	fns  map[int]func(owners []string)
}

// RegisterOwnerPurgeHook registers a callback invoked after PurgeDocuments
// commits so write-once owner-to-org caches evict purged accounts.
func RegisterOwnerPurgeHook(fn func(owners []string)) func() {
	ownerPurgeHooks.Lock()
	if ownerPurgeHooks.fns == nil {
		ownerPurgeHooks.fns = map[int]func(owners []string){}
	}
	id := ownerPurgeHooks.next
	ownerPurgeHooks.next++
	ownerPurgeHooks.fns[id] = fn
	ownerPurgeHooks.Unlock()
	return func() {
		ownerPurgeHooks.Lock()
		delete(ownerPurgeHooks.fns, id)
		ownerPurgeHooks.Unlock()
	}
}

func notifyOwnersPurged(owners []string) {
	if len(owners) == 0 {
		return
	}
	ownerPurgeHooks.RLock()
	fns := make([]func([]string), 0, len(ownerPurgeHooks.fns))
	for _, fn := range ownerPurgeHooks.fns {
		fns = append(fns, fn)
	}
	ownerPurgeHooks.RUnlock()
	for _, fn := range fns {
		fn(owners)
	}
}

// PurgeDocuments removes only the snapshot owners' documents. A mailbox's must be the
// snapshot's too: one that has passed to somebody else keeps its documents whoever they name,
// and the purge's final check finds them. On the shared_v2 layout a signed list says which
// mailboxes go, so theirs go whoever they name, also an owner erased earlier. Account deletion
// moves before this operation when MH3 supplies the accounts-row guard.
func PurgeDocuments(ctx context.Context, stateDir string, owners, mailboxes []string) error {
	db, err := Open(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer db.Close()
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Rollback is cleanup on early return; after Commit it reports ErrTxDone.
	defer func() { _ = tx.Rollback() }()
	for _, own := range owners {
		if _, err := tx.ExecContext(ctx, `DELETE FROM documents WHERE owner = ? AND NOT (path >= 'mailboxes/' AND path < 'mailboxes0')`, own); err != nil {
			return err
		}
		for _, box := range mailboxes {
			if _, err := tx.ExecContext(ctx, `DELETE FROM documents WHERE owner = ? AND path >= ? AND path < ?`, own, "mailboxes/"+box+"/", "mailboxes/"+box+"0"); err != nil {
				return err
			}
		}
	}
	if shared {
		for _, box := range mailboxes {
			if _, err := tx.ExecContext(ctx, `DELETE FROM documents WHERE path >= ? AND path < ?`, "mailboxes/"+box+"/", "mailboxes/"+box+"0"); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	notifyOwnersPurged(owners)
	return nil
}

// PurgeKey removes an org's wrapped key only after every document is removed. Member
// erasure deliberately keeps the org key so the other members' documents still open.
func PurgeKey(ctx context.Context, stateDir, org string) error {
	db, err := Open(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `DELETE FROM doc_keys WHERE org_id = ?`, org)
	return err
}

// KeyRows is the purge's final check for a whole-org scope.
func KeyRows(ctx context.Context, stateDir, org string) (int, error) {
	db, err := Open(stateDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var n int
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM doc_keys WHERE org_id = ?`, org).Scan(&n)
	return n, err
}
