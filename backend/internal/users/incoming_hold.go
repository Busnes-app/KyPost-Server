package users

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The incoming key fence (backend/AGENTS.md, "Incoming key fence"). Every path that picks
// an account's key and commits mail encrypted to it takes HoldIncomingKey before it reads
// the key and releases it after the commit. A fingerprint change (replacement or
// deletion) is refused with ErrIncomingEncryptionPending while any hold is live
// (mutateGuarded). Each hold belongs to its holder. In file mode it is a shared flock on a
// per-account file. In table mode it is a PostgreSQL session advisory lock on a connection
// of its own. A hold ends when its holder releases it or its process dies, never through
// another holder.

// holdKey is the 64-bit advisory key of a hold name, as state's fenceKey derives its keys.
const holdKey = `('x' || left(encode(sha256(convert_to($1, 'UTF8')), 'hex'), 16))::bit(64)::bigint`

// holdWait bounds a holder's wait for a key change that is committing.
var holdWait = 10 * time.Second

// HoldIncomingKey holds id's incoming key and returns the account as it is with the hold
// in place. Read the key from that, never from an earlier read. release is idempotent.
func (s *Store) HoldIncomingKey(ctx context.Context, id string) (User, func(), error) {
	if id == "" {
		return User{}, nil, ErrNotFound
	}
	wait, cancel := context.WithTimeout(ctx, holdWait)
	defer cancel()
	if s.accounts != nil {
		return s.holdIncomingKeyTable(wait, id)
	}
	release, err := fsutil.LockFileShared(wait, s.incomingKeyPath(id))
	if err != nil {
		return User{}, nil, err
	}
	release = sync.OnceFunc(release)
	// Inside a WithCurrentUsers fence (receiving) the snapshot is current: the fence
	// excludes every writer, and calling the Store there deadlocks.
	u, ok := fencedUser(ctx, id)
	if !ok {
		if u, err = s.Get(id); err != nil {
			release()
			return User{}, nil, err
		}
	}
	return u, release, nil
}

func (s *Store) incomingKeyPath(id string) string {
	return filepath.Join(filepath.Dir(s.path), "incoming-key", hex.EncodeToString([]byte(id)))
}

// claimKeyChange is taken inside mutateGuarded before a fingerprint change is written. It
// never waits: the users lock is held, and a holder may be waiting on it.
func (s *Store) claimKeyChange(id string) (func(), error) {
	if s.accounts != nil {
		var free bool
		err := s.activeAccounts.QueryRowContext(s.accountsContext, `SELECT pg_try_advisory_xact_lock(`+holdKey+`)`, s.holdName(id)).Scan(&free)
		if err != nil {
			return nil, err
		}
		if !free {
			return nil, ErrIncomingEncryptionPending
		}
		return func() {}, nil // released with the transaction
	}
	release, err := fsutil.TryLockFile(s.incomingKeyPath(id))
	if errors.Is(err, fsutil.ErrLocked) {
		return nil, ErrIncomingEncryptionPending
	}
	return release, err
}

func (s *Store) holdName(id string) string {
	return "incoming-key:" + s.holdSchema + ":" + id
}

func (s *Store) holdIncomingKeyTable(ctx context.Context, id string) (User, func(), error) {
	mode, _, err := config.Tenancy()
	if err != nil {
		return User{}, nil, err
	}
	var org string
	if mode == config.TenancyMulti {
		// OrgID is write-once. The key itself must still come from the held session.
		u, ok := fencedUser(ctx, id)
		if !ok {
			f, err := readAccounts(ctx, s.accounts, "WHERE id=?", id)
			if err != nil {
				return User{}, nil, err
			}
			if len(f.Users) != 1 {
				return User{}, nil, ErrNotFound
			}
			u = f.Users[0]
		}
		org = u.OrgID
		if org == "" {
			return User{}, nil, ErrNotFound
		}
	}
	pool, err := holdPool(s.holdSchema)
	if err != nil {
		return User{}, nil, err
	}
	free := func() {}
	if org != "" {
		free, err = dbbackend.TakeKeyHoldSlot(ctx, org)
		if err != nil {
			return User{}, nil, err
		}
	}
	conn, err := pool.Conn(ctx)
	if err != nil {
		free()
		return User{}, nil, err
	}
	locked := false
	release := sync.OnceFunc(func() {
		// Closing the socket frees the lock only when the server notices, after release
		// returns. Unlock on the session first so a key change right after sees it freed.
		if locked {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock_all()`)
		}
		discard(conn)
		free()
	})
	if err = dbbackend.WaitForLock(ctx, conn); err == nil {
		_, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock_shared(`+holdKey+`)`, s.holdName(id))
	}
	if err != nil {
		release()
		if dbbackend.IsLockWait(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", state.ErrFenceWait, err)
		}
		return User{}, nil, err
	}
	locked = true
	// Read on the hold's own session: a WithCurrentUsers snapshot here predates the hold,
	// and the store's small pool may be held by the caller's own snapshot.
	f, err := readAccounts(ctx, conn, "WHERE id=?", id)
	if err == nil && (len(f.Users) != 1 || org != "" && f.Users[0].OrgID != org) {
		err = ErrNotFound
	}
	if err != nil {
		release()
		return User{}, nil, err
	}
	return f.Users[0], release, nil
}

// holdPools keeps handles, not idle sessions. Single-mode import can hold multiple
// recipient keys at once, unlike the hosted edge, which seals one key at a time.
var holdPools struct {
	sync.Mutex
	bySchema map[string]*sql.DB
}

const maxHoldSessions = 32

func holdPool(schema string) (*sql.DB, error) {
	key := dbbackend.Describe() + "|" + schema
	holdPools.Lock()
	defer holdPools.Unlock()
	if db := holdPools.bySchema[key]; db != nil {
		return db, nil
	}
	db, err := dbbackend.Pool(schema, false)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(maxHoldSessions)
	db.SetMaxIdleConns(0) // every session is discarded on release
	if holdPools.bySchema == nil {
		holdPools.bySchema = map[string]*sql.DB{}
	}
	holdPools.bySchema[key] = db
	return db, nil
}

// discard closes conn instead of returning it to the pool, which ends its session locks.
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

func fencedUser(ctx context.Context, id string) (User, bool) {
	owners, _ := ctx.Value(mailboxOwnersKey{}).(map[string]User)
	for _, u := range owners {
		if u.ID == id {
			return u, true
		}
	}
	return User{}, false
}
