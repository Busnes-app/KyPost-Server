package state

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/jackc/pgx/v5/pgconn"
)

// Fences replace the host-local flocks in multi mode (docs/superpowers/specs/
// 2026-11-22-multi-host-replicas-design.md, "Fences"). A fence orders work; the documents'
// revisions keep it safe when a fence is lost. PostgreSQL only.

// Fence is one fence of a set: its name and whether it is taken shared.
type Fence struct {
	Name   string
	Shared bool
}

// fenceOrder is the fixed acquisition order by kind, confirmed against every call site
// (MH4): the org fence is outermost; native outbound (shared), relay and recovery take
// the SSO settings fence after the domains and before the directory.
var fenceOrder = []string{"org", "settings", "native-domains", "sso", "sso-lifecycle", "sso-directory-read", "sso-subject", "mailbox", "quota", "backup-operation"}

// fencePools holds one handle for fence sessions per schema, shared by every Store in the
// process. Only a successful open is kept, and a handle is never closed: it keeps no idle
// connection. A held fence keeps its connection, borrowed from the process's shared pool, for
// the whole section, and a fenced request borrows more under it, so fence sessions across every
// schema may take at most a quarter of that pool (fenceSlots), and what their holders borrow
// comes before other callers' (dbbackend.First): fenced requests cannot take every connection and
// wait on each other for one more. A set that cannot get a session within fenceWait is ErrFenceWait.
//
// A change of the sign-on settings takes the one session of settings instead: sends waiting
// for a slot must not keep it from PostgreSQL's queue, where it comes before later ones. Its
// holders exclude each other anyway.
var fencePools = struct {
	sync.Mutex
	bySchema map[string]*sql.DB
	slots    *dbbackend.Slots
	settings *dbbackend.Slots
}{settings: dbbackend.NewSlots(1)}

// fenceSlots is the process's semaphore of fence sessions: a quarter of the pool, at least 1,
// one org at most half of it (dbbackend.Slots, KyPost H6).
// settings asks for the one session of a settings change.
func fenceSlots(settings bool) (*dbbackend.Slots, error) {
	fencePools.Lock()
	defer fencePools.Unlock()
	if settings {
		return fencePools.settings, nil
	}
	if fencePools.slots == nil {
		size, err := dbbackend.StorePoolSize()
		if err != nil {
			return nil, err
		}
		fencePools.slots = dbbackend.NewSlots(size / 4)
	}
	return fencePools.slots, nil
}

func fencePool(baseDir string) (*sql.DB, error) {
	schema, _, err := dbbackend.SchemaName(filepath.Join(baseDir, "state.db"))
	if err != nil {
		return nil, err
	}
	// Keyed by server and database too: a test may point the process at a new database.
	key := dbbackend.Describe() + "|" + schema
	fencePools.Lock()
	defer fencePools.Unlock()
	if db := fencePools.bySchema[key]; db != nil {
		return db, nil
	}
	db, err := dbbackend.Pool(schema, false)
	if err != nil {
		return nil, err
	}
	db.SetMaxIdleConns(0) // every session is discarded on release
	if fencePools.bySchema == nil {
		fencePools.bySchema = map[string]*sql.DB{}
	}
	fencePools.bySchema[key] = db
	return db, nil
}

// fenceWait bounds the wait for a whole fence set (R's pairingLockWait). A variable so tests
// can shorten it.
var fenceWait = 10 * time.Second

var (
	// ErrFenceWait is a fence set not acquired within fenceWait; callers answer 503. It
	// names the kind only: a name carries a user or mailbox ID.
	ErrFenceWait = errors.New("state: fence wait timed out")
	errFence     = errors.New("state: invalid fence set")
	errFencePG   = errors.New("state: fences need PostgreSQL")
)

// fenceKind is a fence name's kind, "" for a name that is not a fence.
func fenceKind(name string) string {
	rest, ok := strings.CutPrefix(name, "fence:")
	if !ok || len(name) > 400 {
		return ""
	}
	kind, id, scoped := strings.Cut(rest, ":")
	perID := kind == "org" || kind == "settings" || kind == "sso-subject" || kind == "mailbox" || kind == "quota"
	if !slices.Contains(fenceOrder, kind) || scoped != perID || scoped && id == "" {
		return ""
	}
	return kind
}

// fenceKey is the 64-bit advisory key: the first 8 bytes of SHA-256(schema ":" name). The
// bigint form is a key space apart from R's two-int locks. fenceName is a test hook that
// forces collisions.
const fenceKey = `('x' || left(encode(sha256(convert_to(current_schema() || ':' || $1, 'UTF8')), 'hex'), 16))::bit(64)::bigint`

var fenceName = func(name string) string { return name }

// WithFences runs work holding every fence of the set (HoldFences), then releases it.
func (s *Store) WithFences(ctx context.Context, fences []Fence, work func(context.Context) error) error {
	owned, release, err := s.HoldFences(ctx, fences)
	if err != nil {
		return err
	}
	defer release()
	return work(owned)
}

// fenceSession is the one session every fence of a request is held on. mu is held while a
// nested set waits on conn, so the probe skips that tick rather than reading a blocked
// connection as a lost one; the waiting holder writes nothing meanwhile.
type fenceSession struct {
	schema        string
	conn          *sql.Conn
	mu            sync.Mutex
	lockTimeoutMS int64                   // current PostgreSQL session lock_timeout in ms (under mu)
	lost          context.CancelCauseFunc // ends ownership: a fence a failed unlock left held
	since         time.Time               // when the outermost set was held
	kinds         []string                // every kind taken on it, for logLongHold (under mu)
}

// longHold is how long a session may hold its fences before its release is logged.
const longHold = time.Second

// logLongHold names the kinds of fence a session held for more than longHold and the operation
// that held them, never a fence's own name: that can carry an ID.
func (f *fenceSession) logLongHold(held time.Duration) {
	if held <= longHold {
		return
	}
	pcs := make([]uintptr, 24)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var by []string
	for more := true; more && len(by) < 3; {
		var fr runtime.Frame
		fr, more = frames.Next()
		if _, name, ours := strings.Cut(fr.Function, "/backend/internal/"); ours && !strings.HasPrefix(name, "state.") && !strings.HasPrefix(name, "vol.") {
			by = append(by, name)
		}
	}
	f.mu.Lock()
	kinds := strings.Join(f.kinds, " ")
	f.mu.Unlock()
	slog.Warn("fences held for long", "target", kinds, "duration_ms", held.Milliseconds(), "action", strings.Join(by, " < "))
}

// fenceKinds is set's kinds as logLongHold names them.
func fenceKinds(set []Fence) []string {
	kinds := make([]string, len(set))
	for i, f := range set {
		if kinds[i] = fenceKind(f.Name); f.Shared {
			kinds[i] += "(shared)"
		}
	}
	return kinds
}

// heldFences is what an owned context carries: its session and the highest kind rank held.
type heldFences struct {
	session *fenceSession
	rank    int
}

type heldFencesKey struct{}

// fenceWaitBudget computes the remaining wait duration and absolute deadline for a fence
// acquisition, honouring the earliest of fenceWait, any shared vol.LockDeadline carried by
// ctx, and ctx's own deadline.
func fenceWaitBudget(ctx context.Context) (time.Duration, time.Time) {
	now := time.Now()
	deadline := now.Add(fenceWait)
	if d, ok := vol.LockDeadline(ctx); ok && d.Before(deadline) {
		deadline = d
	}
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return deadline.Sub(now), deadline
}

func setSessionLockTimeout(ctx context.Context, conn *sql.Conn, ms int64) error {
	_, err := conn.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, false)`, fmt.Sprintf("%dms", ms))
	return err
}

func lockDeadlineExpired(ctx context.Context) bool {
	d, ok := vol.LockDeadline(ctx)
	return ok && !time.Now().Before(d)
}

// HoldFences takes every fence of the set on one dedicated session (fencePool), in fenceOrder
// (then by name), so fences within one request never wait on each other, including two
// whose keys collide. A set taken under a context HoldFences returned joins that session
// (re-entrant there); it must not rank before a fence already held. Each set is acquired
// within fenceWait (or any earlier vol.LockDeadline / ctx deadline) or the call fails with
// ErrFenceWait. Until release the session is probed as WithLock's is: a probe that fails
// cancels the owned context with ErrOwnershipLost. The outermost release discards the session,
// which releases every fence; a nested release unlocks only its own set. release is idempotent.
func (s *Store) HoldFences(ctx context.Context, fences []Fence) (context.Context, func(), error) {
	if !dbbackend.Postgres() {
		return nil, nil, errFencePG
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	rank := make(map[string]int, len(fences))
	for _, f := range fences {
		kind := fenceKind(f.Name)
		if _, dup := rank[f.Name]; kind == "" || dup {
			return nil, nil, errFence
		}
		rank[f.Name] = slices.Index(fenceOrder, kind)
	}
	if len(fences) == 0 {
		return nil, nil, errFence
	}
	set := slices.SortedFunc(slices.Values(fences), func(a, b Fence) int {
		return cmp.Or(cmp.Compare(rank[a.Name], rank[b.Name]), strings.Compare(a.Name, b.Name))
	})
	top := rank[set[len(set)-1].Name]
	base, err := s.base()
	if err != nil {
		return nil, nil, err
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(base, "state.db"))
	if err != nil {
		return nil, nil, err
	}
	if held, ok := ctx.Value(heldFencesKey{}).(heldFences); ok && held.session.schema == schema {
		if rank[set[0].Name] < held.rank {
			return nil, nil, errFence
		}
		return held.session.nest(ctx, set, max(top, held.rank))
	}
	budget, deadline := fenceWaitBudget(ctx)
	if budget <= 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(set[0].Name))
	}
	wait, cancelWait := context.WithDeadline(ctx, deadline)
	defer cancelWait()
	pool, err := fencePool(base)
	if err != nil {
		return nil, nil, err
	}
	slots, err := fenceSlots(len(set) == 1 && set[0] == Fence{Name: vol.FenceSSO})
	if err != nil {
		return nil, nil, err
	}
	var conn *sql.Conn
	free, err := slots.Take(wait)
	if err == nil {
		conn, err = pool.Conn(wait)
		if err != nil {
			free()
		}
	}
	var timeoutMS int64
	if err == nil {
		rem := time.Until(deadline)
		if rem <= 0 {
			if cerr := ctx.Err(); cerr != nil {
				err = cerr
			} else {
				dbbackend.MarkBusy(ctx)
				err = fmt.Errorf("%w: no fence session", ErrFenceWait)
			}
		} else {
			// lock_timeout backs the context up on the server; the session is discarded after. A lock
			// timeout (55P03) or a deadlock PostgreSQL detects (40P01) is a bounded wait too.
			timeoutMS = max(int64(1), rem.Milliseconds())
			err = setSessionLockTimeout(wait, conn, timeoutMS)
		}
	}
	if err != nil && wait.Err() != nil && ctx.Err() == nil && !errors.Is(err, ErrFenceWait) {
		// The wait ran out before the locks: for a slot, a connection or its setup.
		dbbackend.MarkBusy(ctx)
		err = fmt.Errorf("%w: no fence session", ErrFenceWait)
	}
	if err == nil {
		err = lockFences(ctx, wait, conn, set, deadline, &timeoutMS)
	}
	if err == nil {
		if cerr := ctx.Err(); cerr != nil {
			err = cerr
		} else if lockDeadlineExpired(ctx) {
			err = fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(set[len(set)-1].Name))
		}
	}
	if err != nil {
		if conn != nil {
			discard(conn)
			free()
		}
		return nil, nil, err
	}
	owned, cancel := context.WithCancelCause(dbbackend.First(ctx))
	session := &fenceSession{schema: schema, conn: conn, lockTimeoutMS: timeoutMS, lost: cancel, since: time.Now(), kinds: fenceKinds(set)}
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		probe(owned, conn, cancel, &session.mu, lockProbeTimeout, 0, time.Time{})
	}()
	var once sync.Once
	return context.WithValue(owned, heldFencesKey{}, heldFences{session, top}), func() {
		once.Do(func() {
			cancel(nil)
			<-probeDone
			discard(conn)
			held := time.Since(session.since)
			free()
			session.logLongHold(held)
		})
	}, nil
}

// nest takes set on an already held session. Its wait outlasts lock_timeout by a second, so
// PostgreSQL ends a long wait with 55P03 and the session survives it.
func (f *fenceSession) nest(ctx context.Context, set []Fence, rank int) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	budget, deadline := fenceWaitBudget(ctx)
	if budget <= 0 {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(set[0].Name))
	}
	wait, cancelWait := context.WithDeadline(ctx, deadline.Add(time.Second))
	defer cancelWait()
	f.mu.Lock()
	var err error
	if cerr := ctx.Err(); cerr != nil {
		err = cerr
	} else if rem := time.Until(deadline); rem <= 0 {
		err = fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(set[0].Name))
	} else {
		timeoutMS := max(int64(1), rem.Milliseconds())
		if timeoutMS != f.lockTimeoutMS {
			if err = setSessionLockTimeout(wait, f.conn, timeoutMS); err == nil {
				f.lockTimeoutMS = timeoutMS
			}
		}
		if err == nil {
			err = lockFences(ctx, wait, f.conn, set, deadline, &f.lockTimeoutMS)
		}
		if err == nil {
			if cerr := ctx.Err(); cerr != nil {
				err = cerr
			} else if lockDeadlineExpired(ctx) {
				err = fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(set[len(set)-1].Name))
			}
			if err != nil {
				if uerr := unlockFences(f.conn, set); uerr != nil {
					err = errors.Join(err, errFenceStuck, uerr)
				}
			}
		}
	}
	if err == nil {
		for _, kind := range fenceKinds(set) {
			if !slices.Contains(f.kinds, kind) {
				f.kinds = append(f.kinds, kind)
			}
		}
	}
	f.mu.Unlock()
	if errors.Is(err, errFenceStuck) {
		f.lost(fmt.Errorf("%w: %v", ErrOwnershipLost, err))
	}
	if err != nil {
		return nil, nil, err
	}
	var once sync.Once
	return context.WithValue(ctx, heldFencesKey{}, heldFences{f, rank}), func() {
		once.Do(func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			// A fence a failed unlock left held is released only by the outermost discard,
			// so the owners stop now rather than working past a fence they still hold.
			if err := unlockFences(f.conn, set); err != nil {
				f.lost(fmt.Errorf("%w: fence release: %v", ErrOwnershipLost, err))
			}
		})
	}, nil
}

// lockFences takes set in order on conn. A set that fails part way is released by the
// caller: the outermost by discarding the session, a nested one here.
func lockFences(ctx, wait context.Context, conn *sql.Conn, set []Fence, deadline time.Time, currentTimeoutMS *int64) error {
	for i, f := range set {
		if i > 0 {
			if err := ctx.Err(); err != nil {
				if uerr := unlockFences(conn, set[:i]); uerr != nil {
					return errors.Join(err, errFenceStuck, uerr)
				}
				return err
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				err := fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(f.Name))
				if uerr := unlockFences(conn, set[:i]); uerr != nil {
					return errors.Join(err, errFenceStuck, uerr)
				}
				return err
			}
			timeoutMS := max(int64(1), rem.Milliseconds())
			if currentTimeoutMS == nil || timeoutMS != *currentTimeoutMS {
				if err := setSessionLockTimeout(wait, conn, timeoutMS); err != nil {
					if uerr := unlockFences(conn, set[:i]); uerr != nil {
						return errors.Join(err, errFenceStuck, uerr)
					}
					return err
				}
				if currentTimeoutMS != nil {
					*currentTimeoutMS = timeoutMS
				}
			}
		}
		fn := "pg_advisory_lock"
		if f.Shared {
			fn = "pg_advisory_lock_shared"
		}
		if _, err := conn.ExecContext(wait, `SELECT `+fn+`(`+fenceKey+`)`, fenceName(f.Name)); err != nil {
			var pg *pgconn.PgError
			if wait.Err() != nil && ctx.Err() == nil || errors.As(err, &pg) && (pg.Code == "55P03" || pg.Code == "40P01") {
				err = fmt.Errorf("%w: %s", ErrFenceWait, fenceKind(f.Name))
			}
			if uerr := unlockFences(conn, set[:i]); uerr != nil {
				return errors.Join(err, errFenceStuck, uerr)
			}
			return err
		}
	}
	return nil
}

// errFenceStuck is a partly acquired set whose cleanup failed: the session still holds part.
var errFenceStuck = errors.New("state: fence cleanup failed")

// fenceUnlockSQL is one unlock statement; a variable so a test can stall it on the server.
var fenceUnlockSQL = func(shared bool) string {
	if shared {
		return `SELECT pg_advisory_unlock_shared(` + fenceKey + `)`
	}
	return `SELECT pg_advisory_unlock(` + fenceKey + `)`
}

// unlockFences releases set on conn, newest first, within lockProbeTimeout in all: a stalled
// connection must not hold the session mutex (and so the probe) indefinitely.
func unlockFences(conn *sql.Conn, set []Fence) error {
	ctx, cancel := context.WithTimeout(context.Background(), lockProbeTimeout)
	defer cancel()
	for _, f := range slices.Backward(set) {
		if _, err := conn.ExecContext(ctx, fenceUnlockSQL(f.Shared), fenceName(f.Name)); err != nil {
			return err
		}
	}
	return nil
}

// HasHeldFence reports whether ctx already carries an active fence session.
func HasHeldFence(ctx context.Context) bool {
	_, ok := ctx.Value(heldFencesKey{}).(heldFences)
	return ok
}

// FenceKey64 returns the 64-bit PostgreSQL advisory lock key matching
// HoldFences / fenceKey for stateDir and name, along with the current wait
// bound and validated fence kind.
func FenceKey64(stateDir, name string) (key int64, wait time.Duration, kind string, err error) {
	if !dbbackend.Postgres() {
		return 0, 0, "", errFencePG
	}
	kind = fenceKind(name)
	if kind == "" {
		return 0, 0, "", errFence
	}
	schema, _, err := dbbackend.SchemaName(filepath.Join(stateDir, "state.db"))
	if err != nil {
		return 0, 0, "", err
	}
	sum := sha256.Sum256([]byte(schema + ":" + fenceName(name)))
	return int64(binary.BigEndian.Uint64(sum[:8])), fenceWait, kind, nil
}

// VolFence is vol's FenceFunc for the table mounts of the instance whose state is stateDir.
// It opens nothing until a fence is taken.
func VolFence(stateDir string) vol.FenceFunc {
	s := &Store{baseDir: stateDir}
	return func(ctx context.Context, name string, shared bool) (context.Context, func(), error) {
		return s.HoldFences(ctx, []Fence{{Name: name, Shared: shared}})
	}
}
