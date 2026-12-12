package mailbox

import (
	"context"
	"sync/atomic"
	"time"
)

// ErrPoolFull refuses a write that adds bytes past the owner's org storage pool (tenancy
// design "Quotas"). It is ErrCapacity, so callers keep today's capacity answer, and its
// text is fit to show a member.
var ErrPoolFull error = poolFull{}

type poolFull struct{}

func (poolFull) Error() string {
	return "your organisation's storage is full; delete mail or files in any app to free space"
}
func (poolFull) Is(target error) bool { return target == ErrCapacity }

// PoolCheck answers whether owner's org has room for add more bytes: nil, ErrPoolFull, or
// the error that kept it from deciding.
type PoolCheck func(ctx context.Context, owner Owner, add int64) error

// PoolCommit durably marks owner's org dirty after a mailbox write commits, so an idle
// storage reporter re-scans the org even if it ran while the writer was paused between
// reservation and commit.
type PoolCommit func(ctx context.Context, owner Owner)

var (
	poolCheck  atomic.Pointer[PoolCheck]
	poolCommit atomic.Pointer[PoolCommit]
)

// SetPoolCheck installs the multi-tenant pool check for every store in the process; nil
// removes it. Single-tenant installs never set it, so nothing is checked there.
// ponytail: process-wide, like the drive reserve; a per-store option is the upgrade if
// one process ever serves two installs.
func SetPoolCheck(f PoolCheck) {
	if f == nil {
		poolCheck.Store(nil)
		return
	}
	poolCheck.Store(&f)
}

// SetPoolCommit installs the multi-tenant post-commit notification beside SetPoolCheck.
func SetPoolCommit(f PoolCommit) {
	if f == nil {
		poolCommit.Store(nil)
		return
	}
	poolCommit.Store(&f)
}

// checkPool runs the installed check for n new bytes. exempt is checkReserve's: bytes
// already charged (a gateway receipt held while receiving accepted it).
func (s *Store) checkPool(ctx context.Context, n int64, exempt bool) error {
	f := poolCheck.Load()
	if f == nil || exempt || n <= 0 {
		return nil
	}
	return (*f)(ctx, s.owner, n)
}

// poolCommitTimeout bounds the detached post-commit dirty notification so a stalled
// tenancy database cannot hold a caller indefinitely after its mailbox write commits.
const poolCommitTimeout = 5 * time.Second

func (s *Store) notifyPoolCommit(ctx context.Context) {
	if f := poolCommit.Load(); f != nil {
		commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), poolCommitTimeout)
		defer cancel()
		(*f)(commitCtx, s.owner)
	}
}
