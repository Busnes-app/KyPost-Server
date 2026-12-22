package mailbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// ErrSealTooLarge refuses incoming mail whose encrypted form would exceed the mailbox's
// message limit. It is ErrUnimportable: a file import skips it, and receiving keeps it in
// the buffer (quarantined) rather than store it in plaintext.
var ErrSealTooLarge = fmt.Errorf("%w: too large to store encrypted within the mailbox message limit", ErrUnimportable)

// Seal encrypts one new incoming message for owner before it is stored (E2E_PGP.md,
// "Incoming mail encryption"). It returns raw itself when owner has no usable key (the
// mail is stored as received until the backlog sweep seals it) and an error to refuse.
// members are the accounts besides the owner actually included in the seal.
// release ends the owner's incoming key hold (users.HoldIncomingKey); the store calls it
// once the message has committed or failed, never before.
type Seal func(ctx context.Context, owner Owner, raw []byte) (sealed []byte, members []string, release func(), err error)

var seal atomic.Pointer[Seal]

// InstallSeal installs the incoming seal for every store in the process unless one is
// already installed (the daemon's own, when it runs the receiving importer in-process).
// remove uninstalls it if it is still this one. Every mailbox-writing process installs
// one at start (app); only tests run without. ponytail: process-wide, like SetPoolCheck.
func InstallSeal(f Seal) (remove func()) {
	p := &f
	if !seal.CompareAndSwap(nil, p) {
		return func() {}
	}
	return func() { seal.CompareAndSwap(p, nil) }
}

// ErrNoSeal refuses received or imported mail in multi-tenant mode when no seal is
// installed: a missing seal never stores mail as received there (edge-seal design).
var ErrNoSeal = errors.New("no incoming seal installed; multi-tenant mode refuses to store mail as received")

// largeSealBytes is the size from which a seal waits for largeSeals.
const largeSealBytes = 8 << 20

// largeSeals admits one large seal at a time across the process.
var largeSeals = make(chan struct{}, 1)

type arrivalSealKey struct{}

// SealAtArrival identifies the receiving edge, not a later import or backlog sweep.
func SealAtArrival(ctx context.Context) context.Context {
	return context.WithValue(ctx, arrivalSealKey{}, true)
}

func IsArrivalSeal(ctx context.Context) bool {
	return ctx.Value(arrivalSealKey{}) == true
}

// SealFor runs the installed seal for owner, as a store would, and reports whether it
// encrypted raw. The multi-mode receiving edge seals with it before the buffer commit.
// release is never nil. An own copy names no members, although their keys are in the
// seal: they are never granted the owner's drafts and Sent copies, whatever path stores one.
func SealFor(ctx context.Context, owner Owner, raw []byte) (encrypted bool, sealed []byte, members []string, release func(), err error) {
	f := seal.Load()
	if f == nil {
		if mode, _, err := config.Tenancy(); err != nil || mode == config.TenancyMulti {
			return false, nil, nil, func() {}, errors.Join(ErrNoSeal, err)
		}
		return false, raw, nil, func() {}, nil
	}
	if len(raw) > largeSealBytes {
		// One large seal at a time per process: one 25 MiB message peaks at about
		// 250 MiB while it is encrypted and armored.
		select {
		case largeSeals <- struct{}{}:
			defer func() { <-largeSeals }()
		case <-ctx.Done():
			return false, nil, nil, func() {}, ctx.Err()
		}
	}
	sealed, members, release, err = (*f)(ctx, owner, raw)
	if err != nil {
		return false, nil, nil, func() {}, err
	}
	if IsOwnCopy(ctx) {
		members = nil
	}
	return !bytes.Equal(sealed, raw), sealed, members, release, nil
}

// sealIncoming runs the installed seal over a received or imported message and reports
// whether it encrypted it. release is never nil.
func (s *Store) sealIncoming(ctx context.Context, raw []byte, limit int64) (bool, []byte, []string, func(), error) {
	encrypted, sealed, members, release, err := SealFor(ctx, s.owner, raw)
	if err != nil {
		return false, nil, nil, func() {}, err
	}
	if int64(len(sealed)) > limit {
		release()
		return false, nil, nil, func() {}, ErrSealTooLarge
	}
	return encrypted, sealed, members, release, nil
}
