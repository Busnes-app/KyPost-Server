package sso

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// ErrNativeMailDisabled refuses a native account while KYPOST_NATIVE_MAIL is off.
var ErrNativeMailDisabled = fmt.Errorf("native mailbox mode is disabled; enable KYPOST_NATIVE_MAIL explicitly: %w", ErrNativeProvisioning)

// ErrNativeUnavailable says that an admission could not be decided: something it asks can't be
// read now. It is no refusal of the account, so nobody's credential ends for it.
var ErrNativeUnavailable = errors.New("the mailbox's authority can't be read now")

// undecided marks err as ErrNativeUnavailable unless it is a refusal.
func undecided(err error) error {
	switch {
	case err == nil, errors.Is(err, ErrNativeUnavailable):
		return err
	case errors.Is(err, ErrNativeProvisioning), errors.Is(err, ErrNativeRestoreHold), errors.Is(err, users.ErrNotFound):
		return err
	}
	return fmt.Errorf("%w: %w", ErrNativeUnavailable, err)
}

// Temporary reports an error that says nothing about the account or the message: the database,
// its pool or a lock didn't answer in time, or there was no memory for a large message just
// then. The same work can succeed later.
func Temporary(err error) bool {
	for _, target := range []error{ErrNativeUnavailable, dbbackend.ErrPoolWait, state.ErrFenceWait, vol.ErrLockWait, imapadapter.ErrOpenBusy, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// AdmitUserMailbox is the native-mail admission the api and daemon share;
// mailboxID "" is the primary. native is true for every native account, so a
// refused one (mode off, SSO off, authority stale) never falls back to IMAP.
// An account that is not native has no extra mailboxes.
// It uses only exported sso API so it can move to internal/native as is.
// held is an open client's storage (nil without one); see mailbox.Prepared.
func AdmitUserMailbox(ctx context.Context, nativeMode bool, settings *Store, life *LifecycleStore, accounts *users.Store, stateRoot, userID, mailboxID string, held *mailbox.Prepared) (a NativeAssignment, native bool, err error) {
	defer func() { err = undecided(err) }()
	u, err := accounts.Get(userID)
	if err != nil {
		return NativeAssignment{}, false, err
	}
	if u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
		if mailboxID != "" {
			return NativeAssignment{}, false, ErrNativeMailboxUnknown
		}
		return NativeAssignment{}, false, nil
	}
	if !nativeMode {
		return NativeAssignment{}, true, ErrNativeMailDisabled
	}
	current, err := settings.LoadStrict(ctx)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return NativeAssignment{}, true, fmt.Errorf("%w: %w", ErrNativeUnavailable, err)
	}
	if !current.Enabled {
		return NativeAssignment{}, true, ErrNativeProvisioning
	}
	a, err = life.admitOpenMailbox(ctx, stateRoot, current.IssuerURL, userID, cmp.Or(mailboxID, userID), accounts, &u, held)
	return a, true, err
}
