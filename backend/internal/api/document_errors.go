package api

import (
	"errors"
	"net/http"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// documentStatus is the status for err. A bounded document retry, and a wait for a lock that ran
// out, are temporary contention refusals, and w then says when to come back. Every other error
// retains the handler's existing status and message, including in file mode.
func documentStatus(w http.ResponseWriter, err error, fallback int) int {
	if errors.Is(err, vol.ErrBusy) || errors.Is(err, vol.ErrStale) || isSyncLockWait(err) {
		w.Header().Set("Retry-After", poolBusyRetryAfter)
		return http.StatusServiceUnavailable
	}
	if errors.Is(err, vol.ErrTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return fallback
}

const mailboxRetryAfter = "2"

// mailboxBeingSetUp reports a refusal that ends by itself: not one that can't be decided right now,
// and none that waiting never changes.
func mailboxBeingSetUp(err error) bool {
	for _, other := range []error{sso.ErrNativeUnavailable, sso.ErrNativeMailDisabled, sso.ErrNativeAdministrator, sso.ErrNativeMailboxUnknown} {
		if errors.Is(err, other) {
			return false
		}
	}
	return errors.Is(err, sso.ErrNativeProvisioning)
}

// writeOpenError answers a person's store that could not be opened. While their mailbox is still
// being set up, or cannot be checked right now, that is a 503 to ask again after.
func writeOpenError(w http.ResponseWriter, store string, err error) {
	switch {
	case errors.Is(err, sso.ErrNativeUnavailable):
		writeTryLater(w)
	case mailboxBeingSetUp(err):
		w.Header().Set("Retry-After", mailboxRetryAfter)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "mailbox_pending", "error": "Your mailbox is not ready yet. Try again shortly."})
	default:
		http.Error(w, "failed to open "+store, documentStatus(w, err, http.StatusInternalServerError))
	}
}
