package api

import (
	"errors"
	"net/http"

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
