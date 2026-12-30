package api

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// failed is 500 for err. It hands err to the request's log line (logFailure); a 500 written
// without it is logged as "unstated".
func failed(w http.ResponseWriter, err error) int {
	for w != nil {
		if n, ok := w.(interface{ noteFailure(error) }); ok {
			n.noteFailure(err)
			break
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		w = u.Unwrap()
	}
	return http.StatusInternalServerError
}

// logFailure logs a request answered 500: the route's pattern, the kind of error and the time
// taken. Never the error's text or the address asked for, which can name a person or an object.
// A caller who left is no failure of the server.
func (s *Server) logFailure(mux *http.ServeMux) func(*http.Request, error, time.Duration) {
	return func(r *http.Request, err error, took time.Duration) {
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		_, route := mux.Handler(r)
		s.logger.Error("a request failed", "route", route, "error_kind", failureKind(err),
			"duration_ms", strconv.FormatInt(took.Milliseconds(), 10))
	}
}

// failureKind names err without its text. What it does not know it calls by its Go type.
func failureKind(err error) string {
	var pg *pgconn.PgError
	var network net.Error
	switch {
	case err == nil:
		return "unstated"
	case errors.Is(err, dbbackend.ErrPoolWait):
		return "pool_wait"
	case errors.Is(err, vol.ErrBusy), errors.Is(err, vol.ErrStale):
		return "document_busy"
	case isSyncLockWait(err):
		return "lock_wait"
	case errors.Is(err, vol.ErrTooLarge):
		return "too_large"
	case errors.As(err, &pg):
		return "database_" + pg.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, sql.ErrTxDone):
		return "transaction_ended"
	case errors.Is(err, sql.ErrConnDone), errors.Is(err, driver.ErrBadConn):
		return "connection_ended"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.As(err, &network):
		return "network"
	}
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return fmt.Sprintf("%T", err)
		}
		err = next
	}
}
