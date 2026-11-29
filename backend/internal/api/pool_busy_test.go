package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A 5xx after a database pool wait (a 503 included) becomes 503 with Retry-After; any other 5xx, and a
// busy request that still succeeds, keep their status (KyPost H6).
func TestPoolBusyIs503(t *testing.T) {
	for _, c := range []struct {
		busy       bool
		status     int
		want       int
		retryAfter string
	}{
		{true, http.StatusInternalServerError, http.StatusServiceUnavailable, poolBusyRetryAfter},
		{false, http.StatusInternalServerError, http.StatusInternalServerError, ""},
		{true, http.StatusServiceUnavailable, http.StatusServiceUnavailable, poolBusyRetryAfter},
		{true, http.StatusOK, http.StatusOK, ""},
	} {
		h := withPoolBusy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.busy {
				dbbackend.MarkBusy(r.Context())
			}
			http.Error(w, "failed", c.status)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/inbox", nil))
		if rec.Code != c.want || rec.Header().Get("Retry-After") != c.retryAfter {
			t.Errorf("busy=%v status %d: got %d Retry-After %q", c.busy, c.status, rec.Code, rec.Header().Get("Retry-After"))
		}
	}
}
