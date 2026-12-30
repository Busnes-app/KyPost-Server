package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

func noFailure(*http.Request, error, time.Duration) {}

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
		}), noFailure)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/inbox", nil))
		if rec.Code != c.want || rec.Header().Get("Retry-After") != c.retryAfter {
			t.Errorf("busy=%v status %d: got %d Retry-After %q", c.busy, c.status, rec.Code, rec.Header().Get("Retry-After"))
		}
	}
}

func TestPoolBusyPreservesFlusher(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		rec := httptest.NewRecorder()
		var outer http.ResponseWriter = rec
		if !enabled {
			outer = struct{ http.ResponseWriter }{rec}
		}
		h := withPoolBusy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			if ok != enabled {
				t.Fatalf("Flusher exposed=%v, want %v", ok, enabled)
			}
			if enabled {
				flusher.Flush()
				if !rec.Flushed {
					t.Fatal("flush did not reach the underlying response")
				}
				dbbackend.MarkBusy(r.Context())
				w.WriteHeader(http.StatusInternalServerError)
			}
		}), noFailure)
		h.ServeHTTP(outer, httptest.NewRequest(http.MethodGet, "/stream", nil))
		if enabled && (rec.Code != http.StatusOK || rec.Header().Get("Retry-After") != "") {
			t.Fatal("pool-busy handling attempted to rewrite a flushed response")
		}
	}
}

var errTestPoolFlush = errors.New("flush failed")

type failingPoolFlusher struct{ http.ResponseWriter }

func (failingPoolFlusher) Flush()            {}
func (failingPoolFlusher) FlushError() error { return errTestPoolFlush }

func TestPoolBusyPreservesFlushError(t *testing.T) {
	h := withPoolBusy(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); !errors.Is(err, errTestPoolFlush) {
			t.Fatalf("controller flush error = %v", err)
		}
	}), noFailure)
	h.ServeHTTP(failingPoolFlusher{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, "/stream", nil))
}
