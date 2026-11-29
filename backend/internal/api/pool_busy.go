package api

import (
	"net/http"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// poolBusyRetryAfter is the Retry-After of a 503 for exhausted database capacity.
const poolBusyRetryAfter = "5"

// withPoolBusy turns a handler's 5xx into 503 with Retry-After when its database work
// timed out waiting for a pool slot or connection (dbbackend.ErrPoolWait, a fence or key
// hold wait): the client retries a busy server instead of reading a failure (KyPost H6).
// Handlers keep their own error text.
func withPoolBusy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, busy := dbbackend.TrackBusy(r.Context())
		bw := &busyWriter{ResponseWriter: w, busy: busy}
		var wrapped http.ResponseWriter = bw
		if _, ok := w.(http.Flusher); ok {
			wrapped = &flushingBusyWriter{bw}
		}
		next.ServeHTTP(wrapped, r.WithContext(ctx))
	})
}

type busyWriter struct {
	http.ResponseWriter
	busy  func() bool
	wrote bool
}

func (b *busyWriter) WriteHeader(code int) {
	if !b.wrote && code >= 500 && b.busy() {
		code = http.StatusServiceUnavailable
		b.Header().Set("Retry-After", poolBusyRetryAfter)
	}
	b.wrote = true
	b.ResponseWriter.WriteHeader(code)
}

func (b *busyWriter) Write(p []byte) (int, error) {
	b.wrote = true
	return b.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection's deadlines and flusher.
func (b *busyWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

type flushingBusyWriter struct{ *busyWriter }

func (b *flushingBusyWriter) Flush() { _ = b.FlushError() }

func (b *flushingBusyWriter) FlushError() error {
	b.wrote = true
	return http.NewResponseController(b.ResponseWriter).Flush()
}
