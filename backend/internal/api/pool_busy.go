package api

import (
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// poolBusyRetryAfter is the Retry-After of a 503 for exhausted database capacity.
const poolBusyRetryAfter = "5"

// withPoolBusy turns a handler's 5xx into 503 with Retry-After when its database work
// timed out waiting for a pool slot or connection (dbbackend.ErrPoolWait, a fence or key
// hold wait): the client retries a busy server instead of reading a failure (KyPost H6).
// Handlers keep their own error text. A 500 that stays one goes to failure once it is answered.
func withPoolBusy(next http.Handler, failure func(*http.Request, error, time.Duration)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		began := time.Now()
		ctx, busy := dbbackend.TrackBusy(r.Context())
		bw := &busyWriter{ResponseWriter: w, busy: busy}
		var wrapped http.ResponseWriter = bw
		if f, ok := w.(interface{ Flush() }); ok {
			wrapped = &flushingBusyWriter{bw, f.Flush}
		}
		next.ServeHTTP(wrapped, r.WithContext(ctx))
		if bw.code == http.StatusInternalServerError {
			failure(r, bw.failure, time.Since(began))
		}
	})
}

type busyWriter struct {
	http.ResponseWriter
	busy    func() bool
	wrote   bool
	code    int
	failure error
}

func (b *busyWriter) noteFailure(err error) { b.failure = err }

func (b *busyWriter) WriteHeader(code int) {
	if !b.wrote && code >= 500 && b.busy() {
		code = http.StatusServiceUnavailable
		b.Header().Set("Retry-After", poolBusyRetryAfter)
	}
	if !b.wrote {
		b.wrote, b.code = true, code
	}
	b.ResponseWriter.WriteHeader(code)
}

func (b *busyWriter) Write(p []byte) (int, error) {
	b.wrote = true
	return b.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection's deadlines and flusher.
func (b *busyWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

type flushingBusyWriter struct {
	*busyWriter
	flush func()
}

func (b *flushingBusyWriter) Flush() { _ = b.FlushError() }

func (b *flushingBusyWriter) FlushError() error {
	b.wrote = true
	if f, ok := b.ResponseWriter.(interface{ FlushError() error }); ok {
		return f.FlushError()
	}
	b.flush()
	return nil
}
