package vol

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
)

// A stalled or broken-off read is asked once more; an answer is final, and so is a caller
// that left.
func TestReadBodyAsksOnceMore(t *testing.T) {
	const body = "stored bytes"
	tries := readTries
	t.Cleanup(func() { readTries = tries })
	readTries[0].base, readTries[1].base = 400*time.Millisecond, 2*time.Second
	type answers func(try int32, w http.ResponseWriter, r *http.Request)
	// Its own server for each case: a try that was cut short may still be in its handler.
	bucket := func(t *testing.T, answer answers) (*Object, *atomic.Int32) {
		t.Helper()
		var asked atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(asked.Add(1), w, r) }))
		t.Cleanup(srv.Close)
		c, err := s3.New(s3.Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		o, err := NewObject(c, DefaultAppPrefix, []string{"cell-a"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return o, &asked
	}
	stall := func(r *http.Request, d time.Duration) {
		select {
		case <-r.Context().Done():
		case <-time.After(d):
		}
	}
	for name, tc := range map[string]struct {
		answer answers
		asked  int32
		fails  error // nil: the body is read
	}{
		"at once": {func(_ int32, w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }, 1, nil},
		"the first stalls": {func(try int32, w http.ResponseWriter, r *http.Request) {
			if try == 1 {
				stall(r, 5*time.Second)
			}
			_, _ = w.Write([]byte(body))
		}, 2, nil},
		"the first stalls in the body": {func(try int32, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "12")
			_, _ = w.Write([]byte(body[:3]))
			if try == 1 {
				w.(http.Flusher).Flush()
				stall(r, 5*time.Second)
			}
			_, _ = w.Write([]byte(body[3:]))
		}, 2, nil},
		"the first breaks off": {func(try int32, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "12")
			if try == 1 {
				_, _ = w.Write([]byte(body[:3]))
				panic(http.ErrAbortHandler)
			}
			_, _ = w.Write([]byte(body))
		}, 2, nil},
		"slow, but in time for the second": {func(_ int32, w http.ResponseWriter, r *http.Request) {
			stall(r, 700*time.Millisecond)
			_, _ = w.Write([]byte(body))
		}, 2, nil},
		"both stall": {func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) }, 2, context.DeadlineExceeded},
		"missing":    {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, 1, fs.ErrNotExist},
		"refused":    {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, 1, s3.ErrFailure},
	} {
		t.Run(name, func(t *testing.T) {
			o, asked := bucket(t, tc.answer)
			got, err := o.ReadBody(context.Background(), "kypost/cells/cell-a/probe/x", int64(len(body)))
			if tc.fails == nil && (err != nil || string(got) != body) || !errors.Is(err, tc.fails) {
				t.Fatalf("read %q: %v, want %v", got, err, tc.fails)
			}
			if asked.Load() != tc.asked {
				t.Fatalf("asked %d times, want %d", asked.Load(), tc.asked)
			}
		})
	}
	o, asked := bucket(t, func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) })
	gone, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := o.ReadBody(gone, "kypost/cells/cell-a/probe/x", 12); !errors.Is(err, context.DeadlineExceeded) || asked.Load() != 1 {
		t.Fatalf("a caller that left: asked %d times: %v", asked.Load(), err)
	}
}
