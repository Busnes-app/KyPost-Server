package vol

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
)

// A stalled or broken-off read is asked once more, for a patient caller twice; an answer is final, and so is a caller
// that left.
func TestReadBodyAsksOnceMore(t *testing.T) {
	const body = "stored bytes"
	tries := readTries
	t.Cleanup(func() { readTries = tries })
	readTries[0].base, readTries[1].base, readTries[2].base = 400*time.Millisecond, 2*time.Second, 2*time.Second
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
	// A client that hangs up says so before its socket closes: a handler that then went on
	// could still complete the answer, so a stalled one ends the connection instead.
	stall := func(r *http.Request, d time.Duration) {
		select {
		case <-r.Context().Done():
			panic(http.ErrAbortHandler)
		case <-time.After(d):
		}
	}
	for name, tc := range map[string]struct {
		answer  answers
		asked   int32
		fails   error // nil: the body is read
		silent  bool  // NoAnswer
		patient bool
	}{
		"at once": {func(_ int32, w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }, 1, nil, false, false},
		"the first stalls": {func(try int32, w http.ResponseWriter, r *http.Request) {
			if try == 1 {
				stall(r, 5*time.Second)
			}
			_, _ = w.Write([]byte(body))
		}, 2, nil, false, false},
		"the first stalls in the body": {func(try int32, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "12")
			_, _ = w.Write([]byte(body[:3]))
			if try == 1 {
				w.(http.Flusher).Flush()
				stall(r, 5*time.Second)
			}
			_, _ = w.Write([]byte(body[3:]))
		}, 2, nil, false, false},
		"the first breaks off": {func(try int32, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "12")
			if try == 1 {
				_, _ = w.Write([]byte(body[:3]))
				panic(http.ErrAbortHandler)
			}
			_, _ = w.Write([]byte(body))
		}, 2, nil, false, false},
		"slow, but in time for the second": {func(_ int32, w http.ResponseWriter, r *http.Request) {
			stall(r, 700*time.Millisecond)
			_, _ = w.Write([]byte(body))
		}, 2, nil, false, false},
		"both stall":     {func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) }, 2, context.DeadlineExceeded, true, false},
		"missing":        {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, 1, fs.ErrNotExist, false, false},
		"refused":        {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, 1, s3.ErrFailure, false, false},
		"a server error": {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotImplemented) }, 1, s3.ErrFailure, true, false},
		"the third answers": {func(try int32, w http.ResponseWriter, r *http.Request) {
			if try < 3 {
				stall(r, 5*time.Second)
			}
			_, _ = w.Write([]byte(body))
		}, 3, nil, false, true},
		"all three stall":           {func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) }, 3, context.DeadlineExceeded, true, true},
		"missing for a patient one": {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, 1, fs.ErrNotExist, false, true},
		"refused to a patient one":  {func(_ int32, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, 1, s3.ErrFailure, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			o, asked := bucket(t, tc.answer)
			got, err := o.ReadBody(context.Background(), "kypost/cells/cell-a/probe/x", int64(len(body)), tc.patient)
			if tc.fails == nil && (err != nil || string(got) != body) || !errors.Is(err, tc.fails) {
				t.Fatalf("read %q: %v, want %v", got, err, tc.fails)
			}
			if NoAnswer(err) != tc.silent {
				t.Fatalf("no answer: %v, want %v: %v", NoAnswer(err), tc.silent, err)
			}
			if asked.Load() != tc.asked {
				t.Fatalf("asked %d times, want %d", asked.Load(), tc.asked)
			}
		})
	}
	o, asked := bucket(t, func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) })
	gone, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := o.ReadBody(gone, "kypost/cells/cell-a/probe/x", 12, true); !errors.Is(err, context.DeadlineExceeded) || asked.Load() != 1 {
		t.Fatalf("a caller that left: asked %d times: %v", asked.Load(), err)
	}

	readTries[1].base, readTries[2].base = 600*time.Millisecond, 600*time.Millisecond

	// The key service reports a time-out in its own words. That is asked again too, but not
	// its refusal, nor a body that isn't authentic.
	errKey := errors.New("key service: request failed")
	sealed := BodyPrefix(DefaultAppPrefix, "cell-a", "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01", "box") + strings.Repeat("0", 32)
	for name, tc := range map[string]struct {
		stalls bool
		asked  int32
		fails  error
	}{"the key stalls once": {true, 2, errObject}, "the key stalls": {true, 2, context.DeadlineExceeded}, "the key is refused": {false, 1, errKey}} {
		o, asked := bucket(t, func(_ int32, w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		o.key = func(ctx context.Context, _ string) ([]byte, error) {
			if asked.Load() == 2 && tc.fails == errObject {
				return make([]byte, 32), nil
			}
			if tc.stalls {
				<-ctx.Done()
			}
			return nil, errKey
		}
		// Patient or not: the bucket gave the body each time, so it is neither asked a third time nor blamed.
		for _, patient := range []bool{false, true} {
			asked.Store(0)
			if _, err := o.ReadBody(context.Background(), sealed, int64(len(body)), patient); !errors.Is(err, tc.fails) || asked.Load() != tc.asked || NoAnswer(err) != errors.Is(err, context.DeadlineExceeded) || Silent(err) {
				t.Fatalf("%s, patient %v: asked %d times: %v", name, patient, asked.Load(), err)
			}
		}
	}

	// With every place for a third try taken a read ends after its second, and gives back none
	// that isn't its own.
	places := thirdTries
	t.Cleanup(func() { thirdTries = places })
	thirdTries = make(chan struct{}, 1)
	for _, free := range []bool{true, false, true} {
		want := int32(3)
		if !free {
			want = 2
			thirdTries <- struct{}{}
		}
		o, asked := bucket(t, func(_ int32, _ http.ResponseWriter, r *http.Request) { stall(r, 5*time.Second) })
		if _, err := o.ReadBody(context.Background(), "kypost/cells/cell-a/probe/x", 12, true); !Silent(err) || asked.Load() != want {
			t.Fatalf("free %v: asked %d times, want %d: %v", free, asked.Load(), want, err)
		}
		if held := len(thirdTries); held != 0 == free {
			t.Fatalf("free %v: %d places taken afterwards", free, held)
		}
		if !free {
			<-thirdTries
		}
	}
}
