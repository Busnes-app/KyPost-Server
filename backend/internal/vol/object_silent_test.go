package vol

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// A body the bucket does not give is logged with the phase, the status, the time and the
// bucket's request ID, through the production logger: without the object's path, and not
// more than once in silentEvery.
func TestSilentBucketIsLogged(t *testing.T) {
	tries := readTries
	t.Cleanup(func() { readTries = tries })
	for i := range readTries {
		readTries[i].base = 300 * time.Millisecond
	}
	var logs bytes.Buffer
	logger, err := logging.NewWithOutput(&logs)
	if err != nil {
		t.Fatal(err)
	}
	prev := slog.Default()
	slog.SetDefault(slog.New(logger.Handler()))
	t.Cleanup(func() { slog.SetDefault(prev) })
	limit := func(last time.Time) {
		silent.Lock()
		silent.last = last
		silent.Unlock()
	}
	t.Cleanup(func() { limit(time.Time{}) })

	const path = "kypost/cells/cell-a/probe/private-name"
	stall := func(r *http.Request) {
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	}
	object := func(answer http.HandlerFunc, dial func(context.Context, string, string) (net.Conn, error)) *Object {
		srv := httptest.NewTLSServer(answer)
		t.Cleanup(srv.Close)
		client := srv.Client()
		if dial != nil {
			client.Transport = &http.Transport{DialContext: dial}
		}
		client.Transport = NoteProgress(client.Transport)
		c, err := s3.New(s3.Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "a", SecretKey: "s", HTTP: client})
		if err != nil {
			t.Fatal(err)
		}
		o, err := NewObject(c, DefaultAppPrefix, []string{"cell-a"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	silentBeforeHeader := func(_ http.ResponseWriter, r *http.Request) { stall(r) }

	for name, tc := range map[string]struct {
		answer  http.HandlerFunc
		dial    func(context.Context, string, string) (net.Conn, error)
		patient bool
		want    map[string]any
	}{
		"no connection": {silentBeforeHeader, func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, false, map[string]any{"phase": "connect", "status": 0.0, "attempts": 2.0}},
		"no first byte": {silentBeforeHeader, nil, true, map[string]any{"phase": "first_byte", "status": 0.0, "attempts": 3.0}},
		"half a body": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Amz-Request-Id", "tx0-12.a_\"/b "+strings.Repeat("9", 100))
			w.Header().Set("Content-Length", "12")
			_, _ = w.Write([]byte("sto"))
			w.(http.Flusher).Flush()
			stall(r)
		}, nil, false, map[string]any{"phase": "body", "status": 200.0, "attempts": 2.0, "storage_request_id": ("tx0-12.a_b" + strings.Repeat("9", 100))[:64]}},
		"a server error": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Amz-Request-Id", "tx1")
			w.WriteHeader(http.StatusNotImplemented)
		}, nil, true, map[string]any{"phase": "error_answer", "status": 501.0, "attempts": 1.0, "storage_request_id": "tx1"}},
	} {
		t.Run(name, func(t *testing.T) {
			logs.Reset()
			limit(time.Time{})
			if _, err := object(tc.answer, tc.dial).ReadBody(context.Background(), path, 12, tc.patient); !NoAnswer(err) {
				t.Fatalf("read: %v", err)
			}
			var line map[string]any
			if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
				t.Fatalf("not one line: %v: %s", err, logs.String())
			}
			for k, v := range tc.want {
				if line[k] != v {
					t.Errorf("%s = %v, want %v: %s", k, line[k], v, logs.String())
				}
			}
			if _, ok := line["duration_ms"].(float64); !ok || strings.Contains(logs.String(), "dropped_fields") {
				t.Errorf("a field is missing: %s", logs.String())
			}
			for _, private := range []string{"private-name", "cell-a", "127.0.0.1"} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("the line names %q: %s", private, logs.String())
				}
			}
		})
	}

	// Within silentEvery the next ones are only counted, and the line after it says how many.
	logs.Reset()
	limit(time.Now())
	o := object(silentBeforeHeader, nil)
	read := func(ctx context.Context) { _, _ = o.ReadBody(ctx, path, 12, false) }
	read(context.Background())
	read(context.Background())
	if logs.Len() != 0 {
		t.Fatalf("logged within the limit: %s", logs.String())
	}
	limit(time.Now().Add(-silentEvery))
	read(context.Background())
	if strings.Count(logs.String(), "\n") != 1 || !strings.Contains(logs.String(), `"skipped":2`) {
		t.Fatalf("after the limit: %s", logs.String())
	}

	// Neither a caller that left nor a missing object is a silent bucket.
	logs.Reset()
	limit(time.Time{})
	gone, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	read(gone)
	o = object(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, nil)
	read(context.Background())
	// Nor is a key service that does not answer.
	o = object(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("sealed")) }, nil)
	o.key = func(ctx context.Context, _ string) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	if _, err := o.ReadBody(context.Background(), BodyPrefix(DefaultAppPrefix, "cell-a", "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01", "box")+strings.Repeat("0", 32), 6, true); !NoAnswer(err) {
		t.Fatalf("a silent key service: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("logged: %s", logs.String())
	}
}
