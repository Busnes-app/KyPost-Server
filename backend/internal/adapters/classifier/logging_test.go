package classifier

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifierLogsFailureContextAtDefaultLevel(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(old)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/pull" {
			w.Write([]byte(`{"status":"success"}`))
			return
		}
		w.Write([]byte(`{"response":"you've reached your weekly chat limit"}`))
	}))
	defer srv.Close()
	c := NewHTTPClient(srv.URL, "", "/api/generate", "", 0)
	if _, err := c.Classify(context.Background(), []string{"work"}, "", "", "", ""); !errors.Is(err, ErrCreditsExhausted) {
		t.Fatalf("credits exhaustion: err = %v, want ErrCreditsExhausted", err)
	}
	for _, want := range []string{"credits_exhausted", "OLLAMA WARMUP", "CLASSIFY FAILED"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), `"reason"`) {
		t.Fatalf("classifier error log must not emit raw reason field: %s", out.String())
	}
	c.logFailure("classify", errors.New("connection refused\nforged-remote-body"))
	if strings.Contains(out.String(), "forged-remote-body") {
		t.Fatalf("free-form error text escaped into classifier log: %s", out.String())
	}
	if !strings.Contains(out.String(), `"error_kind":"transport_error"`) {
		t.Fatalf("missing bounded transport error_kind: %s", out.String())
	}
}

func TestClassifierErrorResponsesNeverReachLogs(t *testing.T) {
	for _, kind := range []string{"classify-http", "classify-json", "pull-http", "credits", "no-label"} {
		t.Run(kind, func(t *testing.T) {
			var out bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
			defer slog.SetDefault(old)
			const private = "PRIVATE-SUBJECT-AND-BODY"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/pull" && kind != "pull-http" {
					w.Write([]byte(`{"status":"success"}`))
					return
				}
				switch kind {
				case "classify-http", "pull-http":
					w.WriteHeader(503)
					w.Write([]byte(private))
				case "classify-json":
					w.Write([]byte(`{"error":"` + private + `"}`))
				case "no-label":
					w.Write([]byte(`{"response":"` + private + `"}`))
				case "credits":
					w.Write([]byte(`{"response":"you've reached your weekly chat limit ` + private + `"}`))
				}
			}))
			defer srv.Close()
			c := NewHTTPClient(srv.URL, "", "/api/generate", "", 0)
			_, err := c.Classify(context.Background(), []string{"work"}, "", "", private, "")
			if err == nil {
				t.Fatal("expected failure")
			}
			if strings.Contains(out.String(), private) || strings.Contains(err.Error(), private) {
				t.Fatal("upstream content escaped through diagnostic or returned error")
			}
			if strings.Contains(out.String(), `"reason"`) {
				t.Fatalf("remote classifier failure logged under reason: %s", out.String())
			}
			if (kind == "classify-http" || kind == "pull-http") && (!strings.Contains(out.String(), `"status":503`) || !strings.Contains(out.String(), `"error_kind":"http_status"`)) {
				t.Fatalf("lost safe HTTP status or error_kind: %s", out.String())
			}
			if kind == "classify-json" && !strings.Contains(out.String(), `"error_kind":"upstream_error"`) {
				t.Fatalf("missing upstream_error kind: %s", out.String())
			}
			var status *StatusError
			if kind == "classify-http" && (!errors.As(err, &status) || status.StatusCode != 503) {
				t.Fatalf("classify-http: err = %v, want StatusError 503", err)
			}
		})
	}
}

// An installed model is not pulled again: a pull writes into the models
// directory, which a supported pre-populated cache may not let the container do.
func TestWarmupSkipsPullForInstalledModel(t *testing.T) {
	var pulls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/show":
			w.Write([]byte(`{"modelfile":""}`))
		case "/api/pull":
			pulls++
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"error":"open /models/blobs/sha256-x.tmp: permission denied"}`))
		default:
			w.Write([]byte(`{"response":"work"}`))
		}
	}))
	defer srv.Close()
	c := NewHTTPClient(srv.URL, "", "/api/generate", "", 0)
	if _, err := c.Classify(context.Background(), []string{"work"}, "", "", "", ""); err != nil {
		t.Fatalf("classify with installed model: %v", err)
	}
	if pulls != 0 {
		t.Fatalf("pulled %d times for an installed model", pulls)
	}
}
