package api

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// failureLines are the lines a request's failure left in the log.
func failureLines(t *testing.T, log *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(log.String()) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err, line)
		}
		if fields["message"] == "a request failed" {
			out = append(out, fields)
		}
	}
	return out
}

// inboxDocuments are contended documents in which the mail cache already knows its source.
type inboxDocuments struct{ contendedDocuments }

func (*inboxDocuments) Read(context.Context, string) ([]byte, int64, error) {
	return []byte(`{"sourceIdentity":"imap"}`), 1, nil
}

// inboxOver asks for the inbox of an account whose documents are docs, through every wrapper of
// the server.
func inboxOver(t *testing.T, docs *inboxDocuments) (*httptest.ResponseRecorder, *bytes.Buffer) {
	t.Helper()
	srv, userID := mailBodyServer(t, &fakeMailClient{})
	var log bytes.Buffer
	logger, err := logging.NewWithOutput(&log)
	if err != nil {
		t.Fatal(err)
	}
	srv.logger = logger
	release, err := vol.Mount(srv.userStateDir(userID), docs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	srv.userMu.Lock()
	delete(srv.userMailCache, userID)
	srv.userMu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/api/inbox?limit=500&bodies=0&since=0", nil)
	authRequestAs(srv, req, userID)
	docs.writes = 0
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec, &log
}

// Another writer was faster at every try: the caller is told to come back, not that the server
// failed.
func TestInboxLostRaceAnswers503(t *testing.T) {
	docs := &inboxDocuments{}
	rec, log := inboxOver(t, docs)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("%d %v %s", rec.Code, rec.Header()["Retry-After"], rec.Body)
	}
	if docs.writes != 5 {
		t.Fatal("tries", docs.writes)
	}
	if lines := failureLines(t, log); len(lines) != 0 {
		t.Fatal("a busy answer was logged as a failure", lines)
	}
}

// Everything else stays a 500, and the log says which kind it was and nothing about whose.
func TestInboxFailureIsLogged(t *testing.T) {
	for _, c := range []struct {
		failure error
		kind    string
	}{
		{errors.New("ada@example.test/mailcache.json refused"), "*errors.errorString"},
		{fmt.Errorf("mailcache: %w", dbbackend.ErrPoolWait), "pool_wait"},
		{&pgconn.PgError{Code: "40P01", Message: "ada@example.test"}, "database_40P01"},
	} {
		t.Run(c.kind, func(t *testing.T) {
			rec, log := inboxOver(t, &inboxDocuments{contendedDocuments{failure: c.failure}})
			if rec.Code != http.StatusInternalServerError || rec.Header().Get("Retry-After") != "" {
				t.Fatalf("%d %v %s", rec.Code, rec.Header()["Retry-After"], rec.Body)
			}
			lines := failureLines(t, log)
			if len(lines) != 1 {
				t.Fatal(log)
			}
			if lines[0]["route"] != "GET /api/inbox" || lines[0]["error_kind"] != c.kind {
				t.Fatal(lines[0])
			}
			if _, ok := lines[0]["duration_ms"]; !ok {
				t.Fatal("no time", lines[0])
			}
			if strings.Contains(fmt.Sprint(lines[0]), "ada@") || strings.Contains(fmt.Sprint(lines[0]), "mailcache") {
				t.Fatal("the line names a person or an object", lines[0])
			}
		})
	}
}

func TestFailureLog(t *testing.T) {
	srv := newTestServer(t)
	var log bytes.Buffer
	logger, err := logging.NewWithOutput(&log)
	if err != nil {
		t.Fatal(err)
	}
	srv.logger = logger
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/things/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "unstated":
			http.Error(w, "failed", http.StatusInternalServerError)
		case "stated":
			http.Error(w, "failed", failed(w, sql.ErrTxDone))
		case "answered":
			failed(w, sql.ErrTxDone)
			w.WriteHeader(http.StatusOK)
		}
	})
	// As routes() stacks them: the deadline's buffer is between the handler and the log.
	h := withPoolBusy(withGzip(withDeadline(mux, requestDeadline)), srv.logFailure(mux))
	ask := func(ctx context.Context, id string) []map[string]any {
		log.Reset()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/things/"+id+"?q=ada", nil).WithContext(ctx))
		return failureLines(t, &log)
	}
	for id, kind := range map[string]string{"unstated": "unstated", "stated": "transaction_ended"} {
		lines := ask(t.Context(), id)
		if len(lines) != 1 || lines[0]["route"] != "GET /api/things/{id}" || lines[0]["error_kind"] != kind {
			t.Fatal(id, lines)
		}
	}
	if lines := ask(t.Context(), "answered"); len(lines) != 0 {
		t.Fatal("a success was logged", lines)
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if lines := ask(gone, "stated"); len(lines) != 0 {
		t.Fatal("a caller who left was logged as a failure", lines)
	}
}

func TestFailureKind(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "unstated"},
		{dbbackend.ErrPoolWait, "pool_wait"},
		{vol.ErrBusy, "document_busy"},
		{vol.ErrStale, "document_busy"},
		{vol.ErrLockWait, "lock_wait"},
		{vol.ErrTooLarge, "too_large"},
		{&pgconn.PgError{Code: "57014"}, "database_57014"},
		{context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"},
		{sql.ErrTxDone, "transaction_ended"},
		{sql.ErrConnDone, "connection_ended"},
		{driver.ErrBadConn, "connection_ended"},
		{fs.ErrNotExist, "missing"},
		{&net.OpError{Op: "dial", Err: errors.New("refused")}, "network"},
		{&json.SyntaxError{}, "*json.SyntaxError"},
		{&url.Error{Op: "Get", URL: "https://ada.example.test", Err: vol.ErrBusy}, "document_busy"},
	} {
		if got := failureKind(c.err); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
		if c.err != nil {
			if got := failureKind(fmt.Errorf("ada@example.test: %w", c.err)); got != c.want {
				t.Errorf("wrapped %v: %s, want %s", c.err, got, c.want)
			}
		}
	}
}
