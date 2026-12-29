package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// A list with something missing must be asked for again: it names no version, so the next
// request cannot be told that nothing changed.
func TestServeInboxNamesNoVersionForAnIncompleteList(t *testing.T) {
	srv := newTestServer(t)
	u := clientProtectedUser(t, srv)
	cache := testInboxCache(t)
	fake := &fakeMailClient{overviews: inboxTestOverviews(2), bodies: map[int]string{1: "one", 2: "two"}, bodyUnavailable: map[int]bool{1: true}}
	load := func(ctx context.Context) string {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, ctx, u.ID, fake, cache, config.Default(), "", 500, 0, true, false, true)
		if rec.Code != 200 {
			t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	versioned := context.WithValue(t.Context(), inboxVersionKey{}, inboxVersion{version: "now"})
	if got := load(versioned); strings.Contains(got, `"version"`) {
		t.Fatalf("a body could not be read: %s", got)
	}
	fake.bodyUnavailable = nil
	if got := load(versioned); !strings.Contains(got, `"version":"now"`) {
		t.Fatalf("everything was read: %s", got)
	}
	if got := load(t.Context()); strings.Contains(got, `"version"`) {
		t.Fatalf("nobody asked for a version: %s", got)
	}
	if got := load(context.WithValue(t.Context(), inboxVersionKey{}, inboxVersion{})); strings.Contains(got, `"version"`) {
		t.Fatalf("this list cannot be compared: %s", got)
	}
}
