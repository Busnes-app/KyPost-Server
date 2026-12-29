package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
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

// losingCache takes the cache's folder away once the bodies are asked for.
type losingCache struct {
	*fakeMailClient
	dir string
}

func (c losingCache) GetMessageBodies(ctx context.Context, folder string, uids []int) (map[int]imapadapter.MessageContent, error) {
	if err := errors.Join(os.RemoveAll(c.dir), os.WriteFile(c.dir, nil, 0o600)); err != nil {
		return nil, err
	}
	return c.fakeMailClient.GetMessageBodies(ctx, folder, uids)
}

// Bodies that were read but not kept are read again by the next request, so it must get a list.
func TestServeInboxNamesNoVersionWhenTheBodiesAreNotKept(t *testing.T) {
	srv := newTestServer(t)
	u := clientProtectedUser(t, srv)
	dir := filepath.Join(t.TempDir(), "cache")
	cache, err := mailcache.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	fake := losingCache{&fakeMailClient{overviews: inboxTestOverviews(2), bodies: map[int]string{1: "one", 2: "two"}}, dir}
	rec := httptest.NewRecorder()
	ctx := context.WithValue(t.Context(), inboxVersionKey{}, inboxVersion{version: "now"})
	srv.serveInbox(rec, ctx, u.ID, fake, cache, config.Default(), "", 500, 0, true, false, true)
	if got := rec.Body.String(); rec.Code != 200 || fake.bodiesCalls != 1 || !strings.Contains(got, `"tabs"`) || strings.Contains(got, `"version"`) {
		t.Fatalf("status %d after %d reads: %s", rec.Code, fake.bodiesCalls, got)
	}
}

// A pin whose message left the inbox is dropped by the list. While that fails, every list
// must try again.
func TestServeInboxNamesNoVersionWhileAPinCannotBeDropped(t *testing.T) {
	srv := newTestServer(t)
	u := clientProtectedUser(t, srv)
	st, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	load := func() string {
		t.Helper()
		pins := map[int]state.Snooze{9: {MessageID: "<gone@example.com>", InboxID: "9", WokenAt: 1}}
		ctx := context.WithValue(t.Context(), inboxVersionKey{}, inboxVersion{version: "now", pins: pins, pinStore: st})
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, ctx, u.ID, &fakeMailClient{overviews: inboxTestOverviews(1), bodies: map[int]string{1: "one"}}, testInboxCache(t), config.Default(), "", 500, 0, true, false, true)
		return rec.Body.String()
	}
	if got := load(); !strings.Contains(got, `"version":"now"`) {
		t.Fatalf("the pin was dropped: %s", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if got := load(); !strings.Contains(got, `"tabs"`) || strings.Contains(got, `"version"`) {
		t.Fatalf("the pin is still there: %s", got)
	}
}

// A delta leaves rows as they are, so only a whole list may name a version.
func TestServeInboxNamesNoVersionForADelta(t *testing.T) {
	srv := newTestServer(t)
	u := clientProtectedUser(t, srv)
	cache := testInboxCache(t)
	fake := &fakeMailClient{overviews: inboxTestOverviews(2), bodies: map[int]string{1: "one", 2: "two"}}
	ctx := context.WithValue(t.Context(), inboxVersionKey{}, inboxVersion{version: "now"})
	for _, c := range []struct {
		since     int64
		versioned bool
	}{{0, true}, {1, false}} {
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, ctx, u.ID, fake, cache, config.Default(), "", 500, c.since, true, false, true)
		if got := strings.Contains(rec.Body.String(), `"version"`); rec.Code != 200 || got != c.versioned {
			t.Fatalf("since=%d: %s", c.since, rec.Body.String())
		}
	}
}
