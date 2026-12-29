package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
)

// preview=1 adds a snippet to rows whose body the response already had, even
// with bodies=0; without it the wire is unchanged.
func TestServeInboxPreviewOptIn(t *testing.T) {
	srv := newTestServer(t)
	all, _ := srv.users.List()
	userID := all[0].ID
	run := func(withPreview bool) inboxEmail {
		t.Helper()
		fake := &fakeMailClient{
			overviews: []imapadapter.Overview{{UID: 1, MessageID: "1", Subject: "a", Sender: "a@example.com", Status: "unread", AtUTC: "2026-01-01T00:00:00Z"}},
			bodies:    map[int]string{1: "first line\nsecond line"},
		}
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), userID, fake, testInboxCache(t), config.Default(), "", 10, 0, true, false, withPreview)
		emails := allEmails(decodeInboxResponse(t, rec))
		if len(emails) != 1 {
			t.Fatalf("rows: %s", rec.Body.String())
		}
		return emails[0]
	}
	if got := run(true); got.Preview != "first line second line" || got.Body != "" {
		t.Fatalf("preview=1: preview=%q body=%q", got.Preview, got.Body)
	}
	if got := run(false); got.Preview != "" {
		t.Fatalf("preview sent without opt-in: %q", got.Preview)
	}
}

// A row for encrypted mail never carries a preview, whichever path produced
// its body: here the live path hands back a server-decrypted body.
func TestServeInboxPreviewOmittedForEncryptedMail(t *testing.T) {
	srv := newTestServer(t)
	all, _ := srv.users.List()
	fake := &fakeMailClient{overviews: []imapadapter.Overview{
		{UID: 1, MessageID: "1", Subject: "s", Sender: "a@example.com", Status: "unread", AtUTC: "2026-01-01T00:00:00Z"},
		{UID: 2, MessageID: "2", Subject: "s", Sender: "a@example.com", Status: "unread", AtUTC: "2026-01-01T00:00:00Z"},
	}, bodies: map[int]string{1: "decrypted text", 2: "plain text"}, bodyPGPEncrypted: map[int]bool{1: true}}
	rec := httptest.NewRecorder()
	srv.serveInbox(rec, context.Background(), all[0].ID, fake, testInboxCache(t), config.Default(), "", 10, 0, false, false, true)
	for _, e := range allEmails(decodeInboxResponse(t, rec)) {
		if e.MessageID == "1" && e.Preview != "" {
			t.Fatalf("encrypted row has a preview: %q", e.Preview)
		}
		if e.MessageID == "2" && e.Preview != "plain text" {
			t.Fatalf("plain row preview = %q", e.Preview)
		}
	}
}

// The key of a one-time link stays out of every preview: of a text just read, of one from
// the cache, and of one too large for it.
func TestInboxPreviewLeavesOutTheKeyOfAOneTimeLink(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	const link = "https://mail.example.org/pickup/abc#k=SECRETKEY"
	for name, body := range map[string]string{
		"plain": link,
		"large": link + " " + strings.Repeat("x", mailcache.MaxText),
	} {
		fake := &fakeMailClient{overviews: inboxTestOverviews(1), bodies: map[int]string{1: body}}
		for _, cursorSync := range []bool{true, false} {
			cache := testInboxCache(t)
			for _, list := range []string{"first", "second"} {
				rec := httptest.NewRecorder()
				srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", 1, 0, cursorSync, false, true)
				e, _ := findByMessageID(decodeInboxResponse(t, rec), "1")
				if !strings.HasPrefix(e.Preview, "https://mail.example.org/pickup/abc#") || strings.Contains(e.Preview, "SECRETKEY") {
					t.Errorf("%s, cursor %v, %s list: preview %q", name, cursorSync, list, e.Preview)
				}
			}
		}
	}
}
