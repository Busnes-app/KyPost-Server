package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
)

// A row from search, from before= or woken from snooze may lack the attachment and PGP
// flags, so opening the message has to say them, true or false.
func TestMailBodySaysWhatTheRowMayNot(t *testing.T) {
	fake := &fakeMailClient{
		bodies:                  map[int]string{1: "", 2: "signed text", 3: "text", 4: "text"},
		bodyPGPEncryptedPayload: map[int]string{1: "-----BEGIN PGP MESSAGE-----"},
		bodyPGPSignaturePayload: map[int]string{2: "-----BEGIN PGP SIGNATURE-----"},
		bodyHasAttachments:      map[int]bool{3: true},
	}
	srv, userID := mailBodyServer(t, fake)
	if _, err := srv.users.SetPGPIdentityClientProtected(userID, "fp", "id", "pub", `{"v":1}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][3]bool{"1": {true, false, false}, "2": {false, true, false}, "3": {false, false, true}, "4": {}} {
		rec, got := fetchMailBody(t, srv, userID, "messageId="+id)
		for i, name := range []string{"pgpEncrypted", "pgpSigned", "hasAttachments"} {
			if said, ok := got[name].(bool); !ok || said != want[i] {
				t.Errorf("message %s: %s = %v, want %v: %s", id, name, got[name], want[i], rec.Body)
			}
		}
		if _, ok := got["pgpDecryptError"]; ok {
			t.Errorf("message %s: %s", id, rec.Body)
		}
	}
	// An account whose key this server cannot hand to the browser hears why.
	if _, err := srv.users.ClearPGPIdentity(userID, nil); err != nil {
		t.Fatal(err)
	}
	if rec, got := fetchMailBody(t, srv, userID, "messageId=1"); got["pgpEncrypted"] != true || got["pgpDecryptError"] == nil {
		t.Errorf("without a key: %s", rec.Body)
	}
}

// Search results and older pages take the flags from the cache window where it holds the
// message, and leave them off, which means unknown, where it does not or the UID names
// another message by now.
func TestOverviewRowsTakeCachedFlags(t *testing.T) {
	overviews := []imapadapter.Overview{}
	for uid, id := range map[int]string{1: "1", 2: "2", 3: "3", 4: "4", 5: "5"} {
		overviews = append(overviews, imapadapter.Overview{UID: uid, MessageID: id, Subject: "s", Sender: "a@example.com", Status: "read", AtUTC: "2026-01-01T00:00:00Z"})
	}
	entry := func(uid int, change func(*mailcache.Entry)) mailcache.Entry {
		e := mailcache.Entry{UID: uid, Subject: "s", Sender: "a@example.com", Status: "read", AtUTC: "2026-01-01T00:00:00Z", Body: "x", PGPClassified: true}
		change(&e)
		return e
	}
	known := []mailcache.Entry{
		entry(1, func(e *mailcache.Entry) { e.Body, e.PGPBodyOmitted, e.PGPEncrypted = "", true, true }),
		entry(2, func(e *mailcache.Entry) { e.PGPSigned = true }),
		entry(3, func(e *mailcache.Entry) { e.HasAttachments = true }),
		entry(4, func(e *mailcache.Entry) { e.Sender, e.HasAttachments = "someone-else@example.com", true }),
	}
	verify := func(path string, rows []inboxEmail) {
		t.Helper()
		if len(rows) != len(overviews) {
			t.Fatalf("%s: %d rows", path, len(rows))
		}
		for _, row := range rows {
			got := [3]bool{row.PGPEncrypted, row.PGPSigned, row.HasAttachments}
			if want := [3]bool{row.MessageID == "1", row.MessageID == "2", row.MessageID == "3"}; got != want {
				t.Errorf("%s: message %s: encrypted, signed, attachments = %v, want %v", path, row.MessageID, got, want)
			}
		}
	}
	srv, userID := mailBodyServer(t, &fakeMailClient{searchResults: overviews})
	cache, err := srv.mailboxCacheStore(userID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Upsert("INBOX", known); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/mail/search?q=s", nil)
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.withMailAuth(srv.handleMailSearch)(rec, req)
	var found struct{ Results []inboxEmail }
	if err := json.Unmarshal(rec.Body.Bytes(), &found); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	verify("search", found.Results)

	rec = httptest.NewRecorder()
	srv.serveInboxBefore(rec, context.Background(), userID, &fakeMailClient{olderOverviews: overviews}, cache, "INBOX", "42", 10)
	verify("before", allEmails(decodeInboxResponse(t, rec)))
}
