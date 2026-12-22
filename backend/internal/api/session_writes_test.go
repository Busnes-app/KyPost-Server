package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A web tab names the account it is signed in as on every request. After another
// tab in the same browser signs in as someone else, the cookie is the new
// account's: a request from the old tab must be refused before it lands there,
// reads from there or signs it out, on withMailAuth routes (draft) and withAuth
// routes (settings, sign-out) alike. Requests naming the session's own account, or none, go through.
func TestRequestsFromAnotherAccountsTabAreRefused(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	request := func(method, path, user string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		authRequestAs(f.srv, req, f.userID)
		if user != "" {
			req.Header.Set("X-KyPost-User", user)
		}
		rec := httptest.NewRecorder()
		f.srv.routes().ServeHTTP(rec, req)
		return rec
	}
	draft := map[string]any{"to": "bob@example.com", "subject": "s", "body": "b", "mode": "plain"}

	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/mail/draft"},
		{http.MethodPut, "/api/mail/signatures"},
		{http.MethodPost, "/api/inbox/actions"},
	} {
		rec := request(c.method, c.path, "someone-else", draft)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"sessionChanged":true`) {
			t.Fatalf("%s %s from another account's tab: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	if n := len(f.fake.savedDrafts); n != 0 {
		t.Fatalf("%d drafts saved from another account's tab", n)
	}

	// A read too: a poll from the old tab must not show it the new account's mail.
	if rec := request(http.MethodGet, "/api/mail/signatures", "someone-else", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"sessionChanged":true`) {
		t.Fatalf("a read from another account's tab: %d %s", rec.Code, rec.Body.String())
	}
	// Nor may it sign the new account out.
	if rec := request(http.MethodPost, "/api/auth/logout", "someone-else", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"sessionChanged":true`) {
		t.Fatalf("sign-out from another account's tab: %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(http.MethodGet, "/api/mail/signatures", f.userID, nil); rec.Code != http.StatusOK {
		t.Fatalf("own read: %d %s", rec.Code, rec.Body.String())
	}
	// A link, image or download the browser fetches by itself names the account
	// in the query instead: an attachment or the contacts export from an old tab.
	for _, path := range []string{"/api/mail/attachment?mailbox=INBOX&messageId=1&index=0&", "/api/contacts/export?format=vcard&", "/api/mail/signatures?"} {
		if rec := request(http.MethodGet, path+"kypostUser=someone-else", "", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"sessionChanged":true`) {
			t.Fatalf("%s named another account in the query: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if rec := request(http.MethodGet, "/api/mail/signatures?kypostUser="+f.userID, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("own read named in the query: %d %s", rec.Code, rec.Body.String())
	}
	// Only a GET or HEAD reads the query: a write names its account in the header.
	if rec := request(http.MethodPut, "/api/mail/signatures?kypostUser=someone-else", "", map[string]any{"signatures": []any{}}); rec.Code == http.StatusConflict {
		t.Fatalf("a write took the account from the query: %d %s", rec.Code, rec.Body.String())
	}
	for _, user := range []string{f.userID, ""} {
		if rec := request(http.MethodPost, "/api/mail/draft", user, draft); rec.Code != http.StatusOK {
			t.Fatalf("own draft (header %q): %d %s", user, rec.Code, rec.Body.String())
		}
	}
	if n := len(f.fake.savedDrafts); n != 2 {
		t.Fatalf("%d own drafts saved, want 2", n)
	}
}
