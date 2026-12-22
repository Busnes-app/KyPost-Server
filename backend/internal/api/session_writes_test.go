package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// /api/auth/me names the session (sessionMark): the same for its whole life,
// different for every sign-in, the same person's included. A sign-out naming
// one ends only that one: a page retrying the sign-out of an earlier session
// after this browser signed in again ends nothing (409), and without the mark
// (devices, older pages) a sign-out works as before.
func TestSignOutEndsOnlyTheMarkedSession(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	signIn := func(token string) {
		sess := Session{UserID: f.userID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "csrf-" + token}
		if f.srv.shared != nil {
			if err := f.srv.putSharedSession(context.Background(), token, sess); err != nil {
				t.Fatal(err)
			}
			return
		}
		f.srv.sessMu.Lock()
		f.srv.sessions[token] = sess
		f.srv.sessMu.Unlock()
	}
	send := func(method, path, token, mark string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		req.Header.Set("X-CSRF-Token", "csrf-"+token)
		if mark != "" {
			req.Header.Set("X-KyPost-Session", mark)
		}
		rec := httptest.NewRecorder()
		f.srv.routes().ServeHTTP(rec, req)
		return rec
	}
	markOf := func(token string) string {
		t.Helper()
		var me struct {
			Authenticated bool   `json:"authenticated"`
			Mark          string `json:"sessionMark"`
		}
		rec := send(http.MethodGet, "/api/auth/me", token, "")
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &me) != nil || !me.Authenticated || len(me.Mark) != 32 {
			t.Fatalf("/api/auth/me: %d %s", rec.Code, rec.Body.String())
		}
		return me.Mark
	}
	authRequestAs(f.srv, httptest.NewRequest(http.MethodGet, "/", nil), f.userID) // onboarded account
	signIn("first-sign-in")
	first := markOf("first-sign-in")
	if again := markOf("first-sign-in"); again != first {
		t.Fatal("the mark changed within one session")
	}
	if strings.Contains(first, "first-sign-in") || first == sessionHash("first-sign-in")[:32] {
		t.Fatal("the mark is the token or its stored identifier")
	}
	signIn("second-sign-in") // the same person, signed in again
	second := markOf("second-sign-in")
	if second == first {
		t.Fatal("two sign-ins share a mark")
	}
	if rec := send(http.MethodPost, "/api/auth/logout", "second-sign-in", first); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"sessionChanged":true`) {
		t.Fatalf("a sign-out naming the earlier session: %d %s", rec.Code, rec.Body.String())
	}
	if markOf("second-sign-in") != second {
		t.Fatal("the later session did not survive a sign-out meant for the earlier one")
	}
	if rec := send(http.MethodPost, "/api/auth/logout", "second-sign-in", second); rec.Code != http.StatusOK {
		t.Fatalf("a sign-out naming its own session: %d %s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodGet, "/api/auth/me", "second-sign-in", ""); !strings.Contains(rec.Body.String(), `"authenticated":false`) {
		t.Fatalf("still signed in after its sign-out: %s", rec.Body.String())
	}
	if rec := send(http.MethodPost, "/api/auth/logout", "first-sign-in", ""); rec.Code != http.StatusOK {
		t.Fatalf("a sign-out without a mark: %d %s", rec.Code, rec.Body.String())
	}
	// No session cookie: a marked sign-out has nobody else to protect and
	// ends as one without a mark. (The route answers 401 before this for a
	// browser; the handler is reached without a cookie only by other sign-ins.)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("X-KyPost-Session", first)
	rec := httptest.NewRecorder()
	f.srv.handleLogout(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Set-Cookie"), "kypost_session=;") {
		t.Fatalf("a marked sign-out without a session cookie: %d %s", rec.Code, rec.Body.String())
	}
}
