//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

// A readable draft keeps the From it was written with, so opening it again
// never sends from another address of the account.
func TestNativeDraftKeepsItsFrom(t *testing.T) {
	f := newNativeScheduled(t)
	ctx := context.Background()
	call := func(method, path string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(f.s, r, f.u.ID)
		w := httptest.NewRecorder()
		f.s.routes().ServeHTTP(w, r)
		return w
	}
	drafts := func() []string {
		t.Helper()
		list, err := f.box.List(ctx, "Drafts", 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		var raws []string
		for _, m := range list {
			raw, err := f.box.Raw(ctx, "Drafts", m.ID)
			if err != nil {
				t.Fatal(err)
			}
			raws = append(raws, string(raw))
		}
		return raws
	}
	w := httptest.NewRecorder()
	f.s.handleMaskedDomains(w, httptest.NewRequest("PUT", "/api/admin/masked-domains", strings.NewReader(`{"domains":["example.test"]}`)))
	if w.Code != 200 {
		t.Fatal("masked domain", w.Code, w.Body)
	}
	var masked config.MaskedAddress
	if w := call("POST", "/api/addresses/masked", map[string]any{"domain": "example.test"}); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &masked) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	a, _, err := f.s.nativeMailAssignment(ctx, f.u.ID)
	if err != nil {
		t.Fatal(err)
	}
	draft := func(from string) map[string]any {
		return map[string]any{"to": "visible@outside.test", "cc": "second@outside.test", "bcc": "third@outside.test", "subject": "kept", "body": "draft body", "from": from}
	}
	check := func(raw string) {
		t.Helper()
		m, err := mail.ReadMessage(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		from, err := m.Header.AddressList("From")
		if err != nil || len(from) != 1 || from[0].Address != masked.Address || from[0].Name != "" {
			t.Fatalf("From %v %v, want %s", from, err, masked.Address)
		}
		for name, want := range map[string]string{"To": "visible@outside.test", "Cc": "second@outside.test", "Bcc": "third@outside.test"} {
			if !strings.Contains(m.Header.Get(name), want) {
				t.Errorf("%s = %q, want %s", name, m.Header.Get(name), want)
			}
		}
		if strings.Contains(strings.ToLower(raw), strings.ToLower(a.Address)) {
			t.Error("the draft names the primary address as well")
		}
	}

	if w := call("POST", "/api/mail/draft", draft(masked.Address)); w.Code != 200 {
		t.Fatal("draft", w.Code, w.Body)
	}
	saved := drafts()
	if len(saved) != 1 {
		t.Fatalf("%d drafts, want 1", len(saved))
	}
	check(saved[0])

	// A scheduled send that is canceled returns under the same address.
	later := draft(masked.Address)
	later["sendAt"] = sendTime().Format("2006-01-02T15:04:05Z07:00")
	id := f.schedule(t, "/api/mail/send", later, nil)
	if w := call("POST", "/api/scheduled/"+id+"/cancel", nil); w.Code != 200 {
		t.Fatal("cancel", w.Code, w.Body)
	}
	saved = drafts()
	if len(saved) != 2 {
		t.Fatalf("%d drafts after the cancel, want 2", len(saved))
	}
	for _, raw := range saved {
		check(raw)
	}

	if w := call("PUT", "/api/addresses/masked/"+masked.Address, map[string]any{"state": "paused"}); w.Code != 200 {
		t.Fatal("pause", w.Code, w.Body)
	}
	for name, from := range map[string]string{"paused": masked.Address, "foreign": "somebody@example.test"} {
		if w := call("POST", "/api/mail/draft", draft(from)); w.Code != 403 {
			t.Errorf("%s From: %d %s, want 403", name, w.Code, w.Body)
		}
	}
	if n := len(drafts()); n != 2 {
		t.Fatalf("a refused draft was saved: %d", n)
	}
}

func TestExternalDraftKeepsAVerifiedAlias(t *testing.T) {
	for _, tc := range []struct {
		name, from string
		verified   bool
		status     int
		want       string
	}{
		{"verified alias", "Bob@Example.com", true, http.StatusOK, "bob@example.com"},
		{"unverified alias", "bob@example.com", false, http.StatusForbidden, ""},
		{"own address", "alice@example.com", false, http.StatusOK, "alice@example.com"},
		{"invalid", "not-an-address", false, http.StatusBadRequest, ""},
		{"none given", "", true, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			userID := srv.mustBootstrapUserID(t)
			writeUnreachableSMTPIMAPConfig(t, srv, userID, "alice@example.com")
			store, err := srv.userSendAsStore(userID)
			if err != nil {
				t.Fatal(err)
			}
			alias, err := store.Create(userID, "bob@example.com", "Bob Example")
			if err != nil {
				t.Fatal(err)
			}
			if tc.verified {
				if err := store.MarkVerified(alias.ID); err != nil {
					t.Fatal(err)
				}
			}
			fake := &fakeMailClient{}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/mail/draft", draftRequestBody(t, map[string]any{
				"to": "carol@example.com", "bcc": "dan@example.com", "subject": "hi", "body": "hello", "from": tc.from,
			}))
			req = req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: userID}))
			srv.serveDraftSave(rec, req, fake)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body)
			}
			if tc.status != http.StatusOK {
				if len(fake.savedDrafts) != 0 {
					t.Fatal("a refused draft was saved")
				}
				return
			}
			if len(fake.savedDrafts) != 1 {
				t.Fatalf("saved %d drafts, want 1", len(fake.savedDrafts))
			}
			saved := fake.savedDrafts[0]
			if tc.want == "" {
				if saved.Raw != nil || saved.Subject != "hi" || saved.Body != "hello" || len(saved.BCC) != 1 {
					t.Fatalf("a draft without a From changed: %+v", saved)
				}
				return
			}
			m, err := mail.ReadMessage(strings.NewReader(string(saved.Raw)))
			if err != nil {
				t.Fatal(err)
			}
			from, err := m.Header.AddressList("From")
			if err != nil || len(from) != 1 || !strings.EqualFold(from[0].Address, tc.want) {
				t.Fatalf("From %v %v, want %s", from, err, tc.want)
			}
		})
	}
}
