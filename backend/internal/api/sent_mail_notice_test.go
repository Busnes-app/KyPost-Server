package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// The server's own notice about sent mail shows in the tab that opens first, whatever the tabs
// are called. The same message from outside doesn't, and nobody can give it the mark.
func TestNoticeAboutSentMailShowsInTheFirstTab(t *testing.T) {
	ctx := context.Background()
	srv, owner := mailBodyServer(t, &fakeMailClient{})
	store := must1(mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: owner, Mailbox: owner},
		mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100}))
	defer store.Close()
	client := must1(mailbox.NewClient(store, "tester@example.com"))
	native := must1(state.NewNative(filepath.Join(t.TempDir(), "state"), client.MailSourceIdentity()))
	t.Cleanup(func() { _ = native.Close() })
	srv.userMu.Lock()
	srv.userStores[owner] = native
	srv.userMail[owner] = &serverMailEntry{client: client, updatedAt: "test"}
	srv.userMu.Unlock()

	raw := []byte("From: KyPost <tester@example.com>\r\nTo: tester@example.com\r\nSubject: A message wasn't sent\r\nDate: Tue, 22 Dec 2026 11:00:00 +0000\r\n\r\ntext\r\n")
	must1(store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "outside", Sender: "tester@example.com",
		Recipients: []mailbox.Recipient{{Address: "tester@example.com", Generation: 1}}}, bytes.NewReader(raw)))
	master := bytes.Repeat([]byte{7}, 32)
	for i, sent := range [][]byte{nil, raw} { // the second one is back in Drafts
		id := fmt.Sprintf("123e4567-e89b-42d3-a456-42661417400%d", i)
		if err := store.QueueOutbound(ctx, master, id, mailbox.OutboundJob{Independent: true, From: "tester@example.com", RelayGeneration: "123e4567-e89b-42d3-a456-426614174009",
			Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}, Sent: sent}); err != nil {
			t.Fatal(err)
		}
		if err := store.ReturnOutbound(ctx, master, id, []int{0}, time.Now(), func(mailbox.OutboundJob, mailbox.Returned) []byte { return raw }); err != nil {
			t.Fatal(err)
		}
	}
	inbox := must1(store.List(ctx, "INBOX", 0, 10)) // newest first: back in Drafts, not sent, outside
	if len(inbox) != 3 {
		t.Fatalf("%+v", inbox)
	}
	ref := func(i int) string {
		return "n1:" + store.MessageReferenceGeneration() + ":" + strconv.FormatInt(inbox[i].ID, 10)
	}
	drafts := must1(store.List(ctx, "Drafts", 0, 10))
	if len(drafts) != 1 {
		t.Fatalf("%+v", drafts)
	}
	draft := "n1:" + store.MessageReferenceGeneration() + ":" + strconv.FormatInt(drafts[0].ID, 10)
	routes := srv.routes()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, req, owner)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		return rec
	}
	setTabs := func(names []string) {
		t.Helper()
		if err := config.UpdateUserSettings(srv.userSettingsPath(owner), func(s *config.UserSettings) error {
			s.Labels.Seeded, s.Labels.Allowlist, s.Labels.KeywordMappings = true, names, nil
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when, first string) {
		t.Helper()
		for _, path := range []string{"/api/inbox", "/api/inbox?since=0", "/api/inbox?before=n1:" + store.MessageReferenceGeneration() + ":999999", "/api/mail/search?q=wasn"} {
			rec := call("GET", path, "")
			var got struct {
				ByTab   map[string][]inboxEmail
				Results []inboxEmail
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
				t.Fatal(path, rec.Code, rec.Body, err)
			}
			rows := map[string]inboxEmail{}
			for _, row := range got.Results {
				rows[row.MessageID] = row
			}
			for tab, list := range got.ByTab {
				for _, row := range list {
					if row.Label != tab {
						t.Errorf("%s, %s: label %q in tab %q", when, path, row.Label, tab)
					}
					rows[row.MessageID] = row
				}
			}
			for i, want := range []inboxEmail{{Label: first, ReturnedDraft: draft}, {Label: first}, {Label: inboxUncategorizedTab}} {
				if row := rows[ref(i)]; row.Label != want.Label || row.ReturnedDraft != want.ReturnedDraft || len(row.Keywords) != 0 {
					t.Errorf("%s, %s: message %d is %+v", when, path, i, row)
				}
			}
		}
	}
	setTabs([]string{"Primary", "Bills"})
	check("the usual tabs", "Primary")
	setTabs([]string{"Bills", "Work"})
	check("renamed tabs", "Bills")
	setTabs([]string{})
	check("no tabs", inboxUncategorizedTab)
	setTabs([]string{"Primary", "Bills"})

	for _, mark := range []string{"$KyPostNotice", "$kypostreturned.1"} {
		body := must1(json.Marshal(map[string]any{"action": "label", "messageIds": []string{ref(2)}, "keyword": mark}))
		if rec := call("POST", "/api/inbox/actions", string(body)); rec.Code != 400 {
			t.Errorf("%s: %d %s", mark, rec.Code, rec.Body)
		}
		if err := client.ApplyLabel(ctx, strconv.FormatInt(inbox[2].ID, 10), mark); err == nil {
			t.Errorf("%s was applied", mark)
		}
	}
	rulesStore := must1(srv.userRulesStore(owner))
	must1(rulesStore.Upsert(rules.Rule{Name: "r", Enabled: true, Match: rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "wasn't sent"}}},
		Actions: []rules.Action{{Type: "delete"}}}))
	var result rulesRunResult
	if rec := call("POST", "/api/rules/run", `{"mailbox":"INBOX"}`); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.Matched != 1 || result.Failed != 0 {
		t.Errorf("rules run by hand: %d %s", rec.Code, rec.Body)
	}
	if left := must1(store.List(ctx, "INBOX", 0, 10)); len(left) != 2 {
		t.Errorf("after the rules: %+v", left)
	}
	if rec := call("GET", "/api/labels", ""); rec.Code != 200 || strings.Contains(rec.Body.String(), "$KyPost") {
		t.Errorf("labels: %d %s", rec.Code, rec.Body)
	}
}
