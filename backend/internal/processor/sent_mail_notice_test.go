package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
)

// KyPost's own notice about sent mail goes to the tab that opens first, whatever the rules and
// the classifier say and however the tabs are named. The same message from outside is sorted.
func TestNoticeAboutSentMailIsNotSorted(t *testing.T) {
	ctx := context.Background()
	for _, encrypt := range []bool{false, true} {
		for name, uses := range map[string][]rules.Action{
			"classifier":  nil,
			"rule labels": {{Type: "keyword", Value: "Bills"}, {Type: "stop"}},
			"rule moves":  {{Type: "move", Value: "INBOX/Filed"}, {Type: "stop"}},
		} {
			t.Run(fmt.Sprintf("%s, encrypted on arrival %v", name, encrypt), func(t *testing.T) {
				p, uc, _ := incomingPollerForTest(t)
				uc.encryptIncoming, uc.allowlist = encrypt, []string{"Start", "Primary", "Bills"}
				if uses != nil {
					uc.rules = []rules.Rule{{ID: "r", Enabled: true, Actions: uses, Match: rules.MatchGroup{Op: "allof",
						Conditions: []rules.Condition{{Field: "subject", Comparator: "contains", Value: "wasn't sent"}}}}}
				}
				var asked atomic.Int32
				llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var request struct{ Format json.RawMessage }
					_ = json.NewDecoder(r.Body).Decode(&request)
					if len(request.Format) != 0 {
						asked.Add(1)
					}
					_, _ = w.Write([]byte(`{"response":"Bills"}`))
				}))
				defer llm.Close()
				p.classifier = classifier.NewHTTPClient(llm.URL, "", "", "", time.Second)

				store, err := mailbox.Open(filepath.Join(t.TempDir(), "mailbox"), mailbox.Owner{Issuer: "https://identity.example.test", Subject: uc.id, Mailbox: uc.id},
					mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 4 << 20, Records: 100})
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				client, err := mailbox.NewClient(store, "alice@example.test")
				if err != nil {
					t.Fatal(err)
				}
				uc.mail = client
				raw := []byte("From: KyPost <alice@example.test>\r\nTo: alice@example.test\r\nSubject: A message wasn't sent\r\nDate: Tue, 22 Dec 2026 11:00:00 +0000\r\n\r\ntext\r\n")
				master, id := bytes.Repeat([]byte{7}, 32), "123e4567-e89b-42d3-a456-426614174000"
				job := mailbox.OutboundJob{Independent: true, From: "alice@example.test", RelayGeneration: "123e4567-e89b-42d3-a456-426614174001",
					Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}}
				if err := store.QueueOutbound(ctx, master, id, job); err != nil {
					t.Fatal(err)
				}
				if err := store.ReturnOutbound(ctx, master, id, []int{0}, time.Now(), func(mailbox.OutboundJob, mailbox.Returned) []byte { return raw }); err != nil {
					t.Fatal(err)
				}
				run := func() {
					t.Helper()
					messages, _, err := client.ListUnreadInbox(ctx, "")
					if err != nil {
						t.Fatal(err)
					}
					if res := p.processBatch(ctx, uc, messages, nil, false, nil); res.failed != 0 || res.processed != 1 || res.ledgerErr != nil {
						t.Fatalf("%+v", res)
					}
				}
				run()
				notices, err := store.List(ctx, "INBOX", 0, 10)
				if err != nil || len(notices) != 1 || !slices.Equal(notices[0].Labels, []string{"$KyPostNotice", "Start"}) {
					t.Fatalf("the notice: %+v %v", notices, err)
				}
				if asked.Load() != 0 {
					t.Error("the classifier was asked about it")
				}

				if _, err := store.Import(ctx, mailbox.Receipt{Gateway: "maddy", Delivery: "outside", Sender: "alice@example.test",
					Recipients: []mailbox.Recipient{{Address: "alice@example.test", Generation: 1}}}, bytes.NewReader(raw)); err != nil {
					t.Fatal(err)
				}
				run()
				folder, label := "INBOX", []string{"Bills"}
				if name == "rule moves" {
					folder, label = "INBOX/Filed", nil
				}
				listed, err := store.List(ctx, folder, 0, 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range listed {
					if m.ID != notices[0].ID && !slices.Equal(m.Labels, label) && len(m.Labels)+len(label) != 0 {
						t.Errorf("the same message from outside: %+v", m)
					}
				}
				if want := 2; folder == "INBOX" && len(listed) != want || folder != "INBOX" && len(listed) != 1 {
					t.Errorf("%s holds %+v", folder, listed)
				}
			})
		}
	}
}
