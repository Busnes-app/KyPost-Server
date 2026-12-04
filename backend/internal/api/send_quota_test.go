package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func TestExternalSendRefusedAtNativeEnqueue(t *testing.T) {
	s := newNativeRuntimeServer(t)
	db := makeMultiTenant(t, s)
	resource := runtimeDirectoryUser(true)
	resource["org_id"] = orgA
	resource["emails"] = []map[string]any{{"value": "one@example.test", "type": "mailbox"}}
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "payment-enqueue", 1, resource))
	u, err := s.users.GetBySSOSub("native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	if _, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "test", Password: "test-only"}); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.ApplyOrg(ctx, db, suitedir.Org{ID: orgA, Status: "active", Revision: 100, Enabled: true, HomeRegion: testCell}, now); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/api/mail/send", nil)
	rec := httptest.NewRecorder()
	s.finishNativeSend(rec, request, AuthContext{UserID: u.ID, NativeSendEpoch: u.NativeSendEpoch}, u, "one@example.test", []mailbox.OutboundDelivery{{Recipients: []string{"outside@other.test"}, Raw: []byte("From: one@example.test\r\nTo: outside@other.test\r\nSubject: unchanged\r\n\r\nbody\r\n")}}, nil, false, nil, 0, "")
	var answer struct {
		Code       string `json:"code"`
		Billing    string `json:"billingUrl"`
		Recipients []struct {
			Recipient string `json:"recipient"`
		} `json:"recipientErrors"`
	}
	if rec.Code != 403 || json.Unmarshal(rec.Body.Bytes(), &answer) != nil || answer.Code != "external_send_blocked" || answer.Billing != "https://billing.krotri.app/billing" || len(answer.Recipients) != 1 || answer.Recipients[0].Recipient != "outside@other.test" || bytes.Contains(rec.Body.Bytes(), []byte("outboxId")) {
		t.Fatalf("enqueue refusal: %d %s", rec.Code, rec.Body)
	}
}

func setSendQuota(s *Server, messagesPerHour, recipientsPerDay int) {
	s.cfgMu.Lock()
	s.cfg.SendQuota = config.SendQuota{MessagesPerHour: messagesPerHour, RecipientsPerDay: recipientsPerDay}
	s.cfgMu.Unlock()
}

func sendNow(f *scheduledFixture) int {
	return f.post("/api/mail/send", map[string]any{"to": "bob@example.com", "cc": "carol@example.com", "subject": "now", "body": "hi", "mode": "plain"}).Code
}

func TestSendQuotaRefusesImmediateSend(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	setSendQuota(f.srv, 2, 100)
	for i := range 2 {
		if code := sendNow(f); code != http.StatusOK {
			t.Fatalf("send %d inside the quota: %d", i, code)
		}
	}
	rec := f.post("/api/mail/send", map[string]any{"to": "bob@example.com", "subject": "now", "body": "hi", "mode": "plain"})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("send over the quota: %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	if _, data := f.smtp.counts(); data != 2 {
		t.Fatalf("%d messages reached SMTP, want 2", data)
	}
}

func TestSendQuotaCountsRecipients(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	setSendQuota(f.srv, 100, 3)
	if code := sendNow(f); code != http.StatusOK {
		t.Fatal("two recipients of three", code)
	}
	if code := sendNow(f); code != http.StatusTooManyRequests {
		t.Fatal("four recipients of three", code)
	}
}

func TestSendQuotaUserOverride(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	setSendQuota(f.srv, 100, 100)
	if _, err := f.srv.users.SetSendQuota(f.userID, &config.SendQuota{MessagesPerHour: 1, RecipientsPerDay: 100}); err != nil {
		t.Fatal(err)
	}
	if code := sendNow(f); code != http.StatusOK {
		t.Fatal(code)
	}
	if code := sendNow(f); code != http.StatusTooManyRequests {
		t.Fatal("override ignored", code)
	}
}

func TestSendQuotaRefusesClientEncryptedSend(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	u := convertedUser(t, f.srv)
	f.useAccount(t, u.ID)
	setSendQuota(f.srv, 1, 100)
	if code := sendNow(f); code != http.StatusOK {
		t.Fatal(code)
	}
	delivery := scheduledPGPDelivery("alice@example.com", time.Now())
	generation := uint64(1)
	rec := f.post("/api/mail/send-pgp", clientEncryptedSendRequest{
		Deliveries: []clientEncryptedDelivery{{Recipients: []string{"bob@example.com"}, Ciphertext: delivery}},
		To:         []string{"bob@example.com"}, SentCopy: delivery, SentCopyEncrypted: true, MaterialGeneration: &generation,
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("encrypted send over the quota: %d %s", rec.Code, rec.Body)
	}
	if _, data := f.smtp.counts(); data != 1 {
		t.Fatalf("%d messages reached SMTP, want 1", data)
	}
}

// A scheduled send over the quota waits for it, then returns to Drafts.
func TestSendQuotaHoldsThenReturnsScheduledSend(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	at := sendTime()
	id := f.schedule(t, at, nil)
	setSendQuota(f.srv, 1, 100)
	if _, err := f.srv.chargeSend(context.Background(), "earlier", f.userID, []string{"r@example.org"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.srv.sweepScheduledSends(ctx, clockAt(at))
	if row := f.row(t, id); row.Status != "scheduled" {
		t.Fatalf("over-quota send not held for retry: %+v", row)
	}
	f.srv.sweepScheduledSends(ctx, clockAt(at.Add(scheduledRetryWindow+time.Minute)))
	assertReturned(t, f, id, reasonQuota)
}

// Retries of one scheduled send are charged once.
func TestSendQuotaChargesScheduledRetryOnce(t *testing.T) {
	f := newScheduledFixture(t, "451 4.3.0 try later")
	at := sendTime()
	id := f.schedule(t, at, nil)
	setSendQuota(f.srv, 1, 100)
	ctx := context.Background()
	f.srv.sweepScheduledSends(ctx, clockAt(at))
	f.srv.sweepScheduledSends(ctx, clockAt(at.Add(scheduledRetryDelay)))
	if _, data := f.smtp.counts(); data != 2 {
		t.Fatalf("retry was refused by its own charge: %d attempts, row %+v", data, f.row(t, id))
	}
}

func TestSendQuotaConfigRejectsZero(t *testing.T) {
	q := config.Default().SendQuota
	if !q.Valid() {
		t.Fatal("default quota is not valid")
	}
	q.MessagesPerHour = 0
	if q.Valid() {
		t.Fatal("zero quota accepted")
	}
}

// Send-as verification mails a third party, so it spends the quota too.
func TestSendQuotaChargesSendAsProbe(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	setSendQuota(f.srv, 1, 100)
	if code := sendNow(f); code != http.StatusOK {
		t.Fatal(code)
	}
	rec := f.post("/api/mail/send-as", map[string]any{"email": "someone@elsewhere.example"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("probe over the quota: %d %s", rec.Code, rec.Body)
	}
	if _, data := f.smtp.counts(); data != 1 {
		t.Fatalf("%d messages reached SMTP, want 1", data)
	}
}

// More recipients than a day allows can never fit, so it is not a 429.
func TestSendQuotaTooLargeIsNotRetryable(t *testing.T) {
	f := newScheduledFixture(t, "250 queued")
	setSendQuota(f.srv, 100, 1)
	if code := sendNow(f); code != http.StatusUnprocessableEntity {
		t.Fatal("two recipients against a daily quota of one:", code)
	}
}

// A refusal the client answers by sending again must not spend the quota.
func TestSendQuotaSkipsRefusedSend(t *testing.T) {
	srv, userID := newPickupGateServer(t)
	setSendQuota(srv, 1, 100)
	for range 2 {
		if rec := sendEncrypted(t, srv, false); rec.Code != http.StatusConflict {
			t.Fatalf("keyless refusal: %d %s", rec.Code, rec.Body)
		}
	}
	if _, err := srv.chargeSend(context.Background(), "after", userID, []string{"r@example.org"}, time.Now()); err != nil {
		t.Fatal("refusals were charged:", err)
	}
}

func TestSendQuotaRejectsOverlappingPGPRecipients(t *testing.T) {
	for _, scheduled := range []bool{false, true} {
		for _, recipient := range []string{"bob@example.com", "Bob <BOB@EXAMPLE.COM>"} {
			t.Run(fmt.Sprintf("scheduled=%t/%s", scheduled, recipient), func(t *testing.T) {
				f := newScheduledFixture(t, "250 queued")
				u := convertedUser(t, f.srv)
				f.useAccount(t, u.ID)
				setSendQuota(f.srv, 1, 100)
				at := sendTime()
				delivery := scheduledPGPDelivery("alice@example.com", at)
				generation := uint64(1)
				req := clientEncryptedSendRequest{
					Deliveries: []clientEncryptedDelivery{
						{Recipients: []string{"bob@example.com"}, Ciphertext: delivery},
						{Recipients: []string{recipient}, Ciphertext: delivery},
					},
					To: []string{"bob@example.com"}, MaterialGeneration: &generation,
				}
				if scheduled {
					req.SendAt = at.Format(time.RFC3339)
					req.DraftCopy = delivery
				}
				rec := f.post("/api/mail/send-pgp", req)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "recipient appears in multiple delivery groups") {
					t.Fatalf("overlapping groups: %d %s", rec.Code, rec.Body)
				}
				if _, data := f.smtp.counts(); data != 0 {
					t.Fatalf("rejected batch submitted %d messages", data)
				}
				rows, err := f.srv.globalStore.ListScheduledSends(context.Background(), u.ID, u.ID)
				if err != nil || len(rows) != 0 {
					t.Fatalf("rejected batch queued: %v, %v", rows, err)
				}
				// A distinct blind-copy group still sends, and the rejected batch
				// must not have consumed the one hourly message available.
				req.Deliveries[1].Recipients = []string{"carol@example.com"}
				req.SendAt = ""
				rec = f.post("/api/mail/send-pgp", req)
				if rec.Code != http.StatusOK {
					t.Fatalf("valid Bcc split: %d %s", rec.Code, rec.Body)
				}
				if _, data := f.smtp.counts(); data != 2 {
					t.Fatalf("valid Bcc split submitted %d messages, want 2", data)
				}
			})
		}
	}
}
