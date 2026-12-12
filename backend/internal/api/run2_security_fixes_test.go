package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func contactWithName(name string) contacts.Contact {
	return contacts.Contact{FormattedName: name}
}

func contactPrecondition(etag string) contacts.ContactPrecondition {
	return contacts.ContactPrecondition{RequireETag: etag}
}

func jsonBody(b []byte) *bytes.Reader {
	return bytes.NewReader(b)
}

func TestConditionalContactWriteRaceRejectsLoser(t *testing.T) {
	store, err := contacts.New(t.TempDir())
	if err != nil {
		t.Fatalf("contacts.New: %v", err)
	}

	seeded, err := store.Upsert(contactWithName("Original"))
	if err != nil {
		t.Fatalf("seed Upsert: %v", err)
	}
	sharedETag := seeded.ETag()

	var wg sync.WaitGroup
	results := make([]error, 2)
	barrier := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-barrier
			c := contactWithName("Edit")
			c.UID = seeded.UID
			_, err := store.UpsertWithPrecondition(c, contactPrecondition(sharedETag))
			results[i] = err
		}(i)
	}
	close(barrier)
	wg.Wait()

	successes := 0
	for _, err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, want exactly 1 (the loser should get ErrPreconditionFailed, not silently overwrite the winner)", successes)
	}
}

// TestNativeRegisterConcurrentSameDeviceIDOnlyOneOwnerWins drives the real
// HTTP handler for two different accounts concurrently registering the same
// explicit, client-chosen deviceId, and confirms deviceIndex ends up
// consistent with exactly one persisted device row rather than silently
// orphaning a second account's device (the TOCTOU the audit reproduced
// 20/20 before this fix).
func TestNativeRegisterConcurrentSameDeviceIDOnlyOneOwnerWins(t *testing.T) {
	srv := newTestServer(t)

	aliceID := bootstrapAdminID(t, srv)
	bob, err := srv.users.Create(context.Background(), "bob", "correct-horse-battery", users.RoleUser)
	if err != nil {
		t.Fatalf("Create bob: %v", err)
	}

	registerReq := func(userID string) *http.Request {
		store, err := srv.userStore(userID)
		if err != nil {
			t.Fatalf("userStore: %v", err)
		}
		subscriberID, err := store.GetOrCreateSubscriberID()
		if err != nil {
			t.Fatalf("GetOrCreateSubscriberID: %v", err)
		}
		token, _, err := srv.mintPairingToken(subscriberID, pairingPurposeNativeDevice, time.Minute, true)
		if err != nil {
			t.Fatalf("createPairingToken: %v", err)
		}
		payload := map[string]any{
			"subscriberId": subscriberID,
			"pairingToken": token,
			"deviceToken":  "token-for-" + userID,
			"deviceId":     "shared-explicit-device-id",
			"platform":     "ios",
		}
		body, _ := json.Marshal(payload)
		return httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", jsonBody(body))
	}

	reqAlice := registerReq(aliceID)
	reqBob := registerReq(bob.ID)

	var wg sync.WaitGroup
	codes := make([]int, 2)
	barrier := make(chan struct{})
	run := func(i int, req *http.Request) {
		defer wg.Done()
		<-barrier
		rec := httptest.NewRecorder()
		srv.handleNotificationNativeRegister(rec, req)
		codes[i] = rec.Code
	}
	wg.Add(2)
	go run(0, reqAlice)
	go run(1, reqBob)
	close(barrier)
	wg.Wait()

	oks := 0
	for _, c := range codes {
		if c == http.StatusOK {
			oks++
		}
	}
	if oks != 1 {
		t.Fatalf("HTTP 200 count = %d, want exactly 1 (the loser must get 409, not both succeed)", oks)
	}

	srv.userMu.Lock()
	owner, ok := srv.deviceIndex["shared-explicit-device-id"]
	srv.userMu.Unlock()
	if !ok {
		t.Fatal("deviceIndex has no entry for the contested deviceId")
	}
	if owner != aliceID && owner != bob.ID {
		t.Fatalf("deviceIndex owner = %q, want alice (%q) or bob (%q)", owner, aliceID, bob.ID)
	}
}

func bootstrapAdminID(t *testing.T, srv *Server) string {
	t.Helper()
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	return all[0].ID
}

// TestHandleSetupDoesNotDiscloseAdminUsername confirms GET /api/setup returns
// only the "configured" boolean, never the admin's real username or
// must-change-password state (which no client consumes and which let any
// anonymous caller defeat the hardening value of a non-default admin
// username).
func TestHandleSetupDoesNotDiscloseAdminUsername(t *testing.T) {
	srv := newTestServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/setup", nil)
	srv.handleSetup(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if configured, _ := resp["configured"].(bool); !configured {
		t.Fatalf("configured = %v, want true (bootstrap admin already exists in the test server)", resp["configured"])
	}
	if _, present := resp["setup"]; present {
		t.Fatalf("response must not include a setup/admin_user field, got %+v", resp)
	}
	if len(resp) != 1 {
		t.Fatalf("response has %d fields, want exactly 1 (configured); got %+v", len(resp), resp)
	}
}
