package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A push challenge is charged to the account's org under direct FCM. With that org's hour
// spent, the challenge is skipped before the install's day is touched or Google is called;
// were the org not passed, the install would be charged and the send attempted.
// directPushOrgFixture is a server sending direct to FCM with a paired member of org-full,
// whose hour is spent.
func directPushOrgFixture(t *testing.T) (*Server, context.Context, users.User) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	sa, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "device-streaming-test",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "push@device-streaming-test.iam.gserviceaccount.com",
	})
	path := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(path, sa, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(processor.FCMServiceAccountFileEnv, path)
	t.Setenv("PUSH_RELAY_URL", "")
	t.Setenv("APNS_RELAY_URL", "")
	srv := newTestServer(t)
	// newTestServer replaces globalStore after NewServer built the dispatcher.
	srv.nativePushDispatcher = processor.NewNativePushDispatcher(nil, "", "", srv.globalStore)

	u, err := srv.users.CreateSSOUserIssuer("https://id.example.org", "orgmember", users.RoleUser, "sub-orgmember", "orgmember", "m@example.org", "org-full")
	if err != nil {
		t.Fatal(err)
	}
	pairApproverDevice(t, srv, u.ID, "dev-orgmember")
	ctx := context.Background()
	sum := sha256.Sum256([]byte("org-full"))
	for range 300 {
		if _, _, ok, err := srv.globalStore.TakeAttempt(ctx, "push-org:"+hex.EncodeToString(sum[:]), 300, time.Hour); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	return srv, ctx, u
}

func TestPushChallengeChargesTheAccountsOrg(t *testing.T) {
	srv, ctx, u := directPushOrgFixture(t)
	srv.dispatchPushChallenge(u.ID, "challenge-1", loginContext{}, time.Now(), "", nil)
	if hits, _, err := srv.globalStore.AttemptHits(ctx, "push-install"); err != nil || hits != 0 {
		t.Fatalf("install charged %d (%v): the challenge was not charged to its org", hits, err)
	}
}

// The test notification is charged to the caller's org too.
func TestNotificationTestChargesTheAccountsOrg(t *testing.T) {
	srv, ctx, u := directPushOrgFixture(t)
	req := httptest.NewRequest(http.MethodPost, "/api/notifications/test", bytes.NewReader([]byte(`{}`)))
	authRequestAs(srv, req, u.ID)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if hits, _, err := srv.globalStore.AttemptHits(ctx, "push-install"); err != nil || hits != 0 {
		t.Fatalf("install charged %d (%v): the test notification was not charged to its org", hits, err)
	}
}
