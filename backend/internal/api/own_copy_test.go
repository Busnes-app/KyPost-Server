package api

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The plain send route of an end-to-end encrypted account refuses before
// anything goes out while its key cannot seal the Sent copy, and lets a send
// through once it can.
func TestPlainSendNeedsAUsableKeyForTheSentCopy(t *testing.T) {
	srv := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "own-copy", 1, runtimeDirectoryUser(true)))
	u, err := srv.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/mail/send", strings.NewReader(`{"to":"visible@outside.test","subject":"s","body":"b"}`))
		req.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, req, u.ID)
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return w
	}
	if _, err := srv.users.SetPGPIdentityClientProtected(u.ID, "FPR", "KEYID", "-----BEGIN PGP PUBLIC KEY BLOCK-----", `{"v":2}`, "generated", "2026-01-01T00:00:00Z", nil); err != nil {
		t.Fatal(err)
	}
	if w := send(); w.Code != 409 || !strings.Contains(w.Body.String(), `"keyNeeded":true`) {
		t.Fatalf("unusable key: %d %s", w.Code, w.Body)
	}
	pub, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	current, _ := srv.users.Get(u.ID)
	if _, err := srv.users.SetPGPIdentityClientProtected(u.ID, "C6E1B1A7D1F64CE2C4E0D3E86E6B5D0B1C1F7C10", "1C1F7C10", string(pub), `{"v":2}`, "generated", "2026-01-01T00:00:00Z", &current.PGPRevision); err != nil {
		t.Fatal(err)
	}
	// No relay is configured: a send past the key gate ends in the outbox's 503.
	if w := send(); w.Code == 409 {
		t.Fatalf("usable key still refused: %d %s", w.Code, w.Body)
	}
}

// The response says when large files are left out of the encrypted Sent copy.
func TestOwnCopyNotice(t *testing.T) {
	client := users.User{PGPPrivateKeyWrapped: `{"v":2}`, PGPFingerprint: "F"}
	if client.PGPProtection() != users.PGPProtectionClient {
		t.Skip("test account is not client-protected in this build")
	}
	if ownCopyNotice(client, 1<<20) != "" {
		t.Fatal("a small copy got a notice")
	}
	if ownCopyNotice(client, 20<<20) == "" {
		t.Fatal("a copy over the seal limit got no notice")
	}
	if ownCopyNotice(users.User{}, 20<<20) != "" {
		t.Fatal("a keyless account got a notice")
	}
}
