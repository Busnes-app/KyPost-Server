//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Optional real-Chromium proof: production assets, CSP, session/CSRF and send
// route. The account and authenticated session are real disposable test state;
// no API answer is mocked and no billing origin or SMTP server is contacted.
func TestExternalSendBrowserProof(t *testing.T) {
	if os.Getenv("KYPOST_BROWSER_PAYMENT_PROOF") == "" {
		t.Skip("set KYPOST_BROWSER_PAYMENT_PROOF=1 with built frontend and Chromium")
	}
	frontend, err := filepath.Abs(filepath.Join("..", "..", "..", "frontend"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FRONTEND_DIR", filepath.Join(frontend, "dist"))
	t.Setenv("STATE_DIR", t.TempDir())
	s := newNativeRuntimeServer(t)
	db := makeMultiTenant(t, s)
	resource := runtimeDirectoryUser(true)
	resource["org_id"] = orgA
	resource["emails"] = []map[string]any{{"value": "one@example.test", "type": "mailbox"}}
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "browser-payment", 1, resource))
	u, err := s.users.GetBySSOSub("native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	if err := tenancy.ApplyOrg(context.Background(), db, listed(orgA, "active", 100), time.Now(), tenancy.ExternalSend{State: "none"}); err != nil {
		t.Fatal(err)
	}
	// Hosted compose signs what it sends readable, so the account needs its own key.
	const password = "browser-proof-passphrase"
	id := must1(pgpmailtest.GenerateIdentity("one", "one@example.test"))
	info := must1(pgpmail.InspectPublicKey(id.ArmoredPublicKey))
	must1(s.users.SetPGPIdentityClientProtected(u.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, wrapForBrowser(t, must1(id.ExportArmoredPrivateKey()), password), "generated", "now", nil))
	auth := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	authRequestAs(s, auth, u.ID)
	cookie, err := auth.Cookie("kypost_session")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.routes())
	defer server.Close()
	s.serverBaseURL = server.URL
	input := struct{ URL, Session, CSRF, Password, Shots string }{Password: password, URL: server.URL, Session: cookie.Value, CSRF: auth.Header.Get("X-CSRF-Token"), Shots: os.Getenv("KYPOST_PAYMENT_SHOTS")}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "browser-input.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join(frontend, "browser", "external-send-proof.mjs"), file)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real browser proof: %v\n%s", err, output)
	}
	t.Log(string(output))
}
