package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
)

// A fresh password-only KySignOn sign-in must not unlock a key, device or
// credential action: a forged or phished password would otherwise be
// enough. The same action goes through once the sign-in proves a factor.
func TestSSOStepUpKeyDeviceAndCredentialActionsNeedAFactor(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	cookie := ssoSignIn(t, srv, idp, "alice", "sid-1")
	u, err := srv.users.GetBySSOSub("alice")
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	identity := func(rev uint64) string {
		b, _ := json.Marshal(map[string]any{
			"publicKey":        id.ArmoredPublicKey,
			"wrapped":          `{"v":2,"kdf":"PBKDF2-SHA256","iterations":600000,"salt":"c2FsdA==","iv":"aXY=","ciphertext":"Y3Q="}`,
			"source":           "generated",
			"expectedRevision": rev,
		})
		return string(b)
	}
	// gate runs one action: a password-only proof is refused and its
	// challenge is dropped, then a factor proof lets the same request through.
	gate := func(name, method, path, body string) {
		t.Helper()
		challenge := challengeFrom(t, gatedCall(t, srv, cookie, method, path, body, ""))
		if rec := proveStepUp(t, srv, idp, cookie, challenge, passwordOnlyClaims("alice", "s")); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: password-only proof accepted: %d %s", name, rec.Code, rec.Body.String())
		}
		if rec := gatedCall(t, srv, cookie, method, path, body, challenge); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: ran on a password-only proof: %d %s", name, rec.Code, rec.Body.String())
		}
		challenge = challengeFrom(t, gatedCall(t, srv, cookie, method, path, body, ""))
		if rec := proveStepUp(t, srv, idp, cookie, challenge, freshClaims("alice", "s")); rec.Code != http.StatusOK {
			t.Fatalf("%s: factor proof refused: %d %s", name, rec.Code, rec.Body.String())
		}
		if rec := gatedCall(t, srv, cookie, method, path, body, challenge); rec.Code/100 != 2 {
			t.Fatalf("%s: refused with a factor grant: %d %s", name, rec.Code, rec.Body.String())
		}
	}

	gate("create PGP identity", http.MethodPost, "/api/pgp/identity/client", identity(u.PGPRevision))
	after, err := srv.users.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	gate("replace PGP identity", http.MethodPost, "/api/pgp/identity/client", identity(after.PGPRevision))
	gate("delete PGP identity", http.MethodDelete, "/api/pgp/identity", "{}")
	gate("agent token", http.MethodPost, "/api/agent-tokens", `{"label":"bot","scope":"mcp:read"}`)
	tokens, err := srv.globalStore.AgentTokens(t.Context(), u.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list agent tokens: %v (%d)", err, len(tokens))
	}
	gate("renew agent token", http.MethodPost, "/api/agent-tokens/"+tokens[0].ID+"/renew", "{}")
	gate("device pairing", http.MethodPost, "/api/notifications/pairing", "{}")
}
