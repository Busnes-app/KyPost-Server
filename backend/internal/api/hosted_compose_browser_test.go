//go:build linux

package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Optional real-Chromium proof of hosted compose: the built web app encrypts, the real
// routes answer, and the copies the server queued are opened here with the recipients'
// keys. The relay is a closed port, so nothing leaves the machine.
func TestHostedComposeBrowserProof(t *testing.T) {
	if os.Getenv("KYPOST_BROWSER_COMPOSE_PROOF") == "" {
		t.Skip("set KYPOST_BROWSER_COMPOSE_PROOF=1 with built frontend and Chromium")
	}
	frontend := must1(filepath.Abs(filepath.Join("..", "..", "..", "frontend")))
	t.Setenv("FRONTEND_DIR", filepath.Join(frontend, "dist"))
	fx, _ := newOrgFixture(t)
	s := fx.srv
	keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
	must1(mailmsg.SaveDomainRelay(t.Context(), filepath.Join(s.configDir, "native-relay.json"), keyPath, mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"}))

	const password = "browser-proof-passphrase"
	equip := func(m orgMember) (string, *pgpmail.Identity) {
		address := hostedAddress(fx, m.User, "")
		id := must1(pgpmailtest.GenerateIdentity(m.Username, address))
		info := must1(pgpmail.InspectPublicKey(id.ArmoredPublicKey))
		must1(s.users.SetPGPIdentityClientProtected(m.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, wrapForBrowser(t, must1(id.ExportArmoredPrivateKey()), password), "generated", "now", nil))
		return address, id
	}
	from, _ := equip(fx.a)
	to, toKey := equip(fx.b)
	bcc, bccKey := equip(fx.other)
	const outside = "visible@outside.test"
	if must1(s.users.Get(fx.a.ID)).PGPProtection() != users.PGPProtectionClient {
		t.Fatal("the sender's key is not their own")
	}

	auth := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	authRequestAs(s, auth, fx.a.ID)
	cookie := must1(auth.Cookie("kypost_session"))
	server := httptest.NewServer(s.routes())
	defer server.Close()
	s.serverBaseURL = server.URL
	out := filepath.Join(t.TempDir(), "answer.json")
	file := filepath.Join(t.TempDir(), "input.json")
	check(fx, os.WriteFile(file, must1(json.Marshal(map[string]string{"URL": server.URL, "Session": cookie.Value, "CSRF": auth.Header.Get("X-CSRF-Token"),
		"Password": password, "To": to, "Bcc": bcc, "Outside": outside, "Out": out, "Shots": os.Getenv("KYPOST_COMPOSE_SHOTS")})), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	log, err := exec.CommandContext(ctx, "node", filepath.Join(frontend, "browser", "hosted-compose-proof.mjs"), file).CombinedOutput()
	if err != nil {
		t.Fatalf("browser: %v\n%s", err, log)
	}
	t.Log(string(log))

	var answer struct{ OutboxID string }
	check(fx, json.Unmarshal(must1(os.ReadFile(out)), &answer))
	job, _, _, err := fx.openMailbox(fx.a).ReadOutbound(t.Context(), must1(cryptutil.LoadKey(keyPath)), answer.OutboxID)
	check(fx, err)
	const text = "Meet at the old mill."
	got := map[string]string{}
	for _, d := range job.Deliveries {
		if len(d.Recipients) != 1 {
			t.Fatalf("one copy for %v", d.Recipients)
		}
		got[d.Recipients[0]] = string(d.Raw)
		head, _, _ := strings.Cut(string(d.Raw), "\r\n\r\n")
		if !strings.Contains(head, "From: "+from) || !strings.Contains(head, to) || !strings.Contains(head, outside) || strings.Contains(string(d.Raw), bcc) {
			t.Errorf("the headers of the copy for %v:\n%s", d.Recipients, head)
		}
	}
	for address, key := range map[string]*pgpmail.Identity{to: toKey, bcc: bccKey} {
		opened, err := pgpmailtest.DecryptMIME(must1(pgpmail.ExtractPGPMIMEEncryptedPayload([]byte(got[address]))), key, nil)
		if err != nil {
			t.Fatalf("%s can't open their copy: %v", address, err)
		}
		if body, _, _, err := pgpmailtest.ParseContent(opened.Content); err != nil || !strings.Contains(body, text) {
			t.Errorf("%s reads %q, %v", address, body, err)
		}
		if strings.Contains(string(opened.Content), bcc) {
			t.Errorf("the copy for %s names the Bcc recipient inside", address)
		}
	}
	if !strings.Contains(got[outside], "multipart/signed") {
		t.Errorf("the readable copy:\n%.600s", got[outside])
	}
	if addresses := []string{to, bcc, outside}; len(got) != 3 || slices.ContainsFunc(addresses, func(a string) bool { return got[a] == "" }) {
		t.Errorf("copies for %d people", len(got))
	}
}

// wrapForBrowser is frontend/src/lib/keyVault.ts wrapPrivateKey.
func wrapForBrowser(t *testing.T, armored, password string) string {
	t.Helper()
	salt, iv := make([]byte, 16), make([]byte, 12)
	rand.Read(salt)
	rand.Read(iv)
	const iterations = 600000
	gcm := must1(cipher.NewGCM(must1(aes.NewCipher(must1(pbkdf2.Key(sha256.New, password, salt, iterations, 32))))))
	b64 := base64.StdEncoding.EncodeToString
	return string(must1(json.Marshal(map[string]any{"v": 2, "kdf": "PBKDF2-SHA256", "iterations": iterations, "salt": b64(salt), "iv": b64(iv), "ciphertext": b64(gcm.Seal(nil, iv, []byte(armored), nil))})))
}
