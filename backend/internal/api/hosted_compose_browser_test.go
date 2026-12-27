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
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// composeProof runs the built web app in Chromium against the real routes. The relay is a
// closed port, so nothing leaves the machine and a sent message waits in the outbox.
type composeProof struct {
	*orgFixture
	keyPath string
}

const proofPassword = "browser-proof-passphrase"

func newComposeProof(t *testing.T) *composeProof {
	t.Helper()
	if os.Getenv("KYPOST_BROWSER_COMPOSE_PROOF") == "" {
		t.Skip("set KYPOST_BROWSER_COMPOSE_PROOF=1 with built frontend and Chromium")
	}
	t.Setenv("FRONTEND_DIR", must1(filepath.Abs(filepath.Join("..", "..", "..", "frontend", "dist"))))
	fx, _ := newOrgFixture(t)
	keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
	must1(mailmsg.SaveDomainRelay(t.Context(), filepath.Join(fx.srv.configDir, "native-relay.json"), keyPath, mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"}))
	return &composeProof{fx, keyPath}
}

// equip gives m a key of their own and returns their address.
func (p *composeProof) equip(m orgMember) (string, *pgpmail.Identity) {
	p.t.Helper()
	address := hostedAddress(p.orgFixture, m.User, "")
	id := must1(pgpmailtest.GenerateIdentity(m.Username, address))
	info := must1(pgpmail.InspectPublicKey(id.ArmoredPublicKey))
	must1(p.srv.users.SetPGPIdentityClientProtected(m.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, wrapForBrowser(p.t, must1(id.ExportArmoredPrivateKey()), proofPassword), "generated", "now", nil))
	return address, id
}

// run lets script use the web app as m.
func (p *composeProof) run(script string, handler http.Handler, m orgMember, input map[string]string) {
	t, s := p.t, p.srv
	t.Helper()
	auth := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	authRequestAs(s, auth, m.ID)
	server := httptest.NewServer(handler)
	defer server.Close()
	s.serverBaseURL = server.URL
	file := filepath.Join(t.TempDir(), "input.json")
	input["URL"], input["Session"], input["CSRF"] = server.URL, must1(auth.Cookie("kypost_session")).Value, auth.Header.Get("X-CSRF-Token")
	input["Password"], input["Shots"] = proofPassword, os.Getenv("KYPOST_COMPOSE_SHOTS")
	check(p.orgFixture, os.WriteFile(file, must1(json.Marshal(input)), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	log, err := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "..", "frontend", "browser", script), file).CombinedOutput()
	if err != nil {
		t.Fatalf("browser: %v\n%s", err, log)
	}
	t.Log(string(log))
}

// send lets script send as fx.a and returns the queued copy of each recipient.
func (p *composeProof) send(script string, handler http.Handler, input map[string]string) map[string]string {
	t := p.t
	t.Helper()
	out := filepath.Join(t.TempDir(), "answer.json")
	input["Out"] = out
	p.run(script, handler, p.a, input)
	var answer struct{ OutboxID string }
	check(p.orgFixture, json.Unmarshal(must1(os.ReadFile(out)), &answer))
	job, _, _, err := p.openMailbox(p.a).ReadOutbound(t.Context(), must1(cryptutil.LoadKey(p.keyPath)), answer.OutboxID)
	check(p.orgFixture, err)
	got := map[string]string{}
	for _, d := range job.Deliveries {
		for _, r := range d.Recipients {
			got[r] = string(d.Raw)
		}
	}
	return got
}

// opens fails unless key opens raw and reads text; it returns what is inside.
func (p *composeProof) opens(raw string, key *pgpmail.Identity, text string) string {
	p.t.Helper()
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload([]byte(raw))
	if err != nil {
		p.t.Fatalf("not encrypted: %v\n%.600s", err, raw)
	}
	opened, err := pgpmailtest.DecryptMIME(armored, key, nil)
	if err != nil {
		p.t.Fatalf("the recipient can't open their copy: %v", err)
	}
	if body, _, _, err := pgpmailtest.ParseContent(opened.Content); err != nil || !strings.Contains(body, text) {
		p.t.Errorf("reads %q, %v", body, err)
	}
	return string(opened.Content)
}

// Optional real-Chromium proof of hosted compose: the copies the server queued are opened
// here with the recipients' keys.
func TestHostedComposeBrowserProof(t *testing.T) {
	p := newComposeProof(t)
	from, _ := p.equip(p.a)
	to, toKey := p.equip(p.b)
	bcc, bccKey := p.equip(p.other)
	const outside, name = "visible@outside.test", `Zoë "Z" Ångström-Lindqvist, Berlin and Umeå`
	check(p.orgFixture, config.UpdateUserSettings(p.srv.userSettingsPath(p.a.ID), func(st *config.UserSettings) error {
		chosen := name
		st.SenderName = &chosen
		return nil
	}))
	if must1(p.srv.users.Get(p.a.ID)).PGPProtection() != users.PGPProtectionClient {
		t.Fatal("the sender's key is not their own")
	}
	got := p.send("hosted-compose-proof.mjs", p.srv.routes(), map[string]string{"To": to, "Bcc": bcc, "Outside": outside})
	copies := map[string]bool{}
	for address, raw := range got {
		copies[raw] = true
		head, _, _ := strings.Cut(raw, "\r\n\r\n")
		sender := must1(mail.ParseAddress(must1(mail.ReadMessage(strings.NewReader(raw))).Header.Get("From")))
		if wantName := map[bool]string{true: name}[address == outside]; sender.Address != from || sender.Name != wantName {
			t.Errorf("the copy for %s is from %q, %q", address, sender.Name, sender.Address)
		}
		if !strings.Contains(head, to) || !strings.Contains(head, outside) || strings.Contains(raw, bcc) {
			t.Errorf("the headers of the copy for %s:\n%s", address, head)
		}
	}
	for address, key := range map[string]*pgpmail.Identity{to: toKey, bcc: bccKey} {
		inside := p.opens(got[address], key, "Meet at the old mill.")
		if strings.Contains(inside, bcc) {
			t.Errorf("the copy for %s names the Bcc recipient inside", address)
		}
		if !strings.Contains(strings.ReplaceAll(inside, "\r\n", "\n"), "\nFrom: \"Zoë \\\"Z\\\" Ångström-Lindqvist, Berlin and Umeå\" <"+from+">\n") {
			t.Errorf("the copy for %s doesn't name the sender inside:\n%s", address, inside)
		}
	}
	if !strings.Contains(got[outside], "multipart/signed") {
		t.Errorf("the readable copy:\n%.600s", got[outside])
	}
	if addresses := []string{to, bcc, outside}; len(got) != 3 || len(copies) != 3 || slices.ContainsFunc(addresses, func(a string) bool { return got[a] == "" }) {
		t.Errorf("%d copies for %d people", len(copies), len(got))
	}
}

// Someone gets a key after compose looked them up, on a server that starts to enforce just
// then: the send with their readable copy is refused, compose looks again, and they get a
// copy their new key opens.
func TestHostedComposeKeyAfterLookupBrowserProof(t *testing.T) {
	p := newComposeProof(t)
	p.equip(p.a)
	to, toKey := p.equip(p.b)
	// On another mail domain of the server: on the sender's own one nobody is sent a readable
	// copy, whatever the server says.
	const late = "late@other-domain.test"
	must1(p.srv.nativeDomains.ConfigureDomain(t.Context(), "other-domain.test", must1(p.srv.nativeDomains.ReadSet()).Issuer))
	doc := vol.OpenDocument(filepath.Join(p.srv.configDir, sso.NativeDomainsFile))
	var set map[string]any
	check(p.orgFixture, json.Unmarshal(must1(doc.Read()), &set))
	set["domains"].(map[string]any)["other-domain.test"].(map[string]any)["established"] = true
	check(p.orgFixture, doc.Write(must1(json.Marshal(set))))
	check(p.orgFixture, ssotest.DamageAuthority(p.srv.configDir, "INSERT INTO addresses(address, mailbox, kind, state, generation) VALUES(?, ?, 'alias', 'active', 1)", late, p.other.ID))
	check(p.orgFixture, ssotest.DamageAuthority(p.srv.configDir, "INSERT INTO address_history(address, generation, mailbox) VALUES(?, 1, ?)", late, p.other.ID))
	var lateKey *pgpmail.Identity
	var first sync.Once
	routes := p.srv.routes()
	t.Setenv(config.InternalEncryptionEnv, config.EncryptionReport)
	got := p.send("hosted-late-key-proof.mjs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/mail/send-pgp" {
			first.Do(func() {
				_, lateKey = p.equip(p.other)
				os.Setenv(config.InternalEncryptionEnv, config.EncryptionEnforce)
			})
		}
		routes.ServeHTTP(w, r)
	}), map[string]string{"To": to, "Late": late})
	if len(got) != 2 {
		t.Errorf("copies for %d people", len(got))
	}
	p.opens(got[to], toKey, "Meet at the old mill.")
	p.opens(got[late], lateKey, "Meet at the old mill.")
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
