package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// noticeMail records the notices KyPost appends to the user's own inbox.
type noticeMail struct {
	*fakeMailClient
	notices []string
}

func (n *noticeMail) AppendInbox(_ context.Context, raw []byte) error {
	n.notices = append(n.notices, string(raw))
	return nil
}

// settingStepUpUser is a password account with a mailbox that records notices.
func settingStepUpUser(t *testing.T) (*Server, users.User, *noticeMail) {
	t.Helper()
	srv := newTestServer(t)
	srv.imapConfigKeyPath = filepath.Join(t.TempDir(), "imap-config.key")
	u, err := srv.users.Create(context.Background(), "gwen", "pw-gwen-testpassword", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeIMAPConfigPayload(srv.userIMAPConfigPath(u.ID), srv.imapConfigKeyPath, imapConfigPayload{
		Host: "imap.example.com", Port: 993, Username: "gwen@example.com", Password: "pw", Mailbox: "INBOX", UpdatedAt: "test",
	}); err != nil {
		t.Fatal(err)
	}
	mail := &noticeMail{fakeMailClient: &fakeMailClient{}}
	srv.userMu.Lock()
	srv.userMail[u.ID] = &serverMailEntry{client: mail, updatedAt: "test"}
	srv.userMu.Unlock()
	return srv, u, mail
}

// Changing what goes out in the user's name takes the account password now,
// not just a session, and the user is told in their inbox when it changed.
func TestSignatureAndOOOWritesNeedTheCredential(t *testing.T) {
	srv, u, mail := settingStepUpUser(t)
	good := authSecretFor(srv, "pw-gwen-testpassword")
	sig := map[string]any{"signatures": []map[string]string{{"id": "a", "name": "A", "text": "See https://example.org"}}, "defaultId": "a", "byAddress": map[string]string{}, "onReply": true, "onForward": true}
	ooo := map[string]any{"enabled": true, "localMessage": "Away, see https://example.org", "remote": "off"}
	for _, c := range []struct {
		path string
		body map[string]any
		what string
	}{{"/api/mail/signatures", sig, "email signatures"}, {"/api/mail/out-of-office", ooo, "out-of-office reply"}} {
		put := func(secret string) int {
			body := map[string]any{}
			for k, v := range c.body {
				body[k] = v
			}
			if secret != "" {
				body["authSecret"] = secret
			}
			return doJSONAuth(srv, srv.routes().ServeHTTP, http.MethodPut, c.path, body, u.ID).Code
		}
		before := len(mail.notices)
		if code := put(""); code != http.StatusForbidden {
			t.Fatalf("%s: a session alone saved: %d", c.path, code)
		}
		if code := put(authSecretFor(srv, "not-the-password")); code != http.StatusForbidden {
			t.Fatalf("%s: a wrong password saved: %d", c.path, code)
		}
		if len(mail.notices) != before {
			t.Fatalf("%s: a refused write sent a notice", c.path)
		}
		if code := put(good); code != http.StatusOK {
			t.Fatalf("%s: the owner's password was refused: %d", c.path, code)
		}
		if len(mail.notices) != before+1 || !strings.Contains(mail.notices[before], "Subject: Your "+c.what+" changed") {
			t.Fatalf("%s: notices = %q, want one for the change", c.path, mail.notices[before:])
		}
		if code := put(good); code != http.StatusOK || len(mail.notices) != before+1 {
			t.Fatalf("%s: unchanged save: %d, %d notices, want 200 and no new one", c.path, code, len(mail.notices)-before)
		}
	}
	o, _ := srv.loadOutOfOffice(u.ID)
	settings, _ := config.LoadUserSettings(srv.userSettingsPath(u.ID))
	if o.LocalMessage != "Away, see https://example.org" || len(settings.Signatures.Signatures) != 1 {
		t.Fatalf("stored %+v %+v", o, settings.Signatures)
	}
}

// The one-click Turn off needs no password, but only while it changes nothing
// anyone would read.
func TestOOOTurnOffIsFree(t *testing.T) {
	srv, u, mail := settingStepUpUser(t)
	if _, err := srv.saveOutOfOffice(u.ID, func(o config.OutOfOffice) (config.OutOfOffice, error) {
		o.Enabled, o.LocalMessage = true, "Away."
		return o, nil
	}); err != nil {
		t.Fatal(err)
	}
	put := func(body map[string]any) int {
		return doJSONAuth(srv, srv.routes().ServeHTTP, http.MethodPut, "/api/mail/out-of-office", body, u.ID).Code
	}
	if code := put(map[string]any{"enabled": false, "localMessage": "Phish https://example.net", "remote": "off"}); code != http.StatusForbidden {
		t.Fatalf("turning off while changing the text passed unconfirmed: %d", code)
	}
	if code := put(map[string]any{"enabled": true, "localMessage": "Away.", "remote": "off"}); code != http.StatusForbidden {
		t.Fatalf("turning on passed unconfirmed: %d", code)
	}
	if code := put(map[string]any{"enabled": false, "localMessage": "Away.", "remote": "off"}); code != http.StatusOK {
		t.Fatalf("turn off: %d", code)
	}
	if o, _ := srv.loadOutOfOffice(u.ID); o.Enabled || o.LocalMessage != "Away." {
		t.Fatalf("after turn off: %+v", o)
	}
	if len(mail.notices) != 1 {
		t.Fatalf("turn off sent %d notices, want 1", len(mail.notices))
	}
}

// A KySignOn session confirms with an action-bound KySignOn round trip.
func TestSignatureAndOOOWritesNeedKySignOnStepUp(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	cookie := ssoSignIn(t, srv, idp, "alice", "sid-1")
	for path, body := range map[string]string{
		"/api/mail/signatures":    `{"signatures":[],"defaultId":"","byAddress":{},"onReply":false,"onForward":true}`,
		"/api/mail/out-of-office": `{"enabled":true,"localMessage":"Away.","remote":"off"}`,
	} {
		challenge := challengeFrom(t, gatedCall(t, srv, cookie, http.MethodPut, path, body, ""))
		claims := freshClaims("alice", "sid-2")
		claims["acr"], claims["amr"] = "urn:kysignon:acr:mfa", []string{"pwd", "otp", "mfa"}
		claims["auth_time"] = time.Now().Unix()
		if rec := proveStepUp(t, srv, idp, cookie, challenge, claims); rec.Code != http.StatusOK {
			t.Fatalf("%s: proof: %d %s", path, rec.Code, rec.Body.String())
		}
		other := strings.Replace(strings.Replace(body, "Away.", "Gone.", 1), `"onReply":false`, `"onReply":true`, 1)
		if rec := gatedCall(t, srv, cookie, http.MethodPut, path, other, challenge); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: a grant was spent on a different body: %d", path, rec.Code)
		}
	}
	// The mismatched replay spent nothing; prove again and replay the same body.
	path, body := "/api/mail/signatures", `{"signatures":[],"defaultId":"","byAddress":{},"onReply":false,"onForward":true}`
	challenge := challengeFrom(t, gatedCall(t, srv, cookie, http.MethodPut, path, body, ""))
	claims := freshClaims("alice", "sid-3")
	claims["acr"], claims["amr"] = "urn:kysignon:acr:mfa", []string{"pwd", "otp", "mfa"}
	proveStepUp(t, srv, idp, cookie, challenge, claims)
	if rec := gatedCall(t, srv, cookie, http.MethodPut, path, body, challenge); rec.Code != http.StatusOK {
		t.Fatalf("replay with the grant: %d %s", rec.Code, rec.Body.String())
	}
}

// confirmedOOO adds the confirmation a password account's out-of-office PUT
// needs, for tests about something other than the step-up itself.
func confirmedOOO(t *testing.T, srv *Server, userID string, body []byte) []byte {
	t.Helper()
	const pw = "pw-ooo-testpassword"
	if _, err := srv.users.SetPassword(context.Background(), userID, pw, false, nil); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	m["authSecret"] = userAuthSecret(srv, userID, pw)
	out, _ := json.Marshal(m)
	return out
}
