package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// settingStepUpUser is a password account for setting step-up tests.
func settingStepUpUser(t *testing.T) (*Server, users.User) {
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
	return srv, u
}

// queued is the change notices waiting for the poller to deliver.
func queued(t *testing.T, srv *Server, userID string) []string {
	t.Helper()
	st, err := config.LoadUserSettings(srv.userSettingsPath(userID))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range st.PendingNotices {
		out = append(out, n.What)
	}
	return out
}

// Changing what goes out in the user's name takes the account password now,
// not just a session, and the user is told in their inbox when it changed.
func TestSignatureAndOOOWritesNeedTheCredential(t *testing.T) {
	srv, u := settingStepUpUser(t)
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
		before := len(queued(t, srv, u.ID))
		if code := put(""); code != http.StatusForbidden {
			t.Fatalf("%s: a session alone saved: %d", c.path, code)
		}
		if code := put(authSecretFor(srv, "not-the-password")); code != http.StatusForbidden {
			t.Fatalf("%s: a wrong password saved: %d", c.path, code)
		}
		if len(queued(t, srv, u.ID)) != before {
			t.Fatalf("%s: a refused write queued a notice", c.path)
		}
		if code := put(good); code != http.StatusOK {
			t.Fatalf("%s: the owner's password was refused: %d", c.path, code)
		}
		if q := queued(t, srv, u.ID); len(q) != before+1 || q[before] != c.what {
			t.Fatalf("%s: queued = %q, want one for the change", c.path, q[before:])
		}
		if code := put(good); code != http.StatusOK || len(queued(t, srv, u.ID)) != before+1 {
			t.Fatalf("%s: unchanged save: %d, %d queued, want 200 and no new one", c.path, code, len(queued(t, srv, u.ID))-before-1)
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
	srv, u := settingStepUpUser(t)
	if _, err := srv.saveOOO(u.ID, false, func(o config.OutOfOffice) (config.OutOfOffice, error) {
		o.Enabled, o.LocalMessage = true, "Away."
		return o, nil
	}); err != nil {
		t.Fatal(err)
	}
	beforeSt, err := config.LoadUserSettings(srv.userSettingsPath(u.ID))
	if err != nil || len(beforeSt.PendingNotices) != 1 {
		t.Fatalf("after setup: %v %+v", err, beforeSt.PendingNotices)
	}
	setupNoticeID := beforeSt.PendingNotices[0].ID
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
	afterSt, err := config.LoadUserSettings(srv.userSettingsPath(u.ID))
	if err != nil || len(afterSt.PendingNotices) != 1 || afterSt.PendingNotices[0].What != "out-of-office reply" || afterSt.PendingNotices[0].ID == setupNoticeID {
		t.Fatalf("after turn off pending = %+v, want one coalesced out-of-office notice with a fresh ID", afterSt.PendingNotices)
	}
}

// The free Turn off may change nothing but Enabled: a period, time zone or
// calendar change smuggled into it needs the password.
func TestOOOTurnOffCannotSmuggleOtherFields(t *testing.T) {
	srv, u := settingStepUpUser(t)
	live := map[string]any{"enabled": true, "localMessage": "Away.", "remote": "off",
		"start": "2026-12-20T00:00:00Z", "end": "2026-12-30T00:00:00Z", "timeZone": "Europe/Berlin", "calendarAway": true}
	if _, err := srv.saveOOO(u.ID, false, func(config.OutOfOffice) (config.OutOfOffice, error) {
		return config.OutOfOffice{Enabled: true, LocalMessage: "Away.", Start: "2026-12-20T00:00:00Z", End: "2026-12-30T00:00:00Z", TimeZone: "Europe/Berlin", CalendarAway: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	put := func(edit map[string]any) int {
		body := map[string]any{}
		for k, v := range live {
			body[k] = v
		}
		body["enabled"] = false
		for k, v := range edit {
			body[k] = v
		}
		return doJSONAuth(srv, srv.routes().ServeHTTP, http.MethodPut, "/api/mail/out-of-office", body, u.ID).Code
	}
	for name, edit := range map[string]map[string]any{
		"start": {"start": "2026-12-01T00:00:00Z"}, "end": {"end": "2027-06-01T00:00:00Z"},
		"timeZone": {"timeZone": "Asia/Tokyo"}, "calendarAway": {"calendarAway": false},
		"calendarTentative": {"calendarTentative": true},
	} {
		if code := put(edit); code != http.StatusForbidden {
			t.Fatalf("a turn off changing %s passed unconfirmed: %d", name, code)
		}
		if o, _ := srv.loadOutOfOffice(u.ID); !o.Enabled || o.TimeZone != "Europe/Berlin" || o.Start != "2026-12-20T00:00:00Z" || o.End != "2026-12-30T00:00:00Z" || !o.CalendarAway || o.CalendarTentative {
			t.Fatalf("%s: a refused turn off still changed the reply: %+v", name, o)
		}
	}
	if code := put(nil); code != http.StatusOK {
		t.Fatalf("a plain turn off: %d", code)
	}
}

// The turn-off is judged against the live value under the settings lock: one
// built from a snapshot that a newer confirmed save has since replaced is
// refused, and overwrites nothing.
func TestOOOTurnOffRefusedAfterNewerSave(t *testing.T) {
	srv, u := settingStepUpUser(t)
	if _, err := srv.saveOOO(u.ID, false, func(config.OutOfOffice) (config.OutOfOffice, error) {
		return config.OutOfOffice{Enabled: true, LocalMessage: "Away."}, nil
	}); err != nil {
		t.Fatal(err)
	}
	stale := config.OutOfOffice{LocalMessage: "Away."}
	if _, err := srv.saveOOO(u.ID, false, func(config.OutOfOffice) (config.OutOfOffice, error) {
		return config.OutOfOffice{Enabled: true, LocalMessage: "Newer text", TimeZone: "Asia/Tokyo"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := srv.saveOOO(u.ID, true, func(config.OutOfOffice) (config.OutOfOffice, error) { return stale, nil })
	if !errors.Is(err, errOOOConfirm) {
		t.Fatalf("a stale turn off: err = %v, want errOOOConfirm", err)
	}
	if o, _ := srv.loadOutOfOffice(u.ID); !o.Enabled || o.LocalMessage != "Newer text" || o.TimeZone != "Asia/Tokyo" {
		t.Fatalf("the stale turn off overwrote the newer save: %+v", o)
	}
}

// A KySignOn session confirms with an action-bound second-factor KySignOn round trip.
func TestSignatureAndOOOWritesNeedKySignOnStepUp(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	cookie := ssoSignIn(t, srv, idp, "alice", "sid-1")
	u, err := srv.users.GetBySSOSub("alice")
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		"/api/mail/signatures":    `{"signatures":[],"defaultId":"","byAddress":{},"onReply":false,"onForward":true}`,
		"/api/mail/out-of-office": `{"enabled":true,"localMessage":"Away.","remote":"off"}`,
	} {
		before := len(queued(t, srv, u.ID))
		// Password-only proof is refused and queues no notice.
		pwChallenge := challengeFrom(t, gatedCall(t, srv, cookie, http.MethodPut, path, body, ""))
		if rec := proveStepUp(t, srv, idp, cookie, pwChallenge, passwordOnlyClaims("alice", "sid-pw")); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: password-only proof accepted: %d %s", path, rec.Code, rec.Body.String())
		}
		if rec := gatedCall(t, srv, cookie, http.MethodPut, path, body, pwChallenge); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: ran on password-only proof: %d", path, rec.Code)
		}
		if len(queued(t, srv, u.ID)) != before {
			t.Fatalf("%s: password-only refusal queued a notice", path)
		}
		// Factor proof is bound to the exact body.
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
		// The mismatched replay spent nothing; replaying the exact body succeeds and queues a notice.
		if rec := gatedCall(t, srv, cookie, http.MethodPut, path, body, challenge); rec.Code != http.StatusOK {
			t.Fatalf("%s: replay with the grant: %d %s", path, rec.Code, rec.Body.String())
		}
		if len(queued(t, srv, u.ID)) != before+1 {
			t.Fatalf("%s: queued = %q, want one new notice", path, queued(t, srv, u.ID)[before:])
		}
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
