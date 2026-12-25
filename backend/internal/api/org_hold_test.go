//go:build linux

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// orgHolds are the states that stop an organisation for now, by status and the app's switch.
var orgHolds = map[string]struct {
	status  string
	enabled bool
}{
	"suspended":              {"suspended", true},
	"deletion scheduled":     {"deletion_scheduled", true},
	"app off":                {"active", false},
	"suspended with app off": {"suspended", false},
}

func holdRequest(srv *Server, method, path string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	if c != nil {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, r)
	return rec
}

// An organisation on hold refuses its people everywhere and ends nothing: active again, the
// same browser, phone, agent, subscription and pairing code go on. Deleted from there is final.
func TestOrgOnHoldPausesItsPeople(t *testing.T) {
	for name, hold := range orgHolds {
		t.Run(name, func(t *testing.T) {
			p, _ := newPausable(t)
			feed := suiteFeed(t, p.idp)
			p.srv.pairingSecret = "pairing-secret"
			poll := func(status string, enabled bool) {
				t.Helper()
				o := listed(orgA, status, orgRow(t, p.srv.tenancy, orgA).Revision+1)
				o.Enabled = enabled
				feed.set(0, o)
				if err := p.srv.pollOrgs(t.Context(), time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			setup, rec := nativeStartAndExchange(t, p.srv, p.idp, hostedClaims(true), testKeyringPK(t), "198.51.100.81:1")
			if rec.Code != http.StatusOK {
				t.Fatalf("exchange: %d %s", rec.Code, rec.Body)
			}
			p.want(t, "before", appOffOK, appOffOK, appOffOK)

			poll(hold.status, hold.enabled)
			p.want(t, "on hold", appOffPaused, appOffPaused, appOffPaused)
			subscriptionsLeft(t, p.srv, p.user.ID, "browser")
			if rec := holdRequest(p.srv, http.MethodGet, "/api/auth/me", p.browser); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" || !strings.Contains(rec.Body.String(), sessionMark(p.browser.Value)) {
				t.Errorf("/api/auth/me: %d %s", rec.Code, rec.Body)
			}
			if rec := nativeSetupRequest(p.srv, http.MethodPost, "/api/auth/sso/keyring-binding", setup.SetupToken, nil); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" {
				t.Errorf("setup session: %d %s", rec.Code, rec.Body)
			}
			claims := hostedClaims(true)
			claims["sid"] = "sid-meanwhile"
			if rec := signInRecorder(t, p.srv, p.idp, claims); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" || sessionCookieFrom(rec) != nil {
				t.Errorf("browser sign-in: %d %s", rec.Code, rec.Body)
			}
			if _, rec := nativeStartAndExchange(t, p.srv, p.idp, claims, testKeyringPK(t), "198.51.100.82:1"); rec.Code == http.StatusOK {
				t.Errorf("phone sign-in: %d %s", rec.Code, rec.Body)
			}
			if _, _, rec := registerDeviceID(t, p.srv, p.user, "", "", "token-of-a-new-phone", true); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" {
				t.Errorf("pairing: %d %s", rec.Code, rec.Body)
			}

			poll("active", true)
			p.want(t, "active again", appOffOK, appOffOK, appOffOK)
			subscriptionsLeft(t, p.srv, p.user.ID, "browser")
			if rec := nativeSetupRequest(p.srv, http.MethodPost, "/api/auth/sso/keyring-binding", setup.SetupToken, nil); rec.Code != http.StatusOK {
				t.Errorf("setup session, active again: %d %s", rec.Code, rec.Body)
			}
			if _, _, rec := registerDeviceID(t, p.srv, p.user, "", "", "token-of-a-new-phone", true); rec.Code != http.StatusOK {
				t.Errorf("pairing, active again: %d %s", rec.Code, rec.Body)
			}

			poll(hold.status, hold.enabled)
			poll("deleted", hold.enabled)
			if code, reason := phoneAnswer(t, p.srv, p.phone); code != http.StatusUnauthorized || reason != "device_revoked" {
				t.Errorf("deleted: phone %d %q, want 401 device_revoked", code, reason)
			}
			if _, live, err := p.srv.lookupSession(t.Context(), p.browser.Value); live || err != nil {
				t.Errorf("deleted: session live %v (%v)", live, err)
			}
			if rec := rawMCP(t, p.srv, listToolsRPC, bearerHeader(p.agent)); rec.Code != http.StatusUnauthorized {
				t.Errorf("deleted: agent %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// Every route answers a kept session of an organisation on hold with the pause, or exactly as
// it answers nobody. Only the page's own two reads and signing out know the session.
func TestEveryRouteRefusesAnOrgOnHold(t *testing.T) {
	p, org := newPausable(t)
	org("suspended")
	param := regexp.MustCompile(`\{[^}]*\}`)
	paused := 0
	for _, r := range crossOrgRoutes(t) {
		if r.pattern == "/api/auth/csrf" || r.pattern == "/api/auth/logout" {
			continue
		}
		path := param.ReplaceAllString(r.pattern, "x")
		with := holdRequest(p.srv, r.method, path, p.browser)
		if with.Code == http.StatusForbidden && nativeErrorCode(with) == "org_not_active" {
			paused++
		} else if without := holdRequest(p.srv, r.method, path, nil); with.Code != without.Code || without.Code == http.StatusUnauthorized && with.Body.String() != without.Body.String() {
			t.Errorf("%s %s: with the session %d %s, with none %d %s", r.method, r.pattern, with.Code, with.Body, without.Code, without.Body)
		}
		phone := nativeDeviceRequest(p.srv, r.method, path, p.phone.id, p.phone.secret, []byte("{}"))
		if phone.Code < 300 {
			if without := holdRequest(p.srv, r.method, path, nil); without.Code != phone.Code {
				t.Errorf("%s %s: a phone got %d, nobody gets %d", r.method, r.pattern, phone.Code, without.Code)
			}
		}
	}
	if paused < 150 {
		t.Errorf("only %d routes answered the pause", paused)
	}
	org("active")
	p.want(t, "active again", appOffOK, appOffOK, appOffOK)
}

// An organisation that another cell serves now ends here, also from a hold.
func TestOrgMovedToAnotherCellEndsSessions(t *testing.T) {
	for _, from := range []string{"active", "suspended"} {
		t.Run(from, func(t *testing.T) {
			p, org := newPausable(t)
			org(from)
			moved := listed(orgA, from, orgRow(t, p.srv.tenancy, orgA).Revision+1)
			moved.HomeRegion = "elsewhere-1"
			if err := p.srv.applyOrg(t.Context(), moved, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, live, err := p.srv.lookupSession(t.Context(), p.browser.Value); live || err != nil {
				t.Fatalf("session live %v (%v)", live, err)
			}
		})
	}
}

// The page of an organisation on hold offers the download exactly where the export-only
// sign-in is let in: the app is on, the deletion is scheduled or KyIdentity allows the export of
// a suspended one, and nothing else stops the person.
// No phone gets one.
func TestExportWhileOnHold(t *testing.T) {
	for _, status := range []string{"active", "suspended", "deletion_scheduled", "deleted"} {
		for _, enabled := range []bool{true, false} {
			for _, export := range []bool{true, false} {
				for _, paused := range []bool{false, true} {
					want := enabled && !paused && (status == "suspended" && export || status == "deletion_scheduled")
					name := strings.Join([]string{status, map[bool]string{true: "on", false: "off"}[enabled], map[bool]string{true: "export", false: "no export"}[export], map[bool]string{true: "paused", false: "not paused"}[paused]}, ", ")
					t.Run(name, func(t *testing.T) {
						srv, idp, db := nativeMultiSSOServer(t)
						alice := provisionMember(t, srv, db, "alice", orgA)
						browser := hostedBrowser(t, srv, idp, "alice", "sid-1", orgA)
						setOrgExport(t, db, orgA, status, enabled, `{}`, export)
						if _, err := srv.users.SetPaused(alice.ID, paused); err != nil {
							t.Fatal(err)
						}
						var me struct {
							Export bool `json:"export"`
						}
						rec := holdRequest(srv, http.MethodGet, "/api/auth/me", browser)
						if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.Export != want {
							t.Errorf("/api/auth/me: %d %s, want export %v", rec.Code, rec.Body, want)
						}
						claims := hostedClaims(true)
						claims["sid"], claims["export_only"] = "sid-export", true
						rec = signInRecorder(t, srv, idp, claims)
						c := sessionCookieFrom(rec)
						if (c != nil) != want {
							t.Fatalf("sign-in: %d %s, want in %v", rec.Code, rec.Body, want)
						}
						if _, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.83:1"); rec.Code == http.StatusOK {
							t.Errorf("a phone got an export-only sign-in: %s", rec.Body)
						}
						if !want {
							return
						}
						if rec := holdRequest(srv, http.MethodGet, "/api/mailboxes", c); rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
							t.Errorf("mailboxes for the export: %d %s", rec.Code, rec.Body)
						}
						if rec := holdRequest(srv, http.MethodGet, "/api/inbox", c); rec.Code != http.StatusUnauthorized {
							t.Errorf("the inbox in an export-only session: %d %s", rec.Code, rec.Body)
						}
						// KyIdentity takes it back: over at the next request.
						setOrgExport(t, db, orgA, "suspended", enabled, `{}`, false)
						if rec := holdRequest(srv, http.MethodGet, "/api/mailboxes", c); rec.Code != http.StatusUnauthorized {
							t.Errorf("after the export was taken back: %d %s", rec.Code, rec.Body)
						}
					})
				}
			}
		}
	}
}

// A person whose organisation is on hold gets their mail out: every request the export page
// makes, in its order and through the real routes, with the confirmation at KyIdentity coming
// back to the address the sign-in link names.
func TestExportOnHoldFromSignInToFile(t *testing.T) {
	for _, status := range []string{"deletion_scheduled", "suspended"} {
		t.Run(status, func(t *testing.T) {
			t.Setenv("SECRET_DIR", t.TempDir())
			srv, idp, db := multiSSOServer(t)
			hostMailDomain(t, srv, idp)
			resp := postDirectory(t, srv, testSyncKey, "user.created", "ev-alice", 1, orgUser("alice", orgA, true))
			finishProvisioning(t, srv, resp, "alice")
			alice, err := srv.users.GetBySSOSub("alice")
			if err != nil {
				t.Fatal(err)
			}
			a, _, err := srv.nativeMailAssignment(t.Context(), alice.ID)
			if err != nil {
				t.Fatal(err)
			}
			store, err := mailbox.OpenExisting(filepath.Join(srv.userStateDir(alice.ID), "mailbox"), a.Owner, a.Limits, a.Source)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			raw := mailmsg.Message{From: "sender@outside.test", To: []string{a.Address}, Subject: "to be kept", Body: "text"}.Build()
			if _, err := store.Import(t.Context(), mailbox.Receipt{Gateway: "qualified-test", Delivery: "one", Sender: "sender@outside.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, bytes.NewReader(raw)); err != nil {
				t.Fatal(err)
			}
			setOrgExport(t, db, orgA, status, true, `{}`, true)
			// As on hosted: Alice never set up encryption, and can't in an export-only session.
			old := defaultEncryptionPolicy
			defaultEncryptionPolicy = shippedEncryptionPolicy
			t.Cleanup(func() { defaultEncryptionPolicy = old })

			claims := map[string]any{"sub": "alice", "preferred_username": "u_alice", "roles": []string{}, "org_id": orgA, "sid": "sid-export", "export_only": true, "amr": []string{"pwd", "otp", "mfa"}, "acr": "urn:kysignon:acr:mfa"}
			cookies := map[string]*http.Cookie{}
			call := func(method, path, body string, header map[string]string) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Host = ssoTestHost
				r.Header.Set("Content-Type", "application/json")
				for k, v := range header {
					r.Header.Set(k, v)
				}
				for _, c := range cookies {
					r.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				srv.routes().ServeHTTP(rec, r)
				for _, c := range rec.Result().Cookies() {
					cookies[c.Name] = c
				}
				return rec
			}
			ok := func(rec *httptest.ResponseRecorder, into any) *httptest.ResponseRecorder {
				t.Helper()
				if rec.Code != http.StatusOK {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
				if into != nil {
					if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
						t.Fatal(err, rec.Body)
					}
				}
				return rec
			}
			// KyIdentity sends the browser to the redirect_uri of the link it was given.
			atKyIdentity := func(start *httptest.ResponseRecorder) *httptest.ResponseRecorder {
				t.Helper()
				var link struct{ AuthorizeURL string }
				ok(start, &link)
				u, err := url.Parse(link.AuthorizeURL)
				if err != nil {
					t.Fatal(err)
				}
				back, err := url.Parse(u.Query().Get("redirect_uri"))
				if err != nil || back.Path == "" {
					t.Fatal(link.AuthorizeURL, err)
				}
				claims["auth_time"] = time.Now().Unix()
				idp.SetClaims(claims)
				code, state := idp.Authorize(t, link.AuthorizeURL)
				return call(http.MethodGet, back.Path+"?"+url.Values{"code": {code}, "state": {state}}.Encode(), "", map[string]string{"Accept": "text/html", "Content-Type": ""})
			}
			if rec := atKyIdentity(call(http.MethodPost, "/api/auth/oidc/login", `{"returnTo":"`+exportOnlyLanding+`"}`, nil)); rec.Code != http.StatusFound || rec.Header().Get("Location") != exportOnlyLanding {
				t.Fatalf("sign-in for the export: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
			}
			var me struct{ ExportOnly, SSOSession bool }
			if ok(call(http.MethodGet, "/api/auth/me", "", nil), &me); !me.ExportOnly || !me.SSOSession {
				t.Fatalf("/api/auth/me: %+v, want an export-only session that confirms with KyIdentity", me)
			}
			var boxes struct{ Mailboxes []struct{ ID string } }
			if ok(call(http.MethodGet, "/api/mailboxes", "", nil), &boxes); len(boxes.Mailboxes) != 1 {
				t.Fatal("mailboxes", boxes)
			}
			ok(call(http.MethodGet, "/api/export/folders", "", map[string]string{"X-KyPost-Mailbox": boxes.Mailboxes[0].ID}), nil)
			var csrf struct{ CSRFToken string }
			ok(call(http.MethodGet, "/api/auth/csrf", "", nil), &csrf)
			signed := map[string]string{"X-CSRF-Token": csrf.CSRFToken}

			export := `{"mailbox":"` + boxes.Mailboxes[0].ID + `","folder":"","format":"mbox"}`
			challenge := challengeFrom(t, call(http.MethodPost, "/api/export", export, signed))
			if rec := atKyIdentity(call(http.MethodPost, "/api/auth/oidc/step-up", `{"challenge":"`+challenge+`"}`, signed)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Identity confirmed") {
				t.Fatalf("the confirmation: %d %s", rec.Code, rec.Body)
			}
			var confirmed struct{ Verified bool }
			if ok(call(http.MethodGet, "/api/auth/oidc/step-up/"+challenge, "", nil), &confirmed); !confirmed.Verified {
				t.Fatal("the page waits for ever")
			}
			signed[stepUpHeader] = challenge
			var file struct {
				URL      string
				Messages int
			}
			if ok(call(http.MethodPost, "/api/export", export, signed), &file); file.Messages != 1 {
				t.Fatal("export", file)
			}
			if rec := ok(call(http.MethodGet, file.URL, "", nil), nil); !strings.Contains(rec.Body.String(), "Subject: to be kept") {
				t.Fatalf("the file: %s", rec.Body)
			}
			// A readable copy: the sealed key comes with the confirmation, as no other key route is open.
			for _, sealed := range []string{"", `{"sealed":"key"}`} {
				if sealed != "" {
					if _, err := srv.users.SetPGPIdentityClientProtected(alice.ID, "FPR", "KID", "PUB", sealed, "generated", "2026-01-01T00:00:00Z", nil); err != nil {
						t.Fatal(err)
					}
				}
				delete(signed, stepUpHeader)
				export := `{"mailbox":"` + boxes.Mailboxes[0].ID + `","folder":"","format":"messages"}`
				challenge := challengeFrom(t, call(http.MethodPost, "/api/export", export, signed))
				atKyIdentity(call(http.MethodPost, "/api/auth/oidc/step-up", `{"challenge":"`+challenge+`"}`, signed))
				signed[stepUpHeader] = challenge
				var run struct {
					URL        string
					WrappedKey *string
				}
				if ok(call(http.MethodPost, "/api/export", export, signed), &run); run.WrappedKey == nil || *run.WrappedKey != sealed {
					t.Fatalf("sealed key %v, want %q", run.WrappedKey, sealed)
				}
				if rec := ok(call(http.MethodGet, run.URL+"/messages", "", nil), nil); !strings.Contains(rec.Body.String(), "Subject: to be kept") || !strings.HasSuffix(rec.Body.String(), "{\"end\":true,\"more\":false,\"messages\":1}\n") {
					t.Fatalf("the part: %s", rec.Body)
				}
			}
			// Cancelling another confirmation, and signing out.
			delete(signed, stepUpHeader)
			challenge = challengeFrom(t, call(http.MethodPost, "/api/export", export, signed))
			if rec := call(http.MethodDelete, "/api/auth/oidc/step-up/"+challenge, "", signed); rec.Code != http.StatusNoContent {
				t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
			}
			if rec := call(http.MethodPost, "/api/auth/logout", "", signed); rec.Code >= 300 {
				t.Fatalf("sign out: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// "Sign everybody out" still ends sessions while the organisation is on hold.
func TestSignEverybodyOutWhileOnHold(t *testing.T) {
	p, org := newPausable(t)
	org("suspended")
	if err := p.srv.revokeUserSessions(p.user.ID, ""); err != nil {
		t.Fatal(err)
	}
	org("active")
	if sessionAlive(p.srv, p.browser) {
		t.Fatal("the session came back with the organisation")
	}
	if u, err := p.srv.users.Get(p.user.ID); err != nil || u.Role != users.RoleUser {
		t.Fatal(u.Role, err)
	}
}

// A phone whose sign-in ended before or during a hold hears of the pause, not of the sign-in:
// signing in would be refused too. Active again it is asked to sign in; no app erases before
// the deletion is final.
func TestEndedPhoneWhileItsOrgIsOnHold(t *testing.T) {
	for name, h := range orgHolds {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, sign-in ended during it: %t", name, during), func(t *testing.T) {
				p, org := newPausable(t)
				hold := func() { setOrg(t, p.srv.tenancy, orgA, h.status, h.enabled, `{}`) }
				if during {
					hold()
				}
				resetTwoStep(t, p.srv, "alice", 2)
				devicesLeft(t, p.srv, p.user.ID, 0)
				hold()
				expectPhone(t, p.srv, "on hold", p.phone, http.StatusForbidden, "org_not_active")
				org("active")
				expectPhone(t, p.srv, "active again", p.phone, http.StatusUnauthorized, "session_expired")
				hold()
				org("deleted")
				expectPhone(t, p.srv, "deleted", p.phone, http.StatusUnauthorized, "device_revoked")
			})
		}
	}
}
