//go:build linux

package api

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// holdRulings is every route that needs no session, with what it does while the organisation
// its token, link or signed body belongs to is on hold. A new such route needs a ruling.
var holdRulings = map[string]string{
	// Refused, and the link or token stays unused (TestLinksOfAnOrgOnHold).
	"GET /pickup/{id}":       "refused",
	"POST /pickup/{id}/open": "refused",
	"POST /pickup/{id}/blob": "refused",
	"GET /api/pgp/qr/key":    "refused",
	"GET /kypulse/confirm":   "refused",
	"POST /kypulse/confirm":  "refused",
	// Refused: accountStanding (TestOrgOnHoldPausesItsPeople, TestOrgStatusOnEverySurface).
	"POST /api/notifications/native/register": "refused; the pairing code stays unused",
	"POST /api/auth/native/signon":            "refused",
	"POST /api/auth/native/oidc/exchange":     "refused",
	"GET /api/auth/oidc/callback":             "refused, but for the export-only sign-in",
	"GET /auth/sso/callback":                  "refused, but for the export-only sign-in",
	"POST /api/auth/mfa/totp":                 "refused (secondFactorStanding)",
	"POST /api/auth/mfa/recovery-code":        "refused (secondFactorStanding)",
	"POST /api/auth/mfa/push/finish":          "refused (secondFactorStanding)",
	"POST /api/auth/mfa/push/poll":            "says only whether the push was approved; finish is refused",
	// Signed by another app of the suite: a send is refused where it is admitted.
	"POST /api/calendar/itip/send":      "nothing is sent: sendadmit and the outbox ask the organisation",
	"POST /api/calendar/itip/sealed":    "refused (admitSealed)",
	"POST /api/calendar/booking/sealed": "refused (admitSealed)",
	"POST /api/suite/kypulse/alert":     "refused (sendadmit)",
	"POST /api/calendar/enrolled":       "gives nothing out: marks held invitations due, and the poller asks before it delivers",
	"POST /api/calendar/tasks/state":    "gives nothing out: keeps a message's flag in step with its task",
	// Must go on while an organisation is on hold.
	"POST /api/sync/webhook":                 "KyIdentity's own word, which also ends the hold",
	"POST /api/auth/oidc/backchannel-logout": "ends sign-ins, gives nothing out",
	"POST /api/ses/sns":                      "bounces and complaints about mail already sent; gives nothing out",
	"POST /api/feedback/direct":              "bounces and complaints about mail already sent; gives nothing out",
	"GET /.well-known/openpgpkey/":           "public keys only; without one, senders would write unencrypted",
	// Not on a hosted server.
	"POST /api/sync/hr-mailbox":              "off on hosted servers",
	"GET /forwarding/confirm":                "off on hosted servers",
	"POST /api/forwarding/confirm":           "off on hosted servers",
	"POST /api/forwarding/feedback":          "off on hosted servers",
	"POST /api/auth/login":                   "off on hosted servers",
	"POST /api/auth/login-route":             "off on hosted servers",
	"GET /api/auth/login-params":             "off on hosted servers",
	"POST /api/notifications/review-pairing": "off on hosted servers",
	// Belongs to nobody.
	"GET /api/auth/captcha-config":                "nobody's",
	"GET /api/auth/sso-config":                    "nobody's",
	"GET /api/auth/oidc/login":                    "starts a sign-in; the callback decides",
	"POST /api/auth/oidc/login":                   "starts a sign-in; the callback decides",
	"GET /auth/sso/login":                         "starts a sign-in; the callback decides",
	"POST /api/auth/native/oidc/start":            "starts a sign-in; the exchange decides",
	"GET /auth/android/callback":                  "a static page",
	"GET /auth/ios/callback":                      "a static page",
	"GET /.well-known/assetlinks.json":            "nobody's",
	"GET /.well-known/apple-app-site-association": "nobody's",
	"GET /api/auth/pow-challenge":                 "nobody's",
	"/api/health":                                 "nobody's",
	"GET /livez":                                  "nobody's",
	"GET /readyz":                                 "nobody's",
	"GET /healthz":                                "nobody's",
	"GET /api/installer/network":                  "nobody's",
	"GET /agent/skills/kypost/SKILL.md":           "nobody's",
	"GET /api/notifications/native/tls-pin":       "nobody's",
	"GET /api/setup":                              "nobody's",
	"/":                                           "the web app's files",
}

func TestEveryRouteWithoutASessionHasAHoldRuling(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	live := map[string]bool{}
	forEachRoute(file, func(pattern string, handler ast.Expr) {
		if m := inertMarkerUsed(handler); m == "withPublicRoute" || m == "withTokenAuth" {
			live[pattern] = true
			if holdRulings[pattern] == "" {
				t.Errorf("%s works without a session: say in holdRulings what it does while its organisation is on hold", pattern)
			}
		}
	})
	for pattern := range holdRulings {
		if !live[pattern] {
			t.Errorf("holdRulings names %s, which is no such route", pattern)
		}
	}
	if len(live) < 40 {
		t.Fatalf("only %d routes read", len(live))
	}
}

// A link somebody else opens waits while its owner is on hold: refused without a word about the
// organisation, not used up, and good once when the owner is active again.
func TestLinksOfAnOrgOnHold(t *testing.T) {
	type hold struct {
		start, end func(p *pausable, org func(string))
	}
	holds := map[string]hold{
		"app off for the person": {
			func(p *pausable, _ func(string)) { p.update(t, false, "org_not_active") },
			func(p *pausable, _ func(string)) { p.update(t, true, "") },
		},
	}
	for name, h := range orgHolds {
		holds[name] = hold{
			func(p *pausable, _ func(string)) { setOrg(t, p.srv.tenancy, orgA, h.status, h.enabled, `{}`) },
			func(_ *pausable, org func(string)) { org("active") },
		}
	}
	for name, h := range holds {
		t.Run(name, func(t *testing.T) {
			p, org := newPausable(t)
			srv, links := p.srv, linksOf(t, p)

			h.start(p, org)
			for _, l := range links {
				rec := holdRequest(srv, l.method, l.path, nil)
				if body := rec.Body.String(); rec.Code != http.StatusServiceUnavailable || !strings.Contains(body, "at the moment. Try again later.") || strings.Contains(body, l.gives) || linkTells.MatchString(body) {
					t.Errorf("on hold, %s %s: %d %s", l.method, l.path, rec.Code, body)
				}
			}
			h.end(p, org)
			for _, l := range links {
				if rec := holdRequest(srv, l.method, l.path, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), l.gives) {
					t.Errorf("active again, %s %s: %d %s", l.method, l.path, rec.Code, rec.Body)
				}
			}
			// Used up, a link is dead, and says nothing else during a hold.
			for _, when := range []string{"active", "on hold again"} {
				if when != "active" {
					h.start(p, org)
				}
				for _, l := range links {
					if l.dead == http.StatusForbidden && when != "active" {
						continue // a used QR code can't be told from an unused one without spending it
					}
					if rec := holdRequest(srv, l.method, l.path, nil); rec.Code != l.dead || linkTells.MatchString(rec.Body.String()) {
						t.Errorf("used, %s, %s %s: %d %s, want %d", when, l.method, l.path, rec.Code, rec.Body, l.dead)
					}
				}
			}
		})
	}
}

// outsideLink is a request somebody else makes with a link of p.user's. gives is in the answer
// of a link that works, dead is the status once it is used up or refused for good.
type outsideLink struct {
	method, path, gives string
	dead                int
}

// linkTells matches what no link may say to an outsider.
var linkTells = regexp.MustCompile(`(?i)organi[sz]ation|suspend|paused|disabled|deleted|alice|` + orgA)

func linksOf(t *testing.T, p *pausable) []outsideLink {
	t.Helper()
	frontendFixture(t, map[string]string{"pickup-decrypt.js": "1;\n"})
	srv := p.srv
	srv.pairingSecret = testSyncKey
	if _, err := srv.users.SetPGPIdentity(p.user.ID, "F00D", "F00D", "public key", "", "generated", "now"); err != nil {
		t.Fatal(err)
	}
	mint := func(sub, purpose string) string {
		t.Helper()
		token, _, err := srv.createPairingToken(sub, purpose, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	sealed, err := srv.pickupStore.Create(p.user.ID, "out@side.test", "Subject", "the message", "plain", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := srv.pickupStore.CreateClientSealed(p.user.ID, "out@side.test", sealedBlob, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.UpdateUserSettings(srv.userSettingsPath(p.user.ID), func(st *config.UserSettings) error {
		st.KyPulse.Recipients = []config.KyPulseRecipient{{Address: "out@side.test", Nonce: "n1"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	confirm := "/kypulse/confirm?t=" + mint(kypulseTokenSubject(p.user.ID, "n1", "out@side.test"), pairingPurposeKyPulse)
	return []outsideLink{
		{http.MethodGet, "/pickup/" + sealed + "?t=" + mint(sealed, pairingPurposePickupLink), "Read the message", http.StatusGone},
		{http.MethodPost, "/pickup/" + sealed + "/open?t=" + mint(sealed, pairingPurposePickupLink), "the message", http.StatusGone},
		{http.MethodGet, "/pickup/" + blob + "?t=" + mint(blob, pairingPurposePickupLink), "pickup-decrypt.js", http.StatusGone},
		{http.MethodPost, "/pickup/" + blob + "/blob?t=" + mint(blob, pairingPurposePickupLink), "ciphertext", http.StatusGone},
		{http.MethodGet, "/api/pgp/qr/key?t=" + mint(p.user.ID, pairingPurposePGPQRKey), "public key", http.StatusForbidden},
		{http.MethodGet, confirm, "<button", http.StatusGone},
		{http.MethodPost, confirm, "Confirmed.", http.StatusGone},
	}
}

// A link whose owner is refused for good is dead, not to be tried again later: it gives nothing
// out, changes nothing and doesn't say why.
func TestLinksOfARefusedOwnerAreDead(t *testing.T) {
	for name, end := range map[string]func(p *pausable){
		"organisation deleted": func(p *pausable) { setOrg(t, p.srv.tenancy, orgA, "deleted", true, `{}`) },
		"organisation deleted, app off for the person": func(p *pausable) {
			p.update(t, false, "org_not_active")
			setOrg(t, p.srv.tenancy, orgA, "deleted", true, `{}`)
		},
		"disabled": func(p *pausable) { p.update(t, false, "") },
		"disabled, organisation suspended": func(p *pausable) {
			p.update(t, false, "")
			setOrg(t, p.srv.tenancy, orgA, "suspended", true, `{}`)
		},
		"account missing": func(p *pausable) {
			if n, err := p.srv.users.RemoveUsers([]string{p.user.ID}); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := newPausable(t)
			links := linksOf(t, p)
			end(p)
			for _, l := range links {
				rec := holdRequest(p.srv, l.method, l.path, nil)
				if body := rec.Body.String(); rec.Code != l.dead || strings.Contains(body, l.gives) || strings.Contains(body, "later") || linkTells.MatchString(body) {
					t.Errorf("%s %s: %d %s, want %d", l.method, l.path, rec.Code, body, l.dead)
				}
			}
			st, err := config.LoadUserSettings(p.srv.userSettingsPath(p.user.ID))
			if err != nil || len(st.KyPulse.Recipients) != 1 || st.KyPulse.Recipients[0].Confirmed || st.KyPulse.Recipients[0].Nonce == "" {
				t.Errorf("settings: %+v (%v), want the entry unconfirmed", st.KyPulse.Recipients, err)
			}
		})
	}
}

// While the owner can't be read a link waits, and the same link works afterwards.
func TestLinksWaitWhileTheOwnerCantBeRead(t *testing.T) {
	p, _ := newPausable(t)
	links := linksOf(t, p)
	repair := hideAccounts(t, p.srv)
	if _, err := p.srv.users.Get(p.user.ID); err == nil || errors.Is(err, users.ErrNotFound) {
		t.Fatalf("the account can be read: %v", err)
	}
	for _, l := range links {
		if rec := holdRequest(p.srv, l.method, l.path, nil); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "at the moment. Try again later.") {
			t.Errorf("not readable, %s %s: %d %s", l.method, l.path, rec.Code, rec.Body)
		}
	}
	repair()
	for _, l := range links {
		if rec := holdRequest(p.srv, l.method, l.path, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), l.gives) {
			t.Errorf("readable again, %s %s: %d %s", l.method, l.path, rec.Code, rec.Body)
		}
	}
}

// A message that ran out during a hold is gone, not to be tried again later.
func TestPickupThatRanOutDuringAHold(t *testing.T) {
	p, org := newPausable(t)
	p.srv.pairingSecret = testSyncKey
	id, err := p.srv.pickupStore.Create(p.user.ID, "out@side.test", "Subject", "the message", "plain", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := p.srv.createPairingToken(id, pairingPurposePickupLink, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"active", "suspended"} {
		org(status)
		for method, path := range map[string]string{http.MethodGet: "/pickup/" + id, http.MethodPost: "/pickup/" + id + "/open"} {
			if rec := holdRequest(p.srv, method, path+"?t="+token, nil); rec.Code != http.StatusGone {
				t.Errorf("%s, %s: %d %s, want 410", status, method, rec.Code, rec.Body)
			}
		}
	}
}

// hideAccounts makes every account unreadable until the returned function is called.
func hideAccounts(t *testing.T, srv *Server) (repair func()) {
	t.Helper()
	if !dbbackend.Postgres() {
		return damage(t, filepath.Join(srv.configDir, "users.json"))
	}
	db, err := volumes.OpenAccounts(srv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rename := func(from, to string) {
		t.Helper()
		if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("accounts", "away")
	return func() { t.Helper(); rename("away", "accounts") }
}

// slowMail runs during while it answers the read named last ("raw 8": of message 8), and
// counts the messages read whole after that.
type slowMail struct {
	*fakeMailClient
	last   string
	during func()
	after  int
	done   bool
}

func (m *slowMail) GetAttachment(ctx context.Context, box string, uid, index int) (imapadapter.AttachmentInfo, []byte, error) {
	if m.last == "attachment" {
		m.during()
	}
	return m.fakeMailClient.GetAttachment(ctx, box, uid, index)
}

func (m *slowMail) GetMessageBodies(ctx context.Context, box string, uids []int) (map[int]imapadapter.MessageContent, error) {
	if m.last == "body" {
		m.during()
	}
	return m.fakeMailClient.GetMessageBodies(ctx, box, uids)
}

func (m *slowMail) FetchRawMessage(ctx context.Context, box string, uid int) ([]byte, error) {
	if m.done {
		m.after++
	}
	if m.last == "raw" || m.last == fmt.Sprint("raw ", uid) {
		m.during()
		m.done = true
	}
	return m.fakeMailClient.FetchRawMessage(ctx, box, uid)
}

func (m *slowMail) ListOverviewsBefore(_ context.Context, _ string, before, _ int) ([]imapadapter.Overview, bool, error) {
	return []imapadapter.Overview{{MessageID: fmt.Sprint(before - 1), Sender: "bob@example.com"}}, false, nil
}

// A read let in before the hold gives nothing out once the hold is there.
func TestHoldDuringAMailRead(t *testing.T) {
	for _, status := range []string{"active", "suspended", "deletion_scheduled", "deleted", "disabled"} {
		t.Run(status, func(t *testing.T) {
			fake := attachmentFake()
			fake.bodies = map[int]string{7: "the body", 8: "the body", 9: "the body"}
			fake.bodySender = map[int]string{7: "Bob <bob@example.com>"}
			fake.bodyPGPSignaturePayload = map[int]string{7: "the signature"}
			raw := []byte("From: bob@example.com\r\n\r\nthe body")
			fake.rawMessages = map[int][]byte{7: raw, 8: raw, 9: raw}
			// Three messages of one conversation.
			fake.headerLines = map[int][]string{}
			for uid := 7; uid < 10; uid++ {
				fake.headerLines[uid] = []string{fmt.Sprintf("Message-ID: <m%d@example.com>", uid), "References: <root@example.com>", "Subject: Plan"}
				fake.searchResults = append(fake.searchResults, imapadapter.Overview{MessageID: fmt.Sprint(uid), Size: 100})
			}
			srv, _, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			srv.imapConfigKeyPath = t.TempDir() + "/imap-config.key"
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			client := &slowMail{fakeMailClient: fake, during: func() {
				if status == "disabled" {
					_, err := srv.users.Deactivate(alice.ID)
					check(err)
					return
				}
				setOrg(t, db, orgA, status, true, `{}`)
			}}
			reset := func(last string) {
				setOrg(t, db, orgA, "active", true, `{}`)
				_, err := srv.users.Reactivate(alice.ID)
				check(err)
				client.last, client.done, client.after = last, false, 0
			}
			as := func(path string) *http.Request {
				r := httptest.NewRequest(http.MethodGet, path+"?mailbox=INBOX&messageId=7&index=0", nil)
				return r.WithContext(withAuthContext(r.Context(), AuthContext{UserID: alice.ID, OrgID: orgA}))
			}
			mailOf := func(u users.User) {
				check(writeIMAPConfigPayload(srv.userIMAPConfigPath(u.ID), srv.imapConfigKeyPath, imapConfigPayload{Host: "imap.example.com", Port: 993, Username: "a@example.com", Password: "pw", Mailbox: "INBOX", UpdatedAt: "test"}))
				srv.userMu.Lock()
				srv.userMail[u.ID] = &serverMailEntry{client: client, updatedAt: "test"}
				srv.userMu.Unlock()
			}
			mailOf(alice)
			for name, read := range map[string]struct {
				path, last string
				serve      func(http.ResponseWriter, *http.Request)
				gives      string
			}{
				"attachment": {"/api/mail/attachment", "attachment", func(w http.ResponseWriter, r *http.Request) { srv.serveAttachmentDownload(w, r, client) }, "pdf-bytes"},
				"body":       {"/api/mail/body", "body", srv.handleMailBody, "the body"},
				"payload":    {"/api/mail/pgp-payload", "raw", srv.handlePGPPayload, "bob@example.com"},
				"to KyDrive": {"/api/kydrive/save-attachment", "attachment", func(w http.ResponseWriter, r *http.Request) {
					r.Body = io.NopCloser(strings.NewReader(`{"mailbox":"INBOX","messageId":"7","index":0}`))
					if _, _, content, ok := srv.driveAttachment(w, r); ok {
						_, _ = w.Write(content)
					}
				}, "pdf-bytes"},
			} {
				reset(read.last)
				rec := httptest.NewRecorder()
				read.serve(rec, as(read.path))
				got := strings.Contains(rec.Body.String(), read.gives)
				switch want := map[string]int{"active": http.StatusOK, "deleted": http.StatusUnauthorized, "disabled": http.StatusUnauthorized}[status]; {
				case want == 0 && (rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" && !strings.Contains(rec.Body.String(), "org_not_active")):
					t.Errorf("%s: %d %s, want 403 org_not_active", name, rec.Code, rec.Body)
				case want != 0 && rec.Code != want:
					t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, want)
				}
				if got != (status == "active") {
					t.Errorf("%s: the content went out: %v", name, got)
				}
			}
			reset("body")
			agent := mcpTools{srv, mcpCaller{user: alice, token: state.AgentToken{Scope: state.AgentScopeRead}}}
			_, out, err := agent.readMessage(t.Context(), nil, readMessageIn{MessageID: "7"})
			if body := out.Message.SenderControlled.Body; (err == nil) != (status == "active") || strings.Contains(body, "the body") != (status == "active") {
				t.Errorf("an agent: %q (%v)", body, err)
			}
			// The whole conversation is held back, and no further message of it is read.
			for _, last := range []string{"raw 7", "raw 8", "raw 9"} {
				reset(last)
				_, thread, err := agent.readThread(t.Context(), nil, readMessageIn{MessageID: "7"})
				if status == "active" {
					if err != nil || len(thread.Messages) != 6 { // three here, and three in Sent
						t.Errorf("an agent's thread, %s: %+v, %d read after it (%v)", last, thread.Messages, client.after, err)
					}
				} else if err == nil || len(thread.Messages) != 0 || client.after != 0 {
					t.Errorf("an agent's thread, %s: %+v, %d read after it (%v)", last, thread.Messages, client.after, err)
				}
			}
		})
	}
}

// A contacts export stops when its caller is paused (self-hosted: the app turned off in
// KyIdentity) or signs out, before it starts and in the middle, and is then cut, not a short whole file.
func TestContactsExportStopsOnHold(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	srv.pairingSecret = testSyncKey
	revision := 0
	update := func(active bool) {
		t.Helper()
		revision++
		u := scimUser("alice", "u_alice", active)
		if !active {
			u["ky_reason"] = "org_not_active"
		}
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprint("ev-export-", revision), revision, u))
	}
	update(true)
	session := ssoSignIn(t, srv, idp, "alice", "sid-1")
	alice, err := srv.users.GetBySSOSub("alice")
	if err != nil {
		t.Fatal(err)
	}
	store, err := srv.userContactsStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if _, err := store.Upsert(contacts.Contact{FormattedName: fmt.Sprint("Person ", i), Notes: strings.Repeat("n", exportChunk/3)}); err != nil {
			t.Fatal(err)
		}
	}
	prior := exportSessionRecheck
	exportSessionRecheck = 0
	t.Cleanup(func() { exportSessionRecheck = prior })
	export := func(format string, during func()) (rec *signOutOnWrite, cut bool) {
		rec = &signOutOnWrite{ResponseRecorder: httptest.NewRecorder(), end: during}
		r := httptest.NewRequest(http.MethodGet, "/api/contacts/export?format="+format, nil)
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			} else {
				cut = p != nil
			}
		}()
		r.AddCookie(session)
		srv.handleContactsExport(rec, r.WithContext(withAuthContext(r.Context(), AuthContext{UserID: alice.ID})))
		return rec, false
	}
	for _, format := range []string{"vcard", "csv"} {
		if rec, cut := export(format, func() {}); cut || rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Person 0") || !strings.Contains(rec.Body.String(), "Person 3") {
			t.Errorf("%s: %d, cut %v, %d bytes, want everybody", format, rec.Code, cut, rec.Body.Len())
		}
		if rec, cut := export(format, func() { update(false) }); !cut || rec.writes != 1 {
			t.Errorf("%s, paused in the middle: cut %v after %d writes", format, cut, rec.writes)
		}
		if rec, cut := export(format, func() {}); cut || rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "Person") {
			t.Errorf("%s, paused before: %d, cut %v", format, rec.Code, cut)
		}
		update(true)
		if rec, cut := export(format, func() { _ = srv.dropSession(t.Context(), session.Value) }); !cut || rec.writes != 1 {
			t.Errorf("%s, signed out in the middle: cut %v after %d writes", format, cut, rec.writes)
		}
		session = ssoSignIn(t, srv, idp, "alice", "sid-"+format)
	}
}

// People on hold keep their key in the lookup, as in WKD: their mail still arrives, and
// without the key senders would write it unencrypted. Who is on hold looks up nothing.
func TestKeysOfPeopleOnHoldAreStillFound(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	sender := hostedAddress(fx, fx.a.User, "")
	equipPQKey(t, s, must1(s.users.Get(fx.a.ID)), sender, testV6Key(t, sender, true))
	address := hostedAddress(fx, fx.b.User, "")
	want := equipPQKey(t, s, must1(s.users.Get(fx.b.ID)), address, testV6Key(t, address, true)).PGPPublicKey
	found := func(why string) {
		t.Helper()
		if got := askRecipientFromApp(t, s, fx.a.ID, "resolve", address); !got.Usable || got.PublicKey != want {
			t.Errorf("%s: %+v", why, got)
		}
		if got := askRecipientFromApp(t, s, fx.a.ID, "check", address); !got.HasKey {
			t.Errorf("%s, check: %+v", why, got)
		}
	}
	for name, h := range orgHolds {
		setOrg(t, s.tenancy, orgB, h.status, h.enabled, `{}`)
		found(name)
		for _, endpoint := range []string{"check", "resolve"} {
			if rec := postKeys(s, fx.b.ID, endpoint, fmt.Sprintf(`{"addresses":[%q]}`, sender)); rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "org_not_active" {
				t.Errorf("%s, asking themselves: %d %s", name, rec.Code, rec.Body)
			}
		}
	}
	setOrg(t, s.tenancy, orgB, "active", true, `{}`)
	must1(s.users.SetPaused(fx.b.ID, true))
	found("app off for the person")
}
