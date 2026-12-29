package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

const orgJustMade = "1a2b3c4d-0000-4000-8000-00000000000c"

// waitClaims is alice's sign-in in org.
func waitClaims(org string) map[string]any {
	c := hostedClaims(false)
	c["org_id"], c["sid"] = org, "sid-1"
	c["keyring_handoff"].(map[string]any)["org_id"] = org
	return c
}

func ssoErrorOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	to, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	return to.Query().Get("ssoError")
}

func waitCookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == mailboxWaitCookie {
			return c
		}
	}
	return nil
}

func sealedWait(t *testing.T, srv *Server, subject, org string, until time.Time) *http.Cookie {
	t.Helper()
	plain, _ := json.Marshal(mailboxWait{Subject: subject, Org: org, Until: until.Unix()})
	sealed := srv.sealingAEAD("kypost mailbox wait/1").Seal(nil, nil, plain, mailboxWaitAD(srv.ssoStore.Load()))
	return &http.Cookie{Name: mailboxWaitCookie, Value: base64.RawURLEncoding.EncodeToString(sealed)}
}

func waitState(t *testing.T, srv *Server, cookies ...*http.Cookie) string {
	t.Helper()
	rec := browserGet(srv, "/api/auth/oidc/wait", cookies...)
	var out struct{ State string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("wait: %d %s %v", rec.Code, rec.Body, err)
	}
	return out.State
}

func (idp *orgsIdP) reads() int {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	return len(idp.sinces)
}

// Somebody opens Mail right after they made their organisation: neither it nor they are known
// here. They wait, and all who wait cause a few reads together. The event KyIdentity sent too
// early starts one as well, so that its first retry makes the account; then the page goes on.
func TestFirstSignInAfterSignUpWaitsForItsMailbox(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	hostMailDomain(t, srv, idp)
	feed := suiteFeed(t, idp)
	now := time.Now()
	srv.orgsSoon.now = func() time.Time { return now }
	idp.SetClaims(waitClaims(orgJustMade))

	back := browserSignIn(t, srv, idp)
	cookie := waitCookieOf(back)
	if ssoErrorOf(t, back) != "mailbox_pending" || sessionCookieFrom(back) != nil || cookie == nil {
		t.Fatalf("first sign-in: %q, cookie %v", back.Header().Get("Location"), cookie)
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 180 || strings.Contains(cookie.Value, "alice") {
		t.Fatalf("cookie: %+v", cookie)
	}
	phone, rec := nativeStartAndExchange(t, srv, idp, waitClaims(orgJustMade), testKeyringPK(t), "198.51.100.81:1")
	if rec.Code != http.StatusForbidden || nativeErrorCode(rec) != "mailbox_pending" || phone.DeviceSecret != "" {
		t.Fatalf("phone: %d %s", rec.Code, rec.Body)
	}
	for range 20 {
		if got := waitState(t, srv, cookie); got != "waiting" {
			t.Fatalf("state %q, want waiting", got)
		}
	}
	srv.orgsSoonRuns.Wait()
	if n := feed.reads(); n == 0 || n > orgsSoonBurst {
		t.Fatalf("22 questions caused %d reads", n)
	}
	if _, err := srv.users.GetBySSOSub("alice"); err == nil || subjectOrgRow(t, srv, db, "alice") != "" {
		t.Fatal("waiting wrote an account or a binding")
	}

	// KyIdentity lists the organisation; its event comes before any poll of ours.
	now = now.Add(time.Minute)
	feed.set(0, listed(orgJustMade, "active", 50))
	created := func() int {
		return postDirectory(t, srv, testSyncKey, "user.created", "created", 1, orgUser("alice", orgJustMade, true)).Code
	}
	if code := created(); code != http.StatusServiceUnavailable {
		t.Fatalf("early event: %d", code)
	}
	srv.orgsSoonRuns.Wait()
	if !orgRow(t, db, orgJustMade).Known {
		t.Fatal("the early event did not start a read")
	}
	if got := waitState(t, srv, cookie); got != "waiting" { // the organisation alone is not enough
		t.Fatalf("state %q, want waiting", got)
	}
	if back := browserSignIn(t, srv, idp); ssoErrorOf(t, back) != "mailbox_pending" {
		t.Fatalf("sign-in without an account: %q", back.Header().Get("Location"))
	}
	if code := created(); code != http.StatusOK {
		t.Fatalf("its first retry: %d", code)
	}
	if got := waitState(t, srv, cookie); got != "changed" {
		t.Fatalf("state %q, want changed", got)
	}
	if back := browserSignIn(t, srv, idp); sessionCookieFrom(back) == nil {
		t.Fatalf("sign-in with an account: %d %q", back.Code, back.Header().Get("Location"))
	}
}

// Waiting is for people whose mailbox is on its way. Everybody whose answer is known gets it at
// once, and a page that waits from before goes on to that answer.
func TestOnlySomebodyWithAMailboxOnItsWayWaits(t *testing.T) {
	event := func(t *testing.T, srv *Server, kind, id string, rev int, user map[string]any) {
		t.Helper()
		directoryStatus(t, postDirectory(t, srv, testSyncKey, kind, id, rev, user))
	}
	noDomain := func(srv *Server) { // the address cannot be given out for now
		srv.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
	}
	for name, tc := range map[string]struct {
		org    string
		setup  func(t *testing.T, srv *Server)
		waits  bool
		reason string // no_mailbox unless said
	}{
		"new person":    {org: orgA, waits: true},
		"staff":         {org: staffOrg, waits: true},
		"suspended":     {org: orgA, setup: func(t *testing.T, srv *Server) { setOrg(t, srv.tenancy, orgA, "suspended", true, `{}`) }},
		"being deleted": {org: orgA, setup: func(t *testing.T, srv *Server) { setOrg(t, srv.tenancy, orgA, "deletion_scheduled", true, `{}`) }},
		"deleted":       {org: orgA, setup: func(t *testing.T, srv *Server) { setOrg(t, srv.tenancy, orgA, "deleted", true, `{}`) }},
		"app off":       {org: orgA, setup: func(t *testing.T, srv *Server) { setOrg(t, srv.tenancy, orgA, "active", false, `{}`) }},
		"in another cell": {org: orgJustMade, setup: func(t *testing.T, srv *Server) {
			if _, err := srv.tenancy.Exec(`INSERT INTO foreign_orgs(id, home_region, revision) VALUES(?, 'elsewhere', 1)`, orgJustMade); err != nil {
				t.Fatal(err)
			}
		}},
		"disabled": {org: orgA, reason: "1", setup: func(t *testing.T, srv *Server) { event(t, srv, "user.created", "e1", 1, orgUser("alice", orgA, false)) }},
		"erased":   {org: orgA, reason: "1", setup: func(t *testing.T, srv *Server) { event(t, srv, "user.erased", "e1", 1, orgUser("alice", orgA, false)) }},
		"erased before they had an account": {org: orgA, setup: func(t *testing.T, srv *Server) {
			if _, err := srv.tenancy.Exec(`INSERT INTO org_purges (org_id, subject, step, started_at, done_at) VALUES (?, 'alice', 9, 1, 2)`, orgA); err != nil {
				t.Fatal(err)
			}
		}},
		"no address": {org: orgA, setup: func(t *testing.T, srv *Server) {
			u := orgUser("alice", orgA, true)
			u["emails"] = []map[string]any{{"value": "alice@signin.test", "type": "work", "primary": true}}
			event(t, srv, "user.created", "e1", 1, u)
		}},
		"address of somebody else": {org: orgA, setup: func(t *testing.T, srv *Server) {
			bob := orgUser("bob", orgA, true)
			bob["emails"] = orgUser("alice", orgA, true)["emails"]
			event(t, srv, "user.created", "e1", 1, bob)
			postDirectory(t, srv, testSyncKey, "user.created", "e2", 1, orgUser("alice", orgA, true))
		}},
		"domain not ready": {org: orgA, waits: true, setup: func(t *testing.T, srv *Server) {
			noDomain(srv)
			postDirectory(t, srv, testSyncKey, "user.created", "e1", 1, orgUser("alice", orgA, true))
		}},
		"of another organisation": {org: orgA, setup: func(t *testing.T, srv *Server) {
			noDomain(srv)
			postDirectory(t, srv, testSyncKey, "user.created", "e1", 1, orgUser("alice", orgB, true))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, _ := nativeMultiSSOServer(t)
			hostMailDomain(t, srv, idp)
			if tc.setup != nil {
				tc.setup(t, srv)
			}
			idp.SetClaims(waitClaims(tc.org))
			back := browserSignIn(t, srv, idp)
			reason, state := cmp.Or(tc.reason, "no_mailbox"), "changed"
			if tc.waits {
				reason, state = "mailbox_pending", "waiting"
			}
			if got := ssoErrorOf(t, back); got != reason || sessionCookieFrom(back) != nil || (waitCookieOf(back) != nil) != tc.waits {
				t.Errorf("sign-in: %q, wait cookie %v; want %q", got, waitCookieOf(back), reason)
			}
			if got := waitState(t, srv, sealedWait(t, srv, "alice", tc.org, time.Now().Add(time.Minute))); got != state {
				t.Errorf("state %q, want %q", got, state)
			}
			if u, err := srv.users.GetBySSOSub("alice"); err == nil {
				t.Errorf("an account was made: %+v", u)
			}
		})
	}
}

// An organisation whose last known state is too old may be stopped by now: nobody waits on it. They
// are asked to try again, which starts a read, and its answer counts.
func TestAnOldOrganisationListIsReadBeforeAnybodyWaits(t *testing.T) {
	for name, ask := range map[string]func(*testing.T, *Server, *ssotest.IdP, *http.Cookie){
		"sign-in": func(t *testing.T, srv *Server, idp *ssotest.IdP, _ *http.Cookie) {
			back := browserSignIn(t, srv, idp)
			if got := ssoErrorOf(t, back); got != "1" || waitCookieOf(back) != nil || sessionCookieFrom(back) != nil {
				t.Fatalf("sign-in on an old list: %q, wait cookie %v", got, waitCookieOf(back))
			}
		},
		"waiting page": func(t *testing.T, srv *Server, _ *ssotest.IdP, cookie *http.Cookie) {
			if rec := browserGet(srv, "/api/auth/oidc/wait", cookie); rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("a page that waits on an old list: %d %s", rec.Code, rec.Body)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			hostMailDomain(t, srv, idp)
			feed := suiteFeed(t, idp)
			feed.set(0, listed(orgA, "suspended", 1000))
			agePoll(t, srv.tenancy, orgA, 48*time.Hour)
			idp.SetClaims(waitClaims(orgA))
			cookie := sealedWait(t, srv, "alice", orgA, time.Now().Add(time.Minute))
			ask(t, srv, idp, cookie)
			srv.orgsSoonRuns.Wait()
			if feed.reads() == 0 || orgRow(t, db, orgA).Status != "suspended" {
				t.Fatalf("%d reads, organisation %+v", feed.reads(), orgRow(t, db, orgA))
			}
			if got := waitState(t, srv, cookie); got != "changed" {
				t.Fatalf("state %q, want changed", got)
			}
		})
	}
}

// Signing out takes the wait with it: the next person at this browser learns nothing from it.
func TestSignOutEndsTheMailboxWait(t *testing.T) {
	srv, _, _ := nativeMultiSSOServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(sealedWait(t, srv, "alice", orgA, time.Now().Add(time.Minute)))
	rec := httptest.NewRecorder()
	srv.handleLogout(rec, req)
	if c := waitCookieOf(rec); rec.Code != http.StatusOK || c == nil || c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("sign-out: %d, wait cookie %+v", rec.Code, c)
	}
}

// The page's question is answered only with the cookie this server sealed, for three minutes.
func TestMailboxWaitNeedsItsCookie(t *testing.T) {
	srv, _, _ := nativeMultiSSOServer(t)
	srv.nativeMail = true
	good := sealedWait(t, srv, "alice", orgA, time.Now().Add(time.Minute))
	if got := waitState(t, srv, good); got != "waiting" {
		t.Fatalf("state %q, want waiting", got)
	}
	flow := srv.nativeFlowAEAD().Seal(nil, nil, []byte(`{"s":"alice","o":"`+orgA+`","u":9999999999}`), mailboxWaitAD(srv.ssoStore.Load()))
	for name, cookies := range map[string][]*http.Cookie{
		"none":        nil,
		"over":        {sealedWait(t, srv, "alice", orgA, time.Now().Add(-time.Second))},
		"changed":     {{Name: mailboxWaitCookie, Value: "AAAA" + good.Value[4:]}},
		"not base64":  {{Name: mailboxWaitCookie, Value: "!"}},
		"another key": {{Name: mailboxWaitCookie, Value: base64.RawURLEncoding.EncodeToString(flow)}},
	} {
		if got := waitState(t, srv, cookies...); got != "over" {
			t.Errorf("%s: state %q, want over", name, got)
		}
	}
	settings := srv.ssoStore.Load()
	settings.ClientID = "another"
	if err := srv.ssoStore.Save(settings); err != nil {
		t.Fatal(err)
	}
	if got := waitState(t, srv, good); got != "over" {
		t.Errorf("after the sign-in settings changed: state %q, want over", got)
	}
	srv.nativeMail = false
	if rec := browserGet(srv, "/api/auth/oidc/wait", good); rec.Code != http.StatusNotFound {
		t.Errorf("without hosted mailboxes: %d, want 404", rec.Code)
	}
}

// While a restored server is held, the restore itself reads the list; nobody else starts a read.
func TestNoEarlyReadDuringARestore(t *testing.T) {
	srv, idp, _ := nativeMultiSSOServer(t)
	feed := suiteFeed(t, idp)
	if err := os.WriteFile(filepath.Join(srv.stateDir, sso.NativeRestoreHoldFile), []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.readOrgsSoon()
	srv.orgsSoonRuns.Wait()
	if n := feed.reads(); n != 0 {
		t.Fatalf("%d reads during a restore", n)
	}
}
