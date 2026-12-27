package api

import (
	"crypto/sha256"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// TestExportOnlySession: during deletion_scheduled an export_only token signs in to an
// export-only session (K open question 4 (a)). It reaches the export routes and nothing
// else, every other route answering as for no session; it ends with the org's window.
func TestExportOnlySession(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	provisionMember(t, srv, db, "bob", orgB)
	exportClaims := func(sub, org string) map[string]any {
		return map[string]any{"sub": sub, "preferred_username": "u_" + sub, "roles": []string{}, "org_id": org, "export_only": true}
	}
	// While the org is active an export-only token gets nothing.
	if rec := signInRecorder(t, srv, idp, exportClaims("alice", orgA)); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Fatal("export-only sign-in for an active org", rec.Code)
	}
	setOrg(t, db, orgA, "deletion_scheduled", true, `{}`)
	// An ordinary token gets nothing while deletion is scheduled.
	if rec := signInRecorder(t, srv, idp, map[string]any{"sub": "alice", "preferred_username": "u_alice", "roles": []string{}, "org_id": orgA}); rec.Code != http.StatusForbidden {
		t.Fatal("ordinary sign-in during deletion_scheduled", rec.Code)
	}
	// Another org's export-only token is refused like a wrong issuer.
	if rec := signInRecorder(t, srv, idp, exportClaims("bob", orgA)); rec.Code != http.StatusForbidden || sessionCookieFrom(rec) != nil {
		t.Fatal("export-only token for another org's member", rec.Code)
	}
	rec := signInRecorder(t, srv, idp, exportClaims("alice", orgA))
	cookie := sessionCookieFrom(rec)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != exportOnlyLanding || cookie == nil {
		t.Fatalf("export-only sign-in: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	call := func(method, path string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		if c != nil {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		srv.routes().ServeHTTP(w, req)
		return w
	}
	me := call(http.MethodGet, "/api/auth/me", cookie)
	var got struct {
		ExportOnly bool   `json:"exportOnly"`
		Role       string `json:"role"`
	}
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &got) != nil || !got.ExportOnly || got.Role != "user" {
		t.Fatalf("/api/auth/me: %d %s", me.Code, me.Body)
	}
	if w := call(http.MethodGet, "/api/mailboxes", cookie); w.Code == http.StatusUnauthorized {
		t.Fatal("the mailbox list refused an export-only session")
	}
	// Every other route answers exactly as with no session, and the session survives.
	param := regexp.MustCompile(`\{[^}]*\}`)
	for _, r := range crossOrgRoutes(t) {
		if exportOnlyRoutes[r.method+" "+r.pattern] {
			continue
		}
		path := param.ReplaceAllString(r.pattern, "x")
		with, without := call(r.method, path, cookie), call(r.method, path, nil)
		if with.Code != without.Code {
			t.Errorf("%s %s: export-only session %d, no session %d", r.method, r.pattern, with.Code, without.Code)
		}
	}
	if w := call(http.MethodGet, "/api/auth/me", cookie); !strings.Contains(w.Body.String(), `"exportOnly":true`) {
		t.Fatal("a refused route ended the export-only session", w.Body)
	}
	// The window ends with deletion: the session is refused.
	setOrg(t, db, orgA, "deleted", false, `{}`)
	if w := call(http.MethodGet, "/api/mailboxes", cookie); w.Code != http.StatusUnauthorized {
		t.Fatal("an export-only session outlived its org's deletion", w.Code)
	}
}

// TestSingleTenantIgnoresExportOnly: a single install reads no export_only claim, so a token
// carrying one signs in as before.
func TestSingleTenantIgnoresExportOnly(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	idp.SetClaims(map[string]any{"sub": "solo", "preferred_username": "solo", "export_only": true})
	rec := runSSOFlow(t, srv, idp, nil, false)
	if rec.Code == http.StatusFound && rec.Header().Get("Location") == exportOnlyLanding {
		t.Fatal("single-tenant made an export-only session")
	}
}

// filesOf are the hashes of all the server has on disk.
func filesOf(t *testing.T, srv *Server) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	err := filepath.WalkDir(srv.stateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := os.ReadFile(path)
		out[strings.TrimPrefix(path, srv.stateDir)] = sha256.Sum256(body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestExportOnlySessionWritesNothing: every route such a session reaches leaves the member's
// data as it is, whether the address book is encrypted yet or not. The session gets the key
// that opens it, and no allowance to write a first one.
func TestExportOnlySessionWritesNothing(t *testing.T) {
	// What isn't a read changes the session or prepares the download, not the data.
	others := []string{"DELETE /api/auth/oidc/step-up/{id}", "DELETE /api/export/{token}", "POST /api/auth/logout", "POST /api/auth/oidc/step-up", "POST /api/auth/sso/keyring-binding", "POST /api/export"}
	var got []string
	for route := range exportOnlyRoutes {
		if !strings.HasPrefix(route, "GET ") {
			got = append(got, route)
		}
	}
	if slices.Sort(got); !slices.Equal(got, others) {
		t.Errorf("routes that aren't reads: %q, want %q", got, others)
	}
	for _, name := range []string{"encrypted book", "book from before the encryption", "no book"} {
		sealed, none := name == "encrypted book", name == "no book"
		t.Run(name, func(t *testing.T) {
			srv, idp, db := multiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			store, err := contacts.New(srv.userStateDir(alice.ID))
			if err != nil {
				t.Fatal(err)
			}
			bob, err := store.Upsert(contacts.Contact{FormattedName: "Bob"})
			if err != nil {
				t.Fatal(err)
			}
			seq, grant, err := tenancy.NextStorageSeq(t.Context(), db, orgA)
			if err != nil {
				t.Fatal(err)
			}
			grant.Ceiling, grant.Expires = 1<<30, time.Now().Add(time.Hour)
			if err := tenancy.SetGrant(t.Context(), db, orgA, seq, grant); err != nil {
				t.Fatal(err)
			}
			ref, err := srv.storeContactPhoto(alice.ID, testPNG(t, 1))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := store.SetPhotoRef(bob.UID, ref); err != nil {
				t.Fatal(err)
			}
			photo := strings.Repeat("a", 64) + ".enc"
			if err := os.WriteFile(srv.userContactPhotoPath(alice.ID, photo), make([]byte, 41), 0o600); err != nil {
				t.Fatal(err)
			}
			if sealed {
				snap, err := store.Snapshot()
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Seal(snap.Revision, contacts.SealedBook{Photos: []string{photo}, Envelope: append([]byte{1}, make([]byte, 40)...)}); err != nil {
					t.Fatal(err)
				}
			}
			setOrg(t, db, orgA, "deletion_scheduled", true, `{}`)
			claims := hostedClaims(true)
			claims["export_only"] = true
			cookie, rec := keyringSignIn(t, srv, idp, claims, testKeyringPK(t))
			if cookie == nil || rec.Header().Get("Location") != exportOnlyLanding {
				t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
			}
			if me := holdRequest(srv, http.MethodGet, "/api/auth/me", cookie); !strings.Contains(me.Body.String(), `"keyring"`) {
				t.Fatalf("no key scope: %s", me.Body)
			}
			before := filesOf(t, srv)
			if len(before) == 0 {
				t.Fatal("no files, so nothing below is compared")
			}
			if rec := claimBinding(t, srv, cookie); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"handoff_expected":true`) {
				t.Fatalf("claim: %d %s", rec.Code, rec.Body)
			}
			if sess := sessionOfCookie(t, srv, cookie); !sess.InitialKeyUntil.IsZero() {
				t.Fatal("an export-only session may write a first key")
			}
			reads := map[string]string{
				"GET /api/addresses/keys":            "/api/addresses/keys",
				"GET /api/contact-book":              "/api/contact-book",
				"GET /api/contact-book/photos/{ref}": "/api/contact-book/photos/" + photo,
			}
			if none {
				if err := os.Remove(filepath.Join(srv.userStateDir(alice.ID), "contacts.json")); err != nil {
					t.Fatal(err)
				}
			} else if !sealed {
				reads["GET /api/contacts/{id}/photo"] = "/api/contacts/" + bob.UID + "/photo"
			}
			// Lost is 404 and left out of the copy; one that can't be read now is not lost.
			lost := strings.Repeat("b", 64) + ".enc"
			if err := os.Mkdir(srv.userContactPhotoPath(alice.ID, strings.Repeat("c", 64)+".enc"), 0o700); err != nil {
				t.Fatal(err)
			}
			answers := map[string]int{"/api/contact-book/photos/" + lost: http.StatusNotFound, "/api/contact-book/photos/" + strings.Repeat("c", 64) + ".enc": http.StatusServiceUnavailable}
			if none {
				answers["/api/contacts/"+bob.UID+"/photo"] = http.StatusNotFound
			}
			for path, want := range answers {
				if rec := holdRequest(srv, http.MethodGet, path, cookie); rec.Code != want {
					t.Errorf("%s: %d %s, want %d", path, rec.Code, rec.Body, want)
				}
			}
			// The route list is the first barrier; the address book has its own.
			for method, want := range map[string]int{http.MethodGet: http.StatusNoContent, http.MethodPut: http.StatusForbidden} {
				r := httptest.NewRequest(method, "/api/contact-book", nil)
				r.Pattern = "GET /api/contact-book"
				r.AddCookie(cookie)
				r.Header.Set("X-CSRF-Token", sessionOfCookie(t, srv, cookie).CSRFToken)
				w := httptest.NewRecorder()
				srv.withBookMember(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })(w, r)
				if w.Code != want || want == http.StatusForbidden && !strings.Contains(w.Body.String(), "hosted member session required") {
					t.Errorf("%s of the book: %d %s, want %d", method, w.Code, w.Body, want)
				}
			}
			for route := range reads {
				if !exportOnlyRoutes[route] {
					t.Errorf("%s is closed to an export-only session", route)
				}
			}
			param := regexp.MustCompile(`\{[^}]*\}`)
			for route := range exportOnlyRoutes {
				method, path, _ := strings.Cut(route, " ")
				if path == "/api/auth/logout" {
					continue
				}
				if known, ok := reads[route]; ok {
					path = known
				}
				rec := holdRequest(srv, method, param.ReplaceAllString(path, "x"), cookie)
				if _, ok := reads[route]; ok && rec.Code != http.StatusOK {
					t.Errorf("%s: %d %s", route, rec.Code, rec.Body)
				}
				after := filesOf(t, srv)
				for f, sum := range after {
					if before[f] != sum {
						t.Errorf("%s changed %s", route, f)
					}
				}
				before = after
			}
		})
	}
}

// A logout because the organisation stopped ends the export-only sign-ins it names, whatever
// this server knows of the organisation, and one whose callback is still under way. Ordinary
// sign-ins and phones stay, and a sign-in for the export made after the stop is good.
func TestOrgLogoutEndsTheExportOnlySignInsItNames(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	browser, p := hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), phoneOfSignIn(t, srv, alice, "sid-1")
	setOrgExport(t, db, orgA, "suspended", true, `{}`, true)
	now := time.Now().Unix()
	signIn := func(sid string, issued int64) *http.Cookie {
		t.Helper()
		claims := hostedClaims(true)
		claims["sid"], claims["export_only"], claims["iat"] = sid, true, issued
		return sessionCookieFrom(signInRecorder(t, srv, idp, claims))
	}
	stored := func(c *http.Cookie) bool { t.Helper(); return c != nil && sessionStored(srv, c.Value) }
	same, other := signIn("sid-1", now), signIn("sid-2", now)
	if !stored(same) || !stored(other) {
		t.Fatal("no export-only sign-in")
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-1", orgA, "org_not_active"); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	if stored(same) || !stored(other) {
		t.Error("not exactly the export-only sign-in named by the logout ended")
	}
	if signIn("sid-1", now-1) != nil {
		t.Error("a sign-in issued before the logout came in after it")
	}
	if !stored(signIn("sid-1", now+30)) {
		t.Error("a sign-in for the export made after the stop was refused")
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusForbidden || reason != "org_not_active" {
		t.Errorf("phone: %d %q, want it kept and paused", code, reason)
	}
	setOrg(t, db, orgA, "active", true, `{}`)
	if !stored(browser) {
		t.Error("the ordinary sign-in ended")
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Errorf("phone, active again: %d %q", code, reason)
	}
	// The status can't be read now: KyIdentity delivers again, but the export has ended already.
	if code := backchannelLogout(t, srv, idp, "alice", "sid-2", orgA, "org_not_active"); code != http.StatusServiceUnavailable {
		t.Fatalf("logout without the organisation list: %d", code)
	}
	if stored(other) {
		t.Error("the export-only sign-in outlived a logout that waits for the organisation's status")
	}
}

// A logout answered with "kept" ends nothing when it is delivered again, also once the
// organisation is active. One that was not answered yet still ends its sign-in.
func TestOrgLogoutThatKeptASignInEndsNothingLater(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	browser, p := hostedBrowser(t, srv, idp, "alice", "sid-1", orgA), phoneOfSignIn(t, srv, alice, "sid-1")
	other := hostedBrowser(t, srv, idp, "alice", "sid-2", orgA)
	deliver := func(when, token string, want int) {
		t.Helper()
		if rec := postLogout(srv, logoutForm(token)); rec.Code != want {
			t.Fatalf("%s: %d %s, want %d", when, rec.Code, rec.Body, want)
		}
	}
	token := func(sid string) string {
		return idp.LogoutToken(t, "alice", sid, func(c map[string]any) { c["org_id"], c["ky_reason"] = orgA, "org_not_active" })
	}
	kept, waiting := token("sid-1"), token("sid-2")
	deliver("the status can't be read", kept, http.StatusServiceUnavailable)
	deliver("the status can't be read", waiting, http.StatusServiceUnavailable)
	setOrg(t, db, orgA, "suspended", true, `{}`)
	deliver("suspended", kept, http.StatusOK)
	setOrg(t, db, orgA, "active", true, `{}`)
	suiteFeed(t, idp).set(0, listed(orgA, "active", orgRow(t, db, orgA).Revision))
	deliver("again, active", kept, http.StatusOK)
	if !sessionStored(srv, browser.Value) {
		t.Error("the sign-in kept by the first answer ended")
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Errorf("phone: %d %q", code, reason)
	}
	deliver("first answer, active", waiting, http.StatusOK)
	if sessionStored(srv, other.Value) {
		t.Error("a logout that waited for the status ended nothing")
	}
}

// Once the organisation is active, the export-only session holds nobody back: the next request
// ends it, and the page hears that an ordinary sign-in works. Phones go on.
func TestExportOnlySessionEndsOnceTheOrganisationIsActive(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	hostedBrowser(t, srv, idp, "alice", "sid-1", orgA)
	p := phoneOfSignIn(t, srv, alice, "sid-1")
	export := func() *http.Cookie {
		t.Helper()
		setOrg(t, db, orgA, "deletion_scheduled", true, `{}`)
		cookie := sessionCookieFrom(signInRecorder(t, srv, idp, map[string]any{"sub": "alice", "preferred_username": "u_alice", "roles": []string{}, "org_id": orgA, "export_only": true}))
		if cookie == nil {
			t.Fatal("no export-only session")
		}
		return cookie
	}
	me := func(cookie *http.Cookie) (got struct{ Authenticated, ExportOnly, ExportOver bool }) {
		t.Helper()
		rec := holdRequest(srv, http.MethodGet, "/api/auth/me", cookie)
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("/api/auth/me: %d %s", rec.Code, rec.Body)
		}
		return got
	}
	cookie := export()
	if got := me(cookie); !got.ExportOnly || got.ExportOver {
		t.Errorf("while the export is open: %+v", got)
	}
	setOrg(t, db, orgA, "active", true, `{}`)
	if got := me(cookie); got.Authenticated || got.ExportOnly || !got.ExportOver {
		t.Errorf("active again: %+v", got)
	}
	if sessionStored(srv, cookie.Value) {
		t.Error("the export-only session is still there")
	}
	if got := me(cookie); got.Authenticated || got.ExportOver {
		t.Errorf("asked again: %+v", got)
	}
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Errorf("phone: %d %q", code, reason)
	}
	// Any other route ends it too. An export that closes for another reason says nothing of a way in.
	cookie = export()
	setOrg(t, db, orgA, "active", true, `{}`)
	if rec := holdRequest(srv, http.MethodGet, "/api/contact-book", cookie); rec.Code != http.StatusUnauthorized || sessionStored(srv, cookie.Value) {
		t.Errorf("address book, active again: %d", rec.Code)
	}
	cookie = export()
	setOrg(t, db, orgA, "suspended", true, `{}`)
	if got := me(cookie); got.Authenticated || got.ExportOver || sessionStored(srv, cookie.Value) {
		t.Errorf("export closed: %+v", got)
	}
}
