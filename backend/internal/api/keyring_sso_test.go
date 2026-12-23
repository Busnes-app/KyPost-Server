package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/ky-primitives/xwing"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func testKeyringPK(t *testing.T) string {
	t.Helper()
	k, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Public().Bytes())
}

// keyringEnvelope is a framing-valid keyring/1 envelope; the server never opens it.
func keyringEnvelope() string {
	raw := append([]byte{0x01, 0, 0, 0, 1}, bytes.Repeat([]byte{7}, 12+16+8)...)
	return keyringEnvelopePrefix + base64.StdEncoding.EncodeToString(raw)
}

func postKeyringStart(srv *Server, body map[string]any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/login", bytes.NewReader(b))
	req.Host = ssoTestHost
	rec := httptest.NewRecorder()
	srv.handleSSOLogin(rec, req)
	return rec
}

// keyringSignIn runs the POST start, the provider and the callback for a hosted member.
func keyringSignIn(t *testing.T, srv *Server, idp *ssotest.IdP, claims map[string]any, pk string) (*http.Cookie, *httptest.ResponseRecorder) {
	t.Helper()
	idp.SetClaims(claims)
	start := postKeyringStart(srv, map[string]any{"returnTo": "/read", "keyring_pk": pk})
	if start.Code != http.StatusOK {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	var out struct{ AuthorizeURL string }
	_ = json.Unmarshal(start.Body.Bytes(), &out)
	var flow *http.Cookie
	for _, c := range start.Result().Cookies() {
		if c.Name == ssoCookieName {
			flow = c
		}
	}
	code, state := idp.Authorize(t, out.AuthorizeURL)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?code="+code+"&state="+state, nil)
	req.Host = ssoTestHost
	req.AddCookie(flow)
	srv.handleSSOCallback(rec, req)
	return sessionCookieFrom(rec), rec
}

func claimBinding(t *testing.T, srv *Server, c *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/sso/keyring-binding", nil)
	req.Host = ssoTestHost
	req.Header.Set("Origin", "http://"+ssoTestHost)
	req.Header.Set("X-CSRF-Token", csrfFor(srv, c))
	req.AddCookie(c)
	srv.routes().ServeHTTP(rec, req)
	return rec
}

func hostedClaims(delivered bool) map[string]any {
	return map[string]any{"sub": "alice", "preferred_username": "u_alice", "roles": []string{}, "org_id": orgA,
		"keyring_handoff": map[string]any{"org_id": orgA, "keyring_version": "k", "key_version": 1, "delivered": delivered}}
}

func sessionOfCookie(t *testing.T, srv *Server, c *http.Cookie) Session {
	t.Helper()
	sess, ok, err := srv.lookupSession(context.Background(), c.Value)
	if !ok || err != nil {
		t.Fatalf("session: %v %v", ok, err)
	}
	return sess
}

func writeClientKey(t *testing.T, srv *Server, c *http.Cookie, wrapped string) *httptest.ResponseRecorder {
	t.Helper()
	id, err := pgpmailtest.GenerateIdentity("Alice", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"publicKey": id.ArmoredPublicKey, "wrapped": wrapped, "source": "generated", "expectedRevision": 0})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/pgp/identity/client", bytes.NewReader(body))
	req.Host = ssoTestHost
	req.Header.Set("X-CSRF-Token", csrfFor(srv, c))
	req.AddCookie(c)
	srv.routes().ServeHTTP(rec, req)
	return rec
}

// The hosted sign-in carries the browser's key to KyIdentity, records one single-use binding
// from the verified token, and opens the first-key allowance only for a delivered handoff.
func TestKeyringSignInBindingAndAllowance(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	start := postKeyringStart(srv, map[string]any{"returnTo": "/read", "keyring_pk": pk})
	var out struct{ AuthorizeURL string }
	_ = json.Unmarshal(start.Body.Bytes(), &out)
	if u, _ := url.Parse(out.AuthorizeURL); start.Code != 200 || u.Query().Get("keyring_pk") != pk {
		t.Fatalf("authorize URL lacks keyring_pk: %d %s", start.Code, out.AuthorizeURL)
	}
	for _, c := range start.Result().Cookies() {
		if c.Name == ssoCookieName && (c.MaxAge != int(keyringFlowTTL/time.Second) || len(c.Value) > 4000) {
			t.Fatalf("flow cookie ttl %d, size %d", c.MaxAge, len(c.Value))
		}
	}
	state, _, _ := strings.Cut(strings.TrimPrefix(start.Result().Header.Get("Set-Cookie"), ssoCookieName+"="), "|")
	if _, live := srv.ssoStates.take(state, time.Now().Add(keyringFlowTTL-time.Second)); !live {
		t.Fatal("the sign-in's record ends before its cookie")
	}

	cookie, rec := keyringSignIn(t, srv, idp, hostedClaims(true), pk)
	if cookie == nil || rec.Code != http.StatusFound || rec.Header().Get("Location") != "/read" {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	got := claimBinding(t, srv, cookie)
	var b keyringhandoff.Binding
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &b) != nil || !b.HandoffExpected || b.KeyringPK != pk ||
		b.OrgID != orgA || b.UserID != "alice" || b.ClientID != idp.ClientID || b.Code != "mock_code" || b.Nonce == "" ||
		b.RedirectURI != "http://"+ssoTestHost+"/api/auth/oidc/callback" || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("binding: %d %s", got.Code, got.Body)
	}
	if r := claimBinding(t, srv, cookie); r.Code != http.StatusNotFound {
		t.Fatalf("replayed claim = %d, want 404", r.Code)
	}
	if w := writeClientKey(t, srv, cookie, keyringEnvelope()); w.Code != 200 {
		t.Fatalf("first write under the allowance: %d %s", w.Code, w.Body)
	}
	// Insert-only: the allowance does not cover a second write.
	if w := writeClientKey(t, srv, cookie, keyringEnvelope()); w.Code == 200 {
		t.Fatal("allowance covered a replace")
	}
}

// /api/auth/me names the cached-key scope for a hosted member only: never for an admin or staff session.
func TestKeyringScopeInMe(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	provisionMember(t, srv, db, "boss", staffOrg, "kypost.admin")
	me := func(c *http.Cookie) map[string]any {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
		req.Host = ssoTestHost
		req.AddCookie(c)
		srv.routes().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	member := me(signInWith(t, srv, idp, hostedClaims(true)))
	if got, _ := member["keyring"].(map[string]any); got["userId"] != "alice" || got["orgId"] != orgA || got["clientId"] != idp.ClientID || got["issuer"] != idp.URL() {
		t.Fatalf("member keyring scope = %v", member["keyring"])
	}
	boss := me(signInWith(t, srv, idp, map[string]any{"sub": "boss", "preferred_username": "u_boss", "roles": []string{"kypost.admin"}, "org_id": staffOrg}))
	if _, ok := boss["keyring"]; ok {
		t.Fatalf("a staff session was given a keyring scope: %v", boss["keyring"])
	}
}

// Single-tenant parity: a self-hosted install never carries a keyring scope, a key request or a binding.
func TestKeyringIsHostedOnly(t *testing.T) {
	srv, idp := setupSSOTestServer(t)
	cookie, rec := keyringSignIn(t, srv, idp, map[string]any{"sub": "sso-sub-12345", "preferred_username": "u", "roles": []string{}}, testKeyringPK(t))
	if cookie == nil || rec.Code != http.StatusFound {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	if r := claimBinding(t, srv, cookie); r.Code != http.StatusNotFound {
		t.Errorf("a single-tenant sign-in left a binding: %d", r.Code)
	}
	me := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	srv.routes().ServeHTTP(me, req)
	if strings.Contains(me.Body.String(), `"keyring"`) {
		t.Errorf("a single-tenant /api/auth/me carries a keyring scope: %s", me.Body)
	}
}

func TestKeyringBindingRefusals(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)

	// Flow start: POST only, valid key, same-origin relative return.
	get := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/login?returnTo=/read&keyring_pk="+pk, nil)
	r.Host = ssoTestHost
	srv.handleSSOLogin(get, r)
	if get.Code != http.StatusBadRequest {
		t.Errorf("GET start with keyring_pk = %d, want 400", get.Code)
	}
	for _, rt := range []string{"https://evil.test/", "//evil.test/", `/\evil.test`, "/read#x"} {
		if rec := postKeyringStart(srv, map[string]any{"returnTo": rt, "keyring_pk": pk}); rec.Code != http.StatusBadRequest {
			t.Errorf("returnTo %q = %d, want 400", rt, rec.Code)
		}
	}
	if rec := postKeyringStart(srv, map[string]any{"returnTo": "/read", "keyring_pk": strings.Repeat("A", 87)}); rec.Code != http.StatusBadRequest {
		t.Errorf("legacy P-256 sized key = %d, want 400", rec.Code)
	}

	// A late claim is refused, and spends the row.
	cookie, _ := keyringSignIn(t, srv, idp, hostedClaims(true), pk)
	if ok, err := srv.changeSession(context.Background(), cookie.Value, func(s *Session) bool {
		s.KeyringBindingAt = time.Now().Add(-keyringhandoff.BindingTTL - time.Second)
		return true
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if r := claimBinding(t, srv, cookie); r.Code != http.StatusNotFound {
		t.Errorf("expired claim = %d, want 404", r.Code)
	}
	if r := claimBinding(t, srv, cookie); r.Code != http.StatusNotFound {
		t.Errorf("claim after expiry = %d, want 404", r.Code)
	}
	if sessionOfCookie(t, srv, cookie).InitialKeyUntil.After(time.Now()) {
		t.Error("an expired binding opened the allowance")
	}

	// A token without the claim is never handoff_expected.
	none := hostedClaims(true)
	delete(none, "keyring_handoff")
	cookie, _ = keyringSignIn(t, srv, idp, none, pk)
	var b keyringhandoff.Binding
	_ = json.Unmarshal(claimBinding(t, srv, cookie).Body.Bytes(), &b)
	if b.HandoffExpected {
		t.Error("a missing claim set handoff_expected")
	}
}

// A keyring_handoff for another org (or malformed) fails the callback: no session, no binding.
func TestKeyringHandoffOrgMismatchRefusesSignIn(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)
	for name, claim := range map[string]any{
		"another org": map[string]any{"org_id": orgB, "delivered": true},
		"no org":      map[string]any{"delivered": true},
		"malformed":   "x",
	} {
		c := hostedClaims(true)
		c["keyring_handoff"] = claim
		cookie, rec := keyringSignIn(t, srv, idp, c, pk)
		if cookie != nil || rec.Code == http.StatusFound {
			t.Errorf("%s: callback %d, session %v; want a refusal and no session", name, rec.Code, cookie != nil)
		}
	}
}

// An admin or staff session is never handoff_expected and never gets the allowance, even when
// KyIdentity says it delivered a key.
func TestKeyringAdminSessionGetsNoAllowance(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "boss", staffOrg, "kypost.admin")
	pk := testKeyringPK(t)
	c := map[string]any{"sub": "boss", "preferred_username": "u_boss", "roles": []string{"kypost.admin"}, "org_id": staffOrg,
		"keyring_handoff": map[string]any{"org_id": staffOrg, "delivered": true}}
	cookie, rec := keyringSignIn(t, srv, idp, c, pk)
	if cookie == nil {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	var b keyringhandoff.Binding
	_ = json.Unmarshal(claimBinding(t, srv, cookie).Body.Bytes(), &b)
	if b.HandoffExpected {
		t.Error("an admin session was handoff_expected")
	}
	if sessionOfCookie(t, srv, cookie).InitialKeyUntil.After(time.Now()) {
		t.Error("an admin session opened the allowance")
	}
}

// A binding nobody claimed leaves the session row once past its TTL.
func TestKeyringUnclaimedBindingIsDropped(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	cookie, _ := keyringSignIn(t, srv, idp, hostedClaims(true), testKeyringPK(t))
	if ok, err := srv.changeSession(context.Background(), cookie.Value, func(s *Session) bool {
		idle, _ := srv.sessionLifetimes(*s)
		s.KeyringBindingAt = time.Now().Add(-keyringhandoff.BindingTTL - time.Second)
		s.ExpiresAt = time.Now().Add(idle - 2*sessionSlideGranularity)
		return true
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Host = ssoTestHost
	req.AddCookie(cookie)
	srv.routes().ServeHTTP(httptest.NewRecorder(), req)
	if sess := sessionOfCookie(t, srv, cookie); sess.KeyringBinding != nil || sess.KeyringDelivered {
		t.Error("an expired, unclaimed binding stayed on the session")
	}
}

// Continue-without-key and a non-delivered handoff never open the first write: it keeps its step-up.
func TestKeyringFirstWriteNeedsProvenDelivery(t *testing.T) {
	srv, idp, db := multiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	pk := testKeyringPK(t)
	for name, claims := range map[string]map[string]any{
		"not delivered": hostedClaims(false),
		"no claim": func() map[string]any {
			c := hostedClaims(true)
			delete(c, "keyring_handoff")
			return c
		}(),
	} {
		cookie, _ := keyringSignIn(t, srv, idp, claims, pk)
		if r := claimBinding(t, srv, cookie); r.Code != 200 {
			t.Fatalf("%s: claim %d", name, r.Code)
		}
		if w := writeClientKey(t, srv, cookie, keyringEnvelope()); w.Code == 200 {
			t.Errorf("%s: the first write skipped its step-up", name)
		}
	}
}

// The v4 then v6 pair under one allowance: bound to what the first write created, insert-only,
// keyring/1 only, and spent by the second.
func TestKeyringAllowanceCoversTheOrderedPairOnly(t *testing.T) {
	s := newTestServer(t)
	u, err := s.users.Create(context.Background(), "hosted", "hosted-testpassword-1", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	const address = "ring@example.invalid"
	writeUnreachableSMTPIMAPConfig(t, s, u.ID, address)
	probe := httptest.NewRequest("POST", "/", nil)
	authRequestAs(s, probe, u.ID)
	cookie := probe.Cookies()[0]
	csrf := probe.Header.Get("X-CSRF-Token")
	grant := func(d time.Duration) {
		if ok, err := s.changeSession(context.Background(), cookie.Value, func(x *Session) bool {
			x.InitialKeyUntil, x.InitialKeyFP, x.InitialKeyRev = time.Now().Add(d), "", 0
			return true
		}); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	call := func(path string, body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.AddCookie(cookie)
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w
	}
	v4, _ := pgpmailtest.GenerateIdentity("Ring", address)
	first := map[string]any{"publicKey": v4.ArmoredPublicKey, "wrapped": keyringEnvelope(), "source": "generated", "expectedRevision": 0}

	// Expired, password-wrapped or imported: refused.
	grant(-time.Second)
	if w := call("/api/pgp/identity/client", first); w.Code == 200 {
		t.Fatal("an expired allowance wrote")
	}
	grant(time.Minute)
	if w := call("/api/pgp/identity/client", map[string]any{"publicKey": v4.ArmoredPublicKey, "wrapped": `{"v":2}`, "source": "generated", "expectedRevision": 0}); w.Code == 200 {
		t.Fatal("the allowance accepted a password-wrapped key")
	}
	if w := call("/api/pgp/identity/client", map[string]any{"publicKey": v4.ArmoredPublicKey, "wrapped": keyringEnvelope(), "source": "imported", "expectedRevision": 0}); w.Code == 200 {
		t.Fatal("the allowance accepted an imported key")
	}
	// The v6 write cannot come first.
	pq, _ := pgpmailtest.GenerateV6PublicKey("Ring", address, true)
	if w := call("/api/pgp/identity/pqc", map[string]any{"publicKeyV6": pq, "wrapped": keyringEnvelope(), "recoveryEnvelope": keyringEnvelope(), "expectedRevision": 0, "expectedFingerprint": ""}); w.Code != http.StatusForbidden && w.Code != http.StatusTooManyRequests {
		t.Fatalf("the v6 write ran before the v4 write: %d", w.Code)
	}
	// Without the revision the write is not pinned to "no key yet" at write time, so the allowance does not apply.
	noRev := map[string]any{"publicKey": v4.ArmoredPublicKey, "wrapped": keyringEnvelope(), "source": "generated"}
	if w := call("/api/pgp/identity/client", noRev); w.Code != http.StatusForbidden && w.Code != http.StatusTooManyRequests {
		t.Fatalf("a first write without expectedRevision was allowed: %d", w.Code)
	}
	if w := call("/api/pgp/identity/client", first); w.Code != 200 {
		t.Fatalf("v4 write: %d %s", w.Code, w.Body)
	}
	cur, _ := s.users.Get(u.ID)
	// Hosted policy is always required, so a key without the recovery slot keeps KeySetupGate set.
	if st, _ := s.encryptionSetupFor(cur, true); !st.HasKey || st.HasRecovery {
		t.Fatalf("after the v4 write alone: hasKey %v, hasRecovery %v", st.HasKey, st.HasRecovery)
	}
	info, _ := pgpmail.InspectPQCKey(pq)
	old, _ := pgpmail.InspectPublicKey(v4.ArmoredPublicKey)
	pqc := func(rev uint64, fp string, wrapped string) map[string]any {
		return map[string]any{"expectedRevision": rev, "expectedFingerprint": fp, "publicKeyV6": pq, "wrapped": wrapped, "recoveryEnvelope": keyringEnvelope(),
			"keyring": users.PGPKeyringState{Version: 2, MaterialGeneration: 1, PrimaryFingerprints: []string{cur.PGPFingerprint, info.Fingerprint}, KeyFingerprints: append(old.KeyFingerprints, info.KeyFingerprints...)}}
	}
	// Every refusal below must come from the step-up (403 or its 429): any other status means the allowance let
	// the request through to the handler's later checks.
	stepUpRefused := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusForbidden || w.Code == http.StatusTooManyRequests
	}
	stepUp := func(why string, w *httptest.ResponseRecorder) {
		t.Helper()
		// 403 wrong credential; 429 once the step-up's own throttle has seen enough attempts.
		if w.Code != http.StatusForbidden && w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: status %d, want the step-up refusal: %s", why, w.Code, w.Body)
		}
	}
	if w := call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, "ABCDEF", keyringEnvelope())); w.Code != 400 {
		t.Fatalf("the v6 write ran against another fingerprint: %d", w.Code)
	}
	if w := call("/api/pgp/identity/pqc", pqc(cur.PGPRevision+1, cur.PGPFingerprint, keyringEnvelope())); !stepUpRefused(w) {
		t.Fatalf("the v6 write ran against another revision: %d", w.Code)
	}
	if w := call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, cur.PGPFingerprint, `{"v":2}`)); !stepUpRefused(w) {
		t.Fatalf("the v6 write took a password-wrapped copy: %d", w.Code)
	}
	// The allowance is bound to the identity the first write created: an account that moved on is refused.
	atStage1 := sessionOfCookie(t, s, cookie)
	setBound := func(fp string, rev uint64) {
		if ok, err := s.changeSession(context.Background(), cookie.Value, func(x *Session) bool {
			x.InitialKeyFP, x.InitialKeyRev = fp, rev
			return true
		}); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	setBound("ABCDEF", atStage1.InitialKeyRev)
	stepUp("another fingerprint", call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, cur.PGPFingerprint, keyringEnvelope())))
	setBound(atStage1.InitialKeyFP, atStage1.InitialKeyRev+1)
	stepUp("another revision", call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, cur.PGPFingerprint, keyringEnvelope())))
	setBound(atStage1.InitialKeyFP, atStage1.InitialKeyRev)
	// A fresh allowance is stage 0: it covers no v6 write and no replacement of the key.
	grant(time.Minute)
	stepUp("v6 write at stage 0", call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, cur.PGPFingerprint, keyringEnvelope())))
	// The current revision, so only the insert-only rule can refuse it.
	replace := map[string]any{"publicKey": v4.ArmoredPublicKey, "wrapped": keyringEnvelope(), "source": "generated", "expectedRevision": cur.PGPRevision}
	stepUp("replacing a stored key", call("/api/pgp/identity/client", replace))
	if ok, err := s.changeSession(context.Background(), cookie.Value, func(x *Session) bool {
		x.InitialKeyUntil, x.InitialKeyFP, x.InitialKeyRev = atStage1.InitialKeyUntil, atStage1.InitialKeyFP, atStage1.InitialKeyRev
		return true
	}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if w := call("/api/pgp/identity/pqc", pqc(cur.PGPRevision, cur.PGPFingerprint, keyringEnvelope())); w.Code != 200 {
		t.Fatalf("v6 write: %d %s", w.Code, w.Body)
	}
	done, _ := s.users.Get(u.ID)
	if st, _ := s.encryptionSetupFor(done, true); !st.HasRecovery || done.PGPPublicKeyV6 == "" || !strings.HasPrefix(done.PGPPrivateKeyWrapped, keyringEnvelopePrefix) {
		t.Fatalf("after the pair: recovery %v, v6 %v, wrapped %.12s", st.HasRecovery, done.PGPPublicKeyV6 != "", done.PGPPrivateKeyWrapped)
	}
	// Spent: a second v6 write needs the step-up again.
	stepUp("a second v6 write", call("/api/pgp/identity/pqc", pqc(done.PGPRevision, done.PGPFingerprint, keyringEnvelope())))
}

func TestKeyringClaimParsing(t *testing.T) {
	c := &sso.SSOTokenClaims{KeyringHandoff: json.RawMessage(`{"org_id":"o","delivered":true}`)}
	if p, d, ok := c.KeyringDelivery("o"); !p || !d || !ok {
		t.Fatal("matching claim")
	}
	for _, raw := range []string{``, `null`} {
		if p, d, ok := (&sso.SSOTokenClaims{KeyringHandoff: json.RawMessage(raw)}).KeyringDelivery("o"); p || d || !ok {
			t.Errorf("%q: absent claim must be ok and not present", raw)
		}
	}
	for _, raw := range []string{`"x"`, `{"org_id":"p","delivered":true}`, `{"delivered":true}`} {
		if p, d, ok := (&sso.SSOTokenClaims{KeyringHandoff: json.RawMessage(raw)}).KeyringDelivery("o"); p || d || ok {
			t.Errorf("%q read as acceptable", raw)
		}
	}
}

func TestKeyringReturnOK(t *testing.T) {
	for raw, want := range map[string]bool{
		"/read": true, "/read?x=1": true,
		"//evil.example/x": false, `/\evil.example/x`: false, `/a\b`: false,
		"https://evil.test/": false, "/read#x": false, "": false,
	} {
		if got := keyringReturnOK(raw); got != want {
			t.Errorf("keyringReturnOK(%q) = %v, want %v", raw, got, want)
		}
	}
}
