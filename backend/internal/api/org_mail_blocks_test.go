//go:build linux

package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	jose "github.com/go-jose/go-jose/v4"
)

func TestOrgBlocksPasskeyStepUp(t *testing.T) {
	s, idp, db := multiSSOServer(t)
	idp.KySignOn = true
	s.serverBaseURL = "https://" + ssoTestHost
	provisionMember(t, s, db, "alice", orgA)
	login := signInRecorder(t, s, idp, map[string]any{"sub": "alice", "preferred_username": "u_alice", "sid": "first", "roles": []string{}, "org_id": orgA})
	cookie := sessionCookieFrom(login)
	if cookie == nil {
		t.Fatalf("sign-in: %d %s", login.Code, login.Body)
	}
	s.nativeMail = true
	s.orgBlocksPortal = "https://portal.example.com/mail/approve"
	proof := func() map[string]any {
		c := freshClaims("alice", "fresh")
		c["org_id"] = orgA
		c["acr"] = "urn:kysignon:acr:mfa"
		c["amr"] = []string{"urn:kysignon:amr:webauthn", "mfa"}
		return c
	}
	regular := challengeFrom(t, gatedCall(t, s, cookie, "POST", "/api/auth/step-up", `{}`, ""))
	if w := proveStepUp(t, s, idp, cookie, regular, proof()); w.Code != 403 {
		t.Fatalf("other step-up purpose accepted passkey-only proof: %d %s", w.Code, w.Body)
	}
	org := challengeFrom(t, gatedCall(t, s, cookie, "POST", "/api/org/mail/blocks/requests", `{"action":"add","kind":"domain","value":"blocked.test"}`, ""))
	if w := proveStepUp(t, s, idp, cookie, org, proof()); w.Code != 200 {
		t.Fatalf("hosted passkey callback: %d %s", w.Code, w.Body)
	}
	if code, verified := stepUpStatus(t, s, cookie, org); code != 200 || !verified {
		t.Fatalf("callback did not verify the exact org-block challenge: %d %t", code, verified)
	}
}

func TestOrgSenderBlocksPortal(t *testing.T) {
	fx, _, staff := staffFixture(t)
	s := fx.srv
	s.serverBaseURL = "https://example.com"
	s.orgBlocksPortal = "https://portal.example.com/mail/approve"
	s.orgBlockBootFloor = time.Now().Add(-time.Minute).Unix()
	settings := s.ssoStore.Load()
	settings.KySignOn = true
	check(fx, s.ssoStore.Save(settings))
	issuer := settings.IssuerURL
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	check(fx, err)
	previous := sso.SetTransport(flagTransport(func(r *http.Request) (*http.Response, error) {
		var data any
		switch r.URL.String() {
		case issuer + "/.well-known/openid-configuration":
			data = map[string]any{
				"issuer": issuer, "jwks_uri": issuer + "/.well-known/jwks.json",
				"authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
				"acr_values_supported": []string{sso.KySignOnPasswordACR}, "claims_supported": []string{"roles"},
			}
		case issuer + "/.well-known/jwks.json":
			data = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "kid", Algorithm: "RS256", Use: "sig"}}}
		default:
			return nil, fmt.Errorf("unexpected provider request: %s", r.URL)
		}
		body, err := json.Marshal(data)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body)))}, err
	}))
	t.Cleanup(func() { sso.SetTransport(previous) })
	seedMailBlock(fx, fx.a)
	const path = "/api/org/mail/blocks"
	const add = `{"action":"add","kind":"domain","value":"BLOCKED.test"}`
	expect := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("want status %d, got %d: %s", code, w.Code, w.Body)
		}
	}
	stage := func(m orgMember, body string, step func(*ssoStepUp)) string {
		t.Helper()
		w := fx.staffCallGrant(m.User, "POST", path+"/requests", body, "", step)
		expect(w, 202)
		var out map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !orgBlockRequestID.MatchString(out["request"]) ||
			!strings.HasPrefix(out["portalUrl"], "https://portal.example.com/mail/approve#") {
			t.Fatal("invalid approval request", w.Body, err)
		}
		return out["request"]
	}
	sign := func(sub, org, cell, id, typ string) string {
		t.Helper()
		now := time.Now().Unix()
		claims, err := json.Marshal(map[string]any{"iss": issuer, "sub": sub, "aud": "kypost:org_blocks", "token_use": "org_blocks_grant", "org_id": org, "home_region": cell, "jti": id, "iat": now, "exp": now + 60})
		check(fx, err)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "kid"))
		check(fx, err)
		jws, err := signer.Sign(claims)
		check(fx, err)
		out, err := jws.CompactSerialize()
		check(fx, err)
		return out
	}
	const jti = "8cd30a76-23a7-4c79-848b-b2e1f8c42296"
	const typ = "ky-org-blocks+jwt"
	approve := func(id, grant string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path+"/approve", strings.NewReader(`{"request":"`+id+`"}`))
		r.Header.Set("Authorization", "Bearer "+grant)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w
	}
	finish := func(m orgMember, id string) *httptest.ResponseRecorder {
		return fx.staffCall(m.User, "POST", path+"/requests/"+id+"/finish", "{}", "")
	}
	validStep := func(*ssoStepUp) {}
	expect(fx.staffCallGrant(fx.a.User, "POST", path+"/requests", add, "", func(g *ssoStepUp) { g.Action = "other action" }), 403)
	expect(fx.staffCall(staff, "POST", path+"/requests", `{"action":"list"}`, orgA), 403)
	memberRequest := stage(fx.other, `{"action":"list"}`, validStep)
	expect(finish(fx.other, memberRequest), 403)
	request := stage(fx.a, add, validStep)
	expect(finish(fx.a, request), 403)
	valid := sign(fx.a.SSOSub, orgA, testCell, jti, typ)
	expect(approve(memberRequest, valid), 403)
	expect(approve(request, sign(fx.b.SSOSub, orgB, testCell, jti, typ)), 403)
	expect(approve(request, sign(fx.a.SSOSub, orgB, testCell, jti, typ)), 403)
	expect(approve(request, sign(fx.a.SSOSub, orgA, "other-cell", jti, typ)), 403)
	expect(approve(request, sign(fx.a.SSOSub, orgA, testCell, jti, "JWT")), 403)
	expect(approve(request, valid), 204)
	expect(finish(fx.b, request), 403)
	beforeBoot := s.orgBlockBootFloor
	s.orgBlockBootFloor = time.Now().Unix()
	expect(finish(fx.a, request), 403)
	s.orgBlockBootFloor = beforeBoot
	w := finish(fx.a, request)
	expect(w, 200)
	var added struct{ Block ingress.MailBlock }
	if json.Unmarshal(w.Body.Bytes(), &added) != nil || added.Block.Value != "blocked.test" || added.Block.ID == "" {
		t.Fatalf("could not verify add: %s", w.Body)
	}
	expect(finish(fx.a, request), 403)
	read := stage(fx.a, `{"action":"list"}`, validStep)
	expect(approve(read, valid), 403)
	expect(approve(read, sign(fx.a.SSOSub, orgA, testCell, "7cd30a76-23a7-4c79-848b-b2e1f8c42296", typ)), 204)
	w = finish(fx.a, read)
	expect(w, 200)
	if !strings.Contains(w.Body.String(), added.Block.ID) || strings.Contains(w.Body.String(), "days") || strings.Contains(w.Body.String(), fx.a.SSOSub) {
		t.Fatalf("list not scoped to org blocks: %s", w.Body)
	}
	remove := stage(fx.a, `{"action":"remove","id":"`+added.Block.ID+`"}`, validStep)
	expect(approve(remove, sign(fx.a.SSOSub, orgA, testCell, "9cd30a76-23a7-4c79-848b-b2e1f8c42296", typ)), 204)
	expect(finish(fx.a, remove), 200)
	holding, err := s.openHolding()
	check(fx, err)
	defer holding.Close()
	blocks, _, err := holding.MailBlocks(context.Background(), ingress.MailBlockScope{Org: orgA})
	if err != nil || len(blocks) != 0 {
		t.Fatalf("remove did not commit: %v %v", blocks, err)
	}
	stage(fx.a, `{"action":"list"}`, validStep)
	ctx := context.Background()
	scope := ingress.MailBlockScope{Org: orgA, Account: fx.a.ID}
	if rows, err := holding.MailBlockRows(ctx, scope); err != nil || rows != 4 {
		t.Fatalf("expected personal block, two audit records and pending request: rows=%d %v", rows, err)
	}
	check(fx, holding.PurgeMailBlockScope(ctx, scope))
	if rows, err := holding.MailBlockRows(ctx, scope); err != nil || rows != 0 {
		t.Fatalf("purge left org sender-block administration data: rows=%d %v", rows, err)
	}
}
