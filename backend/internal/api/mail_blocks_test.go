//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
)

func seedMailBlock(fx *orgFixture, m orgMember) string {
	fx.t.Helper()
	h, err := ingress.Open(filepath.Join(fx.srv.stateDir, "receiving"), ingress.ReceivingLimits)
	check(fx, err)
	defer h.Close()
	b, err := h.PutMailBlock(context.Background(), ingress.MailBlockScope{Org: m.OrgID, Account: m.ID}, "address", m.SSOSub+"@outside.test")
	check(fx, err)
	return b.ID
}

func TestMailPolicyCredentials(t *testing.T) {
	fx, _, staff := staffFixture(t)
	const endpoint = "/api/mail/blocks"
	const orgEndpoint = "/api/org/mail/blocks"
	const body = `{"kind":"domain","value":"UPPER.test"}`
	g := func(*ssoStepUp) {}
	part := seedMailBlock(fx, fx.other)
	foreign := seedMailBlock(fx, fx.b)
	call := func(method, path, payload string, grant func(*ssoStepUp)) *httptest.ResponseRecorder {
		return fx.staffCallGrant(fx.a.User, method, path, payload, orgB, grant)
	}
	w := call(http.MethodPost, endpoint, body, g)
	var data struct{ Block ingress.MailBlock }
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Block.Value != "upper.test" {
		t.Fatalf("own POST with forgery ignored: %d %s", w.Code, w.Body)
	}
	own := data.Block.ID
	w = call(http.MethodGet, endpoint, "", g)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), own) || strings.Contains(w.Body.String(), foreign) || strings.Contains(w.Body.String(), part) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("own GET returned wrong scope: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{foreign, part, "a0000000000000000000000000000001"} {
		w := call(http.MethodDelete, endpoint+"/"+id, `{}`, g)
		if w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
			t.Fatalf("foreign or missing: %d %s", w.Code, w.Body)
		}
	}
	w = call(http.MethodDelete, endpoint+"/"+own, `{}`, func(g *ssoStepUp) { g.Action = "wrong-action" })
	if w.Code != http.StatusForbidden {
		t.Fatalf("unrelated confirmation accepted: %d %s", w.Code, w.Body)
	}
	w = call(http.MethodPost, endpoint, `{"kind":"domain","value":"different.test","org":"foreign"}`, g)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unexpected scope field accepted: %d %s", w.Code, w.Body)
	}
	for _, creds := range []map[string]string{
		{"Authorization": "Bearer no-session"},
		{"Authorization": "Basic dGVzdDp0ZXN0"},
		{"X-Kypost-Device-Id": "test-device", "X-Kypost-Device-Secret": "test-secret"},
		{orgHeader: orgA},
	} {
		r := httptest.NewRequest(http.MethodGet, endpoint, nil)
		for k, v := range creds {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		fx.srv.routes().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("non-session credential accepted: %d %s", w.Code, w.Body)
		}
	}
	w = fx.call(fx.a, http.MethodPost, endpoint, body, map[string]string{"X-CSRF-Token": ""})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "csrf") {
		t.Fatalf("missing CSRF accepted: %d %s", w.Code, w.Body)
	}
	for _, org := range []string{"", orgA, orgB} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			path := orgEndpoint
			if method == http.MethodDelete {
				path += "/" + foreign
			}
			w := fx.staffCall(staff, method, path, body, org)
			if w.Code != http.StatusNotFound {
				t.Fatalf("staff substituted for customer authority: %s %d %s", method, w.Code, w.Body)
			}
		}
	}
	for _, owner := range []struct {
		m  orgMember
		id string
	}{{fx.b, foreign}, {fx.other, part}} {
		if w := fx.call(owner.m, http.MethodGet, endpoint, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), owner.id) {
			t.Fatalf("foreign block changed: %d %s", w.Code, w.Body)
		}
	}
	if w := call(http.MethodDelete, endpoint+"/"+own, `{}`, g); w.Code != http.StatusOK {
		t.Fatalf("own removal refused: %d %s", w.Code, w.Body)
	}
}
