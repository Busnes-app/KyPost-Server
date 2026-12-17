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

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A self-hosted relay is signed only when the administrator asks; a hosted
// cell always signs and refuses signDKIM:false; direct mode refuses the field.
func TestNativeMailRelaySignDKIM(t *testing.T) {
	s := newDirectoryTestServer(t)
	ctx := context.Background()
	const password = "relay-dkim-admin-password"
	admin, err := s.users.Create(ctx, "relay-dkim-admin", password, users.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := mintSessionForTest(s, admin.ID)
	if _, err = s.nativeDomains.Configure(ctx, "example.test", s.ssoStore.Load().IssuerURL); err != nil {
		t.Fatal(err)
	}
	s.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		d, e := s.nativeDomains.Read()
		return []string{d.RecordValue()}, e
	})
	put := func(body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		body["authSecret"] = userAuthSecret(s, admin.ID, password)
		raw, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequest("PUT", "/api/admin/mail-relay", strings.NewReader(string(raw)))
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		req.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, req)
		return w
	}
	relay := func(sign any) map[string]any {
		body := map[string]any{"host": "out1.example.test", "port": 465, "smtpUsername": "cell", "smtpPassword": "secret"}
		if sign != nil {
			body["signDKIM"] = sign
		}
		return body
	}
	read := func() mailmsg.DomainRelay {
		t.Helper()
		c, _, err := mailmsg.ReadDomainRelay(filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	type status struct {
		DKIMSigning bool              `json:"dkimSigning"`
		DKIM        []json.RawMessage `json:"dkim"`
	}
	check := func(w *httptest.ResponseRecorder, signing bool) {
		t.Helper()
		var got status
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.DKIMSigning != signing || (len(got.DKIM) == 1) != signing {
			t.Fatal("relay status", w.Code, w.Body)
		}
		if c := read(); c.SignRelay != signing || (len(c.DKIM) == 1) != signing {
			t.Fatal("stored relay signing", c.SignRelay, len(c.DKIM))
		}
	}

	check(put(relay(nil)), false) // self-hosted default: unchanged
	check(put(relay(true)), true)
	if w := put(map[string]any{"mode": "direct", "host": "mail.example.test", "signDKIM": true}); w.Code != 400 {
		t.Fatal("direct profile accepted signDKIM", w.Code)
	}

	// Self-hosted can turn it off again; the key is kept for a switch back.
	if w := put(relay(false)); w.Code != 200 || read().SignRelay || len(read().DKIM) != 1 || strings.Contains(w.Body.String(), `"dkimSigning":true`) {
		t.Fatal("turning self-hosted signing off", w.Code, w.Body)
	}

	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	if !config.HostedCell() {
		t.Fatal("multi mode is not a hosted cell")
	}
	// An older unsigned hosted profile is promoted by a domains-only save,
	// keeping its generation.
	before := read()
	check(put(map[string]any{"domains": []string{"example.test"}}), true)
	if read().Generation != before.Generation {
		t.Fatal("domains-only promotion changed the generation")
	}
	check(put(relay(nil)), true) // hosted: omitted means on
	if w := put(relay(false)); w.Code != 400 || !read().SignRelay {
		t.Fatal("hosted cell turned relay signing off", w.Code)
	}
}
