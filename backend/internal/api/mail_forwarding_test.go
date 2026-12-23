//go:build linux

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func TestForwardConfirmAndConsentHTTP(t *testing.T) {
	const path = "/api/mail/forwarding"
	const add = path + "/destinations"
	const origin = "https://mail.example.test"
	const address = "Mailbox+Tag@outside.test"
	const addBody = `{"address":"` + address + `"}`
	s := newNativeRuntimeServer(t)
	s.serverBaseURL = origin
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "forward-runtime-create", 1, runtimeDirectoryUser(true)))
	u, err := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	holding, err := ingress.Open(filepath.Join(s.stateDir, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer holding.Close()
	token, csrf := mintSessionForTest(s, u.ID)
	s.sessMu.Lock()
	sess := s.sessions[token]
	sess.SSOKySignOn = true
	sess.SSO = sso.SessionIdentity{Issuer: "https://idp.example", Subject: u.SSOSub}
	s.sessions[token] = sess
	s.sessMu.Unlock()
	call := func(method, target, body, from, proof string, signed, useCSRF bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://untrusted-host.test"+target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		if signed {
			r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
			if useCSRF {
				r.Header.Set("X-CSRF-Token", csrf)
			}
			switch proof {
			case "exact", "wrong":
				digest := sha256.Sum256([]byte(method + "\x00" + target + "\x00application/json\x00" + body))
				if proof == "wrong" {
					digest = sha256.Sum256([]byte("another action"))
				}
				grant := ssoStepUp{Session: sessionHash(token), Action: hex.EncodeToString(digest[:]), Expires: time.Now().Add(time.Minute), Verified: true, Started: true, Proof: testProof(s, u.ID)}
				if err := s.putStepUp("forward-proof", grant); err != nil {
					t.Fatal(err)
				}
				r.Header.Set(stepUpHeader, "forward-proof")
			}
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w
	}
	status := func(w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Fatalf("got %d, want %d: %s", w.Code, want, w.Body)
		}
	}
	status(call("GET", path, "", "", "", false, false), http.StatusUnauthorized)
	w := call("GET", path, "", "", "", true, false)
	status(w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"available":false`) || !strings.Contains(w.Body.String(), `"keepCopy":true`) {
		t.Fatalf("unqualified runtime reported available: %s", w.Body)
	}
	status(call("POST", add, addBody, origin, "exact", true, true), http.StatusServiceUnavailable)
	foreign, err := holding.RequestForwardConfirmation(t.Context(), "other-member", "", "other@outside.test", "other-authority", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var links []string
	const from = "confirm@mail.example.test"
	s.forwardConfirmation = &forwardingConfirmation{key: [32]byte{11}, from: from, send: func(ctx context.Context, owner, sender, to string, raw []byte) error {
		if owner != u.ID || sender != from || to != address {
			t.Fatal("confirmation used the wrong envelope owner, sender, or recipient")
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil || msg.Header.Get("From") != from || msg.Header.Get("To") != address || msg.Header.Get("Auto-Submitted") != "auto-generated" {
			t.Fatal("confirmation is not fixed, single-recipient automatic mail")
		}
		if got := msg.Header.Get("Subject"); got != "Confirm a "+brand.Name()+" forwarding address" {
			t.Errorf("confirmation subject = %q", got)
		}
		body, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, msg.Body))
		_, after, found := strings.Cut(string(body), origin+"/forwarding/confirm#")
		fragment, _, terminated := strings.Cut(after, "\r\n")
		if err != nil || !found || !terminated || strings.Contains(string(body), "untrusted-host.test") {
			t.Fatal("confirmation did not use the configured origin and a fragment-only token")
		}
		if _, err := holding.ForwardChallenge(ctx, fragment); err != nil {
			t.Fatal("confirmation transport ran before the challenge commit")
		}
		links = append(links, fragment)
		return nil
	}}
	status(call("POST", add, addBody, origin, "exact", true, false), http.StatusForbidden)
	status(call("POST", add, addBody, origin, "wrong", true, true), http.StatusForbidden)
	status(call("POST", add, addBody, "https://outside.test", "exact", true, true), http.StatusForbidden)
	status(call("POST", add, `{"address":"name <x@outside.test>"}`, origin, "exact", true, true), http.StatusBadRequest)
	status(call("POST", add, `{"address":"user@outside.test","owner":"other"}`, origin, "exact", true, true), http.StatusBadRequest)
	if len(links) != 0 {
		t.Fatal("a refused request reached confirmation delivery")
	}
	status(call("POST", add, addBody, origin, "exact", true, true), http.StatusNoContent)
	if len(links) != 1 {
		t.Fatal("confirmation was not sent exactly once")
	}
	var view ingress.ForwardSettings
	w = call("GET", path, "", "", "", true, false)
	status(w, http.StatusOK)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.Enabled || len(view.Destinations) != 1 || view.Destinations[0].Verified || strings.Contains(w.Body.String(), links[0]) {
		t.Fatalf("unexpected pending view: %s", w.Body)
	}
	id := view.Destinations[0].ID
	if view.Destinations[0].Address != address {
		t.Fatal("settings returned another account's destination")
	}
	status(call("POST", add+"/"+foreign.DestinationID+"/resend", `{}`, origin, "exact", true, true), http.StatusNotFound)
	status(call("DELETE", add+"/"+foreign.DestinationID, `{}`, origin, "exact", true, true), http.StatusNotFound)
	if _, err := holding.ForwardChallenge(t.Context(), foreign.Token); err != nil {
		t.Fatal("another account's challenge changed")
	}
	put := `{"destinationId":"` + id + `","enabled":true,"keepCopy":true,"revision":0,"consentVersion":1}`
	status(call("PUT", path, put, origin, "exact", true, true), http.StatusNotFound)
	w = call("GET", "/forwarding/confirm", "", "", "", false, false)
	status(w, http.StatusOK)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") || !strings.Contains(w.Body.String(), "history.replaceState") {
		t.Fatal("confirmation page lacks no-referrer, CSP or history protections")
	}
	const redeem = "/api/forwarding/confirm"
	first := `{"token":"` + links[0] + `"}`
	status(call("POST", redeem, first, "", "", false, false), http.StatusBadRequest)
	status(call("POST", redeem, first, "https://untrusted-host.test", "", false, false), http.StatusBadRequest)
	status(call("POST", redeem+"?token=ignored", first, origin, "", false, false), http.StatusBadRequest)
	if _, err := holding.ForwardChallenge(t.Context(), links[0]); err != nil {
		t.Fatal("page prefetch or refused POST consumed the challenge")
	}
	status(call("POST", add+"/"+id+"/resend", `{}`, origin, "exact", true, true), http.StatusNoContent)
	status(call("POST", redeem, first, origin, "", false, false), http.StatusBadRequest)
	second := `{"token":"` + links[1] + `"}`
	hold := filepath.Join(s.stateDir, sso.NativeRestoreHoldFile)
	if err := os.WriteFile(hold, []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	w = call("POST", redeem, second, origin, "", false, false)
	status(w, http.StatusBadRequest)
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	status(call("POST", redeem, second, origin, "", false, false), http.StatusNoContent)
	status(call("POST", redeem, second, origin, "", false, false), http.StatusBadRequest)
	w = call("GET", path, "", "", "", true, false)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.Enabled || len(view.Destinations) != 1 || !view.Destinations[0].Verified {
		t.Fatalf("confirmation did not verify only the destination: %s", w.Body)
	}
	status(call("PUT", path, strings.Replace(put, `"consentVersion":1`, `"consentVersion":0`, 1), origin, "exact", true, true), http.StatusBadRequest)
	status(call("PUT", path, put, origin, "wrong", true, true), http.StatusForbidden)
	status(call("PUT", path, put, origin, "exact", true, true), http.StatusNoContent)
	status(call("PUT", path, put, origin, "exact", true, true), http.StatusConflict)
	checkForwardRuleHTTP(t, call, origin, id, foreign.DestinationID, address)
	status(call("DELETE", add+"/"+id, `{}`, origin, "exact", true, true), http.StatusNotFound)
	w = call("GET", path, "", "", "", true, false)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.Enabled || view.DestinationID != "" || !view.KeepCopy || len(view.Destinations) != 0 {
		t.Fatalf("removal did not revoke the selected destination: %s", w.Body)
	}
	for range 12 {
		w = call("POST", redeem, second, origin, "", false, false)
		if w.Code == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("public confirmation redemption was not rate-limited")
}

func checkForwardRuleHTTP(t *testing.T, call func(string, string, string, string, string, bool, bool) *httptest.ResponseRecorder,
	origin, destination, foreign, address string) {
	t.Helper()
	send := func(method, path, body, proof string, csrf bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := call(method, path, body, origin, proof, true, csrf)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w
	}
	const base = "/api/rules"
	const match = `"match":{"op":"allof","conditions":[{"field":"subject","comparator":"contains","value":"receipt"}]}`
	stop := `{"name":"Stop receipts","enabled":true,` + match + `,"actions":[{"type":"stop"}]}`
	getID := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var rule rulePayload
		if err := json.Unmarshal(w.Body.Bytes(), &rule); err != nil || rule.ID == "" {
			t.Fatal("invalid rule response", err)
		}
		return rule.ID
	}
	stopID := getID(send("POST", base, stop, "", true, http.StatusOK))
	redirect := `{"name":"Redirect receipts","enabled":true,` + match + `,"actions":[{"type":"redirect","value":"` + destination + `"}]}`
	protected := func(body string, revision int) string {
		return strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"forwardConsent":{"revision":%d,"version":1}}`, revision)
	}
	send("POST", base, redirect, "", true, http.StatusConflict)
	send("POST", base, protected(redirect, 1), "exact", false, http.StatusForbidden)
	send("POST", base, protected(redirect, 1), "wrong", true, http.StatusForbidden)
	send("POST", base, protected(strings.Replace(redirect, destination, foreign, 1), 1), "exact", true, http.StatusNotFound)
	id := getID(send("POST", base, protected(redirect, 1), "exact", true, http.StatusOK))
	send("DELETE", base+"/"+stopID, "", "", true, http.StatusConflict)
	send("PUT", base+"/"+stopID, strings.Replace(stop, `"enabled":true`, `"enabled":false`, 1), "", true, http.StatusConflict)
	send("POST", base+"/reorder", `{"ids":["`+id+`","`+stopID+`"]}`, "", true, http.StatusConflict)
	send("PUT", base+"/"+stopID, protected(stop, 1), "exact", true, http.StatusConflict)
	unrelated := `{"name":"Mark read","enabled":true,` + match + `,"actions":[{"type":"read"}]}`
	send("POST", base, unrelated, "", true, http.StatusOK)
	sieve := base + "/" + id + "/sieve"
	var script struct{ Script string }
	if err := json.Unmarshal(send("GET", sieve, "", "", false, http.StatusOK).Body.Bytes(), &script); err != nil ||
		!strings.Contains(script.Script, `redirect :copy "`+address+`";`) || strings.Contains(script.Script, destination) {
		t.Fatalf("Sieve did not compile the owned literal address: %+v, %v", script, err)
	}
	scriptBody := func(source string) string {
		t.Helper()
		b, err := json.Marshal(map[string]string{"script": source})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	send("PUT", sieve, scriptBody(strings.Replace(script.Script, "redirect :copy", "redirect", 1)), "", true, http.StatusBadRequest)
	changed := scriptBody(strings.Replace(script.Script, "receipt", "invoice", 1))
	send("PUT", sieve, changed, "", true, http.StatusConflict)
	send("PUT", sieve, protected(changed, 3), "exact", true, http.StatusOK)
	second := getID(send("POST", base, protected(redirect, 4), "exact", true, http.StatusOK))
	send("DELETE", "/api/mail/forwarding/destinations/"+destination, `{}`, "exact", true, http.StatusNoContent)
	disabled := strings.Replace(redirect, `"enabled":true`, `"enabled":false`, 1)
	send("PUT", base+"/"+id, protected(disabled, 5), "exact", true, http.StatusOK)
	send("PUT", base+"/"+id, protected(redirect, 6), "exact", true, http.StatusNotFound)
	send("DELETE", base+"/"+second, `{"forwardConsent":{"revision":6,"version":1}}`, "exact", true, http.StatusOK)
	send("POST", base, unrelated, "", true, http.StatusOK)
	send("DELETE", base+"/"+id, `{"forwardConsent":{"revision":8,"version":1}}`, "exact", true, http.StatusOK)
}

func TestForwardingUnavailableInMulti(t *testing.T) {
	fx, _ := newOrgFixture(t)
	fx.srv.serverBaseURL = "https://mail.example.test"
	fx.srv.forwardConfirmation = &forwardingConfirmation{key: [32]byte{11}, from: "confirm@mail.example.test", send: func(context.Context, string, string, string, []byte) error {
		t.Fatal("hosted request reached confirmation delivery")
		return nil
	}}
	const path = "/api/mail/forwarding"
	for _, tc := range []struct{ method, path, body string }{
		{"GET", path, ""},
		{"PUT", path, `{"destinationId":"new","enabled":true,"keepCopy":true,"revision":0,"consentVersion":1}`},
		{"POST", path + "/destinations", `{"address":"outside@example.test"}`},
		{"POST", path + "/destinations/example/resend", `{}`},
		{"DELETE", path + "/destinations/example", `{}`},
	} {
		w := fx.call(fx.a, tc.method, tc.path, tc.body, map[string]string{"Origin": fx.srv.serverBaseURL})
		if w.Code != http.StatusNotFound {
			t.Fatalf("hosted %s %s returned %d: %s", tc.method, tc.path, w.Code, w.Body)
		}
	}
	r := httptest.NewRequest("GET", "/forwarding/confirm", nil)
	w := httptest.NewRecorder()
	fx.srv.routes().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("hosted confirmation page returned %d", w.Code)
	}
}

func TestForwardFeedbackRequiresQualifiedReporter(t *testing.T) {
	const envelope = `{"from":"","to":"return@relay.test","recipient":"target@recipient.test","report":"dGVzdA=="}`
	const token = "test-only-relay-reporter-credential"
	s := newNativeRuntimeServer(t)
	s.serverBaseURL = "https://mail.example.test"
	var hit int
	deploy := func() {
		s.UseForwardingRelay([32]byte{}, "verify@example.test", token,
			func(context.Context, string, string, string, []byte) error { return nil },
			func(_ context.Context, _ *ingress.Store, from, to, recipient string, report []byte) error {
				hit++
				if from != "" || to != "return@relay.test" || recipient != "target@recipient.test" || string(report) != "test" {
					t.Fatal("trusted report envelope changed")
				}
				return nil
			})
	}
	holding, err := ingress.Open(filepath.Join(s.stateDir, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer holding.Close()
	call := func(scheme, body string, bearer []string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, scheme+"://mail.example.test/api/forwarding/feedback", strings.NewReader(body))
		for _, value := range bearer {
			r.Header.Add("Authorization", "Bearer "+value)
		}
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("feedback got %d, want %d", w.Code, want)
		}
	}
	call("https", envelope, []string{token}, http.StatusNotFound)
	deploy()
	call("https", envelope, nil, http.StatusNotFound)
	call("https", envelope, []string{"wrong"}, http.StatusNotFound)
	call("https", envelope, []string{token, token}, http.StatusNotFound)
	call("http", envelope, []string{token}, http.StatusNotFound)
	call("https", envelope+envelope, []string{token}, http.StatusBadRequest)
	call("https", envelope, []string{token}, http.StatusNoContent)
	if hit != 1 {
		t.Fatalf("unauthorized inputs reached the relay handler: %d", hit)
	}
}
