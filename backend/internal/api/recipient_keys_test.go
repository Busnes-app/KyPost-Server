//go:build linux

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func hostedAddress(fx *orgFixture, u users.User, mailbox string) string {
	fx.t.Helper()
	a, _, err := fx.srv.nativeMailboxAssignment(fx.t.Context(), u.ID, mailbox)
	check(fx, err)
	return a.Address
}

// postKeys posts body to one of the lookup routes as u and returns the raw answer.
func postKeys(s *Server, userID, endpoint, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/pgp/recipients/"+endpoint, strings.NewReader(body))
	authRequestAs(s, r, userID)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

// Every member of the cell with a key is found, in any org: v6 for a client that says it
// can use it, else v4.
func TestHostedLookupFindsEveryMembersKey(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	sender := hostedAddress(fx, fx.a.User, "")
	equipPQKey(t, s, must1(s.users.Get(fx.a.ID)), sender, testV6Key(t, sender, true))
	v6 := map[string]string{}
	for _, m := range []orgMember{fx.other, fx.b} {
		address := hostedAddress(fx, m.User, "")
		v6[m.ID] = testV6Key(t, address, true)
		u := equipPQKey(t, s, must1(s.users.Get(m.ID)), address, v6[m.ID])
		tagged := strings.Replace(address, "@", "+tag@", 1)
		for _, to := range []string{address, strings.ToUpper(address), tagged, hostedAddress(fx, m.User, m.extra)} {
			if got := askRecipient(t, s, fx.a.ID, "resolve", to, false); !got.Usable || got.PublicKey != u.PGPPublicKeyV6 || got.Capability != "pq" || got.SelectedCapability != "pq" {
				t.Errorf("web, %s: %+v", to, got)
			}
			if got := askRecipientFromApp(t, s, fx.a.ID, "resolve", to); !got.Usable || got.PublicKey != u.PGPPublicKey || got.Capability != "pq" || got.SelectedCapability != "v4" {
				t.Errorf("app, %s: %+v", to, got)
			}
			if got := askRecipientFromApp(t, s, fx.a.ID, "check", to); !got.HasKey || got.SelectedCapability != "v4" {
				t.Errorf("app check, %s: %+v", to, got)
			}
		}
	}
}

// A member with only a v4 key is found too, and one with only a v6 key only by a client
// that can use it.
func TestAccountKeyVersions(t *testing.T) {
	s := newTestServer(t)
	v4 := pqAccount(t, s, "classic", "")
	created := must1(s.users.Create(t.Context(), "v6only", "v6only-testpassword", users.RoleUser))
	info := must1(pgpmail.InspectPQCKey(testV6Key(t, "v6only@example.invalid", true)))
	v6 := must1(s.users.SetPGPIdentityClientProtected(created.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, `{"v":2}`, "imported", "now", nil))
	for _, tt := range []struct {
		u        users.User
		preferV6 bool
		want     string
	}{{v4, true, "v4"}, {v4, false, "v4"}, {v6, true, "pq"}, {v6, false, ""}, {users.User{}, true, ""}} {
		if got, err := s.accountKey(tt.u, tt.preferV6); err != nil || got.SelectedCapability != tt.want || got.Usable != (tt.want != "") {
			t.Errorf("%s, v6 %t: %+v, %v", tt.u.Username, tt.preferV6, got, err)
		}
	}
	v4.PGPPublicKey = "damaged"
	if _, err := s.accountKey(v4, true); err == nil {
		t.Error("a certificate that doesn't parse counts as no key")
	}
}

// Every hosted address without a key gives the same answer, whatever the reason.
func TestHostedLookupAnswersEveryMissAlike(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	b := hostedAddress(fx, fx.b.User, "")
	equipPQKey(t, s, must1(s.users.Get(fx.a.ID)), "a@example.test", testV6Key(t, "a@example.test", true))
	equipPQKey(t, s, must1(s.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
	shared := hostedAddress(fx, fx.b.User, fx.b.extra)
	check(fx, tenancy.SetMailboxMembers(t.Context(), s.tenancy, fx.b.extra, []string{fx.b.ID}))
	namePolicyFixture(t, s, allowTestName)
	r := httptest.NewRequest("POST", "/api/addresses/masked", strings.NewReader(`{"domain":"example.test"}`))
	authRequestAs(s, r, fx.b.ID)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	var masked config.MaskedAddress
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &masked) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	misses := map[string]string{"keyless": hostedAddress(fx, fx.other.User, ""), "shared": shared, "masked": masked.Address, "unknown": "nobody@example.test"}
	same := func(why, address string) {
		t.Helper()
		for _, endpoint := range []string{"check", "resolve"} {
			for _, extra := range []string{"", `,"acceptsV6":true`} {
				ask := func(a string) string {
					w := postKeys(s, fx.a.ID, endpoint, fmt.Sprintf(`{"addresses":[%q]%s}`, a, extra))
					return fmt.Sprint(w.Code, strings.ReplaceAll(w.Body.String(), a, "X"))
				}
				if got, want := ask(address), ask("nobody@example.test"); got != want || !strings.HasPrefix(got, "200") || !strings.Contains(got, `"hosted":true`) {
					t.Errorf("%s, %s: %s, an unknown address: %s", why, endpoint, got, want)
				}
			}
		}
	}
	for why, address := range misses {
		same(why, address)
	}
	if got := askRecipientFromApp(t, s, fx.a.ID, "check", b); !got.HasKey {
		t.Fatal("the account itself lost its key")
	}
	must1(s.users.Deactivate(fx.b.ID))
	same("deactivated", b)
}

// However a hosted address is written, it is classified and never taken for an outside one.
func TestHostedAddressIsClassifiedHoweverItIsWritten(t *testing.T) {
	fx, _ := newOrgFixture(t)
	b := hostedAddress(fx, fx.b.User, "")
	equipPQKey(t, fx.srv, must1(fx.srv.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
	local, domain, _ := strings.Cut(b, "@")
	for address, usable := range map[string]bool{" " + b + " ": true, `"` + local + `"@` + domain: true, "B <" + b + ">": true, "a b@" + domain: false, "@" + domain: false} {
		keys := must1(fx.srv.internalKeys(t.Context(), []string{address}, true))
		if rk, ok := keys[strings.ToLower(strings.TrimSpace(address))]; !ok || rk.Usable != usable {
			t.Errorf("%q: classified %t, %+v", address, ok, rk)
		}
	}
	if keys := must1(fx.srv.internalKeys(t.Context(), []string{"x@nowhere.invalid", "nonsense"}, true)); len(keys) != 0 {
		t.Errorf("outside addresses classified: %v", keys)
	}
}

// What can't be read is never "no key": both routes answer 503 for the whole request.
func TestHostedLookupNeverTurnsAnErrorIntoNoKey(t *testing.T) {
	for name, breakIt := range map[string]func(*orgFixture){
		"address settings": func(fx *orgFixture) {
			check(fx, vol.OpenDocument(fx.srv.userSettingsPath(fx.b.ID)).Write([]byte("maskedAddresses: {")))
		},
		"mail domains":       func(fx *orgFixture) { fx.srv.nativeDomains = sso.NewNativeDomainStore(fx.t.TempDir()) },
		"members and limits": func(fx *orgFixture) { check(fx, fx.srv.tenancy.Close()) },
	} {
		t.Run(name, func(t *testing.T) {
			fx, _ := newOrgFixture(t)
			b := hostedAddress(fx, fx.b.User, "")
			equipPQKey(t, fx.srv, must1(fx.srv.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
			sender := must1(fx.srv.users.Get(fx.a.ID))
			breakIt(fx)
			w := httptest.NewRecorder()
			keys, ok := fx.srv.hostedRecipientKeys(w, httptest.NewRequest("POST", "/", nil), sender, []string{"outside@nowhere.invalid", b}, true)
			if ok || keys != nil || w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), b) {
				t.Fatalf("%t %v %d %s", ok, keys, w.Code, w.Body)
			}
		})
	}
	fx, _ := newOrgFixture(t)
	equipPQKey(t, fx.srv, must1(fx.srv.users.Get(fx.a.ID)), "a@example.test", testV6Key(t, "a@example.test", true))
	b := hostedAddress(fx, fx.b.User, "")
	check(fx, vol.OpenDocument(fx.srv.userSettingsPath(fx.b.ID)).Write([]byte("maskedAddresses: {")))
	for _, endpoint := range []string{"check", "resolve"} {
		if w := postKeys(fx.srv, fx.a.ID, endpoint, fmt.Sprintf(`{"addresses":["x@nowhere.invalid",%q]}`, b)); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "results") {
			t.Errorf("%s: %d %s", endpoint, w.Code, w.Body)
		}
	}
}

// Past the limit new addresses answer 429, known ones still work, and a colleague is not
// affected.
func TestHostedLookupLimits(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	b := hostedAddress(fx, fx.b.User, "")
	identity := must1(pgpmailtest.GenerateIdentity("b", b))
	info := must1(pgpmail.InspectPublicKey(identity.ArmoredPublicKey))
	must1(s.users.SetPGPIdentityClientProtected(fx.b.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
	if got := askRecipientFromApp(t, s, fx.a.ID, "check", b); !got.HasKey {
		t.Fatalf("%+v", got)
	}
	addresses := make([]string, 100)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("nobody%d@example.test", i)
	}
	body, _ := json.Marshal(map[string]any{"addresses": addresses})
	if w := postKeys(s, fx.a.ID, "check", string(body)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	for _, address := range []string{"nobody@example.test", hostedAddress(fx, fx.other.User, "")} {
		if w := postKeys(s, fx.a.ID, "check", fmt.Sprintf(`{"addresses":[%q]}`, address)); w.Code != http.StatusTooManyRequests || strings.Contains(w.Body.String(), "@") {
			t.Errorf("%s: %d %s", address, w.Code, w.Body)
		}
	}
	for _, id := range []string{fx.a.ID, fx.other.ID} {
		if got := askRecipientFromApp(t, s, id, "check", b); !got.HasKey {
			t.Errorf("%s: %+v", id, got)
		}
	}
	if w := postKeys(s, fx.a.ID, "check", `{"addresses":["someone@nowhere.invalid"]}`); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "hosted") {
		t.Error("an outside address counts, or passes for a hosted one:", w.Code, w.Body)
	}
	body, _ = json.Marshal(map[string]any{"addresses": append(addresses, "one@example.test")})
	if w := postKeys(s, fx.a.ID, "check", string(body)); w.Code != http.StatusRequestEntityTooLarge {
		t.Error("101 addresses:", w.Code)
	}
}
