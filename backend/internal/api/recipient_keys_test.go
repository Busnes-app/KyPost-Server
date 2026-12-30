//go:build linux

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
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
		best, v4 string
	}{{v4, "v4", "v4"}, {v6, "pq", ""}, {users.User{}, "", ""}} {
		best, old, err := s.accountKeys(tt.u)
		if err != nil || best.SelectedCapability != tt.best || best.Usable != (tt.best != "") || old.SelectedCapability != tt.v4 || old.Usable != (tt.v4 != "") {
			t.Errorf("%s: %+v, %+v, %v", tt.u.Username, best, old, err)
		}
	}
	// The read that hides why there is no key comes only where the caller gets none.
	stores := 0
	keyReadHook = func(string) { stores++ }
	t.Cleanup(func() { keyReadHook = nil })
	for _, tt := range []struct {
		u        users.User
		preferV6 bool
		want     int
	}{{v4, true, 0}, {v4, false, 0}, {v6, true, 0}, {v6, false, 1}, {created, true, 1}, {created, false, 1}} {
		stores = 0
		if _, _, err := s.recipientKeys(t.Context(), v4.ID, &tt.u, "", tt.preferV6); err != nil || stores != tt.want {
			t.Errorf("%s, v6 %v: %d reads, want %d, %v", tt.u.Username, tt.preferV6, stores, tt.want, err)
		}
	}
	v4.PGPPublicKey = "damaged"
	if _, _, err := s.accountKeys(v4); err == nil {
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
		keys := must1(fx.srv.internalKeys(t.Context(), "", []string{address}, true))
		if rk, ok := keys[strings.ToLower(strings.TrimSpace(address))]; !ok || rk.Usable != usable {
			t.Errorf("%q: classified %t, %+v", address, ok, rk)
		}
	}
	if keys := must1(fx.srv.internalKeys(t.Context(), "", []string{"x@nowhere.invalid", "nonsense"}, true)); len(keys) != 0 {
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

// refusedLookup requires 503 for address on both routes, with nothing about it in the body.
func refusedLookup(t *testing.T, fx *orgFixture, why, address string) {
	t.Helper()
	for _, endpoint := range []string{"check", "resolve"} {
		if w := postKeys(fx.srv, fx.a.ID, endpoint, fmt.Sprintf(`{"addresses":[%q]}`, address)); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "@") {
			t.Errorf("%s, %s: %d %s", why, endpoint, w.Code, w.Body)
		}
	}
}

// Every configured mail domain is the cell's own. Until it is verified, its addresses are
// neither outside ones nor known to have no key.
func TestHostedLookupOnADomainNotVerified(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	equipPQKey(t, s, must1(s.users.Get(fx.a.ID)), "a@example.test", testV6Key(t, "a@example.test", true))
	b := hostedAddress(fx, fx.b.User, "")
	equipPQKey(t, s, must1(s.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
	issuer := must1(s.nativeDomains.ReadSet()).Issuer
	must1(s.nativeDomains.ConfigureDomain(t.Context(), "custom.test", issuer))
	refusedLookup(t, fx, "a new domain", "someone@custom.test")
	if got := askRecipientFromApp(t, s, fx.a.ID, "check", b); !got.HasKey {
		t.Errorf("another domain is affected: %+v", got)
	}
	must1(s.nativeDomains.ConfigureDomain(t.Context(), "example.test", issuer)) // a new challenge
	refusedLookup(t, fx, "a domain to verify again", b)
	refusedLookup(t, fx, "an unknown address there", "nobody@example.test")
}

// A retired domain is served elsewhere: its new host's key counts, whatever the ledger
// still has of its addresses. A domain set that can't be read is no answer.
func TestLookupOnARetiredDomain(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	issuer := must1(s.nativeDomains.ReadSet()).Issuer
	const moved = "moved@old.test"
	must1(s.nativeDomains.ConfigureDomain(t.Context(), "old.test", issuer))
	// A row nobody would leave there: it is in the way of retiring the domain.
	leave := func() {
		check(fx, ssotest.DamageAuthority(s.configDir, "INSERT INTO addresses(address, mailbox, kind, state, generation) VALUES(?, ?, 'alias', 'disabled', 1)", moved, fx.b.ID))
	}
	leave()
	if none, err := s.keyless(t.Context(), moved); err != nil || !none {
		t.Fatalf("before: %t %v", none, err)
	}
	check(fx, ssotest.DamageAuthority(s.configDir, "DELETE FROM addresses WHERE address = ?", moved))
	check(fx, s.nativeDomains.RetireDomain(t.Context(), "old.test", s.stateDir, filepath.Join(config.SecretDir(), "native-relay.key")))
	leave()
	if none, err := s.keyless(t.Context(), moved); err != nil || none {
		t.Errorf("retired: %t %v", none, err)
	}
	unreadable := t.TempDir()
	check(fx, vol.OpenDocument(filepath.Join(unreadable, sso.NativeDomainsFile)).Write([]byte("{")))
	s.nativeDomains = sso.NewNativeDomainStore(unreadable)
	if none, err := s.keyless(t.Context(), moved); err == nil {
		t.Errorf("an unreadable domain set: %t", none)
	}
	if s.recipientKeysHealth(t.Context()) == nil {
		t.Error("the monitor isn't told")
	}
}

// The mail domains and the ledger are one reading: a change in between answers 503.
func TestHostedLookupWhileADomainChanges(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	b := hostedAddress(fx, fx.b.User, "")
	equipPQKey(t, s, must1(s.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
	issuer := must1(s.nativeDomains.ReadSet()).Issuer
	added := false
	keyReadHook = func(string) {
		if !added {
			added = true
			must1(s.nativeDomains.ConfigureDomain(t.Context(), "custom.test", issuer))
		}
	}
	t.Cleanup(func() { keyReadHook = nil })
	// Asked before the domain was there, the first address looks like an outside one.
	if keys, err := s.internalKeys(t.Context(), "", []string{"someone@custom.test", b}, true); !added || err == nil {
		t.Fatalf("added %t, %v", added, keys)
	}
	if _, err := s.internalKeys(t.Context(), "", []string{b}, true); err != nil {
		t.Fatal("still refused afterwards:", err)
	}
}

// A state the ledger never holds on purpose is not an answer: each such hole gives 503.
func TestHostedLookupRefusesHolesInTheLedger(t *testing.T) {
	const box, address = "(SELECT mailbox FROM addresses WHERE address = ?)", " WHERE address = ?"
	owner := func(column string) string {
		return "(SELECT " + column + " FROM mailboxes WHERE id = " + box + ")"
	}
	for name, hole := range map[string]struct {
		extra bool
		query string
		args  int // how often the address is asked for
	}{
		"an address without a mailbox":          {false, "UPDATE addresses SET mailbox = 'gone'" + address, 1},
		"an extra address without a mailbox":    {true, "UPDATE addresses SET mailbox = 'gone'" + address, 1},
		"a mailbox without an account":          {false, "DELETE FROM accounts WHERE issuer = " + owner("issuer") + " AND subject = " + owner("subject"), 2},
		"an extra mailbox without an account":   {true, "DELETE FROM accounts WHERE issuer = " + owner("issuer") + " AND subject = " + owner("subject"), 2},
		"an account of another mailbox":         {false, "UPDATE accounts SET primary_mailbox = 'gone' WHERE primary_mailbox = " + box, 1},
		"provisioning: no storage yet":          {false, "UPDATE mailboxes SET source = '' WHERE id = " + box, 1},
		"provisioning: extra, no storage yet":   {true, "UPDATE mailboxes SET source = '' WHERE id = " + box, 1},
		"move: the history names another one":   {true, "UPDATE address_history SET mailbox = 'former'" + address, 1},
		"move: no history":                      {true, "DELETE FROM address_history" + address, 1},
		"erasure: the mailbox is disabled":      {false, "UPDATE mailboxes SET state = 'disabled' WHERE id = " + box, 1},
		"erasure: the extra one is disabled":    {true, "UPDATE mailboxes SET state = 'disabled' WHERE id = " + box, 1},
		"erasure: the extra mailbox is deleted": {true, "DELETE FROM mailboxes WHERE id = " + box, 1},
		"erasure: the account is inactive":      {false, "UPDATE accounts SET desired_active = 0 WHERE primary_mailbox = " + box, 1},
	} {
		t.Run(name, func(t *testing.T) {
			fx, _ := newOrgFixture(t)
			equipPQKey(t, fx.srv, must1(fx.srv.users.Get(fx.a.ID)), "a@example.test", testV6Key(t, "a@example.test", true))
			mailbox := ""
			if hole.extra {
				mailbox = fx.b.extra
			}
			b := hostedAddress(fx, fx.b.User, mailbox)
			equipPQKey(t, fx.srv, must1(fx.srv.users.Get(fx.b.ID)), b, testV6Key(t, b, true))
			if got := askRecipientFromApp(t, fx.srv, fx.a.ID, "check", b); !got.HasKey {
				t.Fatalf("before: %+v", got)
			}
			args := []any{b, b}[:hole.args]
			check(fx, ssotest.DamageAuthority(fx.srv.configDir, hole.query, args...))
			refusedLookup(t, fx, name, b)
			if fx.srv.recipientKeysHealth(t.Context()) == nil {
				t.Error("the monitor isn't told")
			}
		})
	}
	t.Run("an owner without a user record", func(t *testing.T) {
		fx, _ := newOrgFixture(t)
		b := hostedAddress(fx, fx.b.User, "")
		must1(fx.srv.users.RemoveUsers([]string{fx.b.ID}))
		if keys, err := fx.srv.internalKeys(t.Context(), "", []string{b}, true); err == nil {
			t.Fatalf("%+v", keys)
		}
	})
	t.Run("an address on a domain the server doesn't know", func(t *testing.T) {
		fx, _ := newOrgFixture(t)
		check(fx, ssotest.DamageAuthority(fx.srv.configDir, "INSERT INTO addresses(address, mailbox, kind, state, generation) VALUES('b@lost.test', ?, 'alias', 'active', 1)", fx.b.ID))
		check(fx, ssotest.DamageAuthority(fx.srv.configDir, "INSERT INTO address_history(address, generation, mailbox) VALUES('b@lost.test', 1, ?)", fx.b.ID))
		if keys, err := fx.srv.internalKeys(t.Context(), "", []string{"b@lost.test"}, true); err == nil {
			t.Fatalf("%+v", keys)
		}
	})
}

// Every address without a key costs the same reads, so the time doesn't tell why it has none.
func TestHostedMissesCostTheSameReads(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	b := hostedAddress(fx, fx.b.User, "")
	alias := func(address string) string {
		must1(s.ssoLifecycle.AddNativeAlias(t.Context(), s.stateDir, fx.b.ID, address))
		return address
	}
	released, masked, off := alias("released@example.test"), alias("masked@example.test"), alias("off@example.test")
	must1(s.ssoLifecycle.ReleaseNativeAlias(t.Context(), s.stateDir, released))
	check(fx, config.UpdateUserSettings(s.userSettingsPath(fx.b.ID), func(u *config.UserSettings) error {
		u.MaskedAddresses = []config.MaskedAddress{{Address: masked}}
		return nil
	}))
	check(fx, ssotest.DamageAuthority(s.configDir, "UPDATE addresses SET state = 'disabled' WHERE address = ?", off))
	shared := hostedAddress(fx, fx.b.User, fx.b.extra)
	check(fx, tenancy.SetMailboxMembers(t.Context(), s.tenancy, fx.b.extra, []string{fx.b.ID}))
	var reads []string
	keyReadHook = func(what string) { reads = append(reads, what) }
	t.Cleanup(func() { keyReadHook = nil })
	cost := func(address string) string {
		t.Helper()
		reads = nil
		keys, err := s.internalKeys(t.Context(), fx.a.ID, []string{address}, true)
		if rk, hosted := keys[address]; err != nil || !hosted || rk.Usable {
			t.Fatalf("%s: %+v %v", address, keys, err)
		}
		return strings.Join(reads, " ")
	}
	want := cost("nobody@example.test")
	if want != "ledger settings account members store" {
		t.Errorf("an unknown address reads %q", want)
	}
	for why, address := range map[string]string{"no key": b, "tagged": "nobody+tag@example.test", "released": released, "masked": masked, "disabled": off, "shared": shared, "no key, a colleague": hostedAddress(fx, fx.other.User, "")} {
		if got := cost(address); got != want {
			t.Errorf("%s reads %q, an unknown address %q", why, got, want)
		}
	}
}

// The log has one line per account, address and minute; the monitor keeps being told.
func TestUnreadableKeysAreLoggedOnceAMinute(t *testing.T) {
	fx, logs := newOrgFixture(t)
	s := fx.srv
	now := time.Now()
	s.keyErrorLog.now = func() time.Time { return now }
	s.keyErrorLogAccount.now = s.keyErrorLog.now
	b, extra := hostedAddress(fx, fx.b.User, ""), hostedAddress(fx, fx.b.User, fx.b.extra)
	check(fx, vol.OpenDocument(s.userSettingsPath(fx.b.ID)).Write([]byte("maskedAddresses: {")))
	ask := func(asker orgMember, address string) int {
		t.Helper()
		logs.take()
		w := httptest.NewRecorder()
		if _, ok := s.hostedRecipientKeys(w, httptest.NewRequest("POST", "/", nil), must1(s.users.Get(asker.ID)), []string{address}, true); ok || w.Code != http.StatusServiceUnavailable {
			t.Fatal(ok, w.Code)
		}
		lines := logs.take()
		if strings.Contains(lines, address) {
			t.Error("the log names the address:", lines)
		}
		return strings.Count(lines, "recipient keys could not be read")
	}
	if got := []int{ask(fx.a, b), ask(fx.a, b), ask(fx.a, extra), ask(fx.other, b)}; fmt.Sprint(got) != "[1 0 1 1]" {
		t.Error("lines for a first try, a second, another address, another account:", got)
	}
	check(fx, s.globalStore.SetSetting(recipientKeysUnreadSetting, "0"))
	s.keysUnreadMarked.Store(0)
	if ask(fx.a, b) != 0 || s.recipientKeysHealth(t.Context()) == nil {
		t.Error("a try without a log line doesn't tell the monitor")
	}
	now = now.Add(61 * time.Second)
	if ask(fx.a, b) != 1 {
		t.Error("nothing is logged a minute later")
	}
	// Invented addresses on a domain that isn't verified: a few lines, however many are asked.
	must1(s.nativeDomains.ConfigureDomain(t.Context(), "custom.test", must1(s.nativeDomains.ReadSet()).Issuer))
	now = now.Add(5 * time.Minute)
	lines := 0
	for i := range 30 {
		lines += ask(fx.a, fmt.Sprintf("invented%d@custom.test", i))
	}
	if lines != 5 {
		t.Errorf("%d lines for 30 addresses of one account", lines)
	}
	check(fx, s.globalStore.SetSetting(recipientKeysUnreadSetting, "0"))
	s.keysUnreadMarked.Store(0)
	if ask(fx.a, "another@custom.test") != 0 || s.recipientKeysHealth(t.Context()) == nil {
		t.Error("past the budget the monitor isn't told")
	}
	if ask(fx.other, b) != 1 {
		t.Error("one account's failures hide another's")
	}
}

// Past the miss limit a new address without a key answers 429; addresses with one and known
// ones still work, and a colleague is not affected.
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
	for _, address := range []string{"nobody@example.test", hostedAddress(fx, fx.other.User, ""), "nobody@example.test"} {
		if w := postKeys(s, fx.a.ID, "check", fmt.Sprintf(`{"addresses":[%q]}`, address)); w.Code != http.StatusTooManyRequests || strings.Contains(w.Body.String(), "@") {
			t.Errorf("%s: %d %s", address, w.Code, w.Body)
		}
	}
	tagged := strings.Replace(b, "@", "+new@", 1)
	if got := askRecipientFromApp(t, s, fx.a.ID, "check", tagged); !got.HasKey {
		t.Errorf("a new address with a key: %+v", got)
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

// recipientForms are the cases that the server shares with the apps.
func recipientForms(t *testing.T) (forms struct {
	Accepted      [][2]string
	Refused       []string
	Unconvertible []string
}) {
	t.Helper()
	raw, err := os.ReadFile("../../../testdata/recipient-addresses.json")
	if err == nil {
		err = json.Unmarshal(raw, &forms)
	}
	if err != nil || len(forms.Accepted) == 0 || len(forms.Unconvertible) == 0 {
		t.Fatalf("shared address cases: %v", err)
	}
	return forms
}

// Whatever way a recipient is written, the ledger, the send rule and the delivery see one
// address, the apps' own.
func TestRecipientsHaveOneForm(t *testing.T) {
	forms := recipientForms(t)
	for _, c := range forms.Accepted {
		if got, err := asciiAddress(c[0]); got != c[1] {
			t.Errorf("%q: %q %v, want %q", c[0], got, err, c[1])
		}
	}
	for _, entry := range forms.Unconvertible {
		if got, err := asciiAddress(entry); err == nil {
			t.Errorf("%q: %q", entry, got)
		}
	}
}

// A member on an umlaut domain is a member however the domain is typed.
func TestUmlautDomainIsThisServers(t *testing.T) {
	fx := newRuleFixture(t)
	const typed, stored = "xy@BÜCHER.test", "xy@xn--bcher-kva.test"
	for _, address := range []string{typed, stored, "xy@bu\u0308cher.test"} {
		err := fx.srv.internalAccounts(t.Context(), "", []string{address}, func(string, *users.User, string) error { return nil })
		if err != nil {
			t.Errorf("somewhere else, %s: %v", address, err)
		}
	}
	must1(fx.srv.nativeDomains.ConfigureDomain(t.Context(), "xn--bcher-kva.test", must1(fx.srv.nativeDomains.ReadSet()).Issuer))
	for _, address := range []string{typed, stored, "xy@bu\u0308cher.test"} {
		seen := false
		err := fx.srv.internalAccounts(t.Context(), "", []string{address}, func(string, *users.User, string) error { seen = true; return nil })
		if err == nil && !seen { // not verified yet: can't be told; verified: seen
			t.Errorf("%s is taken for an address elsewhere", address)
		}
	}
	// One that can't be converted is nobody's, never one elsewhere.
	bad := recipientForms(t).Unconvertible[1]
	var refused *encryptionRequired
	if err := fx.srv.requireMemberEncryption(t.Context(), AuthContext{}, "outbox", []mailbox.OutboundDelivery{{Recipients: []string{bad}}}); !errors.As(err, &refused) || len(refused.noKey) != 1 {
		t.Errorf("%q: %v", bad, err)
	}
	// The delivery is addressed in the converted form.
	before := fx.pending()
	job := fx.queued(fx.call(fx.a, http.MethodPost, "/api/mail/send", `{"to":"v@bücher2.test","subject":"s","body":"b"}`, nil), before)
	if job == nil || job.Deliveries[0].Recipients[0] != "v@xn--bcher2-3ya.test" {
		t.Errorf("sent to %+v", job)
	}
	before = fx.pending()
	job = fx.queued(fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to("v@bücher2.test", fx.readable(outsider))}}), before)
	if job == nil || job.Deliveries[0].Recipients[0] != "v@xn--bcher2-3ya.test" {
		t.Errorf("sent encrypted to %+v", job)
	}
}
