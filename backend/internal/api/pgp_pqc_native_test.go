//go:build linux

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func equipPQKey(t *testing.T, s *Server, u users.User, addr, pq string) users.User {
	t.Helper()
	v4 := must1(pgpmailtest.GenerateIdentity(u.Username, addr))
	old := must1(pgpmail.InspectPublicKey(v4.ArmoredPublicKey))
	u = must1(s.users.SetPGPIdentityClientProtected(u.ID, old.Fingerprint, old.KeyID, old.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
	u = must1(s.users.SetDerivedAuth(context.Background(), u.ID, strings.Repeat("a", 64), base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 600000, false))
	info := must1(pgpmail.InspectPQCKey(pq))
	return must1(s.users.CommitPGPKeyring(context.Background(), u.ID, users.PGPKeyringUpdate{
		ExpectedRevision:    u.PGPRevision,
		MaterialGeneration:  1,
		PrimaryFingerprints: []string{u.PGPFingerprint, info.Fingerprint},
		KeyFingerprints:     append(old.KeyFingerprints, info.KeyFingerprints...),
		PublicKey:           u.PGPPublicKey,
		PublicKeyV6:         pq,
		PasswordEnvelope:    `{"v":2}`,
		RecoveryEnvelope:    `{"v":2}`,
		Source:              "generated",
	}))
}

// Native accounts own their primary address, administrator-assigned active
// aliases, and active prepared extra mailboxes. Released aliases and disabled
// extra mailboxes must not resolve for internal PQ discovery.
func TestInternalPQDiscoveryIncludesNativeAliasesAndExtraMailboxes(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SECRET_DIR", t.TempDir())
	srv := newNativeRuntimeServer(t)

	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "pq-native-one", 1, runtimeDirectoryUser(true)))
	two := scimUser("native-runtime-two", "runtime-two", true)
	two["emails"] = []map[string]any{{"value": "two@example.test", "primary": true}}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "pq-native-two", 1, two))

	sender, err := srv.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := srv.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-two")
	if err != nil {
		t.Fatal(err)
	}

	senderV6 := testV6Key(t, "one@example.test", true)
	recipientV6 := testV6Key(t, "two@example.test", true)
	sender = equipPQKey(t, srv, sender, "one@example.test", senderV6)
	recipient = equipPQKey(t, srv, recipient, "two@example.test", recipientV6)

	const aliasAddr = "sales@example.test"
	if _, err := srv.ssoLifecycle.AddNativeAlias(ctx, srv.stateDir, recipient.ID, aliasAddr); err != nil {
		t.Fatalf("AddNativeAlias: %v", err)
	}
	const extraAddr = "billing@example.test"
	extraBox, err := srv.ssoLifecycle.CreateNativeMailbox(ctx, srv.stateDir, recipient.ID, extraAddr)
	if err != nil {
		t.Fatalf("CreateNativeMailbox: %v", err)
	}
	const extraAliasAddr = "invoices@example.test"
	if _, err := srv.ssoLifecycle.AddNativeAlias(ctx, srv.stateDir, extraBox.ID, extraAliasAddr); err != nil {
		t.Fatalf("AddNativeAlias (extra): %v", err)
	}

	for _, addr := range []string{"two@example.test", aliasAddr, extraAddr, extraAliasAddr} {
		chk := askRecipient(t, srv, sender.ID, "check", addr, false)
		if !chk.HasKey || chk.Capability != "pq" {
			t.Fatalf("native address %s not checked as PQ: %+v", addr, chk)
		}
		got := askRecipient(t, srv, sender.ID, "resolve", addr, false)
		if !got.Usable || got.SelectedCapability != "pq" || got.PublicKey != recipientV6 {
			t.Fatalf("native address %s not resolved as PQ: %+v", addr, got)
		}
	}

	// Released alias must no longer resolve to the account.
	if _, err := srv.ssoLifecycle.ReleaseNativeAlias(ctx, srv.stateDir, aliasAddr); err != nil {
		t.Fatalf("ReleaseNativeAlias: %v", err)
	}
	if got := askRecipient(t, srv, sender.ID, "check", aliasAddr, false); got.HasKey || got.Capability == "pq" {
		t.Fatalf("released native alias still discovered: %+v", got)
	}

	// Disabled extra mailbox addresses must no longer resolve.
	if _, err := srv.ssoLifecycle.SetNativeMailboxState(ctx, srv.stateDir, extraBox.ID, false); err != nil {
		t.Fatalf("SetNativeMailboxState(false): %v", err)
	}
	for _, addr := range []string{extraAddr, extraAliasAddr} {
		if got := askRecipient(t, srv, sender.ID, "check", addr, false); got.HasKey || got.Capability == "pq" {
			t.Fatalf("disabled extra mailbox address %s still discovered: %+v", addr, got)
		}
	}
}

// sameAsUnknown fails unless both recipient routes answer address exactly as one nobody holds.
func sameAsUnknown(t *testing.T, s *Server, senderID, address string) {
	t.Helper()
	for _, endpoint := range []string{"check", "resolve"} {
		want := askRecipient(t, s, senderID, endpoint, "nobody@example.test", false)
		want.Address = address
		if got := askRecipient(t, s, senderID, endpoint, address, false); got != want {
			t.Errorf("%s answers %s unlike an unknown address: key %t, capability %q", endpoint, address, got.HasKey || got.PublicKey != "", got.Capability)
		}
		want = askRecipientFromApp(t, s, senderID, endpoint, "nobody@example.test")
		want.Address = address
		if got := askRecipientFromApp(t, s, senderID, endpoint, address); got != want {
			t.Errorf("%s answers an app about %s unlike an unknown address", endpoint, address)
		}
	}
}

// cantTell fails unless both recipient routes answer 503 for address, naming nobody.
func cantTell(t *testing.T, s *Server, senderID, address string) {
	t.Helper()
	for _, endpoint := range []string{"check", "resolve"} {
		r := httptest.NewRequest("POST", "/api/pgp/recipients/"+endpoint, strings.NewReader(fmt.Sprintf(`{"addresses":["x@nowhere.invalid",%q]}`, address)))
		authRequestAs(s, r, senderID)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "@") || strings.Contains(w.Body.String(), "results") {
			t.Errorf("%s answers %s with %d %s", endpoint, address, w.Code, w.Body)
		}
	}
}

// While one account's addresses can't be read, nobody knows whose an address is: that is
// an error for each of them, hosted here or proven elsewhere, and never "no key". The log
// names the account, and deactivating it lets the others go on.
func TestUnknownOwnershipIsNotNoKey(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	s, u, _ := maskedFixture(t)
	u = equipPQKey(t, s, u, "one@example.test", testV6Key(t, "one@example.test", true))
	other := must1(s.users.Create(t.Context(), "local", "local-testpassword", users.RoleUser))
	proveAlias(t, s, other.ID, "local@elsewhere.invalid")
	if got := askRecipient(t, s, u.ID, "check", "one@example.test", false); !got.HasKey {
		t.Fatalf("%+v", got)
	}
	if err := vol.OpenDocument(filepath.Join(s.userStateDir(other.ID), "send_as_aliases.json")).Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	s.userSendAs = map[string]*sendas.Store{}
	logs := &syncBuffer{}
	s.logger = must1(logging.NewWithOutput(logs))
	if err := s.recipientKeysHealth(t.Context()); err != nil {
		t.Errorf("degraded before anything failed: %v", err)
	}
	cantTell(t, s, u.ID, "one@example.test")
	cantTell(t, s, u.ID, "local@elsewhere.invalid")
	if s.recipientKeysHealth(t.Context()) == nil {
		t.Error("the monitor isn't told")
	}
	if line := logs.take(); !strings.Contains(line, other.ID) || !strings.Contains(line, "deactivate the account") {
		t.Errorf("the log doesn't help the operator: %s", line)
	}
	must1(s.users.Deactivate(other.ID))
	for address, want := range map[string]bool{"one@example.test": true, "x@nowhere.invalid": false} {
		if got := askRecipient(t, s, u.ID, "check", address, false); got.HasKey != want {
			t.Errorf("%s after the account is deactivated: %+v", address, got)
		}
	}
}

// A masked address has no key of its own to look up, for a colleague, for its
// owner or over WKD; the owner's other addresses keep theirs.
func TestMaskedAddressHasNoKeyToLookUp(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	s, owner, call := maskedFixture(t)
	two := scimUser("native-runtime-two", "runtime-two", true)
	two["emails"] = []map[string]any{{"value": "two@example.test", "primary": true}}
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "masked-two", 1, two))
	sender := must1(s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-two"))
	ownerV6 := testV6Key(t, "one@example.test", true)
	owner = equipPQKey(t, s, owner, "one@example.test", ownerV6)
	sender = equipPQKey(t, s, sender, "two@example.test", testV6Key(t, "two@example.test", true))
	const alias = "sales@example.test"
	if _, err := s.ssoLifecycle.AddNativeAlias(t.Context(), s.stateDir, owner.ID, alias); err != nil {
		t.Fatal(err)
	}
	if err := s.globalStore.SetSetting(maskedDomainsSetting, "example.test"); err != nil {
		t.Fatal(err)
	}
	var m config.MaskedAddress
	if w := call("POST", "/api/addresses/masked", `{"domain":"example.test"}`); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	// A key someone saved for the masked address is no way round it, in any lookup.
	for _, asker := range []string{sender.ID, owner.ID} {
		must1(must1(s.userContactsStore(asker)).Upsert(contacts.Contact{FormattedName: "Saved", Emails: []contacts.ContactValue{{Value: m.Address}},
			PGPKey: owner.PGPPublicKey, PGPKeyFingerprint: owner.PGPFingerprint, PGPKeyV6: ownerV6, PGPKeyV6Fingerprint: owner.PGPFingerprintV6}))
	}
	plan := func() (pgpRecipientPlan, error) {
		t.Helper()
		return buildPGPRecipientPlan(t.Context(), []string{m.Address}, nil, nil, &keyResolver{keyless: s.keyless, store: must1(s.userContactsStore(sender.ID))})
	}
	// The world's keyserver has a key for every address, and is asked only about those
	// that may have one.
	asked := 0
	keyserver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		_, _ = w.Write([]byte(owner.PGPPublicKey))
	}))
	t.Cleanup(keyserver.Close)
	allowLoopbackOutboundForTest(t)
	outside := func(address string, code, questions int) {
		t.Helper()
		was, wkd := keyserverBaseURL, wkdBaseURLOverride
		defer func() { keyserverBaseURL, wkdBaseURLOverride = was, wkd }()
		keyserverBaseURL, wkdBaseURLOverride = keyserver.URL, keyserver.URL
		asked = 0
		w := call("GET", "/api/pgp/keyserver/lookup?email="+url.QueryEscape(address), "")
		if w.Code != code || asked != questions || code != 200 && strings.Contains(w.Body.String(), "KEY") {
			t.Errorf("keyserver lookup of %s: %d after %d questions, %s", address, w.Code, asked, w.Body)
		}
		if questions > 0 {
			return
		}
		if _, err := fetchWKDKeys(t.Context(), s.keyless, address); err == nil || asked != 0 {
			t.Errorf("WKD was asked about %s: %v", address, err)
		}
	}
	lookups := func() {
		t.Helper()
		for _, address := range []string{m.Address, strings.ToUpper(m.Address), strings.Replace(m.Address, "@", "+tag@", 1), "X <" + m.Address + ">"} {
			outside(address, http.StatusNotFound, 0)
		}
		outside("x@nowhere.invalid", http.StatusOK, 1)
		if p := must1(plan()); len(p.withoutKeyEmails) != 1 || len(p.toCCKeys) != 0 {
			t.Errorf("the server's own encryption found a key: %+v", p)
		}
		for _, asker := range []string{sender.ID, owner.ID} {
			for _, address := range []string{m.Address, strings.ToUpper(m.Address), strings.Replace(m.Address, "@", "+tag@", 1)} {
				sameAsUnknown(t, s, asker, address)
			}
			for _, address := range []string{"one@example.test", alias} {
				if got := askRecipient(t, s, asker, "resolve", address, false); got.PublicKey != ownerV6 {
					t.Errorf("%s lost its key: %+v", address, got)
				}
			}
		}
	}
	lookups()
	for _, state := range []string{"paused", "active"} {
		if w := call("PUT", "/api/addresses/masked/"+m.Address, `{"state":"`+state+`"}`); w.Code != 200 {
			t.Fatal(state, w.Code, w.Body)
		}
		lookups()
	}

	store := must1(s.wkdPublishStore())
	must1(store.Create("example.test"))
	if err := store.SetVerified("example.test", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]int{alias: http.StatusOK, m.Address: http.StatusNotFound} {
		seedVerifiedSendAs(t, s, owner.ID, address)
		local, _, _ := strings.Cut(address, "@")
		if w := doRaw(t, s, "GET", "/.well-known/openpgpkey/example.test/hu/"+wkdHashLocalPart(local), "", nil); w.Code != want {
			t.Errorf("WKD answers %s with %d, want %d", address, w.Code, want)
		}
	}

	// Which addresses are masked is unknown now, which is never "no key".
	if err := vol.OpenDocument(s.userSettingsPath(owner.ID)).Write([]byte("maskedAddresses: {")); err != nil {
		t.Fatal(err)
	}
	if p, err := plan(); err == nil {
		t.Errorf("the server's own encryption goes on: %+v", p)
	}
	for _, address := range []string{alias, m.Address} {
		cantTell(t, s, sender.ID, address)
		outside(address, http.StatusServiceUnavailable, 0)
		local, _, _ := strings.Cut(address, "@")
		if w := doRaw(t, s, "GET", "/.well-known/openpgpkey/example.test/hu/"+wkdHashLocalPart(local), "", nil); w.Code != http.StatusNotFound {
			t.Errorf("WKD answers %s with %d while the settings can't be read", address, w.Code)
		}
	}
}

// useKeyNaming gives u a key whose user ID is address, as an imported one may have.
func useKeyNaming(t *testing.T, s *Server, u users.User, address string) {
	t.Helper()
	key := must1(pgpmailtest.GenerateIdentity(u.Username, address))
	info := must1(pgpmail.InspectPublicKey(key.ArmoredPublicKey))
	must1(s.users.SetPGPIdentityClientProtected(u.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
}

// Mail from an address without a key of its own advertises none, whatever the
// account's key names.
func TestMaskedAddressAdvertisesNoKey(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	s, owner, call := maskedFixture(t)
	const alias = "sales@example.test"
	if _, err := s.ssoLifecycle.AddNativeAlias(t.Context(), s.stateDir, owner.ID, alias); err != nil {
		t.Fatal(err)
	}
	if err := s.globalStore.SetSetting(maskedDomainsSetting, "example.test"); err != nil {
		t.Fatal(err)
	}
	var m config.MaskedAddress
	if w := call("POST", "/api/addresses/masked", `{"domain":"example.test"}`); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
		t.Fatal("masked create", w.Code, w.Body)
	}
	useKeyNaming(t, s, owner, m.Address)
	if got := s.outboundAutocryptHeader(owner.ID, m.Address); got != "" {
		t.Errorf("a masked address advertises %q", got)
	}
	useKeyNaming(t, s, owner, alias)
	if s.outboundAutocryptHeader(owner.ID, alias) == "" {
		t.Error("an alias no longer advertises its key")
	}
	if err := vol.OpenDocument(s.userSettingsPath(owner.ID)).Write([]byte("maskedAddresses: {")); err != nil {
		t.Fatal(err)
	}
	if got := s.outboundAutocryptHeader(owner.ID, alias); got != "" {
		t.Errorf("an address advertises %q while the settings can't be read", got)
	}
}

// Mail to a shared mailbox is encrypted to all its members when it arrives, so
// its address has no single key to look up. Without members it is its owner's.
func TestSharedMailboxHasNoKeyToLookUp(t *testing.T) {
	fx, _ := newOrgFixture(t)
	s := fx.srv
	ownerV6 := testV6Key(t, "owner@example.test", true)
	a, _, err := s.nativeMailboxAssignment(t.Context(), fx.a.ID, fx.a.extra)
	check(fx, err)
	// The key names the mailbox's address, as WKD and Autocrypt need.
	equipPQKey(t, s, must1(s.users.Get(fx.a.ID)), a.Address, ownerV6)
	sender := equipPQKey(t, s, must1(s.users.Get(fx.other.ID)), "sender@example.test", testV6Key(t, "sender@example.test", true))
	// One request's resolver: members added while it runs count too.
	resolver := &keyResolver{store: must1(s.userContactsStore(sender.ID)), preferV6: true}
	lookup := func() resolvedKey {
		t.Helper()
		rk, _, err := s.localPQRecipient(sender, a.Address, resolver)
		check(fx, err)
		return rk
	}
	store := must1(s.wkdPublishStore())
	must1(store.Create("example.test"))
	check(fx, store.SetVerified("example.test", true, time.Now()))
	seedVerifiedSendAs(t, s, fx.a.ID, a.Address)
	local, _, _ := strings.Cut(a.Address, "@")
	wkd := func() int {
		return doRaw(t, s, "GET", "/.well-known/openpgpkey/example.test/hu/"+wkdHashLocalPart(local), "", nil).Code
	}
	if rk := lookup(); rk.Armored != ownerV6 {
		t.Fatalf("an extra mailbox without members lost its key: %+v", rk)
	}
	if code := wkd(); code != http.StatusOK {
		t.Fatal("WKD without members:", code)
	}
	check(fx, tenancy.SetMailboxMembers(t.Context(), s.tenancy, fx.a.extra, []string{fx.other.ID}))
	if rk := lookup(); rk != (resolvedKey{}) {
		t.Errorf("a shared mailbox has a key: tier %q, fingerprint %s", rk.Tier, rk.Fingerprint)
	}
	if code := wkd(); code != http.StatusNotFound {
		t.Error("WKD answers a shared mailbox with", code)
	}
	if got := s.outboundAutocryptHeader(fx.a.ID, a.Address); got != "" {
		t.Errorf("a shared mailbox advertises %q", got)
	}
	check(fx, tenancy.SetMailboxMembers(t.Context(), s.tenancy, fx.a.extra, nil))
	if s.outboundAutocryptHeader(fx.a.ID, a.Address) == "" {
		t.Error("an extra mailbox without members no longer advertises its key")
	}
}
