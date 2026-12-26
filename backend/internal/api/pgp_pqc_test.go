package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestPQCConversionHTTPAndReadiness(t *testing.T) {
	s := newTestServer(t)
	u := clientProtectedUser(t, s)
	const address = "ring@example.invalid"
	writeUnreachableSMTPIMAPConfig(t, s, u.ID, address)
	v4, err := pgpmailtest.GenerateIdentity("Ring", address)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := pgpmail.InspectPublicKey(v4.ArmoredPublicKey)
	u, err = s.users.SetPGPIdentityClientProtected(u.ID, old.Fingerprint, old.KeyID, old.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	u, err = s.users.SetDerivedAuth(context.Background(), u.ID, secret, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 600000, false)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := pgpmailtest.GenerateV6PublicKey("Ring", address, true)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := pgpmail.InspectPQCKey(pq)
	body := map[string]any{"expectedRevision": u.PGPRevision, "expectedFingerprint": u.PGPFingerprint, "publicKeyV6": pq,
		"wrapped": `{"v":2,"ring":"password"}`, "recoveryEnvelope": `{"v":2,"ring":"recovery"}`, "authSecret": secret,
		"keyring": users.PGPKeyringState{Version: 2, MaterialGeneration: 1, PrimaryFingerprints: []string{u.PGPFingerprint, info.Fingerprint}, KeyFingerprints: append(old.KeyFingerprints, info.KeyFingerprints...)}}
	// Build one stable session: authRequestAs itself updates the account's
	// onboarding timestamp and must not run inside a no-mutation assertion.
	sessionRequest := httptest.NewRequest("POST", "/api/pgp/identity/pqc", nil)
	authRequestAs(s, sessionRequest, u.ID)
	u, err = s.users.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	post := func() *httptest.ResponseRecorder {
		encoded, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/pgp/identity/pqc", bytes.NewReader(encoded))
		for _, cookie := range sessionRequest.Cookies() {
			r.AddCookie(cookie)
		}
		r.Header.Set("X-CSRF-Token", sessionRequest.Header.Get("X-CSRF-Token"))
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		return w
	}
	// Wrong credentials, missing guards, malformed profile, foreign UID: no write.
	for _, key := range []string{"authSecret", "expectedRevision", "publicKeyV6"} {
		saved := body[key]
		delete(body, key)
		if w := post(); w.Code < 400 {
			t.Fatal(key, w.Code, w.Body.String())
		}
		body[key] = saved
	}
	foreign, _ := pgpmailtest.GenerateV6PublicKey("Foreign", "other@example.invalid", true)
	body["publicKeyV6"] = foreign
	if w := post(); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	body["publicKeyV6"] = pq
	unchanged, _ := s.users.Get(u.ID)
	if !reflect.DeepEqual(u, unchanged) {
		t.Fatal("rejected conversion mutated")
	}
	// A paired Linux device without v6 blocks storage despite successful conversion.
	device, _ := pairNativeDevice(t, s, u.ID, "linux")
	if w := post(); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	current, _ := s.users.Get(u.ID)
	if current.PGPFingerprint != u.PGPFingerprint || current.PGPKeyring.Version != 2 || current.PGPFingerprintV6 != info.Fingerprint {
		t.Fatal("lost v4 or PQ identity")
	}
	if s.pgpV6Ready(current) {
		t.Fatal("legacy Linux enabled v6 encryption")
	}
	store, _ := s.userStore(u.ID)
	caps := []string{"v4", "v6", "rfc9980"}
	if _, err := store.SetNativeDeviceEnrollmentKey(device, "KEY", "now", []int{6}, caps); err != nil {
		t.Fatal(err)
	}
	if s.pgpV6Ready(current) {
		t.Fatal("codecs enabled v6 before ring delivery")
	}
	delivery := state.DeviceEnrollment{Version: 6, Generation: 1, Fingerprint: u.PGPFingerprint}
	if err := store.RecordNativeDeviceDelivery(device, delivery); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ConfirmNativeDeviceEnrollment(device, delivery, caps); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "gone", Platform: "android", PushToken: "gone", ExpiresAt: 1, HardExpiresAt: 1}); err != nil {
		t.Fatal(err)
	}
	hosted := current
	hosted.OrgID = "org-1"
	if s.pgpV6Ready(current) || !s.pgpV6Ready(hosted) {
		t.Fatal("only a hosted account leaves out an expired phone")
	}
	if ok, err := store.RemoveNativeDevice("gone"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if !s.pgpV6Ready(current) {
		t.Fatal("confirmed capable ring did not enable v6")
	}
	req := httptest.NewRequest("GET", "/api/pgp/bootstrap", nil)
	authRequestAs(s, req, u.ID)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"v6Ready":true`) || !strings.Contains(w.Body.String(), `"publicKeyV6"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post(); w.Code != http.StatusConflict {
		t.Fatal("stale revision accepted", w.Code)
	}
	// The address secret joins later, without a certificate, and its owner reads its name back.
	addressSecret := strings.Repeat("AB", 32)
	body["publicKeyV6"], body["expectedRevision"] = "", current.PGPRevision
	body["keyring"] = users.PGPKeyringState{Version: 2, MaterialGeneration: 2, AddressSecret: addressSecret,
		PrimaryFingerprints: append(slices.Clone(current.PGPKeyring.PrimaryFingerprints), addressSecret),
		KeyFingerprints:     append(slices.Clone(current.PGPKeyring.KeyFingerprints), addressSecret)}
	if w := post(); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	named, _ := s.users.Get(u.ID)
	if named.PGPKeyring.AddressSecret != addressSecret || named.PGPPublicKeyV6 != current.PGPPublicKeyV6 || named.PGPPublicKey != current.PGPPublicKey {
		t.Fatal("the secret changed a mail key", named.PGPKeyring)
	}
	if s.pgpV6Ready(named) {
		t.Fatal("a phone without the grown ring counts as ready")
	}
	req = httptest.NewRequest("GET", "/api/addresses/keys", nil)
	w = httptest.NewRecorder()
	s.routes().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("address keys without a session", w.Code)
	}
	authRequestAs(s, req, u.ID)
	w = httptest.NewRecorder()
	s.routes().ServeHTTP(w, req)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.TrimSpace(w.Body.String()) != `{"addressSecret":"`+addressSecret+`","records":[]}` {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	// A paired phone reads the same list with its own credentials, and still can't change addresses.
	phone, phoneSecret := pairNativeDevice(t, s, u.ID, "address-keys")
	for path, want := range map[string]int{"/api/addresses/keys": http.StatusOK, "/api/addresses": http.StatusUnauthorized} {
		req = httptest.NewRequest("GET", path, nil)
		setDeviceHeaders(req, phone, phoneSecret)
		device := httptest.NewRecorder()
		s.routes().ServeHTTP(device, req)
		if device.Code != want || want == http.StatusOK && device.Body.String() != w.Body.String() {
			t.Fatal("a paired phone", path, device.Code, device.Body.String())
		}
	}
}

// pqAccount is a client-protected account; a non-empty pq adds that internal
// certificate. With no paired devices a committed certificate is ready.
func pqAccount(t *testing.T, s *Server, name, pq string) users.User {
	t.Helper()
	u := must1(s.users.Create(context.Background(), name, name+"-testpassword", users.RoleUser))
	v4 := must1(pgpmailtest.GenerateIdentity(name, name+"@example.invalid"))
	old := must1(pgpmail.InspectPublicKey(v4.ArmoredPublicKey))
	u = must1(s.users.SetPGPIdentityClientProtected(u.ID, old.Fingerprint, old.KeyID, old.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
	u = must1(s.users.SetDerivedAuth(context.Background(), u.ID, strings.Repeat("a", 64), base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 600000, false))
	if pq == "" {
		return u
	}
	info := must1(pgpmail.InspectPQCKey(pq))
	return must1(s.users.CommitPGPKeyring(context.Background(), u.ID, users.PGPKeyringUpdate{ExpectedRevision: u.PGPRevision, MaterialGeneration: 1,
		PrimaryFingerprints: []string{u.PGPFingerprint, info.Fingerprint}, KeyFingerprints: append(old.KeyFingerprints, info.KeyFingerprints...),
		PublicKey: u.PGPPublicKey, PublicKeyV6: pq, PasswordEnvelope: `{"v":2}`, RecoveryEnvelope: `{"v":2}`, Source: "generated"}))
}

func proveAlias(t *testing.T, s *Server, userID, address string) {
	t.Helper()
	store := must1(s.userSendAsStore(userID))
	alias := must1(store.Create(userID, address, ""))
	if err := store.MarkVerified(alias.ID); err != nil {
		t.Fatal(err)
	}
}

type recipientAnswer struct {
	Address, PublicKey, Capability, SelectedCapability, Tier string
	HasKey, Usable                                           bool
}

// askRecipient posts one address to a recipients endpoint ("check" or "resolve") as the web app does.
func askRecipient(t *testing.T, s *Server, senderID, endpoint, address string, sign bool) recipientAnswer {
	t.Helper()
	return postRecipient(t, s, senderID, endpoint, fmt.Sprintf(`{"addresses":[%q],"sign":%t,"acceptsV6":true}`, address, sign))
}

// askRecipientFromApp sends what the Android, Apple and Linux apps send: the addresses and nothing else.
func askRecipientFromApp(t *testing.T, s *Server, senderID, endpoint, address string) recipientAnswer {
	t.Helper()
	return postRecipient(t, s, senderID, endpoint, fmt.Sprintf(`{"addresses":[%q]}`, address))
}

func postRecipient(t *testing.T, s *Server, senderID, endpoint, body string) recipientAnswer {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/pgp/recipients/"+endpoint, strings.NewReader(body))
	authRequestAs(s, r, senderID)
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	var out struct{ Results []recipientAnswer }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Results) != 1 {
		t.Fatalf("%s: %d %s", endpoint, w.Code, w.Body.String())
	}
	return out.Results[0]
}

// An IMAP username is self-declared: claiming a colleague's address with it
// must never make another account's discovery return the claimant's key, and
// an address two accounts prove belongs to neither.
func TestInternalPQDiscoveryRequiresProvenOwnership(t *testing.T) {
	s := newTestServer(t)
	sender := pqAccount(t, s, "sender", testV6Key(t, "sender@example.invalid", true))
	claimant := pqAccount(t, s, "claimant", testV6Key(t, "claimant@example.invalid", true))
	writeUnreachableSMTPIMAPConfig(t, s, claimant.ID, "victim@example.invalid")
	if got := askRecipient(t, s, sender.ID, "check", "victim@example.invalid", false); got.HasKey || got.Capability == "pq" {
		t.Fatalf("unverified IMAP username won discovery: %+v", got)
	}
	const shared = "shared@example.invalid"
	proveAlias(t, s, claimant.ID, shared)
	if got := askRecipient(t, s, sender.ID, "check", shared, false); !got.HasKey || got.Capability != "pq" {
		t.Fatalf("domain-proven alias not discovered: %+v", got)
	}
	resolver := &keyResolver{store: must1(s.userContactsStore(sender.ID)), preferV6: true}
	if rk, found, err := s.localPQRecipient(sender, shared, resolver); err != nil || !found || rk.Armored != claimant.PGPPublicKeyV6 {
		t.Fatal("proven owner's certificate not returned", found, err)
	}
	// A second lookup on the same request-scoped resolver must reuse the cached index.
	if rk, found, err := s.localPQRecipient(sender, "nobody@example.invalid", resolver); err != nil || found || rk.Armored != "" {
		t.Fatal("unexpected owner for unproven address", found, err)
	}
	if resolver.internalPQ == nil || resolver.internalPQ.scans != 1 {
		t.Fatalf("expected single request-scoped scan, got %+v", resolver.internalPQ)
	}
	// A contact with an already-pinned usable PQ key must skip internal org scanning altogether.
	pinnedAddr := "pinned@example.invalid"
	pinnedV6 := testV6Key(t, pinnedAddr, true)
	must1(must1(s.userContactsStore(sender.ID)).Upsert(contacts.Contact{
		FormattedName: "Pinned", Emails: []contacts.ContactValue{{Value: pinnedAddr}},
		PGPKeyV6: pinnedV6, PGPKeyV6Fingerprint: fingerprintOf(t, pinnedV6),
	}))
	pinnedResolver := &keyResolver{store: must1(s.userContactsStore(sender.ID)), preferV6: true}
	if rk, err := s.resolveRecipient(context.Background(), sender, pinnedAddr, pinnedResolver); err != nil || rk.Armored != pinnedV6 || rk.SelectedCapability != "pq" {
		t.Fatalf("pinned PQ contact not resolved: %+v err=%v", rk, err)
	}
	if pinnedResolver.internalPQ != nil {
		t.Fatal("pinned usable PQ contact triggered unnecessary internal account scan")
	}
	rival := pqAccount(t, s, "rival", testV6Key(t, "rival@example.invalid", true))
	proveAlias(t, s, rival.ID, shared)
	freshResolver := &keyResolver{store: must1(s.userContactsStore(sender.ID)), preferV6: true}
	if _, found, err := s.localPQRecipient(sender, shared, freshResolver); err != nil || found {
		t.Fatal("ambiguous ownership selected an account", found, err)
	}
	if got := askRecipient(t, s, sender.ID, "check", shared, false); got.HasKey || got.Capability == "pq" {
		t.Fatalf("ambiguous address discovered: %+v", got)
	}
}

// A signed delivery needs a signing certificate of the recipient key's
// version, so a v4-only signer keeps the v4 key; everyone else prefers v6.
func TestRecipientVersionFollowsSenderSigningCertificates(t *testing.T) {
	s := newTestServer(t)
	v4Only := pqAccount(t, s, "classic", "")
	dual := pqAccount(t, s, "dual", testV6Key(t, "dual@example.invalid", true))
	v6OnlyUser := must1(s.users.Create(context.Background(), "v6only", "v6only-testpassword", users.RoleUser))
	v6OnlyPub := testV6Key(t, "v6only@example.invalid", true)
	v6OnlyInfo := must1(pgpmail.InspectPQCKey(v6OnlyPub))
	v6Only := must1(s.users.SetPGPIdentityClientProtected(v6OnlyUser.ID, v6OnlyInfo.Fingerprint, v6OnlyInfo.KeyID, v6OnlyInfo.ArmoredPublicKey, `{"v":2}`, "imported", "now", nil))
	internal := pqAccount(t, s, "internal", testV6Key(t, "internal@example.invalid", true))
	proveAlias(t, s, internal.ID, "internal@example.invalid")
	const bob = "bob@example.invalid"
	k4, k6 := testV4Key(t, bob), testV6Key(t, bob, true)
	for _, u := range []users.User{v4Only, dual, v6Only} {
		must1(must1(s.userContactsStore(u.ID)).Upsert(contacts.Contact{FormattedName: "Bob", Emails: []contacts.ContactValue{{Value: bob}},
			PGPKey: k4, PGPKeyFingerprint: fingerprintOf(t, k4), PGPKeyV6: k6, PGPKeyV6Fingerprint: fingerprintOf(t, k6)}))
	}
	for _, tc := range []struct {
		sender users.User
		sign   bool
		want   string
		pq     bool
	}{{v4Only, true, k4, false}, {v4Only, false, k6, true}, {dual, true, k6, true}, {dual, false, k6, true}, {v6Only, true, k6, true}, {v6Only, false, k6, true}} {
		wantSel := "v4"
		if tc.pq {
			wantSel = "pq"
		}
		if got := askRecipient(t, s, tc.sender.ID, "resolve", bob, tc.sign); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(tc.want) || got.SelectedCapability != wantSel {
			t.Fatalf("%s sign=%v: got %+v", tc.sender.Username, tc.sign, got)
		}
		if got := askRecipient(t, s, tc.sender.ID, "check", bob, tc.sign); !got.HasKey || got.SelectedCapability != wantSel {
			t.Fatalf("%s sign=%v check bob: got %+v", tc.sender.Username, tc.sign, got)
		}
		if got := askRecipient(t, s, tc.sender.ID, "check", "internal@example.invalid", tc.sign); !got.HasKey || got.Capability != "pq" || got.SelectedCapability != wantSel {
			t.Fatalf("%s sign=%v internal: %+v", tc.sender.Username, tc.sign, got)
		}
	}
}

// Whoever has only a v6 key has no usable key for an app that doesn't say it can encrypt
// to v6, whether a contact, a WKD answer or a colleague's account holds it.
func TestAppsThatDoNotAskForV6GetNoV6OnlyKey(t *testing.T) {
	s := newTestServer(t)
	sender := pqAccount(t, s, "sender", testV6Key(t, "sender@example.invalid", true))
	const pinned, wkd, colleague = "pinned@example.invalid", "bob@example.net", "v6only@example.invalid"
	k6 := testV6Key(t, pinned, true)
	must1(must1(s.userContactsStore(sender.ID)).Upsert(contacts.Contact{FormattedName: "Pinned", Emails: []contacts.ContactValue{{Value: pinned}},
		PGPKey: k6, PGPKeyFingerprint: fingerprintOf(t, k6)}))
	serveWKD(t, binaryKey(t, testV6Key(t, wkd, true)))
	info := must1(pgpmail.InspectPQCKey(testV6Key(t, colleague, true)))
	account := must1(s.users.Create(t.Context(), "v6only", "v6only-testpassword", users.RoleUser))
	must1(s.users.SetPGPIdentityClientProtected(account.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, `{"v":2}`, "imported", "now", nil))
	proveAlias(t, s, account.ID, colleague)
	for _, to := range []string{pinned, wkd, colleague} {
		if got := askRecipient(t, s, sender.ID, "resolve", to, false); !got.Usable || got.SelectedCapability != "pq" {
			t.Errorf("web, %s: %+v", to, got)
		}
		for _, endpoint := range []string{"resolve", "check"} {
			if got := askRecipientFromApp(t, s, sender.ID, endpoint, to); got.Usable || got.HasKey || got.PublicKey != "" || got.Capability != "" || got.Tier != string(tierNone) {
				t.Errorf("app, %s %s: %+v", endpoint, to, got)
			}
		}
	}
}

// A colleague with a v4 key alone, or whose v6 key isn't ready yet, is found with the v4
// key by every client.
func TestColleagueWithOnlyV4IsFound(t *testing.T) {
	s := newTestServer(t)
	sender := pqAccount(t, s, "sender", testV6Key(t, "sender@example.invalid", true))
	classic, waiting := pqAccount(t, s, "classic", ""), pqAccount(t, s, "waiting", testV6Key(t, "waiting@example.invalid", true))
	if err := must1(s.userStore(waiting.ID)).UpsertNativeDevice(state.NativeDevice{DeviceID: "old-phone", DeviceName: "Old phone", Platform: "android"}); err != nil {
		t.Fatal(err)
	}
	if s.pgpV6Ready(waiting) {
		t.Fatal("the account is ready for v6 with an old phone")
	}
	for address, u := range map[string]users.User{"classic@example.invalid": classic, "waiting@example.invalid": waiting} {
		proveAlias(t, s, u.ID, address)
		for _, got := range []recipientAnswer{askRecipient(t, s, sender.ID, "resolve", address, false), askRecipientFromApp(t, s, sender.ID, "resolve", address)} {
			if !got.Usable || got.PublicKey != u.PGPPublicKey || got.SelectedCapability != "v4" || got.Capability != "v4" {
				t.Errorf("resolve %s: %+v", address, got)
			}
		}
		if got := askRecipientFromApp(t, s, sender.ID, "check", address); !got.HasKey || got.SelectedCapability != "v4" {
			t.Errorf("check %s: %+v", address, got)
		}
	}
}

// An app that doesn't say it can encrypt to v6 gets the v4 key, whether the v6
// key is a contact's or a colleague's; a changed pin still gives it none.
func TestAppsThatDoNotAskForV6GetTheV4Key(t *testing.T) {
	s := newTestServer(t)
	sender := pqAccount(t, s, "sender", testV6Key(t, "sender@example.invalid", true))
	colleague := pqAccount(t, s, "colleague", testV6Key(t, "colleague@example.invalid", true))
	const address, bob = "colleague@example.invalid", "bob@example.invalid"
	proveAlias(t, s, colleague.ID, address)
	k4, k6 := testV4Key(t, bob), testV6Key(t, bob, true)
	contactsStore := must1(s.userContactsStore(sender.ID))
	must1(contactsStore.Upsert(contacts.Contact{FormattedName: "Bob", Emails: []contacts.ContactValue{{Value: bob}},
		PGPKey: k4, PGPKeyFingerprint: fingerprintOf(t, k4), PGPKeyV6: k6, PGPKeyV6Fingerprint: fingerprintOf(t, k6)}))
	for to, want := range map[string][2]string{address: {colleague.PGPPublicKey, colleague.PGPPublicKeyV6}, bob: {k4, k6}} {
		if got := askRecipientFromApp(t, s, sender.ID, "resolve", to); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(want[0]) || got.SelectedCapability != "v4" || got.Capability != "pq" {
			t.Errorf("app, resolve %s: %+v", to, got)
		}
		if got := askRecipientFromApp(t, s, sender.ID, "check", to); !got.HasKey || got.SelectedCapability != "v4" {
			t.Errorf("app, check %s: %+v", to, got)
		}
		if got := askRecipient(t, s, sender.ID, "resolve", to, false); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(want[1]) {
			t.Errorf("web, resolve %s: %+v", to, got)
		}
	}
	must1(contactsStore.Upsert(contacts.Contact{FormattedName: "Colleague", Emails: []contacts.ContactValue{{Value: address}},
		PGPKeyV6: k6, PGPKeyV6Fingerprint: fingerprintOf(t, k6)}))
	if got := askRecipientFromApp(t, s, sender.ID, "resolve", address); got.Usable || got.PublicKey != "" || got.Tier != string(tierKeyChanged) {
		t.Errorf("app, changed pin: %+v", got)
	}
}

// An installed v6 certificate that has expired stops being the target the
// moment it expires, whatever the device gate says; the v4 key carries on.
func TestExpiredV6FallsBackToV4(t *testing.T) {
	s := newTestServer(t)
	const address = "expiring@example.invalid"
	pq := must1(pgpmailtest.GenerateExpiringV6PublicKey("Expiring", address, 3*time.Second))
	sender := pqAccount(t, s, "sender", testV6Key(t, "sender@example.invalid", true))
	recipient := pqAccount(t, s, "expiring", pq)
	proveAlias(t, s, recipient.ID, address)
	must1(must1(s.userContactsStore(sender.ID)).Upsert(contacts.Contact{
		FormattedName: "Expiring", Emails: []contacts.ContactValue{{Value: address}},
		PGPKey: recipient.PGPPublicKey, PGPKeyFingerprint: recipient.PGPFingerprint,
	}))
	if !s.pgpV6Ready(recipient) || askRecipient(t, s, sender.ID, "resolve", address, true).Capability != "pq" {
		t.Fatal("fresh v6 key was not ready")
	}
	for deadline := time.Now().Add(10 * time.Second); pgpmail.EncryptsNow(pq); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("certificate never expired")
		}
	}
	if s.pgpV6Ready(recipient) {
		t.Fatal("expired v6 key stayed ready")
	}
	if got := askRecipient(t, s, sender.ID, "resolve", address, true); !got.Usable || got.PublicKey != recipient.PGPPublicKey || got.SelectedCapability != "v4" {
		t.Fatalf("expired v6 did not fall back to v4: %+v", got)
	}
}

// When the sender's installed v6 certificate expires, signed sends must fall
// back to the recipient's v4 key instead of selecting a v6 delivery the sender
// can no longer sign; unsigned sends may still prefer v6.
func TestExpiredSenderV6FallsBackToV4ForSignedSend(t *testing.T) {
	s := newTestServer(t)
	const address = "bob@example.invalid"
	const internalAddr = "internal@example.invalid"
	senderV6 := must1(pgpmailtest.GenerateExpiringV6PublicKey("Sender", "sender@example.invalid", 3*time.Second))
	sender := pqAccount(t, s, "expiring-sender", senderV6)
	recipient := pqAccount(t, s, "bob", testV6Key(t, address, true))
	internal := pqAccount(t, s, "internal", testV6Key(t, internalAddr, true))
	proveAlias(t, s, internal.ID, internalAddr)
	must1(must1(s.userContactsStore(sender.ID)).Upsert(contacts.Contact{
		FormattedName:       "Bob",
		Emails:              []contacts.ContactValue{{Value: address}},
		PGPKey:              recipient.PGPPublicKey,
		PGPKeyFingerprint:   recipient.PGPFingerprint,
		PGPKeyV6:            recipient.PGPPublicKeyV6,
		PGPKeyV6Fingerprint: recipient.PGPFingerprintV6,
	}))
	if got := askRecipient(t, s, sender.ID, "resolve", address, true); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(recipient.PGPPublicKeyV6) || got.SelectedCapability != "pq" {
		t.Fatalf("fresh sender v6 should prefer recipient v6 for signed send: %+v", got)
	}
	if got := askRecipient(t, s, sender.ID, "check", internalAddr, true); got.Capability != "pq" || got.SelectedCapability != "pq" {
		t.Fatalf("fresh sender v6 should discover internal PQ for signed send: %+v", got)
	}
	for deadline := time.Now().Add(10 * time.Second); pgpmail.SignsNow(senderV6); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("sender v6 certificate never expired")
		}
	}
	if got := askRecipient(t, s, sender.ID, "resolve", address, true); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(recipient.PGPPublicKey) || got.SelectedCapability != "v4" {
		t.Fatalf("expired sender v6 signed resolve did not fall back to v4: %+v", got)
	}
	if got := askRecipient(t, s, sender.ID, "check", address, true); !got.HasKey || got.SelectedCapability != "v4" {
		t.Fatalf("expired sender v6 signed check did not report v4 selectedCapability: %+v", got)
	}
	if got := askRecipient(t, s, sender.ID, "check", internalAddr, true); !got.HasKey || got.SelectedCapability != "v4" {
		t.Fatalf("expired sender v6 signed check should not select internal PQ: %+v", got)
	}
	if got := askRecipient(t, s, sender.ID, "resolve", address, false); !got.Usable || strings.TrimSpace(got.PublicKey) != strings.TrimSpace(recipient.PGPPublicKeyV6) || got.SelectedCapability != "pq" {
		t.Fatalf("expired sender v6 unsigned resolve should still prefer v6: %+v", got)
	}
	if got := askRecipient(t, s, sender.ID, "check", internalAddr, false); got.Capability != "pq" || got.SelectedCapability != "pq" {
		t.Fatalf("expired sender v6 unsigned check should still discover internal PQ: %+v", got)
	}
}
