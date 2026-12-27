//go:build linux

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/addresskey"
	"github.com/ProtonMail/gopenpgp/v3/armor"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// newSharedRuleFixture is newRuleFixture on the shared_v2 layout.
func newSharedRuleFixture(t *testing.T) (*sharedv2test.Env, *ruleFixture) {
	t.Helper()
	e := sharedv2test.Setup(t)
	e.Serve(t)
	e.Mount(t)
	return e, newRuleFixture(t)
}

// addressSecretOf is a secret for tests and its ring member's fingerprint.
func addressSecretOf(b byte) ([]byte, string) {
	secret := bytes.Repeat([]byte{b}, addresskey.SecretBytes)
	return secret, fmt.Sprintf("%X", must1(addresskey.Member(secret)).Fingerprint)
}

// equipAddressSecret gives m a complete ring that names an address secret.
func (fx *ruleFixture) equipAddressSecret(m orgMember, name string) users.User {
	fx.t.Helper()
	address := hostedAddress(fx.orgFixture, m.User, "")
	u := must1(fx.srv.users.Get(m.ID))
	v4 := must1(pgpmailtest.GenerateIdentity(u.Username, address))
	old := must1(pgpmail.InspectPublicKey(v4.ArmoredPublicKey))
	u = must1(fx.srv.users.SetPGPIdentityClientProtected(u.ID, old.Fingerprint, old.KeyID, old.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil))
	u = must1(fx.srv.users.SetDerivedAuth(fx.t.Context(), u.ID, strings.Repeat("a", 64), base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), 600000, false))
	pq, sign, err := pgpmailtest.GenerateV6Signer(u.Username, address)
	check(fx.orgFixture, err)
	fx.signers[m.ID] = sign
	info := must1(pgpmail.InspectPQCKey(pq))
	return must1(fx.srv.users.CommitPGPKeyring(fx.t.Context(), u.ID, users.PGPKeyringUpdate{
		ExpectedRevision:    u.PGPRevision,
		MaterialGeneration:  1,
		PrimaryFingerprints: []string{u.PGPFingerprint, info.Fingerprint, name},
		KeyFingerprints:     append(append(old.KeyFingerprints, info.KeyFingerprints...), name),
		PublicKey:           u.PGPPublicKey,
		PublicKeyV6:         pq,
		AddressSecret:       name,
		PasswordEnvelope:    `{"v":2}`,
		RecoveryEnvelope:    `{"v":2}`,
		Source:              "generated",
	}))
}

func addressKeyBody(secret []byte, name, address string) string {
	return string(must1(json.Marshal(map[string]any{"version": addresskey.Version, "secret": name, "certificates": addressKeyCertificates{
		V4: must1(addresskey.V4(secret, address)).Certificate, V6: must1(addresskey.V6(secret, address)).Certificate}})))
}

// signedAddressKey adds sign's proof to a request, if it is one.
func (fx *ruleFixture) signedAddressKey(sign func([]byte) (string, error), address, body string) string {
	var req map[string]any
	var sent struct {
		Version, Secret string
		Certificates    addressKeyCertificates
	}
	if sign == nil || json.Unmarshal([]byte(body), &req) != nil || json.Unmarshal([]byte(body), &sent) != nil {
		return body
	}
	req["proof"] = must1(sign(addressKeyProofMessage(state.AddressKey{Address: address, Version: sent.Version, Secret: sent.Secret, V4Certificate: sent.Certificates.V4, V6Certificate: sent.Certificates.V6})))
	return string(must1(json.Marshal(req)))
}

// publish is what m's own client sends.
func (fx *ruleFixture) publish(m orgMember, address, body string) *httptest.ResponseRecorder {
	body = fx.signedAddressKey(fx.signers[m.ID], address, body)
	return fx.call(m, http.MethodPut, "/api/addresses/masked/"+address+"/key", body, nil)
}

type addressKeyAnswer struct {
	AddressSecret      string
	Records, Published []addressKeyRecord
}

func (fx *ruleFixture) addressKeys(m orgMember, query string) (out addressKeyAnswer) {
	fx.t.Helper()
	w := fx.call(m, http.MethodGet, "/api/addresses/keys"+query, "", nil)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		fx.t.Fatal(w.Code, w.Body)
	}
	return out
}

func unarmored(t *testing.T, certificate string) []byte {
	t.Helper()
	return must1(armor.Unarmor(certificate))
}

// A masked address in use has a key of its own, for everyone on the server. Nothing in an answer
// about it is its owner's, and paused, expired or deleted it answers like an address nobody has.
func TestMaskedAddressHasItsOwnKey(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	s := fx.srv
	fx.equip(fx.a)
	secret, name := addressSecretOf(7)
	owner := fx.equipAddressSecret(fx.b, name)
	namePolicyFixture(t, s, allowTestName)
	masked := seedMasked(fx.orgFixture, fx.b)
	var reads []string
	keyReadHook = func(what string) { reads = append(reads, what) }
	t.Cleanup(func() { keyReadHook = nil })
	// ask is every lookup's answer about address, and what it read.
	ask := func(address string) string {
		t.Helper()
		reads = nil
		answers := askRecipientsRaw(t, s, fx.a.ID, address)
		body := fmt.Sprintf(`{"addresses":[%q],"acceptsV6":true}`, address)
		answers += postKeys(s, fx.a.ID, "check", body).Body.String() + postKeys(s, fx.a.ID, "resolve", body).Body.String()
		return strings.ReplaceAll(answers+strings.Join(reads, " "), address, "ADDRESS")
	}
	nobody := ask("nobody@example.test")
	if got := ask(masked); got != nobody {
		t.Fatalf("without a key: %s\nnobody's: %s", got, nobody)
	}

	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 200 || strings.Contains(w.Body.String(), "certificates") {
		t.Fatal(w.Code, w.Body)
	}
	v4, v6 := must1(addresskey.V4(secret, masked)), must1(addresskey.V6(secret, masked))
	shown := func(when string) {
		t.Helper()
		for _, address := range []string{masked, strings.ToUpper(masked), strings.Replace(masked, "@", "+tag@", 1)} {
			if got := askRecipient(t, s, fx.a.ID, "resolve", address, false); !got.Usable || got.SelectedCapability != "pq" || !bytes.Equal(unarmored(t, got.PublicKey), v6.Certificate) {
				t.Errorf("%s, web, %s: %+v", when, address, got)
			}
			if got := askRecipientFromApp(t, s, fx.a.ID, "resolve", address); !got.Usable || got.SelectedCapability != "v4" || !bytes.Equal(unarmored(t, got.PublicKey), v4.Certificate) {
				t.Errorf("%s, app, %s: %+v", when, address, got)
			}
		}
	}
	shown("published")
	// Mail reaches it, but it is no person with a calendar.
	if err := tenancy.SetSendDomains(t.Context(), s.tenancy, []string{"other.test"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if class, err := s.calendarClass(t.Context(), fx.a.ID, masked); err != nil || class != classKrotriNoKey {
		t.Errorf("for a calendar: %q %v", class, err)
	}
	answer := ask(masked)
	for _, own := range append(slices.Clone(owner.PGPKeyring.KeyFingerprints), owner.Username, name, hostedAddress(fx.orgFixture, fx.b.User, "")) {
		if strings.Contains(strings.ToUpper(answer), strings.ToUpper(own)) {
			t.Errorf("the answer about a masked address has its owner's %s", own)
		}
	}

	// What is sealed to it is sent; what is sealed to its owner's key would tie the two together.
	generation := uint64(1)
	armoredV6, armoredV4 := must1(armorCertificate(v6.Certificate)), must1(armorCertificate(v4.Certificate))
	for what, tt := range map[string]struct {
		raw  string
		sent bool
	}{"v6": {fx.sealed(masked, armoredV6), true}, "v4": {fx.sealed(masked, armoredV4), true}, "the owner's": {fx.sealed(masked, owner.PGPPublicKey), false}, "readable": {fx.readable(masked), false}} {
		before := fx.pending()
		w := fx.sendPGP(clientEncryptedSendRequest{Deliveries: []clientEncryptedDelivery{to(masked, tt.raw)}, MaterialGeneration: &generation})
		var job *mailbox.OutboundJob
		if job = fx.queued(w, before); (job != nil) != tt.sent {
			t.Errorf("sealed to %s: %d %s", what, w.Code, w.Body)
		}
	}

	update := func(method, body string) {
		t.Helper()
		if w := fx.call(fx.b, method, "/api/addresses/masked/"+masked, body, nil); w.Code != 200 {
			t.Fatal(method, body, w.Code, w.Body)
		}
	}
	gone := func(when string) {
		t.Helper()
		if got := ask(masked); got != nobody {
			t.Errorf("%s: %s\nnobody's: %s", when, got, nobody)
		}
		if got := fx.addressKeys(fx.b, "?published=1"); len(got.Published) != 0 || len(got.Records) != 1 {
			t.Errorf("%s, the owner's list: %+v", when, got)
		}
	}
	update(http.MethodPut, `{"state":"paused"}`)
	gone("paused")
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 409 {
		t.Error("published while paused:", w.Code, w.Body)
	}
	update(http.MethodPut, `{"state":"active"}`)
	shown("resumed")
	expires := func(at int64) {
		check(fx.orgFixture, config.UpdateUserSettings(s.userSettingsPath(fx.b.ID), func(u *config.UserSettings) error { u.MaskedAddresses[0].ExpiresAt = at; return nil }))
	}
	expires(time.Now().Unix() - 1)
	gone("expired")
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 409 {
		t.Error("published after its end:", w.Code, w.Body)
	}
	expires(0)
	shown("no end")
	update(http.MethodDelete, "")
	gone("deleted")
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 409 {
		t.Error("published after its deletion:", w.Code, w.Body)
	}
}

// Only the address's own certificates are taken, from its owner, for the secret the ring names.
func TestAddressKeyPublishRefusals(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	secret, name := addressSecretOf(7)
	other, otherName := addressSecretOf(8)
	namePolicyFixture(t, fx.srv, allowTestName)
	masked, second := seedMasked(fx.orgFixture, fx.b), seedMasked(fx.orgFixture, fx.b)
	good := addressKeyBody(secret, name, masked)
	if w := fx.publish(fx.b, masked, good); w.Code != 409 {
		t.Error("without a key ring:", w.Code, w.Body)
	}
	owner := fx.equipAddressSecret(fx.b, name)
	fx.equipAddressSecret(fx.other, otherName)
	for what, tt := range map[string]struct {
		m       orgMember
		address string
		body    string
		want    int
	}{
		"a colleague":              {fx.other, masked, addressKeyBody(other, otherName, masked), 404},
		"an address nobody has":    {fx.b, "nobody@example.test", addressKeyBody(secret, name, "nobody@example.test"), 404},
		"the account's address":    {fx.b, hostedAddress(fx.orgFixture, fx.b.User, ""), good, 404},
		"another address's":        {fx.b, masked, addressKeyBody(secret, name, second), 400},
		"another version":          {fx.b, masked, strings.Replace(good, `"v1"`, `"v2"`, 1), 400},
		"no certificates":          {fx.b, masked, `{"version":"v1","secret":"` + name + `"}`, 400},
		"no JSON":                  {fx.b, masked, "x", 400},
		"a lower-case fingerprint": {fx.b, masked, strings.Replace(good, name, strings.ToLower(name), 1), 400},
		"a secret not in the ring": {fx.b, masked, addressKeyBody(other, otherName, masked), 409},
		"the account's own key":    {fx.b, masked, strings.Replace(good, name, strings.ToUpper(owner.PGPFingerprintV6), 1), 409},
	} {
		if w := fx.publish(tt.m, tt.address, tt.body); w.Code != tt.want {
			t.Errorf("%s: %d %s, want %d", what, w.Code, w.Body, tt.want)
		}
	}
	account := string(must1(json.Marshal(map[string]any{"version": "v1", "secret": name, "certificates": addressKeyCertificates{V4: unarmored(t, owner.PGPPublicKey), V6: unarmored(t, owner.PGPPublicKeyV6)}})))
	if w := fx.publish(fx.b, masked, account); w.Code != 400 {
		t.Error("the account's certificates:", w.Code, w.Body)
	}
	if got := fx.addressKeys(fx.b, ""); len(got.Records) != 0 {
		t.Error("recorded after refusals:", got)
	}

	// Again is fine, other certificates for the same secret are not.
	for range 2 {
		if w := fx.publish(fx.b, masked, good); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if w := fx.publish(fx.b, masked, addressKeyBody(other, name, masked)); w.Code != 409 {
		t.Error("another key under the same name:", w.Code, w.Body)
	}

	// A day has twenty new ones.
	st := must1(fx.srv.userStore(fx.b.ID))
	for i := range maskedPerDay - 1 {
		k, _, err := st.PublishedAddressKey(t.Context(), masked)
		check(fx.orgFixture, err)
		k.Address = fmt.Sprintf("old%d@example.test", i)
		check(fx.orgFixture, st.PublishAddressKey(t.Context(), k, 1000))
	}
	if w := fx.publish(fx.b, second, addressKeyBody(secret, name, second)); w.Code != 429 {
		t.Error("the twenty-first of a day:", w.Code, w.Body)
	}
}

// A web session is not enough to publish: whoever has only that can't sign with the account's key.
func TestAddressKeyNeedsTheAccountsSignature(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	secret, name := addressSecretOf(7)
	foreign, _ := addressSecretOf(8)
	fx.equipAddressSecret(fx.b, name)
	fx.equipAddressSecret(fx.other, name)
	namePolicyFixture(t, fx.srv, allowTestName)
	masked, second := seedMasked(fx.orgFixture, fx.b), seedMasked(fx.orgFixture, fx.b)
	theirs, good := addressKeyBody(foreign, name, masked), addressKeyBody(secret, name, masked)
	proofOf := func(address, body string) string {
		var req struct{ Proof string }
		check(fx.orgFixture, json.Unmarshal([]byte(fx.signedAddressKey(fx.signers[fx.b.ID], address, body)), &req))
		return req.Proof
	}
	with := func(body, proof string) string {
		return strings.TrimSuffix(body, "}") + `,"proof":` + string(must1(json.Marshal(proof))) + "}"
	}
	for what, body := range map[string]string{
		"no proof":                      theirs,
		"somebody else's":               fx.signedAddressKey(fx.signers[fx.other.ID], masked, theirs),
		"for the right certificates":    with(theirs, proofOf(masked, good)),
		"for another address":           with(good, proofOf(second, addressKeyBody(secret, name, second))),
		"right certificates, unsigned":  good,
		"right certificates, not armor": with(good, "x"),
	} {
		if w := fx.call(fx.b, http.MethodPut, "/api/addresses/masked/"+masked+"/key", body, nil); w.Code != 403 {
			t.Errorf("%s: %d %s", what, w.Code, w.Body)
		}
	}
	if got := fx.addressKeys(fx.b, "?published=1"); len(got.Records)+len(got.Published) != 0 {
		t.Errorf("recorded: %+v", got)
	}
	if w := fx.publish(fx.b, masked, good); w.Code != 200 {
		t.Error(w.Code, w.Body)
	}
}

// What webmail signs, byte for byte (frontend/src/lib/addressKeyPublisher.test.ts has the same).
func TestAddressKeyProofMessage(t *testing.T) {
	got := string(addressKeyProofMessage(state.AddressKey{Address: "quiet.fox@example.test", Version: "v1", Secret: "ABCD", V4Certificate: []byte{1, 2, 3}, V6Certificate: []byte{4, 5}}))
	want := "kypost-address-key/v1\nquiet.fox@example.test\nABCD\n039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81\n" + fmt.Sprintf("%x", sha256.Sum256([]byte{4, 5}))
	if got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// The owner reads every record without certificates, and with them what senders get now.
func TestAddressKeyList(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	secret, name := addressSecretOf(7)
	fx.equipAddressSecret(fx.b, name)
	namePolicyFixture(t, fx.srv, allowTestName)
	var view addressesView
	check(fx.orgFixture, json.Unmarshal(fx.call(fx.b, http.MethodGet, "/api/addresses", "", nil).Body.Bytes(), &view))
	if !view.AddressKeys || view.MembersCantMail {
		t.Errorf("%+v", view)
	}
	first, second := seedMasked(fx.orgFixture, fx.b), seedMasked(fx.orgFixture, fx.b)
	for _, address := range []string{first, second} {
		if w := fx.publish(fx.b, address, addressKeyBody(secret, name, address)); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	plain := fx.addressKeys(fx.b, "")
	if plain.AddressSecret != name || len(plain.Records) != 2 || plain.Published != nil {
		t.Fatalf("%+v", plain)
	}
	full := fx.addressKeys(fx.b, "?published=1")
	for i, address := range []string{first, second} {
		v4, v6 := must1(addresskey.V4(secret, address)), must1(addresskey.V6(secret, address))
		want := addressKeyRecord{Address: address, Version: "v1", Secret: name,
			V4: addressKeyIDs{fmt.Sprintf("%X", v4.Fingerprint), fmt.Sprintf("%X", v4.Subkey)}, V6: addressKeyIDs{fmt.Sprintf("%X", v6.Fingerprint), fmt.Sprintf("%X", v6.Subkey)}}
		if plain.Records[i] != want {
			t.Errorf("%+v, want %+v", plain.Records[i], want)
		}
		j := slices.IndexFunc(full.Published, func(r addressKeyRecord) bool { return r.Address == address })
		if j < 0 || full.Published[j].Certificates == nil || !bytes.Equal(full.Published[j].Certificates.V4, v4.Certificate) || !bytes.Equal(full.Published[j].Certificates.V6, v6.Certificate) {
			t.Errorf("published for %s: %+v", address, full.Published)
		}
	}
	if got := fx.addressKeys(fx.other, "?published=1"); got.AddressSecret != "" || len(got.Records)+len(got.Published) != 0 {
		t.Errorf("a colleague reads %+v", got)
	}
}

// Webmail refuses an answer of more than MAX_ANSWER_BYTES (frontend/src/lib/addressKeys.ts); the
// longest one this server can give is below it.
func TestLongestAddressKeyListFits(t *testing.T) {
	long := strings.Repeat("F", 64)
	r := addressKeyRecordOf(state.AddressKey{Address: strings.Repeat("&", 254), Version: "v1", Secret: long, V4: long, V4Subkey: long, V6: long, V6Subkey: long})
	if n := (len(must1(json.Marshal(r))) + 1) * state.MaxAddressKeys; n+1000 > 20_000*2_048 {
		t.Errorf("%d bytes", n)
	}
}

// Deleting the account's key deletes the address keys with it, whatever is published meanwhile,
// and a later key starts an empty list.
func TestDeletingTheKeyDeletesAddressKeys(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	s := fx.srv
	secret, name := addressSecretOf(7)
	u := fx.equipAddressSecret(fx.b, name)
	namePolicyFixture(t, s, allowTestName)
	masked, second := seedMasked(fx.orgFixture, fx.b), seedMasked(fx.orgFixture, fx.b)
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	stale := u.PGPRevision - 1
	if _, err := s.clearPGPIdentity(t.Context(), fx.b.ID, &stale); err == nil || len(fx.addressKeys(fx.b, "").Records) != 1 {
		t.Fatal("a refused deletion deleted the address keys:", err)
	}
	var both sync.WaitGroup
	body := addressKeyBody(secret, name, second)
	for range 4 {
		both.Go(func() {
			if w := fx.publish(fx.b, second, body); w.Code != 200 && w.Code != 409 {
				t.Error("during the deletion:", w.Code, w.Body)
			}
		})
	}
	both.Go(func() {
		if _, err := s.clearPGPIdentity(t.Context(), fx.b.ID, &u.PGPRevision); err != nil {
			t.Error(err)
		}
	})
	both.Wait()
	if got := fx.addressKeys(fx.b, "?published=1"); got.AddressSecret != "" || len(got.Records)+len(got.Published) != 0 {
		t.Errorf("after the deletion: %+v", got)
	}
	next, nextName := addressSecretOf(9)
	fx.equipAddressSecret(fx.b, nextName)
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 409 {
		t.Error("the old secret:", w.Code, w.Body)
	}
	if w := fx.publish(fx.b, masked, addressKeyBody(next, nextName, masked)); w.Code != 200 {
		t.Error(w.Code, w.Body)
	}
	if got := fx.addressKeys(fx.b, ""); got.AddressSecret != nextName || len(got.Records) != 1 || got.Records[0].Secret != nextName {
		t.Errorf("after a new key: %+v", got)
	}
}

// Records that can't be deleted with the key are given to nobody, and go with the next sweep, list
// or publishing, which never takes those of a later key.
func TestOwedAddressKeysAreDeletedLater(t *testing.T) {
	e, fx := newSharedRuleFixture(t)
	s, id := fx.srv, fx.b.ID
	namePolicyFixture(t, s, allowTestName)
	masked := seedMasked(fx.orgFixture, fx.b)
	exec := func(sql string) {
		t.Helper()
		if _, err := e.Super.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int64 { return e.Int(t, `SELECT count(*) FROM kypost_user_state.address_keys`) }
	for i, finish := range []func(){
		func() { s.sweepMaskedAddresses(t.Context()) },
		func() {
			if got := fx.addressKeys(fx.b, "?published=1"); got.AddressSecret != "" || len(got.Records)+len(got.Published) != 0 {
				t.Errorf("%+v", got)
			}
		},
		func() {
			next, nextName := addressSecretOf(20)
			fx.equipAddressSecret(fx.b, nextName)
			if w := fx.publish(fx.b, masked, addressKeyBody(next, nextName, masked)); w.Code != 200 {
				t.Fatal(w.Code, w.Body)
			}
			s.sweepMaskedAddresses(t.Context())
			if got := fx.addressKeys(fx.b, ""); len(got.Records) != 1 || got.Records[0].Secret != nextName {
				t.Errorf("with a later key: %+v", got)
			}
			exec(`DELETE FROM kypost_user_state.address_keys`)
		},
	} {
		secret, name := addressSecretOf(byte(7 + i))
		u := fx.equipAddressSecret(fx.b, name)
		if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 200 {
			t.Fatal(i, w.Code, w.Body)
		}
		exec(`REVOKE DELETE ON kypost_user_state.address_keys FROM kypost`)
		cleared, err := s.clearPGPIdentity(t.Context(), id, &u.PGPRevision)
		if err != nil || cleared.PGPKeyring != nil || count() != 1 {
			t.Fatal(i, err, count())
		}
		if w := fx.call(fx.b, http.MethodGet, "/api/addresses/keys", "", nil); w.Code != 503 {
			t.Error(i, w.Code, w.Body)
		}
		if rk := must1(s.internalKeys(t.Context(), fx.a.ID, []string{masked}, true))[masked]; rk.Usable || rk.Armored != "" {
			t.Errorf("%d: %+v", i, rk)
		}
		exec(`GRANT DELETE ON kypost_user_state.address_keys TO kypost`)
		finish()
		if count() != 0 || must1(s.users.Get(id)).AddressKeysOwed {
			t.Errorf("%d: %d records left", i, count())
		}
	}
}

// A published key of a secret the ring doesn't name isn't given to anyone.
func TestAddressKeyOfAnotherSecretIsNoKey(t *testing.T) {
	_, fx := newSharedRuleFixture(t)
	_, name := addressSecretOf(7)
	old, oldName := addressSecretOf(8)
	fx.equipAddressSecret(fx.b, name)
	namePolicyFixture(t, fx.srv, allowTestName)
	masked := seedMasked(fx.orgFixture, fx.b)
	var req struct{ Certificates addressKeyCertificates }
	check(fx.orgFixture, json.Unmarshal([]byte(addressKeyBody(old, oldName, masked)), &req))
	k := must1(addressKeyOf(masked, "v1", oldName, req.Certificates))
	check(fx.orgFixture, must1(fx.srv.userStore(fx.b.ID)).PublishAddressKey(t.Context(), k, 20))
	keys := must1(fx.srv.internalKeys(t.Context(), fx.a.ID, []string{masked}, true))
	if rk := keys[masked]; rk.Usable || rk.Armored != "" {
		t.Errorf("%+v", slices.Collect(maps.Values(keys)))
	}
}

// A database of the old layout keeps no address keys, and says so.
func TestAddressKeysNeedTheSharedLayout(t *testing.T) {
	fx := newRuleFixture(t)
	secret, name := addressSecretOf(7)
	fx.equipAddressSecret(fx.b, name)
	namePolicyFixture(t, fx.srv, allowTestName)
	masked := seedMasked(fx.orgFixture, fx.b)
	if w := fx.publish(fx.b, masked, addressKeyBody(secret, name, masked)); w.Code != 409 || !strings.Contains(w.Body.String(), "can't keep") {
		t.Error(w.Code, w.Body)
	}
	if got := fx.addressKeys(fx.b, "?published=1"); got.AddressSecret != name || len(got.Records)+len(got.Published) != 0 {
		t.Errorf("%+v", got)
	}
	var view addressesView
	check(fx.orgFixture, json.Unmarshal(fx.call(fx.b, http.MethodGet, "/api/addresses", "", nil).Body.Bytes(), &view))
	if view.AddressKeys || !view.MembersCantMail {
		t.Errorf("%+v", view)
	}
}
