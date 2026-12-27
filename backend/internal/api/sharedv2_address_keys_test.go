package api

import (
	"net/http"
	"testing"
)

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
