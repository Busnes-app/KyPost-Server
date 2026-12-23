//go:build linux

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// signInRing gives a converted account its v6 key, sealed the way native sign-in opens it.
func signInRing(t *testing.T, srv *Server, wrapped string) (users.User, func([]byte) (string, error)) {
	t.Helper()
	u := convertedUser(t, srv)
	pq, sign, err := pgpmailtest.GenerateV6Signer("Ring", "ring@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	info, err := pgpmail.InspectPQCKey(pq)
	if err != nil {
		t.Fatal(err)
	}
	u, err = srv.users.CommitPGPKeyring(context.Background(), u.ID, users.PGPKeyringUpdate{
		ExpectedRevision: u.PGPRevision, MaterialGeneration: 2, PublicKeyV6: pq, PublicKey: u.PGPPublicKey, Source: "generated",
		PrimaryFingerprints: append([]string{info.Fingerprint}, u.PGPKeyring.PrimaryFingerprints...),
		KeyFingerprints:     append(append([]string{}, info.KeyFingerprints...), u.PGPKeyring.KeyFingerprints...),
		PasswordEnvelope:    wrapped, RecoveryEnvelope: `{"v":2,"recovery":"ring"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u, sign
}

// signInPhone adds a phone the way the native exchange does; PR B adds the iPhone's own route.
func signInPhone(t *testing.T, srv *Server, userID, id, platform string) func(*http.Request) {
	t.Helper()
	hash, err := users.HashPassword(context.Background(), "secret-"+id)
	if err != nil {
		t.Fatal(err)
	}
	store, err := srv.userStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddNativeSignInDevice(state.NativeDevice{DeviceID: id, Platform: platform, UserID: userID, SecretHash: hash}); err != nil {
		t.Fatal(err)
	}
	return func(r *http.Request) { setDeviceHeaders(r, id, "secret-"+id) }
}

// signInMessage is written out here on purpose: the iPhone app signs these exact bytes.
func signInMessage(deviceID string, generation uint64, fingerprint string) []byte {
	return []byte(fmt.Sprintf("kypost-signin-keys/v1\n%s\n%d\n%s", deviceID, generation, strings.ToUpper(fingerprint)))
}

func signInAck(t *testing.T, u users.User, sign func([]byte) (string, error)) map[string]any {
	t.Helper()
	proof, err := sign(signInMessage("phone", u.PGPKeyring.MaterialGeneration, u.PGPFingerprint))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"encryptionEnrolled": true, "envelopeVersion": 6, "materialGeneration": u.PGPKeyring.MaterialGeneration,
		"fingerprint": u.PGPFingerprint, "openpgp": []string{"v4", "v6", "rfc9980"}, "proof": proof}
}

func expectV6Ready(t *testing.T, srv *Server, userID string, want bool) {
	t.Helper()
	u, err := srv.users.Get(userID)
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.pgpV6Ready(u); got != want {
		t.Fatalf("v6Ready = %v, want %v", got, want)
	}
}

// An iPhone that opened the account's own copy at sign-in says so; nothing else about it is trusted.
func TestIPhoneConfirmsItsSignInKeys(t *testing.T) {
	const path = "/api/pgp/device/enrollment-state"
	for name, tc := range map[string]struct {
		platform, wrapped string
		paired, madeKeys  bool
		signs             string // the phone and ring its proof names, if not its own
		generation        uint64
		change            func(body map[string]any)
		want              int
	}{
		"confirms":                   {want: http.StatusOK},
		"android":                    {platform: "android", want: http.StatusConflict},
		"android that made the keys": {platform: "android", madeKeys: true, want: http.StatusOK},
		"and proves nothing": {platform: "android", madeKeys: true, change: func(b map[string]any) { delete(b, "proof") },
			want: http.StatusConflict},
		"password copy":    {wrapped: `{"v":2,"password":"ring"}`, want: http.StatusConflict},
		"broken copy":      {wrapped: keyringEnvelopePrefix + "AQ==", want: http.StatusConflict},
		"paired by QR":     {paired: true, want: http.StatusConflict},
		"other generation": {change: func(b map[string]any) { b["materialGeneration"] = 1 }, want: http.StatusConflict},
		"other key":        {change: func(b map[string]any) { b["fingerprint"] = signInOtherFP }, want: http.StatusConflict},
		"older envelope":   {change: func(b map[string]any) { b["envelopeVersion"] = 5 }, want: http.StatusConflict},
		"no v6":            {change: func(b map[string]any) { b["openpgp"] = []string{"v4", "rfc9980"} }, want: http.StatusConflict},
		"no rfc9980":       {change: func(b map[string]any) { b["openpgp"] = []string{"v4", "v6"} }, want: http.StatusConflict},
		"codecs left out":  {change: func(b map[string]any) { delete(b, "openpgp") }, want: http.StatusConflict},
		"no proof":         {change: func(b map[string]any) { delete(b, "proof") }, want: http.StatusConflict},
		"broken proof":     {change: func(b map[string]any) { b["proof"] = "x" }, want: http.StatusConflict},
		"own key's proof": {change: func(b map[string]any) {
			_, own, err := pgpmailtest.GenerateV6Signer("Thief", "ring@example.invalid")
			if err != nil {
				t.Fatal(err)
			}
			b["proof"], _ = own(signInMessage("phone", 2, b["fingerprint"].(string)))
		}, want: http.StatusConflict},
		"another phone's proof": {signs: "other", generation: 2, want: http.StatusConflict},
		"an older ring's proof": {signs: "phone", generation: 1, want: http.StatusConflict},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t)
			if tc.platform == "" {
				tc.platform = "ios"
			}
			if tc.wrapped == "" {
				tc.wrapped = keyringEnvelope()
			}
			u, sign := signInRing(t, srv, tc.wrapped)
			auth := signInPhone(t, srv, u.ID, "phone", tc.platform)
			if tc.paired {
				store, err := srv.userStore(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				d := deviceByID(t, srv, u.ID, "phone")
				if _, err := store.RemoveNativeDevice("phone"); err != nil {
					t.Fatal(err)
				}
				if err := store.UpsertNativeDeviceByID(d); err != nil {
					t.Fatal(err)
				}
			}
			if tc.madeKeys {
				store, err := srv.userStore(u.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.NativeSignInMayHoldKeys("phone"); err != nil {
					t.Fatal(err)
				}
				expectV6Ready(t, srv, u.ID, false)
			}
			before := deviceByID(t, srv, u.ID, "phone")
			body := signInAck(t, u, sign)
			if tc.change != nil {
				tc.change(body)
			}
			if tc.signs != "" {
				proof, err := sign(signInMessage(tc.signs, tc.generation, u.PGPFingerprint))
				if err != nil {
					t.Fatal(err)
				}
				body["proof"] = proof
			}
			if rec := deviceJSON(t, srv, auth, http.MethodPost, path, body); rec.Code != tc.want {
				t.Fatal(rec.Code, rec.Body.String())
			}
			d := deviceByID(t, srv, u.ID, "phone")
			if tc.want != http.StatusOK {
				if d.NativeSignIn != before.NativeSignIn || d.EncryptionEnrolled || d.EnrolledVersion != 0 {
					t.Fatalf("a refused report changed the phone: %+v", d)
				}
				generation := uint64(2)
				if srv.requireCurrentGeneration(httptest.NewRecorder(), AuthContext{UserID: u.ID, DeviceID: "phone"}, &generation, u) {
					t.Fatal("a refused report opened PGP sends")
				}
				return
			}
			if d.NativeSignIn != state.NativeSignInOwnKeys || !d.EncryptionEnrolled || d.EnrolledVersion != 6 || d.EnrolledGeneration != 2 {
				t.Fatalf("not recorded: %+v", d)
			}
			expectV6Ready(t, srv, u.ID, true)
			// What a stolen credential would be after: until then the phone cannot send.
			ac, generation := AuthContext{UserID: u.ID, DeviceID: "phone"}, uint64(2)
			if rec := httptest.NewRecorder(); !srv.requireCurrentGeneration(rec, ac, &generation, u) {
				t.Fatal("a confirmed phone cannot send", rec.Code, rec.Body.String())
			}
			// The owner takes the copy back: the phone counts, and cannot vouch for itself again.
			if rec := sessionJSON(t, srv, u.ID, http.MethodDelete, "/api/pgp/identity/envelope/device:phone", map[string]any{"expectedRevision": u.PGPRevision, "authSecret": deliveryAuth}); rec.Code != http.StatusOK {
				t.Fatal(rec.Code, rec.Body.String())
			}
			expectV6Ready(t, srv, u.ID, false)
			if rec := deviceJSON(t, srv, auth, http.MethodPost, path, signInAck(t, u, sign)); rec.Code != http.StatusConflict {
				t.Fatal("re-opened its own gate", rec.Code, rec.Body.String())
			}
			expectV6Ready(t, srv, u.ID, false)
		})
	}
}

// A phone counts as a holder of the keys it makes from before the write. A write that changed
// nothing leaves it as it was, whatever another one by the same phone does meanwhile.
func TestAPhoneThatMakesTheKeys(t *testing.T) {
	failed := errors.New("write failed")
	type setup struct {
		srv   *Server
		u     users.User
		store *state.Store
		make  func(changes, fails bool, during func()) // one key write by the phone
		is    func(state.NativeSignInKeys)
	}
	run := func(name string, fn func(t *testing.T, s setup)) {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(t)
			u, _ := signInRing(t, srv, keyringEnvelope())
			signInPhone(t, srv, u.ID, "phone", "android")
			store, err := srv.userStore(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { keyWriteFailedHook = nil })
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r = r.WithContext(context.WithValue(r.Context(), nativeSetupDeviceKey{}, "phone"))
			fn(t, setup{srv, u, store, func(changes, fails bool, during func()) {
				t.Helper()
				_, err := srv.writeAccountKeys(r, u, func() (users.User, error) {
					expectV6Ready(t, srv, u.ID, false)
					if during != nil {
						during()
					}
					if changes {
						growRing(t, srv, u)
					}
					if fails {
						return users.User{}, failed
					}
					return u, nil
				})
				if fails != errors.Is(err, failed) {
					t.Fatal(err)
				}
			}, func(want state.NativeSignInKeys) {
				t.Helper()
				if d := deviceByID(t, srv, u.ID, "phone"); d.NativeSignIn != want {
					t.Fatalf("native_signin = %d, want %d", d.NativeSignIn, want)
				}
			}})
		})
	}
	const noKeys, mayHold = state.NativeSignInNoKeys, state.NativeSignInMayHoldKeys
	run("written", func(t *testing.T, s setup) { s.make(true, false, nil); s.is(mayHold) })
	run("failed", func(t *testing.T, s setup) { s.make(false, true, nil); s.is(noKeys) })
	run("failed after it was written", func(t *testing.T, s setup) {
		s.make(true, true, nil)
		s.is(-1)
		expectV6Ready(t, s.srv, s.u.ID, false)
	})
	run("failed, but it held keys", func(t *testing.T, s setup) {
		if err := s.store.NativeSignInMayHoldKeys("phone"); err != nil {
			t.Fatal(err)
		}
		s.make(false, true, nil)
		s.is(mayHold)
	})
	run("another write finishes after the failed one read the account", func(t *testing.T, s setup) {
		keyWriteFailedHook = func() { keyWriteFailedHook = nil; s.make(true, false, nil); s.is(mayHold) }
		s.make(false, true, nil)
		s.is(mayHold)
	})
	run("another write fails while this one runs", func(t *testing.T, s setup) {
		s.make(true, false, func() { s.make(false, true, nil); s.is(-1) })
		s.is(mayHold)
	})
	run("both fail", func(t *testing.T, s setup) {
		s.make(false, true, func() { s.make(false, true, nil) })
		s.is(noKeys)
	})
	run("handed a copy while a write fails", func(t *testing.T, s setup) {
		d := deviceByID(t, s.srv, s.u.ID, "phone")
		if _, err := s.store.RemoveNativeDevice("phone"); err != nil {
			t.Fatal(err)
		}
		d.Platform = "ios"
		if err := s.store.AddNativeSignInDevice(d); err != nil {
			t.Fatal(err)
		}
		s.make(false, true, func() {
			if _, ok := s.srv.beforeServingWrappedKey(httptest.NewRecorder(), AuthContext{UserID: s.u.ID, DeviceID: "phone"}, s.u); !ok {
				t.Fatal("not served")
			}
		})
		s.is(mayHold)
	})
}

// The account gets a new ring while the phone's report is on its way in.
func TestIPhoneConfirmationOfAReplacedRingIsRefused(t *testing.T) {
	srv := newTestServer(t)
	u, sign := signInRing(t, srv, keyringEnvelope())
	auth := signInPhone(t, srv, u.ID, "phone", "ios")
	enrollmentConfirmedHook = func() { growRing(t, srv, u) }
	t.Cleanup(func() { enrollmentConfirmedHook = nil })
	rec := deviceJSON(t, srv, auth, http.MethodPost, "/api/pgp/device/enrollment-state", signInAck(t, u, sign))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"materialGeneration":3`) {
		t.Fatal(rec.Code, rec.Body.String())
	}
}

// growRing adds an older key to the ring of a generation 2 account.
func growRing(t *testing.T, srv *Server, u users.User) {
	t.Helper()
	older := strings.Repeat("AB", 20)
	if _, err := srv.users.CommitPGPKeyring(context.Background(), u.ID, users.PGPKeyringUpdate{
		ExpectedRevision: u.PGPRevision, MaterialGeneration: 3, PublicKey: u.PGPPublicKey, Source: "generated",
		PrimaryFingerprints: append([]string{older}, u.PGPKeyring.PrimaryFingerprints...),
		KeyFingerprints:     append([]string{older}, u.PGPKeyring.KeyFingerprints...),
		PasswordEnvelope:    keyringEnvelope(), RecoveryEnvelope: `{"v":2,"recovery":"ring"}`,
	}); err != nil {
		t.Error(err)
	}
}

// An iPhone may open the copy it was handed and say nothing. It counts from that moment, so a key
// change before it confirms does not send it mail it cannot open.
func TestIPhoneCountsOnceItWasHandedItsKeys(t *testing.T) {
	for _, path := range []string{"/api/pgp/bootstrap", "/api/pgp/identity/wrapped"} {
		for name, tc := range map[string]struct {
			platform, wrapped string
			want              state.NativeSignInKeys
		}{
			"iPhone":                       {"ios", keyringEnvelope(), state.NativeSignInMayHoldKeys},
			"Android":                      {"android", keyringEnvelope(), state.NativeSignInNoKeys},
			"no copy its sign-in can open": {"ios", `{"v":2,"password":"ring"}`, state.NativeSignInNoKeys},
		} {
			t.Run(name+" "+path, func(t *testing.T) {
				srv := newTestServer(t)
				u, _ := signInRing(t, srv, tc.wrapped)
				auth := signInPhone(t, srv, u.ID, "phone", tc.platform)
				expectV6Ready(t, srv, u.ID, true)
				rec := deviceJSON(t, srv, auth, http.MethodGet, path, nil)
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"materialGeneration":2`) {
					t.Fatal(rec.Code, rec.Body.String())
				}
				if d := deviceByID(t, srv, u.ID, "phone"); d.NativeSignIn != tc.want {
					t.Fatalf("native_signin = %d, want %d", d.NativeSignIn, tc.want)
				}
				counts := tc.want == state.NativeSignInMayHoldKeys
				expectV6Ready(t, srv, u.ID, !counts)
				growRing(t, srv, u)
				expectV6Ready(t, srv, u.ID, !counts)
			})
		}
	}
}

const signInOtherFP = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

// An Android phone holds nothing back until its mail keys are on the way.
func TestAndroidSignInThenEnrollment(t *testing.T) {
	srv := newTestServer(t)
	u, sign := signInRing(t, srv, keyringEnvelope())
	expectV6Ready(t, srv, u.ID, true)
	auth := signInPhone(t, srv, u.ID, "phone", "android")
	expectV6Ready(t, srv, u.ID, true)

	key, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(key.Public().Bytes())
	if rec := deviceJSON(t, srv, auth, http.MethodPost, "/api/pgp/device/enrollment-key", map[string]any{"publicKey": publicKey, "envelopeVersions": []int{4, 5, 6}, "openpgp": []string{"v4", "v6", "rfc9980"}}); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	expectV6Ready(t, srv, u.ID, true)

	sealed, err := xwing.Seal(key.Public(), []byte("kypost-device-envelope/v6"), nil, []byte("public test payload"))
	if err != nil {
		t.Fatal(err)
	}
	envelope, _ := json.Marshal(map[string]any{"v": 6, "alg": "HPKE-Base-XWing-SHA256-A256GCM", "enc": base64.StdEncoding.EncodeToString(sealed[1:1121]), "ct": base64.StdEncoding.EncodeToString(sealed[1121:])})
	if rec := sessionJSON(t, srv, u.ID, http.MethodPut, "/api/pgp/identity/envelope/device:phone", map[string]any{"envelope": string(envelope), "expectedRevision": u.PGPRevision, "expectedFingerprint": u.PGPFingerprint, "enrollmentPublicKey": publicKey, "materialGeneration": 2, "authSecret": deliveryAuth}); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if d := deviceByID(t, srv, u.ID, "phone"); d.NativeSignIn != state.NativeSignInNone {
		t.Fatal("still marked as without keys after a delivery")
	}
	expectV6Ready(t, srv, u.ID, false)
	if rec := deviceJSON(t, srv, auth, http.MethodPost, "/api/pgp/device/enrollment-state", signInAck(t, u, sign)); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	expectV6Ready(t, srv, u.ID, true)
}

// The mark comes from the native exchange alone and never leaves the server.
func TestOnlyTheNativeExchangeMarksAPhone(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	ex, rec := nativeStartAndExchange(t, srv, idp, hostedClaims(true), testKeyringPK(t), "198.51.100.10:1234")
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if d := deviceByID(t, srv, u.ID, ex.DeviceID); d.NativeSignIn != state.NativeSignInNoKeys {
		t.Fatalf("native_signin = %d after the exchange", d.NativeSignIn)
	}
	raw, err := json.Marshal(deviceByID(t, srv, u.ID, ex.DeviceID))
	var out map[string]any
	if err != nil || json.Unmarshal(raw, &out) != nil {
		t.Fatal(err)
	}
	for key := range out {
		if key == "nativeSignIn" || key == "NativeSignIn" || key == "native_signin" {
			t.Fatal("the mark is in the device's JSON")
		}
	}

	for _, direct := range []bool{false, true} {
		id, _, w := registerDeviceID(t, srv, u, "", "", "tok", direct)
		if !direct && w.Code == http.StatusAccepted {
			stampSessionStepUp(srv, u.ID, time.Now())
			w = sessionJSON(t, srv, u.ID, http.MethodPost, "/api/notifications/native/pending/"+id+"/approve", nil)
		}
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body.String())
		}
		if d := deviceByID(t, srv, u.ID, id); d.NativeSignIn != state.NativeSignInNone {
			t.Fatalf("direct=%v: pairing marked the phone %d", direct, d.NativeSignIn)
		}
	}
}
