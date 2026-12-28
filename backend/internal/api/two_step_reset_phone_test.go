package api

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// resetTwoStep sends KyIdentity's update that somebody's two-step sign-in was reset.
func resetTwoStep(t *testing.T, srv *Server, sub string, revision int) {
	t.Helper()
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", fmt.Sprintf("reset-%s-%d", sub, revision), revision, orgUser(sub, orgA, true)))
}

// qrTwin pairs a phone under id with the sign-in of p, as one paired by a code from a
// signed-in browser carries it.
func qrTwin(t *testing.T, srv *Server, userID string, p phone, id string) phone {
	t.Helper()
	store, err := srv.userStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok, err := store.GetNativeDevice(p.id)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	twin := phone{id: id}
	if twin.secret, err = randomToken(24); err != nil {
		t.Fatal(err)
	}
	dev.DeviceID, dev.PushToken, dev.SecretHash = id, "", users.HashDeviceSecret(twin.secret)
	if err := store.UpsertNativeDeviceByID(dev); err != nil {
		t.Fatal(err)
	}
	srv.userMu.Lock()
	srv.deviceIndex[id] = userID
	srv.userMu.Unlock()
	return twin
}

// A two-step reset ends every sign-in, and KyIdentity tells it twice: with the person's update
// and with a logout. In whichever order they come, once or again, the phones are asked to sign
// in again, also one that was switched off all the time. If the person is disabled or deleted, or
// that sign-in revoked, afterwards, every one of them hears that it was revoked (erased:
// TestTwoStepResetThenErased).
func TestTwoStepResetAsksPhonesToSignInAgain(t *testing.T) {
	reset, logout := "reset", "logout"
	gone := map[string]func(*testing.T, *Server, *ssotest.IdP, int){
		"disabled": func(t *testing.T, srv *Server, _ *ssotest.IdP, revision int) {
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "off", revision, orgUser("alice", orgA, false)))
		},
		"deleted": func(t *testing.T, srv *Server, _ *ssotest.IdP, revision int) {
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.deleted", "gone", revision, orgUser("alice", orgA, false)))
		},
		"sign-in revoked": func(t *testing.T, srv *Server, idp *ssotest.IdP, _ int) {
			if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, ""); code != http.StatusOK {
				t.Fatalf("logout without a reason: %d", code)
			}
		},
	}
	for _, order := range [][]string{{reset}, {logout}, {reset, logout}, {logout, reset}, {reset, reset, logout, logout}, {logout, logout, reset, reset}} {
		for after, end := range gone {
			t.Run(strings.Join(order, " ")+", then "+after, func(t *testing.T) {
				srv, idp, db := nativeMultiSSOServer(t)
				alice := provisionMember(t, srv, db, "alice", orgA)
				asks, off := signedInPhone(t, srv, idp, "sid-phone"), signedInPhone(t, srv, idp, "sid-phone")
				paired := qrTwin(t, srv, alice.ID, asks, "qr-phone")
				seedAgentToken(t, srv, alice.ID, state.AgentScopeRead, time.Now())
				other := srv
				if dbbackend.Postgres() { // the phones ask a server that did none of it
					other = anotherServer(t, srv, db)
				}
				revision := 1
				for _, message := range order {
					if message == logout {
						if code := backchannelLogout(t, srv, idp, "alice", "sid-phone", orgA, "sign_in_again"); code != http.StatusOK {
							t.Fatalf("logout: %d", code)
						}
					} else {
						revision++
						resetTwoStep(t, srv, "alice", revision)
					}
					for name, p := range map[string]phone{"signed in": asks, "QR-paired": paired} {
						expectPhone(t, other, name+" after "+message, p, http.StatusUnauthorized, "session_expired")
					}
				}
				devicesLeft(t, srv, alice.ID, 0)
				if revision > 1 {
					if tokens, err := srv.globalStore.AgentTokens(t.Context(), alice.ID); err != nil || len(tokens) != 0 {
						t.Fatal("agent tokens left", tokens, err)
					}
				}
				end(t, srv, idp, revision+1)
				for name, p := range map[string]phone{"signed in": asks, "switched off": off, "QR-paired": paired} {
					expectPhone(t, other, name+" once "+after, p, http.StatusUnauthorized, "device_revoked")
				}
			})
		}
	}
}

// What a phone was told for good stays: a reset afterwards does not take it back, neither for
// the person's phones that were signed out nor for all of them once the person was disabled.
func TestTwoStepResetTakesNoRevocationBack(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	signedOut, kept := signedInPhone(t, srv, idp, "sid-out"), signedInPhone(t, srv, idp, "sid-kept")
	if code := backchannelLogout(t, srv, idp, "alice", "sid-out", orgA, ""); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	resetTwoStep(t, srv, "alice", 2)
	expectPhone(t, srv, "signed out, then reset", signedOut, http.StatusUnauthorized, "device_revoked")
	expectPhone(t, srv, "reset", kept, http.StatusUnauthorized, "session_expired")

	bob := provisionMember(t, srv, db, "bob", orgA)
	left := qrTwinOf(t, srv, bob, "bobs-phone")
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "bob-off", 2, orgUser("bob", orgA, false)))
	expectPhone(t, srv, "disabled", left, http.StatusUnauthorized, "device_revoked")
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "bob-on", 3, orgUser("bob", orgA, true)))
	resetTwoStep(t, srv, "bob", 4)
	expectPhone(t, srv, "disabled, back again, then reset", left, http.StatusUnauthorized, "device_revoked")

	// Reset while disabled: the access is gone, whatever the message is called.
	carol := provisionMember(t, srv, db, "carol", orgA)
	hers := qrTwinOf(t, srv, carol, "carols-phone")
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", "carol-off", 2, orgUser("carol", orgA, false)))
	expectPhone(t, srv, "reset and disabled in one", hers, http.StatusUnauthorized, "device_revoked")
}

// A phone is lost and the password is changed first, so its sign-in has only ended. When the
// sign-in is then revoked, KyIdentity names it again, now without a reason: every phone of that
// sign-in hears that it was revoked, also one switched off all the time, and none is told
// anything else afterwards. The person's other phones and the one signed in since are left alone.
func TestLostPhoneIsRevokedAfterItsSignInEnded(t *testing.T) {
	logout := func(t *testing.T, srv *Server, idp *ssotest.IdP, sid, reason string, want int) {
		t.Helper()
		if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, reason); code != want {
			t.Fatalf("logout of %s, reason %q: %d, want %d", sid, reason, code, want)
		}
	}
	for name, end := range map[string]func(*testing.T, *Server, *ssotest.IdP){
		"by a logout": func(t *testing.T, srv *Server, idp *ssotest.IdP) {
			logout(t, srv, idp, "sid-lost", "sign_in_again", http.StatusOK)
			logout(t, srv, idp, "sid-other", "sign_in_again", http.StatusOK)
		},
		"by a reset": func(t *testing.T, srv *Server, _ *ssotest.IdP) { resetTwoStep(t, srv, "alice", 2) },
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			lost, off, other := signedInPhone(t, srv, idp, "sid-lost"), signedInPhone(t, srv, idp, "sid-lost"), signedInPhone(t, srv, idp, "sid-other")
			paired := qrTwin(t, srv, alice.ID, lost, "qr-phone")
			asked := srv
			if dbbackend.Postgres() { // the phones ask a server that did none of it
				asked = anotherServer(t, srv, db)
			}
			end(t, srv, idp)
			for what, p := range map[string]phone{"lost": lost, "QR-paired": paired, "other": other} {
				expectPhone(t, asked, what+", ended", p, http.StatusUnauthorized, "session_expired")
			}
			again := qrTwinOf(t, srv, alice, "again")

			// While that can't be stored the logout is refused, so that KyIdentity sends it again.
			root := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
			for i, step := range []string{`ALTER TABLE revoked_native_devices RENAME TO away`, `ALTER TABLE away RENAME TO revoked_native_devices`} {
				if _, err := root.Exec(step); err != nil {
					t.Fatal(err)
				}
				logout(t, srv, idp, "sid-lost", "", []int{http.StatusServiceUnavailable, http.StatusOK}[i])
			}
			revoked := func(when string) {
				t.Helper()
				for what, p := range map[string]phone{"lost": lost, "switched off": off, "QR-paired": paired} {
					expectPhone(t, asked, what+", "+when, p, http.StatusUnauthorized, "device_revoked")
				}
			}
			revoked("revoked")
			expectPhone(t, asked, "other sign-in", other, http.StatusUnauthorized, "session_expired")
			if code, reason := phoneAnswer(t, asked, again); code != http.StatusOK {
				t.Fatalf("signed in since: %d %q", code, reason)
			}
			logout(t, srv, idp, "sid-lost", "sign_in_again", http.StatusOK)
			resetTwoStep(t, srv, "alice", 3)
			revoked("then ended again")
		})
	}
}

// The other order: revoked first, the password changed afterwards.
func TestRevokedPhoneStaysRevokedWhenThePasswordChanges(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	p := signedInPhone(t, srv, idp, "sid-lost")
	for _, reason := range []string{"", "sign_in_again"} {
		if code := backchannelLogout(t, srv, idp, "alice", "sid-lost", orgA, reason); code != http.StatusOK {
			t.Fatalf("logout, reason %q: %d", reason, code)
		}
		expectPhone(t, srv, "after reason "+reason, p, http.StatusUnauthorized, "device_revoked")
	}
}

// A reason this version doesn't know counts as none: the phone is revoked, whether it was still
// signed in or had only ended.
func TestLogoutWithAnUnknownReasonRevokes(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	for sid, reasons := range map[string][]string{"sid-live": {"access_revoked"}, "sid-ended": {"sign_in_again", "access_revoked"}} {
		p := signedInPhone(t, srv, idp, sid)
		for _, reason := range reasons {
			if code := backchannelLogout(t, srv, idp, "alice", sid, orgA, reason); code != http.StatusOK {
				t.Fatalf("%s, reason %q: %d", sid, reason, code)
			}
		}
		expectPhone(t, srv, sid, p, http.StatusUnauthorized, "device_revoked")
	}
}

// qrTwinOf pairs a phone of u with a sign-in of its own.
func qrTwinOf(t *testing.T, srv *Server, u users.User, id string) phone {
	t.Helper()
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	dev := state.NativeDevice{DeviceID: id + "-first", Platform: "android", UserID: u.ID, SecretHash: users.HashDeviceSecret("first"),
		SSOIssuer: srv.ssoStore.Load().IssuerURL, SSOClientID: srv.ssoStore.Load().ClientID, SSOSubject: u.SSOSub, SSOSID: "sid-" + id, SSOIssuedAt: now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(), HardExpiresAt: now.Add(time.Hour).Unix(), RegisteredAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)}
	if err := store.UpsertNativeDeviceByID(dev); err != nil {
		t.Fatal(err)
	}
	p := qrTwin(t, srv, u.ID, phone{id: dev.DeviceID}, id)
	if code, reason := phoneAnswer(t, srv, p); code != http.StatusOK {
		t.Fatalf("paired: %d %q", code, reason)
	}
	return p
}

// A phone that was removed and then paired again under the same ID is another credential: its
// earlier removal doesn't make a later reset erase what it has fetched since.
func TestTwoStepResetOfAPhonePairedAgain(t *testing.T) {
	srv, _, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	removed := qrTwinOf(t, srv, alice, "same-id")
	if err := srv.revokeUserDevices(t.Context(), alice.ID, accessEnded, nil); err != nil {
		t.Fatal(err)
	}
	expectPhone(t, srv, "removed", removed, http.StatusUnauthorized, "device_revoked")
	again := qrTwinOf(t, srv, alice, "same-id")
	resetTwoStep(t, srv, "alice", 2)
	expectPhone(t, srv, "paired again, then reset", again, http.StatusUnauthorized, "session_expired")
	plainAnswer(t, srv, removed)
}

// A reset whose reason can't be stored ends no phone; sent again, it ends them as expired.
func TestTwoStepResetIsFinishedByTheNextDelivery(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := signedInPhone(t, srv, idp, "sid-phone")
	repair := breakTombstoneWrites(t, srv)
	if w := postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, orgUser("alice", orgA, true)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("while why cannot be stored: %d %s", w.Code, w.Body)
	}
	devicesLeft(t, srv, alice.ID, 1)
	repair()
	for range 2 {
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, orgUser("alice", orgA, true)))
		expectPhone(t, srv, "sent again", p, http.StatusUnauthorized, "session_expired")
	}
	devicesLeft(t, srv, alice.ID, 0)
}

// Mail's own clean-up of a person's credentials, which a new password here runs on a
// self-hosted server, ends a phone that has a sign-in the same way. (Hosted Mail has no
// passwords of its own; a new one at KyIdentity arrives as a logout.)
func TestOwnCleanUpAsksASignedInPhoneToSignIn(t *testing.T) {
	srv, _, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	p := qrTwinOf(t, srv, alice, "phone")
	if err := srv.revokeAllUserCredentials(alice); err != nil {
		t.Fatal(err)
	}
	expectPhone(t, srv, "reset", p, http.StatusUnauthorized, "session_expired")
	devicesLeft(t, srv, alice.ID, 0)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "off", 2, orgUser("alice", orgA, false)))
	expectPhone(t, srv, "disabled afterwards", p, http.StatusUnauthorized, "device_revoked")
}
