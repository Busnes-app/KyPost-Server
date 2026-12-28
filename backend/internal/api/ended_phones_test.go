package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The record of a phone whose sign-in had only ended is running out when its person is
// disabled. It starts again, so that the phone still hears that; if that can't be stored, the
// message is refused and comes again. The phone is not revoked for good by it: once the person
// has their access back it only has to sign in, whether or not it asked meanwhile.
func TestDisablingRestartsTheRecordOfAnEndedPhone(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	asks, off := signedInPhone(t, srv, idp, "sid-1"), signedInPhone(t, srv, idp, "sid-2")
	resetTwoStep(t, srv, "alice", 2)
	root := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
	const day = 24 * time.Hour
	now := time.Now()
	if _, err := root.Exec(`UPDATE revoked_native_devices SET revoked_at = ?, expires_at = ?`, now.Add(-98*day).Unix(), now.Add(2*day).Unix()); err != nil {
		t.Fatal(err)
	}
	until := func(want time.Time) {
		t.Helper()
		var first, last int64
		if err := root.QueryRow(`SELECT MIN(expires_at), MAX(expires_at) FROM revoked_native_devices`).Scan(&first, &last); err != nil {
			t.Fatal(err)
		}
		if d := time.Unix(first, 0).Sub(want); first != last && last-first > 60 || d < -time.Minute || d > time.Minute {
			t.Fatalf("kept until %s and %s, want %s", time.Unix(first, 0), time.Unix(last, 0), want)
		}
	}
	disable := func() int {
		return postDirectory(t, srv, testSyncKey, "user.updated", "off", 3, orgUser("alice", orgA, false)).Code
	}
	repair := refuseWrites(t, filepath.Join(srv.stateDir, "state.db"), "revoked_native_devices", "sign_in_again = 1")
	if code := disable(); code != http.StatusServiceUnavailable {
		t.Fatalf("while that can't be stored: %d, want 503", code)
	}
	repair()
	until(now.Add(2 * day))
	if code := disable(); code != http.StatusOK {
		t.Fatalf("sent again: %d", code)
	}
	until(now.Add(100 * day))
	expectPhone(t, srv, "disabled", asks, http.StatusUnauthorized, "device_revoked")
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "on", 4, orgUser("alice", orgA, true)))
	expectPhone(t, srv, "enabled again, had asked", asks, http.StatusUnauthorized, "session_expired")
	expectPhone(t, srv, "enabled again, had not asked", off, http.StatusUnauthorized, "session_expired")
}

// Without the store that keeps those records nothing is reported as done, so that KyIdentity
// sends the message again.
func TestDisablingNeedsTheRecordsOfEndedPhones(t *testing.T) {
	srv, _, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	if err := srv.revokeUserDevices(t.Context(), u.ID, accessEnded, nil); err != nil {
		t.Fatal(err)
	}
	store := srv.globalStore
	srv.globalStore = nil
	defer func() { srv.globalStore = store }()
	if err := srv.revokeUserDevices(t.Context(), u.ID, accessEnded, nil); err == nil {
		t.Fatal("reported as done")
	}
}

// subjectLogout delivers a logout that names the person and no sign-in, issued at.
func subjectLogout(t *testing.T, srv *Server, idp *ssotest.IdP, sub string, at time.Time) {
	t.Helper()
	token := idp.LogoutToken(t, sub, "", func(c map[string]any) { c["org_id"], c["iat"] = orgA, at.Unix() })
	req := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/backchannel-logout", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	if srv.routes().ServeHTTP(rec, req); rec.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
}

// A logout without a sign-in ID ends what was signed in up to its time. Both times are
// KyIdentity's: a clock here that runs ahead must not spare a phone, and one that runs behind
// must not take a phone that signed in after the logout was issued.
func TestSubjectLogoutComparesOneClock(t *testing.T) {
	for _, c := range []struct {
		name           string
		mail, logout   time.Duration // this server's clock when the phone ended, and the logout's time
		reason, legacy string
	}{
		{"this clock 10 s ahead", 10 * time.Second, 0, "device_revoked", "session_expired"},
		{"this clock 15 s behind, a late logout", -15 * time.Second, -5 * time.Second, "session_expired", "device_revoked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			provisionMember(t, srv, db, "alice", orgA)
			p, older := signedInPhone(t, srv, idp, "sid-1"), signedInPhone(t, srv, idp, "sid-old")
			signedIn := time.Now()
			resetTwoStep(t, srv, "alice", 2)
			root := openTestStateDB(t, filepath.Join(srv.stateDir, "state.db"))
			if _, err := root.Exec(`UPDATE revoked_native_devices SET revoked_at = ?`, signedIn.Add(c.mail).Unix()); err != nil {
				t.Fatal(err)
			}
			// A record from before the sign-in's time was kept has only this server's.
			if _, err := root.Exec(`UPDATE revoked_native_devices SET sso_issued_at = 0 WHERE device_id = ?`, older.id); err != nil {
				t.Fatal(err)
			}
			subjectLogout(t, srv, idp, "alice", signedIn.Add(c.logout))
			expectPhone(t, srv, c.name, p, http.StatusUnauthorized, c.reason)
			expectPhone(t, srv, c.name+", an older record", older, http.StatusUnauthorized, c.legacy)
		})
	}
}

// fillPhones pairs live phones until the account is at its limit.
func fillPhones(t *testing.T, store *state.Store, u users.User, issuer string) {
	t.Helper()
	devices, err := store.ListNativeDevicesStrict()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := len(devices); i < state.MaxNativeDevices; i++ {
		if err := store.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: fmt.Sprintf("live-%d-%d", i, now.UnixNano()), Platform: "android", UserID: u.ID,
			SecretHash: users.HashDeviceSecret(fmt.Sprint("live-", i)), SSOIssuer: issuer, SSOClientID: "kypost", SSOSubject: u.SSOSub, SSOSID: fmt.Sprint("live-", i),
			SSOIssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), HardExpiresAt: now.Add(time.Hour).Unix()}); err != nil {
			t.Fatal(err)
		}
	}
}

// An expired phone gives up its place to a new one on a full account. It still hears that it
// has to sign in, and that it was revoked once its sign-in is. While that can't be stored it
// keeps its place, and the new phone is asked to try again.
func TestPhoneThatMadeRoomIsStillTold(t *testing.T) {
	for name, add := range map[string]func(*testing.T, *Server, *ssotest.IdP, *state.Store, users.User) int{
		"for a sign-in": func(t *testing.T, srv *Server, idp *ssotest.IdP, _ *state.Store, _ users.User) int {
			claims := hostedClaims(true)
			claims["sid"] = "sid-new"
			_, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.82:1")
			return rec.Code
		},
		"for a QR code": func(t *testing.T, srv *Server, idp *ssotest.IdP, store *state.Store, u users.User) int {
			rec := httptest.NewRecorder()
			now := time.Now()
			srv.pairingMu.Lock()
			defer srv.pairingMu.Unlock()
			_, _, ok := srv.persistNativeDevice(rec, httptest.NewRequest(http.MethodPost, "/x", nil), store, u.ID, store.SubscriberID(), state.NativeDevice{
				DeviceID: "qr-new", Platform: "android", UserID: u.ID, SecretHash: users.HashDeviceSecret("qr"), SSOIssuer: idp.URL(), SSOClientID: "kypost",
				SSOSubject: u.SSOSub, SSOSID: "sid-qr", SSOIssuedAt: now.Unix()}, nil)
			if ok {
				return http.StatusOK
			}
			return rec.Code
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, idp, db := nativeMultiSSOServer(t)
			alice := provisionMember(t, srv, db, "alice", orgA)
			expired, later := signedInPhone(t, srv, idp, "sid-expired"), signedInPhone(t, srv, idp, "sid-later")
			store, err := srv.userStore(alice.ID)
			if err != nil {
				t.Fatal(err)
			}
			for id, ago := range map[string]time.Duration{expired.id: 2 * time.Hour, later.id: time.Hour} {
				dev, ok, err := store.GetNativeDevice(id)
				if err != nil || !ok {
					t.Fatal(ok, err)
				}
				dev.ExpiresAt = time.Now().Add(-ago).Unix()
				if err := store.UpsertNativeDeviceByID(dev); err != nil {
					t.Fatal(err)
				}
			}
			fillPhones(t, store, alice, idp.URL())
			paired := func(id string, want bool) {
				t.Helper()
				if _, ok, err := store.GetNativeDevice(id); err != nil || ok != want {
					t.Fatalf("%s is paired: %v %v, want %v", id, ok, err, want)
				}
			}
			repair := breakTombstoneWrites(t, srv)
			if code := add(t, srv, idp, store, alice); code != http.StatusServiceUnavailable {
				t.Fatalf("while that can't be stored: %d, want 503", code)
			}
			paired(expired.id, true)
			repair()
			if code := add(t, srv, idp, store, alice); code != http.StatusOK {
				t.Fatalf("at the limit: %d", code)
			}
			paired(expired.id, false)
			paired(later.id, true) // one place was needed
			expectPhone(t, srv, "made room", expired, http.StatusUnauthorized, "session_expired")
			if code := backchannelLogout(t, srv, idp, "alice", "sid-expired", orgA, ""); code != http.StatusOK {
				t.Fatalf("logout: %d", code)
			}
			expectPhone(t, srv, "made room, then revoked", expired, http.StatusUnauthorized, "device_revoked")
			expectPhone(t, srv, "the other expired one", later, http.StatusUnauthorized, "session_expired")
		})
	}
}

// Where somebody tries again, no phone ends before why is stored, one without a sign-in
// included. (By hand on a self-hosted server it does: TestPhoneIsNotRemovedWithoutAReason.)
func TestPhoneWithoutASignInEndsOnceItsReasonIsStored(t *testing.T) {
	check := func(t *testing.T, srv *Server, userID string, p phone, end func() bool) {
		t.Helper()
		repair := breakTombstoneWrites(t, srv)
		if end() {
			t.Fatal("ended although why can't be stored")
		}
		devicesLeft(t, srv, userID, 1)
		repair()
		if !end() {
			t.Fatal("not ended the second time")
		}
		devicesLeft(t, srv, userID, 0)
		expectPhone(t, srv, "ended", p, http.StatusUnauthorized, "session_expired")
	}
	t.Run("hosted", func(t *testing.T) {
		srv, _, db := nativeMultiSSOServer(t)
		alice := provisionMember(t, srv, db, "alice", orgA)
		var p phone
		p.id, p.secret = pairNativeDevice(t, srv, alice.ID, "phone")
		check(t, srv, alice.ID, p, func() bool { return srv.revokeAllUserCredentials(alice) == nil })
	})
	t.Run("self-hosted, reset at KyIdentity", func(t *testing.T) {
		srv := newDirectoryTestServer(t)
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "new", 1, scimUser("sub-quinn", "quinn", true)))
		u, err := srv.users.GetBySSOSub("sub-quinn")
		if err != nil {
			t.Fatal(err)
		}
		var p phone
		p.id, p.secret = pairNativeDevice(t, srv, u.ID, "phone")
		check(t, srv, u.ID, p, func() bool {
			return postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, scimUser("sub-quinn", "quinn", true)).Code == http.StatusOK
		})
	})
}

// A logout ends the phones still paired first and then those that had already ended, so one
// that ends in between is not missed. It does both twice, so this one ends in the last run.
func TestRevokedSignInReachesAPhoneThatEndsMeanwhile(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	signedInPhone(t, srv, idp, "sid-1")
	var meanwhile phone
	runs := 0
	srv.betweenLogoutSteps = func() {
		if runs++; runs != 2 {
			return
		}
		// Paired with the same sign-in a moment too late for the list, and ended at once.
		meanwhile = phone{id: "meanwhile", secret: "meanwhile-secret"}
		if err := srv.recordEndedNativeDevice(t.Context(), true, state.NativeDevice{DeviceID: meanwhile.id, UserID: alice.ID, SecretHash: users.HashDeviceSecret(meanwhile.secret), SSOSID: "sid-1"}); err != nil {
			t.Error(err)
		}
		if err := srv.nativeFlowStore().ReleaseRevokedNativeDevice(t.Context(), meanwhile.id, users.HashDeviceSecret(meanwhile.secret)); err != nil {
			t.Error(err)
		}
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-1", orgA, ""); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	if runs != 2 {
		t.Fatalf("%d runs, want 2", runs)
	}
	expectPhone(t, srv, "ended meanwhile", meanwhile, http.StatusUnauthorized, "device_revoked")
}

// An ended phone is found by its sign-in also when its person has no state of their own here.
func TestRevokedSignInReachesAPhoneWithoutUserState(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, srv, db, "alice", orgA)
	if srv.userHasState(alice.ID) {
		t.Fatal("test setup: the person has state")
	}
	p := phone{id: "ended", secret: "ended-secret"}
	if err := srv.nativeFlowStore().RecordRevokedNativeDevice(t.Context(), state.RevokedNativeDevice{DeviceID: p.id, UserID: alice.ID,
		SecretHash: users.HashDeviceSecret(p.secret), SignInAgain: true, SSOSID: "sid-1", SSOIssuedAt: time.Now().Unix()}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if code := backchannelLogout(t, srv, idp, "alice", "sid-1", orgA, ""); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	if srv.userHasState(alice.ID) {
		t.Fatal("the logout made state")
	}
	expectPhone(t, srv, "no state", p, http.StatusUnauthorized, "device_revoked")
}
