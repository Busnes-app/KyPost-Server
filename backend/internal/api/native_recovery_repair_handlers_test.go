//go:build linux

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

const nativeRepairPath = "/api/admin/native-recovery/repair"

func nativeRepairBody(s *Server) string {
	return `{"authSecret":"` + authSecretFor(s, "operator-test-password") + `"}`
}

type nativeRepairFixture struct {
	s                    *Server
	cookie, nativeCookie *http.Cookie
	native               users.User
	subscriber           string
	box                  *mailbox.Store
	message              int64
	raw                  []byte
}

func nativeRepairHTTPFixture(t *testing.T, scenario string, revoked bool) nativeRepairFixture {
	t.Helper()
	t.Setenv("STATE_DIR", t.TempDir())
	s := newNativeRuntimeServer(t)
	legacyMixedUseAdmin(t, s, runtimeDirectoryUser(true))
	u, err := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.users.SetPassword(context.Background(), u.ID, "retained-native-password", false, nil); err != nil {
		t.Fatal(err)
	}
	identity, err := pgpmailtest.GenerateIdentity("Retained", "one@example.test")
	if err != nil {
		t.Fatal(err)
	}
	info, err := pgpmail.InspectPublicKey(identity.ArmoredPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// Structurally accepted opaque client envelope; no client decryption claimed.
	if _, err = s.users.SetPGPIdentityClientProtected(u.ID, info.Fingerprint, info.KeyID, info.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil); err != nil {
		t.Fatal(err)
	}
	u, err = s.users.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := s.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	subscriber, err := store.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.UpsertNativeDevice(state.NativeDevice{DeviceID: "historical-device", SecretHash: users.HashDeviceSecret("historical-secret")}); err != nil {
		t.Fatal(err)
	}
	hash, err := users.HashPassword(context.Background(), "historical-dav-password")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.writeDAVPassword(u.ID, davPasswordFile{Hash: hash}); err != nil {
		t.Fatal(err)
	}
	a, _, err := s.nativeMailAssignment(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(s.userStateDir(u.ID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	raw := []byte("From: sender@outside.test\r\nTo: one@example.test\r\nSubject: retained mail\r\n\r\nretained bytes")
	message, err := box.Append(context.Background(), "INBOX", bytes.NewReader(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := s.userMailClient(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ApplyLabel(context.Background(), strconv.FormatInt(message, 10), "Retained"); err != nil {
		t.Fatal(err)
	}
	w := doJSON(s, s.handleLogin, "POST", "/api/auth/login", map[string]string{"username": u.Username, "authSecret": testAuthSecret(s, u.Username, "retained-native-password")})
	if w.Code != 200 {
		t.Fatal("native pre-hold login", w.Code)
	}
	nativeCookie := sessionCookieFrom(w)
	if revoked {
		if err = s.users.RevokeSSOLink(u.ID); err != nil {
			t.Fatal(err)
		}
	}
	u, err = s.users.Get(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := s.users.Create(context.Background(), "recovery-operator", recoveryAdminPassword, users.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.users.ClearMustChangePassword(actor.ID); err != nil {
		t.Fatal(err)
	}
	// Release takes only an unlinked local administrator (P6).
	if scenario != "release" {
		if err = s.users.LinkSSO(actor.ID, "operator", "operator", ""); err != nil {
			t.Fatal(err)
		}
	}
	if scenario == "reactivated-admin" {
		if _, err = s.users.SetRole(u.ID, users.RoleUser); err != nil {
			t.Fatal(err)
		}
		if u, err = s.users.Deactivate(u.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err = fsutil.PersistJSONFile(filepath.Join(s.stateDir, sso.NativeRestoreHoldFile), map[string]any{"version": 1, "epoch": "12345678-1234-4123-8123-123456789abc"}); err != nil {
		t.Fatal(err)
	}
	if scenario == "release" {
		qualifyReleaseFixture(t, s, u)
	}
	w = httptest.NewRecorder()
	if err = s.startSession(w, httptest.NewRequest("GET", "/", nil), actor.ID); err != nil {
		t.Fatal(err)
	}
	cookie := sessionCookieFrom(w)
	fingerprint := sha256.Sum256([]byte(testSyncKey))
	b, _ := json.Marshal(map[string]any{"authSecret": authSecretFor(s, recoveryAdminPassword), "systemId": "paired-system", "keyFingerprint": hex.EncodeToString(fingerprint[:])})
	w = gatedCall(t, s, cookie, "POST", "/api/admin/native-recovery/challenge", string(b), "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var response struct{ Challenge sso.NativeRecoveryChallenge }
	if err = json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	c := response.Challenge
	var subjects []any
	for _, subject := range c.Subjects {
		profile := map[string]any{"id": subject, "externalId": subject, "active": false, "roles": []string{}}
		if scenario == "release" && subject == "demoted-sub" {
			profile["active"], profile["userName"] = true, "demoted"
		}
		if subject == u.SSOSub && (scenario == "demoted" || scenario == "active-admin" || scenario == "reactivated-admin") {
			profile["active"] = true
			profile["userName"] = u.SSOUsername
			if scenario == "active-admin" || scenario == "reactivated-admin" {
				profile["roles"] = []string{"kypost.admin"}
			}
		}
		subjects = append(subjects, map[string]any{"id": subject, "revision": 2, "profile": profile})
	}
	now := time.Now().UTC()
	valid := 5 * time.Minute
	if scenario == "short-evidence" {
		valid = 8 * time.Second
	}
	rawEvidence, _ := json.Marshal(map[string]any{"version": 1, "issuer": c.Issuer, "systemId": c.SystemID, "nonce": c.Nonce, "issuedAt": now, "expiresAt": now.Add(valid), "subjects": subjects})
	headers, err := syncauth.Sign([]byte(testSyncKey), now, "recovery.evidence", c.Nonce, rawEvidence)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(map[string]any{"authSecret": authSecretFor(s, recoveryAdminPassword), "bodyBase64": base64.StdEncoding.EncodeToString(rawEvidence), "signature": headers.Signature, "timestamp": headers.Timestamp, "eventType": headers.EventType, "eventId": headers.EventID})
	w = gatedCall(t, s, cookie, "POST", "/api/admin/native-recovery/evidence", string(b), "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	return nativeRepairFixture{s, cookie, nativeCookie, u, subscriber, box, message, raw}
}

func repairLifecycle(t *testing.T, s *Server) (bool, bool) {
	t.Helper()
	raw, err := ssotest.LifecycleRecord(s.configDir, "recoveryRepair")
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		return false, false
	}
	var repair struct{ CompletedAt *time.Time }
	if err = json.Unmarshal(raw, &repair); err != nil {
		t.Fatal(err)
	}
	return true, repair.CompletedAt != nil
}

func TestNativeRecoveryRepairHTTPReconcilesAndRevokesWhileHeld(t *testing.T) {
	for _, scenario := range []string{"inactive", "demoted", "already-revoked", "active-admin", "reactivated-admin"} {
		t.Run(scenario, func(t *testing.T) {
			f := nativeRepairHTTPFixture(t, scenario, scenario == "already-revoked")
			before, err := f.s.users.List()
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := f.box.List(context.Background(), "INBOX", 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			w := gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"accountsRepaired":true`) || !strings.Contains(w.Body.String(), `"restoreHeld":true`) {
				t.Fatal(w.Code, w.Body.String())
			}
			intent, complete := repairLifecycle(t, f.s)
			if !intent || !complete {
				t.Fatal("cleanup did not complete journal")
			}
			for _, old := range before {
				after, err := f.s.users.Get(old.ID)
				if err != nil {
					t.Fatal(err)
				}
				if old.ID == f.native.ID {
					expectedRole, expectedEpoch := users.RoleUser, old.NativeSendEpoch+1
					if scenario == "reactivated-admin" {
						expectedRole = users.RoleAdmin
					}
					if scenario == "active-admin" {
						expectedRole, expectedEpoch = users.RoleAdmin, old.NativeSendEpoch
					}
					if after.Active != (scenario == "demoted" || scenario == "active-admin" || scenario == "reactivated-admin") || after.Role != expectedRole || after.NativeSendEpoch != expectedEpoch || (after.Active && after.DeactivatedAt != "") {
						t.Fatal("wrong access/epoch")
					}
					old.Active, old.Role, old.NativeSendEpoch, old.UpdatedAt, old.DeactivatedAt = after.Active, after.Role, after.NativeSendEpoch, after.UpdatedAt, after.DeactivatedAt
				}
				if !reflect.DeepEqual(old, after) {
					t.Fatal("changed legacy/credentials/PGP/link flags")
				}
			}
			store, err := state.OpenNative(f.s.userStateDir(f.native.ID), f.native.NativeMailboxSource)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			devices, err := store.ListNativeDevicesStrict()
			if err != nil || len(devices) != 0 {
				t.Fatal("devices survived cleanup", err)
			}
			subscriber, err := store.GetOrCreateSubscriberID()
			if err != nil || subscriber == f.subscriber {
				t.Fatal("pairing authority survived", err)
			}
			if _, err = os.Stat(f.s.userCardDAVAuthPath(f.native.ID)); !os.IsNotExist(err) {
				t.Fatal("DAV credential survived", err)
			}
			currentRaw, err := f.box.Raw(context.Background(), "INBOX", f.message)
			if err != nil || !bytes.Equal(f.raw, currentRaw) {
				t.Fatal("mail changed", err)
			}
			currentMetadata, err := f.box.List(context.Background(), "INBOX", 0, 10)
			if err != nil || !reflect.DeepEqual(metadata, currentMetadata) {
				t.Fatal("labels/mail metadata changed", err)
			}
			f.s.sessMu.RLock()
			_, historicalSessionExists := f.s.sessions[f.nativeCookie.Value]
			f.s.sessMu.RUnlock()
			if historicalSessionExists {
				t.Fatal("historical session retained")
			}
			if w = gatedCall(t, f.s, f.nativeCookie, "GET", "/api/admin/mail-domain", "", ""); w.Code != 401 {
				t.Fatal("native old session usable", w.Code)
			}
			if w = doJSON(f.s, f.s.handleLogin, "POST", "/api/auth/login", map[string]string{"username": f.native.Username, "authSecret": testAuthSecret(f.s, f.native.Username, "retained-native-password")}); w.Code != 401 {
				t.Fatal("native password usable", w.Code)
			}
			if sso.RequireNativeRestoreReleased(f.s.stateDir) == nil {
				t.Fatal("hold released")
			}
			if w = gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), ""); w.Code != 409 {
				t.Fatal("repair repeated", w.Code)
			}
		})
	}
}

func TestNativeRecoveryRepairHTTPFailsClosed(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "reads or changes database files directly")
	for _, scenario := range []string{"bad-password", "csrf", "missing-storage", "cleanup-failure", "changed-key"} {
		t.Run(scenario, func(t *testing.T) {
			f := nativeRepairHTTPFixture(t, "inactive", false)
			before, err := f.s.users.Get(f.native.ID)
			if err != nil {
				t.Fatal(err)
			}
			body := nativeRepairBody(f.s)
			switch scenario {
			case "bad-password":
				body = `{"authSecret":"` + authSecretFor(f.s, "wrong") + `"}`
			case "missing-storage":
				if err = os.Remove(filepath.Join(f.s.userStateDir(f.native.ID), "state.db")); err != nil {
					t.Fatal(err)
				}
			case "cleanup-failure":
				p := f.s.userCardDAVAuthPath(f.native.ID)
				if err = os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(p, "blocked"), []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-key":
				f.s.pairingSecret = strings.Repeat("x", 32)
			}
			var w *httptest.ResponseRecorder
			if scenario == "csrf" {
				r := httptest.NewRequest("POST", nativeRepairPath, strings.NewReader(body))
				r.AddCookie(f.cookie)
				r.Header.Set("Content-Type", "application/json")
				w = httptest.NewRecorder()
				f.s.routes().ServeHTTP(w, r)
			} else {
				w = gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, body, "")
			}
			if w.Code == 200 {
				t.Fatal("unsafe repair accepted")
			}
			intent, complete := repairLifecycle(t, f.s)
			if complete || intent != (scenario == "cleanup-failure") {
				t.Fatal("incorrect partial repair qualification")
			}
			after, err := f.s.users.Get(f.native.ID)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "cleanup-failure" {
				if after.Active || after.Role != users.RoleUser {
					t.Fatal("accounts not repaired before cleanup failure")
				}
			} else if !reflect.DeepEqual(before, after) {
				t.Fatal("precondition failure changed accounts")
			}
			if sso.RequireNativeRestoreReleased(f.s.stateDir) == nil {
				t.Fatal("failed repair released hold")
			}
		})
	}
}

func nativeRepairSSOSession(f nativeRepairFixture) {
	settings := f.s.ssoStore.Load()
	f.s.sessMu.Lock()
	session := f.s.sessions[f.cookie.Value]
	session.SSOKySignOn = true
	session.SSOAppAdmin = true
	session.SSO = sso.SessionIdentity{Issuer: settings.IssuerURL, ClientID: "kypost", Subject: "operator"}
	f.s.sessions[f.cookie.Value] = session
	f.s.sessMu.Unlock()
}

func TestNativeRecoveryRepairHTTPConsumesStepUpOnlyOnce(t *testing.T) {
	f := nativeRepairHTTPFixture(t, "inactive", false)
	nativeRepairSSOSession(f)
	grant := challengeFrom(t, gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), ""))
	// Exercise action-bound single-use confirmation; provider proof is synthetic.
	f.s.stepUpMu.Lock()
	proof := f.s.stepUps[grant]
	proof.Verified = true
	f.s.stepUps[grant] = proof
	f.s.stepUpMu.Unlock()
	w := gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), grant)
	if w.Code != 200 {
		t.Fatal("confirmation repeated or witnesses lost", w.Code, w.Body.String())
	}
}

func TestNativeRecoveryRepairHTTPRechecksConfirmedActor(t *testing.T) {
	for _, change := range []string{"account-cycle", "session-revocation"} {
		t.Run(change, func(t *testing.T) {
			f := nativeRepairHTTPFixture(t, "inactive", false)
			nativeRepairSSOSession(f)
			grant := challengeFrom(t, gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), ""))
			f.s.stepUpMu.Lock()
			proof := f.s.stepUps[grant]
			proof.Verified = true
			f.s.stepUps[grant] = proof
			f.s.stepUpMu.Unlock()
			release, err := fsutil.LockFile(filepath.Join(f.s.configDir, "sso.json"))
			if err != nil {
				t.Fatal(err)
			}
			released := false
			defer func() {
				if !released {
					release()
				}
			}()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), grant) }()
			deadline := time.Now().Add(time.Second)
			for {
				f.s.stepUpMu.Lock()
				_, pending := f.s.stepUps[grant]
				f.s.stepUpMu.Unlock()
				if !pending {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("confirmation never consumed")
				}
				time.Sleep(time.Millisecond)
			}
			// Spent, but its proof is compared next. Let the repair get to the lock, so that its
			// own check has to notice the change.
			time.Sleep(100 * time.Millisecond)
			actor, err := f.s.users.GetByUsername("recovery-operator")
			if err != nil {
				t.Fatal(err)
			}
			if change == "account-cycle" {
				other, err := users.OpenExisting(context.Background(), f.s.configDir)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = other.Deactivate(actor.ID); err != nil {
					t.Fatal(err)
				}
				if _, err = other.Reactivate(actor.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				f.s.revokeUserSessions(actor.ID, "")
			}
			before, _ := ssotest.AuthorityContent(f.s.configDir)
			release()
			released = true
			select {
			case w := <-done:
				if w.Code != 409 && !strings.Contains(w.Body.String(), "sso_step_up_required") {
					t.Fatal("stale operator proof admitted", w.Code, w.Body.String())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale request did not finish")
			}
			after, _ := ssotest.AuthorityContent(f.s.configDir)
			if !bytes.Equal(before, after) {
				t.Fatal("stale proof changed recovery state")
			}
			u, err := f.s.users.Get(f.native.ID)
			if err != nil || !u.Active || u.Role != users.RoleAdmin {
				t.Fatal("stale proof repaired account", err)
			}
		})
	}
}

// TestRepairLimitFollowsProgress: a repair may take as long as it needs while steps finish, and
// ends once none has for the limit.
func TestRepairLimitFollowsProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, step, cancel := progressContext(t.Context(), nativeRecoveryStall)
		defer cancel()
		for range 10 {
			time.Sleep(nativeRecoveryStall - time.Second)
			step()
		}
		if ctx.Err() != nil {
			t.Fatal("ended although every step finished in time")
		}
		time.Sleep(nativeRecoveryStall + time.Second)
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			t.Fatalf("a stalled repair goes on: %v", context.Cause(ctx))
		}
		step()
		if ctx.Err() == nil {
			t.Fatal("a late step revived it")
		}
	})
}

// TestRepairCleanupStopsBetweenAccounts: the shared credentials are the first step, each account
// is one more, and no account is begun once the repair has ended.
func TestRepairCleanupStopsBetweenAccounts(t *testing.T) {
	f := nativeRepairHTTPFixture(t, "inactive", false)
	devices := func() int {
		store, err := state.OpenNative(f.s.userStateDir(f.native.ID), f.native.NativeMailboxSource)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		list, err := store.ListNativeDevicesStrict()
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := f.s.revokeNativeRecoveryCredentials(ctx, []users.User{f.native}, cancel); !errors.Is(err, context.Canceled) {
		t.Fatalf("an ended repair went on: %v", err)
	}
	if err := f.s.revokeSharedCredentials(ctx, nil, "", nil); err != nil { // nobody: no statement, whatever ctx says
		t.Fatal(err)
	}
	if w := gatedCall(t, f.s, f.nativeCookie, "GET", "/api/admin/mail-domain", "", ""); w.Code != 401 || devices() != 1 {
		t.Fatalf("after the first step: old session answers %d, %d devices", w.Code, devices())
	}
	steps := 0
	if err := f.s.revokeNativeRecoveryCredentials(t.Context(), []users.User{f.native}, func() { steps++ }); err != nil {
		t.Fatal(err)
	}
	if steps != 2 || devices() != 0 {
		t.Fatalf("%d steps, %d devices left", steps, devices())
	}
}

// TestRepairCleanupGoesOnAfterAnError: what fails for all, or for one account, is reported and
// keeps no other account from being cleaned up. Only a phone whose reason can't be stored stays,
// for the next run.
func TestRepairCleanupGoesOnAfterAnError(t *testing.T) {
	setup := func(t *testing.T, broken string) (f nativeRepairFixture, mend func(), devices func() []state.NativeDevice) {
		f = nativeRepairHTTPFixture(t, "active-admin", false)
		db := openTestStateDB(t, filepath.Join(f.s.stateDir, "state.db"))
		rename := func(from, to string) {
			if _, err := db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
				t.Fatal(err)
			}
		}
		rename(broken, "away")
		return f, func() { rename("away", broken) }, func() []state.NativeDevice {
			t.Helper()
			store, err := state.OpenNative(f.s.userStateDir(f.native.ID), f.native.NativeMailboxSource)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			list, err := store.ListNativeDevicesStrict()
			if err != nil || store.SubscriberID() == f.subscriber {
				t.Fatalf("the healthy account was left alone: %v", err)
			}
			return list
		}
	}
	t.Run("the agent tokens of all, and one account", func(t *testing.T) {
		f, _, devices := setup(t, "agent_tokens")
		steps := 0
		err := f.s.revokeNativeRecoveryCredentials(t.Context(), []users.User{{ID: "nobody", NativeMailboxSource: "missing"}, f.native}, func() { steps++ })
		if err == nil || !strings.Contains(err.Error(), "agent tokens") || !errors.Is(err, sso.ErrNativeRecovery) {
			t.Fatalf("both failures belong in the error: %v", err)
		}
		if left := devices(); len(left) != 0 || steps != 3 {
			t.Fatalf("%d devices left, %d steps; %v", len(left), steps, err)
		}
	})
	t.Run("the reason of a phone", func(t *testing.T) {
		f, mend, devices := setup(t, "revoked_native_devices")
		signedIn := func() bool {
			_, ok, err := f.s.lookupSession(t.Context(), f.nativeCookie.Value)
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		if !signedIn() {
			t.Fatal("the session was over before")
		}
		clean := func() error {
			return f.s.revokeNativeRecoveryCredentials(t.Context(), []users.User{f.native}, func() {})
		}
		err := clean()
		if err == nil || !strings.Contains(err.Error(), "record revoked native devices") {
			t.Fatalf("the phone that stays isn't reported: %v", err)
		}
		left := devices()
		if len(left) != 1 {
			t.Fatalf("%d devices, want the one whose reason wasn't stored", len(left))
		}
		if signedIn() {
			t.Fatal("the session goes on")
		}
		mend()
		if err := clean(); err != nil || len(devices()) != 0 {
			t.Fatalf("the second run: %d devices left, %v", len(devices()), err)
		}
		if told, ok, err := f.s.nativeFlowStore().GetRevokedNativeDevice(t.Context(), left[0].DeviceID, time.Now()); err != nil || !ok || !told.SignInAgain {
			t.Fatalf("the phone isn't asked to sign in again: %+v %v %v", told, ok, err)
		}
	})
}

// announce is a context that says when somebody first asks whether it has ended.
type announce struct {
	context.Context
	asked chan struct{}
}

func (a announce) Err() error {
	err := a.Context.Err()
	select {
	case <-a.asked:
	default:
		close(a.asked)
	}
	return err
}

// TestRepairEndsWithItsEvidence: a repair that waits for a pairing lock ends when the evidence
// does, long before the limit for a step, and has begun no write for that account.
func TestRepairEndsWithItsEvidence(t *testing.T) {
	f := nativeRepairHTTPFixture(t, "short-evidence", false)
	f.s.pairingMu.Lock()
	start := time.Now()
	w := gatedCall(t, f.s, f.cookie, "POST", nativeRepairPath, nativeRepairBody(f.s), "")
	took := time.Since(start)
	f.s.pairingMu.Unlock()
	if intent, complete := repairLifecycle(t, f.s); w.Code != http.StatusConflict || !intent || complete || took > nativeRecoveryStall/2 {
		t.Fatalf("status %d after %s, intent %v, complete %v", w.Code, took, intent, complete)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	// The repair's shared step ended the old sessions; this one is new.
	if err := f.s.putSession("new-session", Session{UserID: f.native.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	signedIn := func() bool {
		_, ok, err := f.s.lookupSession(t.Context(), "new-session")
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if err := f.s.revokeSharedCredentials(ended, []string{f.native.ID}, "", nil); !errors.Is(err, context.Canceled) || !signedIn() {
		t.Fatalf("sessions were ended after the end: %v", err)
	}
	// The end comes while the step waits for the sessions of a server that keeps them in memory.
	kept := f.s.shared
	f.s.shared = nil
	f.s.sessMu.Lock()
	mark := f.s.revocations.Load()
	f.s.sessions["in-memory"] = Session{UserID: f.native.ID}
	waiting, end := context.WithCancel(t.Context())
	entered, result := make(chan struct{}), make(chan error, 1)
	go func() {
		result <- f.s.revokeUsersSessions(announce{waiting, entered}, []string{f.native.ID}, "", nil)
	}()
	<-entered // it has seen that the repair goes on
	end()
	f.s.sessMu.Unlock()
	if err := <-result; !errors.Is(err, context.Canceled) || f.s.revocations.Load() != mark || len(f.s.sessions) == 0 {
		t.Fatalf("sessions were ended after a wait past the end: %v", err)
	}
	f.s.shared = kept
	if err := f.s.revokeUserDevices(ended, f.native.ID, accessEnded, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("writes were begun after the end: %v", err)
	}
	store, err := state.OpenNative(f.s.userStateDir(f.native.ID), f.native.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if devices, err := store.ListNativeDevicesStrict(); err != nil || len(devices) != 1 || store.SubscriberID() != f.subscriber {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	// Every other revocation is carried through, whatever becomes of the request.
	if err := f.s.revokeUserCredentialsContext(ended, f.native, "", true); signedIn() {
		t.Fatalf("a session outlived a revocation whose request had ended: %v", err)
	}
}
