package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestDirectoryMFAResetRevokesCredentialsAndOrdersReplay(t *testing.T) {
	for _, multi := range []bool{false, true} {
		name := "single"
		if multi {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			srv := newDirectoryTestServer(t)
			profile := scimUser("member", "member", true)
			if multi {
				makeMultiTenant(t, srv)
				profile = orgUser("member", orgA, true)
			}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "create", 1, profile))
			u, err := srv.users.GetBySSOSubIssuer(srv.ssoStore.Load().IssuerURL, "member")
			if err != nil {
				t.Fatal(err)
			}
			deviceID, _ := pairNativeDevice(t, srv, u.ID, "reset-device")
			store, err := srv.userStore(u.ID)
			if err != nil {
				t.Fatal(err)
			}
			before, err := store.GetOrCreateSubscriberID()
			if err != nil {
				t.Fatal(err)
			}
			hash, err := users.HashPassword(context.Background(), "dav-password")
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.writeDAVPassword(u.ID, davPasswordFile{Hash: hash, CreatedAt: time.Now().Format(time.RFC3339)}); err != nil {
				t.Fatal(err)
			}
			seedAgentToken(t, srv, u.ID, state.AgentScopeRead, time.Now())
			req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
			authRequestAs(srv, req, u.ID)
			if _, ok, err := srv.currentUser(req); err != nil || !ok {
				t.Fatal("session fixture", ok, err)
			}
			// A wrong-org reset must neither revoke anything nor consume its event ID.
			if multi {
				wrong := orgUser("member", orgB, true)
				if rec := postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, wrong); rec.Code != http.StatusUnprocessableEntity {
					t.Fatalf("wrong org: %d %s", rec.Code, rec.Body.String())
				}
				if _, ok, err := srv.currentUser(req); err != nil || !ok {
					t.Fatal("wrong org ended session", err)
				}
				if _, ok, err := store.GetNativeDevice(deviceID); err != nil || !ok {
					t.Fatal("wrong org removed device")
				}
				if _, err := os.Stat(srv.userCardDAVAuthPath(u.ID)); err != nil {
					t.Fatal("wrong org removed app password", err)
				}
				if tokens, err := srv.globalStore.AgentTokens(context.Background(), u.ID); err != nil || len(tokens) != 1 {
					t.Fatal("wrong org removed agent token", tokens, err)
				}
				if subscriber, err := store.GetOrCreateSubscriberID(); err != nil || subscriber != before {
					t.Fatal("wrong org changed pairing authority", err)
				}
				fence, _, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, "member")
				if err != nil || fence.Revision != 1 || fence.RevokedBefore != 0 {
					t.Fatal("wrong org changed the directory fence", fence, err)
				}
			}
			reset := scimUser("member", "member", true)
			if multi {
				reset = orgUser("member", orgA, true)
			}
			if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, reset)); got != sso.DirectoryApplied {
				t.Fatal(got)
			}
			if _, ok, err := srv.currentUser(req); err != nil || ok {
				t.Fatal("session survived", ok, err)
			}
			if _, ok, err := store.GetNativeDevice(deviceID); err != nil || ok {
				t.Fatal("device survived")
			}
			if _, err := os.Stat(srv.userCardDAVAuthPath(u.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("app password survived", err)
			}
			if tokens, err := srv.globalStore.AgentTokens(context.Background(), u.ID); err != nil || len(tokens) != 0 {
				t.Fatal("agent tokens survived", tokens, err)
			}
			after, err := store.GetOrCreateSubscriberID()
			if err != nil || after == before {
				t.Fatal("pairing authority survived", err)
			}
			kept, err := srv.users.Get(u.ID)
			if err != nil || !kept.Active || kept.SSOLinkRevoked() {
				t.Fatal("reset changed membership", kept, err)
			}
			fence, known, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, "member")
			if err != nil || !known || fence.RevokedBefore == 0 || fence.Revision != 2 {
				t.Fatal("token fence", fence, err)
			}
			// A new session and device survive both exact replay and a same-revision retry.
			fresh := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
			authRequestAs(srv, fresh, u.ID)
			newDevice, _ := pairNativeDevice(t, srv, u.ID, "new-device")
			for _, id := range []string{"reset", "same-revision"} {
				if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", id, 2, reset)); got != sso.DirectoryAlreadyApplied {
					t.Fatal(got)
				}
			}
			if _, ok, err := srv.currentUser(fresh); err != nil || !ok {
				t.Fatal("replay ended new session", err)
			}
			if _, ok, err := store.GetNativeDevice(newDevice); err != nil || !ok {
				t.Fatal("replay removed new device")
			}
			stale := scimUser("member", "member", true)
			if multi {
				stale = orgUser("member", orgA, true)
			}
			if rec := postDirectory(t, srv, testSyncKey, "user.mfa_reset", "stale-reset", 1, stale); rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("stale reset: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestDirectoryMFAResetFencesPreResetDeviceTokens(t *testing.T) {
	for _, multi := range []bool{false, true} {
		name := "single"
		if multi {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			srv, idp := nativeSignOnServer(t)
			srv.pairingSecret = testSyncKey
			profile := func() map[string]any {
				if multi {
					return orgUser("sso-sub-12345", orgA, true)
				}
				return scimUser("sso-sub-12345", "alice", true)
			}
			if multi {
				makeMultiTenant(t, srv)
			}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "create", 1, profile()))
			claims := func(issued int64, jti string) map[string]any {
				c := deviceClaims(map[string]any{"iat": issued, "jti": jti})
				if multi {
					c["org_id"] = orgA
				}
				return c
			}
			issuance := time.Now().Unix()
			idp.SetClaims(claims(issuance, "control"))
			control := httptest.NewRecorder()
			srv.handleNativeSignOn(control, signOnRequest(idp.IDToken()))
			if control.Code != http.StatusOK {
				t.Fatalf("pre-reset sign-in: %d %s", control.Code, control.Body.String())
			}
			// Mint unused tokens before the reset, including the verifier's future skew.
			var tokens []string
			for _, offset := range []int64{-1, 0, 30} {
				idp.SetClaims(claims(issuance+offset, "unused-"+strconv.FormatInt(offset, 10)))
				tokens = append(tokens, idp.IDToken())
			}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset", 2, profile()))
			for i, token := range tokens {
				rec := httptest.NewRecorder()
				srv.handleNativeSignOn(rec, signOnRequest(token))
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "directory access changed") {
					t.Errorf("pre-reset token %d: %d %s", i, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestDirectoryMFAResetCancelAfterCleanupRetainsTokenFence(t *testing.T) {
	for _, multi := range []bool{false, true} {
		name := "single"
		if multi {
			name = "multi"
		}
		t.Run(name, func(t *testing.T) {
			srv, idp := nativeSignOnServer(t)
			srv.pairingSecret = testSyncKey
			profile := func() map[string]any {
				if multi {
					return orgUser("sso-sub-12345", orgA, true)
				}
				return scimUser("sso-sub-12345", "alice", true)
			}
			if multi {
				makeMultiTenant(t, srv)
			}
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "create", 1, profile()))
			claims := func(issued int64, jti string) map[string]any {
				c := deviceClaims(map[string]any{"iat": issued, "jti": jti})
				if multi {
					c["org_id"] = orgA
				}
				return c
			}
			issuance := time.Now().Unix()
			idp.SetClaims(claims(issuance, "pre-reset-control"))
			control := httptest.NewRecorder()
			srv.handleNativeSignOn(control, signOnRequest(idp.IDToken()))
			if control.Code != http.StatusOK {
				t.Fatalf("pre-reset sign-in: %d %s", control.Code, control.Body.String())
			}

			idp.SetClaims(claims(issuance, "pre-reset-unused"))
			preResetToken := idp.IDToken()

			// Cancel the request right after credential cleanup finishes and before
			// the final directory authority update commits.
			reqCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv.afterMFAResetCleanup = cancel
			rec := postDirectoryWithContext(t, reqCtx, srv, testSyncKey, "user.mfa_reset", "reset-canceled", 2, profile())
			srv.afterMFAResetCleanup = nil
			if rec.Code == http.StatusOK {
				t.Fatalf("canceled mfa_reset unexpectedly returned 200: %s", rec.Body.String())
			}

			// Before any retry: RevokedBefore must already be durable while Revision
			// remains at 1 so a retry still finishes cleanly.
			fence, known, err := srv.ssoLifecycle.Directory(idp.URL(), "sso-sub-12345")
			if err != nil || !known || fence.RevokedBefore == 0 || fence.Revision != 1 {
				t.Fatalf("post-cancel directory state = %+v (known=%v err=%v), want RevokedBefore>0 Revision=1", fence, known, err)
			}
			rejected := httptest.NewRecorder()
			srv.handleNativeSignOn(rejected, signOnRequest(preResetToken))
			if rejected.Code != http.StatusForbidden || !strings.Contains(rejected.Body.String(), "directory access changed") {
				t.Fatalf("pre-reset token before retry: %d %s, want 403 directory access changed", rejected.Code, rejected.Body.String())
			}

			// A subsequent retry of the exact same event must converge cleanly to Revision 2.
			if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", "reset-canceled", 2, profile())); got != sso.DirectoryApplied {
				t.Fatalf("retry status = %q, want %q", got, sso.DirectoryApplied)
			}
			after, known, err := srv.ssoLifecycle.Directory(idp.URL(), "sso-sub-12345")
			if err != nil || !known || after.Revision != 2 || after.RevokedBefore < fence.RevokedBefore {
				t.Fatalf("post-retry directory state = %+v (known=%v err=%v)", after, known, err)
			}
		})
	}
}

func TestDirectoryMFAResetHeldPairingLockAnswers503RetainsFenceAndRetries(t *testing.T) {
	dbbackend.RequirePostgres(t)
	normal := syncFenceBudget
	setSyncFenceBudgetForTest(t, 200*time.Millisecond)

	srv, idp := nativeSignOnServer(t)
	srv.pairingSecret = testSyncKey
	makeMultiTenant(t, srv)
	srv.UseSharedState(srv.globalStore)

	profile := func(active bool) map[string]any {
		return orgUser("sso-sub-12345", orgA, active)
	}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "create-pair-lock", 1, profile(true)))
	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), "sso-sub-12345")
	if err != nil {
		t.Fatal(err)
	}
	deviceID, _ := pairNativeDevice(t, srv, u.ID, "pair-lock-device")
	store, err := srv.userStore(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	subBefore, err := store.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatal(err)
	}

	claims := func(issued int64, jti string) map[string]any {
		c := deviceClaims(map[string]any{"iat": issued, "jti": jti})
		c["org_id"] = orgA
		return c
	}
	issuance := time.Now().Unix()
	idp.SetClaims(claims(issuance, "pair-lock-control"))
	control := httptest.NewRecorder()
	srv.handleNativeSignOn(control, signOnRequest(idp.IDToken()))
	if control.Code != http.StatusOK {
		t.Fatalf("pre-reset sign-in: %d %s", control.Code, control.Body.String())
	}
	idp.SetClaims(claims(issuance, "pair-lock-unused"))
	preResetToken := idp.IDToken()

	// Hold the user's cross-replica pairing lock and verify user.mfa_reset
	// honors syncFenceBudget (answering 503 with Retry-After), keeps RevokedBefore
	// durable, does not record the event, and completes cleanly on retry.
	releasePairing, err := srv.shared.Hold(context.Background(), "pairing:"+u.ID)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.mfa_reset", "reset-held-pairing", 2, profile(true))
	elapsed := time.Since(start)
	if rec.Code != http.StatusServiceUnavailable {
		releasePairing()
		t.Fatalf("mfa_reset under held pairing lock: status = %d (%s), want 503", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		releasePairing()
		t.Fatal("mfa_reset 503 missing Retry-After")
	}
	if elapsed > 2*time.Second {
		releasePairing()
		t.Fatalf("mfa_reset elapsed = %v, want bounded near %v", elapsed, syncFenceBudget)
	}
	if seen, err := srv.ssoLifecycle.DirectoryEventSeen(context.Background(), idp.URL(), "reset-held-pairing", ""); err != nil || seen {
		releasePairing()
		t.Fatalf("event recorded despite 503: seen=%v err=%v", seen, err)
	}
	fence, known, err := srv.ssoLifecycle.Directory(idp.URL(), "sso-sub-12345")
	if err != nil || !known || fence.RevokedBefore == 0 || fence.Revision != 1 {
		releasePairing()
		t.Fatalf("post-503 directory state = %+v (known=%v err=%v), want RevokedBefore>0 Revision=1", fence, known, err)
	}
	rejected := httptest.NewRecorder()
	srv.handleNativeSignOn(rejected, signOnRequest(preResetToken))
	if rejected.Code != http.StatusForbidden || !strings.Contains(rejected.Body.String(), "directory access changed") {
		releasePairing()
		t.Fatalf("pre-reset token before retry: %d %s, want 403 directory access changed", rejected.Code, rejected.Body.String())
	}
	if _, ok, err := store.GetNativeDevice(deviceID); err != nil || !ok {
		releasePairing()
		t.Fatalf("device removed without holding pairing lock: ok=%v err=%v", ok, err)
	}

	releasePairing()
	short := syncFenceBudget
	syncFenceBudget = normal // nothing is held: a busy machine gets its usual time
	if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.mfa_reset", "reset-held-pairing", 2, profile(true))); got != sso.DirectoryApplied {
		t.Fatalf("mfa_reset retry status = %q, want %q", got, sso.DirectoryApplied)
	}
	if _, ok, err := store.GetNativeDevice(deviceID); err != nil || ok {
		t.Fatalf("device survived retry: ok=%v err=%v", ok, err)
	}
	subAfter, err := store.GetOrCreateSubscriberID()
	if err != nil || subAfter == subBefore {
		t.Fatalf("subscriber id not rotated after retry: before=%q after=%q err=%v", subBefore, subAfter, err)
	}

	// Verify disable/delete cleanup also honors syncFenceBudget on a held pairing lock.
	device2, _ := pairNativeDevice(t, srv, u.ID, "pair-lock-device-2")
	releasePairing2, err := srv.shared.Hold(context.Background(), "pairing:"+u.ID)
	if err != nil {
		t.Fatal(err)
	}
	syncFenceBudget = short
	startDel := time.Now()
	delRec := postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.deleted", "delete-held-pairing", 3, profile(false))
	elapsedDel := time.Since(startDel)
	if delRec.Code != http.StatusServiceUnavailable {
		releasePairing2()
		t.Fatalf("user.deleted under held pairing lock: status = %d (%s), want 503", delRec.Code, delRec.Body.String())
	}
	if delRec.Header().Get("Retry-After") == "" {
		releasePairing2()
		t.Fatal("user.deleted 503 missing Retry-After")
	}
	if elapsedDel > 2*time.Second {
		releasePairing2()
		t.Fatalf("user.deleted elapsed = %v, want bounded near %v", elapsedDel, syncFenceBudget)
	}
	if seen, err := srv.ssoLifecycle.DirectoryEventSeen(context.Background(), idp.URL(), "delete-held-pairing", ""); err != nil || seen {
		releasePairing2()
		t.Fatalf("delete event recorded despite 503: seen=%v err=%v", seen, err)
	}

	releasePairing2()
	syncFenceBudget = normal
	if got := directoryStatus(t, postDirectoryWithContext(t, context.Background(), srv, testSyncKey, "user.deleted", "delete-held-pairing", 3, profile(false))); got != sso.DirectoryApplied {
		t.Fatalf("user.deleted retry status = %q, want %q", got, sso.DirectoryApplied)
	}
	if _, ok, err := store.GetNativeDevice(device2); err != nil || ok {
		t.Fatalf("device2 survived delete retry: ok=%v err=%v", ok, err)
	}
}
