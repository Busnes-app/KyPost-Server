package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// KyIdentity says when a two-step reset took place, and the update can arrive much later. What
// was signed in up to ten seconds after that time ends, and so does everything that names no
// KyIdentity sign-in; whoever signed in again since stays signed in. Without a usable time
// everything ends.
func TestLateTwoStepResetKeepsNewerSignIns(t *testing.T) {
	now := time.Now().Unix()
	const endpoint = "https://93.184.216.34/"
	for name, c := range map[string]struct {
		event string
		at    any
		kept  bool
	}{
		"an hour late":     {"user.mfa_reset", now - 3600, true},
		"no time":          {"user.mfa_reset", nil, false},
		"a word":           {"user.mfa_reset", "yesterday", false},
		"a number as text": {"user.mfa_reset", "1", false},
		"a fraction":       {"user.mfa_reset", float64(now-3600) + 0.5, false},
		"zero":             {"user.mfa_reset", 0, false},
		"negative":         {"user.mfa_reset", -1, false},
		"in the future":    {"user.mfa_reset", now + 3600, false},
		"a little ahead":   {"user.mfa_reset", nil, false}, // set below
		"disabled":         {"user.updated", now - 3600, false},
		"reset, disabled":  {"user.mfa_reset", now - 3600, false},
		"reset, app off":   {"user.mfa_reset", now - 3600, false},
		"reset, demoted":   {"user.mfa_reset", now - 3600, false},
	} {
		for _, rows := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/in memory", true: "/in rows"}[rows], func(t *testing.T) {
				srv, idp, db := nativeMultiSSOServer(t)
				if rows {
					srv.shared = srv.globalStore
				} else if srv.shared != nil {
					t.Skip("this database keeps every session in rows")
				}
				alice := provisionMember(t, srv, db, "alice", orgA)
				seedAgentToken(t, srv, alice.ID, state.AgentScopeRead, time.Now())
				browsers, phones := map[string]*http.Cookie{}, map[string]phone{}
				for sid, at := range map[string]int64{"older": now - 3590, "newer": now - 3589, "somebody else's": now - 3589} {
					browsers[sid] = hostedBrowser(t, srv, idp, "alice", "sid-"+sid, orgA)
					if _, err := srv.changeSession(t.Context(), browsers[sid].Value, func(s *Session) bool {
						s.SSO.IssuedAt = time.Unix(at, 0)
						if sid == "somebody else's" {
							s.SSO.Subject = "bob"
						}
						return true
					}); err != nil {
						t.Fatal(err)
					}
					if sid == "somebody else's" {
						continue
					}
					storeSubscription(t, srv, browsers[sid], endpoint+sid)
					phones[sid] = qrTwinOf(t, srv, alice, "phone-"+sid)
				}
				store, err := srv.userStore(alice.ID)
				if err != nil {
					t.Fatal(err)
				}
				devices, err := store.ListNativeDevicesStrict()
				if err != nil {
					t.Fatal(err)
				}
				for _, dev := range devices {
					dev.SSOIssuedAt = now - 3590
					if dev.DeviceID == "phone-newer" {
						dev.SSOIssuedAt++
					}
					if err := store.UpsertNativeDeviceByID(dev); err != nil {
						t.Fatal(err)
					}
				}
				// A session and a phone that name no sign-in.
				local := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
				authRequestAs(srv, local, alice.ID)
				if err := store.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "phone-local", Platform: "android", UserID: alice.ID,
					SecretHash: users.HashDeviceSecret("s"), RegisteredAt: time.Now().UTC().Format(time.RFC3339), UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
					t.Fatal(err)
				}

				if name == "reset, demoted" { // the event makes a member of them again
					staff := srv.users.StaffOrg
					srv.users.StaffOrg = ""
					if _, err := srv.users.SetRole(alice.ID, users.RoleAdmin); err != nil {
						t.Fatal(err)
					}
					srv.users.StaffOrg = staff
				}
				event := orgUser("alice", orgA, name != "disabled" && name != "reset, disabled" && name != "reset, app off")
				if name == "reset, app off" {
					event["ky_reason"] = sso.LogoutOrgNotActive
				}
				if c.at != nil {
					event["ky_event_at"] = c.at
				}
				sent := time.Now().Unix()
				if name == "a little ahead" {
					event["ky_event_at"] = sent + 8
				}
				for _, want := range []string{sso.DirectoryApplied, sso.DirectoryAlreadyApplied} {
					if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, c.event, "late", 2, event)); got != want {
						t.Fatalf("%s, want %s", got, want)
					}
				}

				for sid, cookie := range browsers {
					_, live, err := srv.lookupSession(t.Context(), cookie.Value)
					if want := c.kept && sid == "newer"; err != nil || live != want {
						t.Errorf("%s browser signed in %v, want %v (%v)", sid, live, want, err)
					}
				}
				if _, live, err := srv.currentUser(local); err != nil || live {
					t.Error("a session without a sign-in stayed", err)
				}
				if tokens, err := srv.globalStore.AgentTokens(t.Context(), alice.ID); err != nil || len(tokens) != 0 {
					t.Error("agent tokens stayed", tokens, err)
				}
				if c.kept {
					devicesLeft(t, srv, alice.ID, 1)
					subscriptionsLeft(t, srv, alice.ID, "newer")
					if code, reason := phoneAnswer(t, srv, phones["newer"]); code != http.StatusOK {
						t.Errorf("newer phone: %d %q", code, reason)
					}
					expectPhone(t, srv, "older", phones["older"], http.StatusUnauthorized, "session_expired")
				} else {
					devicesLeft(t, srv, alice.ID, 0)
					subscriptionsLeft(t, srv, alice.ID)
				}

				fence, _, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, "alice")
				if err != nil {
					t.Fatal(err)
				}
				if c.kept {
					if fence.RevokedBefore != now-3589 {
						t.Errorf("ID tokens refused before %d, want %d", fence.RevokedBefore, now-3589)
					}
					// Signing in again needn't wait for the 31 seconds, only for proofFence's margin.
					time.Sleep(fenceMargin)
					hostedBrowser(t, srv, idp, "alice", "sid-next", orgA)
				} else if from := map[bool]int64{true: sent + 31, false: sent}[c.event == "user.mfa_reset"]; fence.RevokedBefore < from || fence.RevokedBefore > time.Now().Unix()+31 {
					t.Errorf("ID tokens refused before %d, want at least %d", fence.RevokedBefore, from)
				}
			})
		}
	}
}

// A late reset never lowers the bound an earlier change has set, and a person Mail doesn't know
// yet gets the reset's own bound too.
func TestLateTwoStepResetKeepsTheHigherBound(t *testing.T) {
	srv, _, db := nativeMultiSSOServer(t)
	provisionMember(t, srv, db, "alice", orgA)
	now, issuer := time.Now().Unix(), srv.ssoStore.Load().IssuerURL
	reset := func(sub, id string, revision int, active bool, at any) int64 {
		t.Helper()
		event := orgUser(sub, orgA, active)
		if at != nil {
			event["ky_event_at"] = at
		}
		directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.mfa_reset", id, revision, event))
		d, _, err := srv.ssoLifecycle.Directory(issuer, sub)
		if err != nil {
			t.Fatal(err)
		}
		return d.RevokedBefore
	}
	first := reset("alice", "first", 2, true, nil)
	if got := reset("alice", "late", 3, true, now-3600); got != first {
		t.Errorf("bound went from %d to %d", first, got)
	}
	srv.nativeMail = true // whose account waits for its mailbox
	if got := reset("bob", "unknown", 1, true, now-3600); got != now-3589 {
		t.Errorf("bound of a person without an account: %d, want %d", got, now-3589)
	}
	if got := reset("carol", "off", 1, false, now-3600); got < now {
		t.Errorf("bound of a disabled person without an account: %d", got)
	}
}
