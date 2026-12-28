package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// TestPairingTokenRefusedAfterRevocation: a request that proved an old password or session, and
// was held up while the account's credentials were reset, gets no token for what came after.
// On PostgreSQL the reset runs on another replica.
func TestPairingTokenRefusedAfterRevocation(t *testing.T) {
	const password = "pairing-revoked-testpassword"
	ways := map[string]func(t *testing.T, s *Server, u users.User) *httptest.ResponseRecorder{
		"session and password": func(t *testing.T, s *Server, u users.User) *httptest.ResponseRecorder {
			return deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/pairing", `{"authSecret":"`+userAuthSecret(s, u.ID, password)+`"}`)
		},
		"session stepped up": func(t *testing.T, s *Server, u users.User) *httptest.ResponseRecorder {
			authRequestAs(s, httptest.NewRequest(http.MethodGet, "/", nil), u.ID)
			proof := testProof(s, u.ID)
			if ok, err := s.changeSession(t.Context(), "session-token-"+u.ID, func(sess *Session) bool { sess.SteppedUpAt, sess.StepUpProof = time.Now(), proof; return true }); err != nil || !ok {
				t.Fatal("step up", ok, err)
			}
			return deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/pairing", `{"pageStepUp":true}`)
		},
		"review password": func(t *testing.T, s *Server, u users.User) *httptest.ResponseRecorder {
			if _, err := s.users.ClearMustChangePassword(u.ID); err != nil {
				t.Fatal(err)
			}
			return reviewPairing(s, map[string]string{"username": u.Username, "authSecret": testAuthSecret(s, u.Username, password)}, "203.0.113.90:1")
		},
	}
	// other is where the reset runs. spared says that the session is still there
	// afterwards, so the person is asked to confirm instead of to sign in.
	events := map[string]struct {
		during func(t *testing.T, other *Server, u users.User)
		spared bool
	}{
		"reset": {during: func(t *testing.T, other *Server, u users.User) {
			if _, err := other.users.SetPassword(context.Background(), u.ID, "another-testpassword-1", false, nil); err != nil {
				t.Error(err)
			}
			if err := other.revokeAllUserCredentials(u); err != nil {
				t.Error(err)
			}
		}},
		"reset that spares the session": {spared: true, during: func(t *testing.T, other *Server, u users.User) {
			if err := other.revokeAllUserCredentialsExcept(u, "session-token-"+u.ID); err != nil {
				t.Error(err)
			}
		}},
		// The request waits for it, instead of being answered from before it.
		"reset under way": {during: func(t *testing.T, other *Server, u users.User) {
			release, err := other.holdUserPairing(context.Background(), u.ID)
			if err != nil {
				t.Error(err)
				return
			}
			go func() {
				defer release()
				time.Sleep(50 * time.Millisecond)
				_ = other.revokeUserSessions(u.ID, "") // a failure shows as a token given out
			}()
		}},
		// Any one of the three things a revocation leaves behind is enough.
		"only the stamp was written": {spared: true, during: func(t *testing.T, other *Server, u users.User) {
			if err := other.revokeUserSessions(u.ID, "session-token-"+u.ID); err != nil {
				t.Error(err)
			}
		}},
		"only the pairing ID rotated": {spared: true, during: func(t *testing.T, other *Server, u users.User) {
			if err := other.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil); err != nil {
				t.Error(err)
			}
		}},
		"only the password changed": {spared: true, during: func(t *testing.T, other *Server, u users.User) {
			if _, err := other.users.SetPassword(context.Background(), u.ID, "another-testpassword-1", false, nil); err != nil {
				t.Error(err)
			}
		}},
		"only deactivated and back": {during: func(t *testing.T, other *Server, u users.User) {
			if _, err := other.users.Deactivate(u.ID); err != nil {
				t.Error(err)
			}
			if _, err := other.users.Reactivate(u.ID); err != nil {
				t.Error(err)
			}
		}},
		"nothing": {during: func(*testing.T, *Server, users.User) {}},
	}
	for way, call := range ways {
		for event, e := range events {
			t.Run(way+"/"+event, func(t *testing.T) {
				var s, other *Server
				if dbbackend.Postgres() {
					s, other = sharedPair(t)
				} else {
					s = newTestServer(t)
					other = s
				}
				s.pairingSecret = "test-pairing-secret-at-least-32-bytes-long"
				s.serverBaseURL = "https://mail.example"
				t.Setenv("REVIEW_PAIRING_USERNAME", "pairing-user")
				u, err := s.users.Create(t.Context(), "pairing-user", password, users.RoleUser)
				if err != nil {
					t.Fatal(err)
				}
				ran := false
				s.pairingBeforeIssue = func() { ran = true; e.during(t, other, u) }
				rec := call(t, s, u)
				want, text := http.StatusUnauthorized, "unauthorized"
				switch {
				case event == "nothing":
					want, text = http.StatusOK, `"pairingToken"`
				case way == "review password":
					want, text = http.StatusForbidden, "Sign in again"
				case e.spared:
					want, text = http.StatusForbidden, "Confirm it's you again"
				}
				if !ran || rec.Code != want || !strings.Contains(rec.Body.String(), text) || want != http.StatusOK && strings.Contains(rec.Body.String(), `"pairingToken"`) {
					t.Fatalf("paused: %v, status %d body %s, want %d %q", ran, rec.Code, rec.Body.String(), want, text)
				}
			})
		}
	}
}

// TestPairingTokenRefusedAfterSignOut: signing out ends one session and marks nobody.
func TestPairingTokenRefusedAfterSignOut(t *testing.T) {
	s, u := newDeviceGrantServer(t)
	s.pairingSecret = "test-pairing-secret-at-least-32-bytes-long"
	s.pairingBeforeIssue = func() {
		if err := s.dropSession(t.Context(), "session-token-"+u.ID); err != nil {
			t.Error(err)
		}
	}
	rec := deviceGrantCall(t, s, u.ID, http.MethodPost, "/api/notifications/pairing", `{"authSecret":"`+userAuthSecret(s, u.ID, deviceGrantPassword)+`"}`)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), `"pairingToken"`) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

// TestNativeSignOnRefusedAfterRevocationKeepingTheLink: a reset may leave the link to the
// provider alone; the sign-on that was under way is still an old one, whatever part of the
// reset it can see.
func TestNativeSignOnRefusedAfterRevocationKeepingTheLink(t *testing.T) {
	for name, during := range map[string]func(s *Server, u users.User) error{
		"whole":          func(s *Server, u users.User) error { return s.revokeUserCredentials(u, "", true) },
		"only the stamp": func(s *Server, u users.User) error { return s.revokeUserSessions(u.ID, "") },
		"only the ID rotation": func(s *Server, u users.User) error {
			return s.revokeUserDevices(t.Context(), u.ID, credentialsChanged, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, idp := nativeSignOnServer(t)
			u := linkedPasswordAccount(t, s)
			s.pairingBeforeIssue = func() {
				if err := during(s, u); err != nil {
					t.Error(err)
				}
			}
			idp.SetClaims(deviceClaims(nil))
			rec := httptest.NewRecorder()
			s.handleNativeSignOn(rec, signOnRequest(idp.IDToken()))
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "pairingToken") {
				t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
			}
		})
	}
}
