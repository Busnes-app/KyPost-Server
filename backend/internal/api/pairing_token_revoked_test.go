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
			if ok, err := s.changeSession(t.Context(), "session-token-"+u.ID, func(sess *Session) bool { sess.SteppedUpAt = time.Now(); return true }); err != nil || !ok {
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
	// other is where the reset runs.
	events := map[string]struct {
		during func(t *testing.T, other *Server, u users.User)
		want   int
	}{
		"nothing": {func(*testing.T, *Server, users.User) {}, http.StatusOK},
		"reset": {func(t *testing.T, other *Server, u users.User) {
			if _, err := other.users.SetPassword(context.Background(), u.ID, "another-testpassword-1", false, nil); err != nil {
				t.Error(err)
			}
			if err := other.revokeAllUserCredentials(u); err != nil {
				t.Error(err)
			}
		}, http.StatusForbidden},
		"reset that spares the session": {func(t *testing.T, other *Server, u users.User) {
			if err := other.revokeAllUserCredentialsExcept(u, "session-token-"+u.ID); err != nil {
				t.Error(err)
			}
		}, http.StatusForbidden},
		// The request waits for it, instead of being answered from before it.
		"reset under way": {func(t *testing.T, other *Server, u users.User) {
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
		}, http.StatusForbidden},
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
				if !ran || rec.Code != e.want || strings.Contains(rec.Body.String(), `"pairingToken"`) != (e.want == http.StatusOK) {
					t.Fatalf("paused: %v, status %d body %s, want %d", ran, rec.Code, rec.Body.String(), e.want)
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
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), `"pairingToken"`) {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

// TestNativeSignOnRefusedAfterRevocationKeepingTheLink: a reset may leave the link to the
// provider alone; the sign-on that was under way is still an old one.
func TestNativeSignOnRefusedAfterRevocationKeepingTheLink(t *testing.T) {
	s, idp := nativeSignOnServer(t)
	u := linkedPasswordAccount(t, s)
	s.pairingBeforeIssue = func() {
		if err := s.revokeUserCredentials(u, "", true); err != nil {
			t.Error(err)
		}
	}
	idp.SetClaims(deviceClaims(nil))
	rec := httptest.NewRecorder()
	s.handleNativeSignOn(rec, signOnRequest(idp.IDToken()))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "pairingToken") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}
