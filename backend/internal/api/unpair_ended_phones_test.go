package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Somebody loses a phone and changes the password first, on a server with its own passwords.
// The phone has then only been asked to sign in again and is no longer listed. "Revoke every
// paired device" still reaches it, and only this person's phones; if that can't be stored, it
// says so and can be pressed again.
func TestUnpairAllReachesPhonesThatHadEnded(t *testing.T) {
	srv := newTestServer(t)
	as := func(user string, handler http.HandlerFunc, method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, r, user)
		r.SetPathValue("id", target)
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec
	}
	person := func(name string, phones ...string) (string, []phone) {
		u, err := srv.users.Create(t.Context(), name, name+"-password-long", users.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.users.ClearMustChangePassword(u.ID); err != nil {
			t.Fatal(err)
		}
		var ps []phone
		for _, id := range phones {
			var p phone
			p.id, p.secret = pairNativeDevice(t, srv, u.ID, id)
			ps = append(ps, p)
		}
		return u.ID, ps
	}
	admin := srv.mustBootstrapUserID(t)
	quinn, phones := person("quinn", "lost", "kept")
	robin, others := person("robin", "robins")
	ended := func(user string, paired, want int) {
		t.Helper()
		rec := as(user, srv.withAuth(srv.handleNotificationNativeDevices), http.MethodGet, "", "")
		var got struct {
			Devices      []any `json:"devices"`
			EndedDevices *int  `json:"endedDevices"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.EndedDevices == nil || len(got.Devices) != paired || *got.EndedDevices != want {
			t.Fatalf("%d %s, want %d paired and %d ended (%v)", rec.Code, rec.Body, paired, want, err)
		}
	}
	unpair := func() int {
		return as(quinn, srv.withAuth(srv.handleNotificationNativeUnpair), http.MethodPost, "", `{}`).Code
	}
	ended(quinn, 2, 0)
	for _, id := range []string{quinn, robin} {
		if rec := as(admin, srv.handleUsersResetPassword, http.MethodPost, id, `{"password":"another-long-password"}`); rec.Code != http.StatusOK {
			t.Fatalf("reset: %d %s", rec.Code, rec.Body)
		}
	}
	ended(quinn, 0, 2)
	kept := phone{id: "kept"}
	_, kept.secret = pairNativeDevice(t, srv, quinn, "kept")
	ended(quinn, 1, 1) // the one paired again is in the list
	expectPhone(t, srv, "signed out", phones[0], http.StatusUnauthorized, "session_expired")

	repair := refuseWrites(t, filepath.Join(srv.stateDir, "state.db"), "revoked_native_devices", "device_id = 'lost'")
	if code := unpair(); code != http.StatusServiceUnavailable {
		t.Fatalf("while it can't be stored: %d, want 503", code)
	}
	expectPhone(t, srv, "not stored", phones[0], http.StatusUnauthorized, "session_expired")
	repair()
	if code := unpair(); code != http.StatusOK {
		t.Fatalf("again: %d", code)
	}
	ended(quinn, 0, 0)
	expectPhone(t, srv, "lost", phones[0], http.StatusUnauthorized, "device_revoked")
	expectPhone(t, srv, "paired again", kept, http.StatusUnauthorized, "device_revoked")
	ended(robin, 0, 1)
	expectPhone(t, srv, "somebody else's", others[0], http.StatusUnauthorized, "session_expired")
}
