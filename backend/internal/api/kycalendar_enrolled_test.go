package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
)

func postEnrolled(t *testing.T, srv *Server, secret []byte, eventID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	h, err := syncauth.Sign(secret, time.Now(), kycalendar.EventEnrolled, eventID, raw)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/calendar/enrolled", bytes.NewReader(raw))
	h.Apply(req)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

// Contract section 4d: an enrollment marks the account's held invitations due; it carries no
// key, so the most a forged one could do is make KyPost ask KyCalendar sooner.
func TestCalendarEnrolledMarksHeldInvitationsDue(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	f := newKyCalFixture(t)
	who := map[string]any{"sub": "sub-1", "issuer": kycalIssuer}
	if rec := postEnrolled(t, f.srv, kycalSecret, "en-1", who); rec.Code != http.StatusOK || answerCode(rec) != "none" {
		t.Fatalf("nothing held: %d %s", rec.Code, rec.Body)
	}
	d := kycalendar.OpenDeferred(f.srv.userStateDir(f.userID), f.userID, kycalendar.DeferredKeyPath())
	now := time.Now()
	if err := d.Hold(kycalendar.DeferredItem{EventID: "ev-1", From: "bob@x.test", Method: "REQUEST", ICS: []byte("BEGIN:VCALENDAR\r\n")}, now, false); err != nil {
		t.Fatal(err)
	}
	if rec := postEnrolled(t, f.srv, kycalSecret, "en-2", who); rec.Code != http.StatusAccepted || answerCode(rec) != "delivering" {
		t.Fatalf("held: %d %s", rec.Code, rec.Body)
	}
	if rec := postEnrolled(t, f.srv, kycalSecret, "en-2", who); answerCode(rec) != "duplicate" {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}
	// Due: the very next tick takes it, without waiting out the check interval.
	if _, live, err := d.Pending(now.Add(time.Second)); err != nil || len(live) != 1 {
		t.Fatal("not due after enrollment", live, err)
	}

	for name, tc := range map[string]struct {
		secret []byte
		body   any
		status int
		code   string
	}{
		"forged":      {[]byte("not-the-secret-not-the-secret-not-the-secret"), who, http.StatusUnauthorized, "bad_signature"},
		"unknown sub": {kycalSecret, map[string]any{"sub": "sub-9", "issuer": kycalIssuer}, http.StatusNotFound, "no_user"},
		"no issuer":   {kycalSecret, map[string]any{"sub": "sub-1"}, http.StatusBadRequest, "bad_body"},
	} {
		if rec := postEnrolled(t, f.srv, tc.secret, "en-"+name, tc.body); rec.Code != tc.status || answerCode(rec) != tc.code {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

// On a hosted server the call also asks for the account's key, for the parts of mail still to arrive.
func TestCalendarEnrolledAsksForTheKey(t *testing.T) {
	t.Setenv("SECRET_DIR", t.TempDir())
	f := newKyCalFixture(t)
	h, err := ingress.Open(filepath.Join(f.srv.stateDir, "receiving"), ingress.ReceivingLimits)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	wanted := func() int {
		t.Helper()
		owners, err := h.ClaimCalendarKeys(t.Context(), time.Now(), 5)
		if err != nil {
			t.Fatal(err)
		}
		return len(owners)
	}
	who := map[string]any{"sub": "sub-1", "issuer": kycalIssuer, "org_id": orgA}
	if rec := postEnrolled(t, f.srv, kycalSecret, "en-1", who); rec.Code != http.StatusOK || wanted() != 0 {
		t.Fatalf("single mode: %d %s", rec.Code, rec.Body)
	}
	db := makeMultiTenant(t, f.srv)
	u, _ := f.srv.users.Get(f.userID)
	bindOrg(t, f.srv, db, u, orgA)
	if rec := postEnrolled(t, f.srv, kycalSecret, "en-2", who); rec.Code != http.StatusOK || wanted() != 1 {
		t.Fatalf("hosted: %d %s", rec.Code, rec.Body)
	}
	// Switching the calendar off deletes the key at once.
	key := ingress.CalendarKey{Owner: f.userID, Cell: "c", Account: "a", Version: 1, Key: []byte("k"), Hash: "h"}
	if err := h.SetCalendarKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ body, hash string }{{`{"enabled":true}`, "h"}, {`{"enabled":false}`, ""}} {
		req := httptest.NewRequest(http.MethodPut, "/api/settings/kycalendar", strings.NewReader(c.body))
		authRequestAs(f.srv, req, f.userID)
		rec := httptest.NewRecorder()
		f.srv.routes().ServeHTTP(rec, req)
		if k, err := h.CalendarKeyOf(t.Context(), f.userID); rec.Code != http.StatusOK || err != nil || k.Hash != c.hash {
			t.Fatalf("%s: %d %s, key %q, %v", c.body, rec.Code, rec.Body, k.Hash, err)
		}
	}
	// PostgreSQL holds the store: a replica whose folder is still missing finds it all the same.
	if dbbackend.Postgres() {
		if err := os.RemoveAll(filepath.Join(f.srv.stateDir, "receiving")); err != nil {
			t.Fatal(err)
		}
		again, err := f.srv.openHolding()
		if err != nil || again == nil {
			t.Fatal("the store isn't found without its local folder", err)
		}
		_ = again.Close()
	}
}
