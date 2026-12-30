package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The shared_v2 auth snapshot resolves a live session to its own account
// only: an unknown, expired or foreign-org token reads nothing of another
// account, and the subscriber ID comes from the session's own scope row.
func TestAuthSnapshotSharedReadsOnlyTheSessionsScope(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now()
	account := func(id, org string) []byte {
		b, _ := json.Marshal(users.User{ID: id, Username: id, OrgID: org, SSOIssuer: "https://id", SSOSub: "sub-" + id})
		return b
	}
	session := func(id string) string {
		b, _ := json.Marshal(Session{UserID: id, IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
		return string(b)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgA'), ('u2', 'orgB')`, nil},
		{`INSERT INTO kypost_tenancy.orgs (id, status, revision, enabled, quotas_json, polled_at) VALUES ('orgA', 'active', 1, 1, '{}', $1)`, []any{now.Unix()}},
		{`INSERT INTO kypost_volumes.accounts (id, username, issuer, subject, record) VALUES ('u1', 'u1', 'https://id', 'sub-u1', $1), ('u2', 'u2', 'https://id', 'sub-u2', $2)`,
			[]any{account("u1", "orgA"), account("u2", "orgB")}},
		{`INSERT INTO kypost_state.sessions (token_hash, user_id, data, expires_at) VALUES ($1, 'u1', $2, $4), ($3, 'u1', $2, $5), ($6, 'u2', $7, $4)`,
			[]any{sessionHash("tok1"), session("u1"), sessionHash("old1"), now.Add(time.Hour).UnixMilli(), now.Add(-time.Second).UnixMilli(), sessionHash("tok2"), session("u2")}},
		{`INSERT INTO kypost_state.meta (key, value) VALUES ('sso_epoch', '7')`, nil},
		{`INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, subscriber_id, created_at) VALUES
 ('orgA', 'u1', 'user', 'active', 'subscriber-u1', 0), ('orgB', 'u2', 'user', 'active', 'subscriber-u2', 0)`, nil},
	} {
		if _, err := e.Super.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	s := &Server{configDir: t.TempDir()}

	snap, err := s.readAuthSnapshotShared(ctx, "tok1", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.sessionFound || snap.sess.UserID != "u1" || snap.ssoEpoch != 7 || snap.restoreHeld {
		t.Fatalf("session = %+v (found %t, epoch %d, held %t)", snap.sess, snap.sessionFound, snap.ssoEpoch, snap.restoreHeld)
	}
	if !snap.userFound || snap.user.ID != "u1" || snap.user.OrgID != "orgA" || !snap.org.Known || snap.org.Status != "active" {
		t.Fatalf("account = %+v, org = %+v, err %v", snap.user, snap.org, snap.userErr)
	}
	if snap.me == nil || !snap.me.hasSubID || snap.me.subscriberID != "subscriber-u1" || !snap.me.hasSettings {
		t.Fatalf("me = %+v", snap.me)
	}

	// KyIdentity's export permission counts only for the revision that brought it.
	for revision, want := range map[int]bool{-2: false, 0: false, 1: true} {
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_tenancy.orgs SET export_revision = $1`, revision); err != nil {
			t.Fatal(err)
		}
		if snap, err := s.readAuthSnapshotShared(ctx, "tok1", false, false); err != nil || snap.org.Export != want {
			t.Fatalf("export revision %d: %+v, err %v", revision, snap.org, err)
		}
	}

	// /api/auth/me's file policy rides in the first batch.
	if snap, err := s.readAuthSnapshotShared(ctx, "tok1", true, true); err != nil || snap.me == nil || !snap.me.hasFilePolicy || snap.user.ID != "u1" {
		t.Fatalf("with file policy: %+v, err %v", snap.me, err)
	}

	// The payment date rides with the account: each organisation has its own answer.
	for _, tc := range []struct {
		what, token, org, staff, state string
		date                           int64
		warmup, granted                bool
	}{
		{"paid", "tok1", "orgA", "", "plan", now.Add(-8 * 24 * time.Hour).Unix(), false, false},
		{"unpaid", "tok2", "orgB", "", "plan", 0, true, false},
		{"the staff organisation", "tok1", "orgA", "orgA", "plan", 1, true, false},
		{"a grant", "tok2", "orgB", "", "granted", now.Add(time.Hour).Unix(), false, true},
		{"a grant that ended", "tok2", "orgB", "", "granted", now.Add(-time.Hour).Unix(), true, true},
	} {
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_tenancy.orgs (id, status, revision, enabled, quotas_json, polled_at, external_send_revision, external_send, external_send_since)
 VALUES ($1, 'active', 1, 1, '{}', $2, 1, $4, $3) ON CONFLICT (id) DO UPDATE SET external_send_revision = 1, external_send = $4, external_send_since = $3`, tc.org, now.Unix(), tc.date, tc.state); err != nil {
			t.Fatal(err)
		}
		s := &Server{configDir: s.configDir, staffOrg: tc.staff}
		if snap, err := s.readAuthSnapshotShared(ctx, tc.token, true, true); err != nil || snap.me == nil || snap.me.outboundWarmup != tc.warmup || snap.me.outboundGranted != tc.granted {
			t.Errorf("%s: %+v, err %v", tc.what, snap.me, err)
		}
	}
	if _, err := e.Super.Exec(ctx, `DELETE FROM kypost_tenancy.orgs WHERE id = 'orgB'`); err != nil {
		t.Fatal(err)
	}

	for _, token := range []string{"old1", "unknown", ""} {
		snap, err := s.readAuthSnapshotShared(ctx, token, true, false)
		if err != nil || snap.sessionFound || snap.userFound || snap.me != nil {
			t.Errorf("token %q: found %t, user %t, me %v, err %v", token, snap.sessionFound, snap.userFound, snap.me, err)
		}
	}

	// Another org's session sees its own account, scope and (absent) org row.
	if snap, err := s.readAuthSnapshotShared(ctx, "tok2", true, false); err != nil || snap.user.ID != "u2" || snap.me.subscriberID != "subscriber-u2" || snap.org.Known {
		t.Fatalf("org B session: user %q, subscriber %q, org %+v, err %v", snap.user.ID, snap.me.subscriberID, snap.org, err)
	}

	// A record whose org disagrees with the binding the session resolved
	// through is not the session's account.
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_volumes.accounts SET record = $1 WHERE id = 'u2'`, account("u2", "orgA")); err != nil {
		t.Fatal(err)
	}
	if snap, err := s.readAuthSnapshotShared(ctx, "tok2", false, false); err != nil || snap.userFound || snap.userErr == nil {
		t.Fatalf("mismatched org: found %t, userErr %v, err %v", snap.userFound, snap.userErr, err)
	}

	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_volumes.documents (root, path, owner, body, updated_at) VALUES ('state', $1, NULL, '\x00', 0)`, sso.NativeRestoreHoldFile); err != nil {
		t.Fatal(err)
	}
	if snap, err := s.readAuthSnapshotShared(ctx, "tok1", false, false); err != nil || !snap.restoreHeld {
		t.Fatalf("restore hold: held %t, err %v", snap.restoreHeld, err)
	}

	// Serving the layout, the snapshot every authenticated request takes is this one.
	e.Serve(t)
	e.Mount(t)
	stateDir := os.Getenv("STATE_DIR")
	if s.tenancy, err = tenancy.Open(stateDir, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.tenancy.Close() })
	if s.shared, err = state.New(stateDir); err != nil {
		t.Fatal(err)
	}
	s.stateDir, s.configDir = stateDir, os.Getenv("CONFIG_DIR")
	snap, used, err := s.readAuthSnapshotPG(ctx, nil, "tok1", true, false)
	if err != nil || !used || snap.user.ID != "u1" || snap.me == nil || snap.me.subscriberID != "subscriber-u1" {
		t.Fatalf("by the served layout: used %t, user %q, me %+v, %v", used, snap.user.ID, snap.me, err)
	}
	if snap, used, err := s.readAuthSnapshotPG(ctx, nil, "unknown", true, false); err != nil || !used || snap.sessionFound {
		t.Fatalf("an unknown token: used %t, found %t, %v", used, snap.sessionFound, err)
	}

	// A subscriber nobody has is refused; one that could not be looked up is asked to come back.
	if s.logger, err = logging.NewWithOutput(io.Discard); err != nil {
		t.Fatal(err)
	}
	s.pairingSecret = "pairing-secret-for-this-test"
	register := func() int {
		token, _, err := s.mintTestPairing("", "subscriber-nobody", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.handleNotificationNativeRegister(rec, httptest.NewRequest(http.MethodPost, "/api/notifications/native/register",
			strings.NewReader(`{"subscriberId":"subscriber-nobody","pairingToken":"`+token+`","deviceToken":"device-token","platform":"android"}`)))
		return rec.Code
	}
	if user, ok, err := s.lookupUserBySubscriber(ctx, "subscriber-u1"); user != "u1" || !ok || err != nil {
		t.Fatalf("subscriber of u1: %q, %t, %v", user, ok, err)
	}
	if code := register(); code != http.StatusUnauthorized {
		t.Fatalf("an unknown subscriber: status %d, want 401", code)
	}
	if _, err := e.Super.Exec(ctx, `ALTER FUNCTION kypost_user_state.sys_lookup_routing_owner RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if code := register(); code != http.StatusServiceUnavailable {
		t.Fatalf("a failed lookup: status %d, want 503", code)
	}
}
