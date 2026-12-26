package state_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// Due snoozes name only the scopes with a snooze due; routing and relay
// message lookups return only the owning (org, scope), and every miss looks
// the same.
func TestSharedSnoozeAndRoutingDiscovery(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	now := time.Now()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, subscriber_id, created_at) VALUES
 ('orgA', 'u1', 'user', 'active', 'sub-1', 0), ('orgB', 'u2', 'user', 'active', 'sub-2', 0), ('orgB', 'u3', 'user', 'active', 'sub-3', 0)`, nil},
		{`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, seq) VALUES ('orgA', 'u1', 'dev-1', 1)`, nil},
		{`INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at, woken_at) VALUES
 ('orgA', 'u1', 'due', $1, 0), ('orgA', 'u1', 'due2', $1, 0), ('orgB', 'u2', 'later', $2, 0), ('orgB', 'u3', 'woken', $1, $1)`, []any{now.Unix() - 1, now.Unix() + 3600}},
	} {
		if _, err := e.Super.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}

	due, err := state.DueSnoozesShared(ctx, now, state.ScopeRef{}, 10)
	if err != nil || len(due) != 1 || due[0] != (state.ScopeRef{Org: "orgA", Scope: "u1"}) {
		t.Fatalf("due snoozes %+v, %v; want orgA/u1 only", due, err)
	}
	if due, err := state.DueSnoozesShared(ctx, now, due[0], 10); err != nil || len(due) != 0 {
		t.Fatalf("due snoozes after the last: %+v, %v", due, err)
	}

	for _, c := range []struct {
		kind, key, org, scope string
	}{
		{state.RouteDevice, "dev-1", "orgA", "u1"},
		{state.RouteSubscriber, "sub-2", "orgB", "u2"},
		{state.RouteDevice, "dev-unknown", "", ""},
		{state.RouteSubscriber, "sub-unknown", "", ""},
		{state.RouteDevice, "", "", ""},
		{state.RouteSubscriber, "", "", ""},
		{state.RouteDevice, "sub-1", "", ""},     // a subscriber ID is no device ID
		{state.RouteSubscriber, "dev-1", "", ""}, // and the other way round
	} {
		org, scope, ok, err := state.RoutingOwnerShared(ctx, c.kind, c.key)
		if err != nil || ok != (c.org != "") || org != c.org || scope != c.scope {
			t.Errorf("%s %q: (%q, %q, %t, %v), want (%q, %q)", c.kind, c.key, org, scope, ok, err, c.org, c.scope)
		}
	}
	if _, _, ok, err := state.RoutingOwnerShared(ctx, "push_token", "x"); ok || err == nil {
		t.Error("an unknown key kind must be refused")
	}

	// A cleared subscriber ID routes nothing.
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.scopes SET subscriber_id = NULL WHERE scope_id = 'u2'`); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := state.RoutingOwnerShared(ctx, state.RouteSubscriber, "sub-2"); ok || err != nil {
		t.Errorf("a cleared subscriber still routes (%t, %v)", ok, err)
	}

	// A relay message ID resolves as recorded or through its alias, to the
	// sender's bound org (not the row's); every miss is ("", "").
	for _, q := range []string{
		`INSERT INTO kypost_tenancy.user_orgs (user_id, org_id) VALUES ('u1', 'orgA'), ('u2', 'orgB')`,
		`INSERT INTO kypost_state.ses_messages (message_id, user_id, org_id, at, recipients) VALUES
 ('m1', 'u1', 'orgA', 0, 1), ('m2', 'u2', 'orgA', 0, 1), ('m3', 'u3', 'orgB', 0, 1)`,
		`INSERT INTO kypost_state.ses_message_aliases (message_id, canonical_id) VALUES ('alias-m2', 'm2'), ('alias-m3', 'm3')`,
	} {
		if _, err := e.Super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, c := range []struct{ id, user, org string }{
		{"m1", "u1", "orgA"},
		{"m2", "u2", "orgB"}, // the binding wins over the row's org
		{"alias-m2", "u2", "orgB"},
		{"m3", "", ""}, // an unbound sender
		{"alias-m3", "", ""},
		{"unknown", "", ""},
		{"", "", ""},
	} {
		user, org, err := state.SESMessageAccountShared(ctx, c.id)
		if err != nil || user != c.user || org != c.org {
			t.Errorf("relay message %q: (%q, %q, %v), want (%q, %q)", c.id, user, org, err, c.user, c.org)
		}
	}
}

// A start without its key is refused while any organisation's account holds a sealed push
// secret, and goes on when none does.
func TestSharedPushKeyPreflight(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	t.Setenv("SECRET_DIR", t.TempDir())
	ctx, base := t.Context(), os.Getenv("STATE_DIR")
	exec := func(q string) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, subscriber_id, created_at) VALUES ('orgA', 'u1', 'user', 'active', 'sub-1', 0), ('orgB', 'u2', 'user', 'active', 'sub-2', 0)`)
	exec(`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, seq, auth) VALUES ('orgA', 'u1', 'dev-1', 1, 'plain')`)
	if err := state.PreflightPushAuthKey(ctx, base); err != nil {
		t.Fatalf("no sealed secret, yet refused: %v", err)
	}
	exec(`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, seq, auth) VALUES ('orgB', 'u2', 'dev-2', 1, 'kpps1:x')`)
	if err := state.PreflightPushAuthKey(ctx, base); err == nil {
		t.Fatal("a sealed secret without its key must refuse the start")
	}
}
