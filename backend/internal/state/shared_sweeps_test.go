package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// Due snoozes name only the scopes with a snooze due; routing lookups return
// only the owning (org, scope), and every miss looks the same.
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

	due, err := state.DueSnoozesShared(ctx, now, 10)
	if err != nil || len(due) != 1 || due[0] != (state.ScopeRef{Org: "orgA", Scope: "u1"}) {
		t.Fatalf("due snoozes %+v, %v; want orgA/u1 only", due, err)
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
}
