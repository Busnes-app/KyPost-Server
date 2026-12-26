package state

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// ScopeRef names one shared_v2 user-state scope.
type ScopeRef struct{ Org, Scope string }

// DueSnoozesShared lists up to limit scopes with a snooze due at now after
// the keyset after, ordered by org and scope
// (kypost_user_state.sys_due_snoozes, KyPost database redesign PR 3c), from
// a connection holding no capability; waking them then runs under each
// scope's own. The zero ScopeRef starts at the first; the last one returned
// is the next page's after. No runtime path calls it until the cutover.
func DueSnoozesShared(ctx context.Context, now time.Time, after ScopeRef, limit int) ([]ScopeRef, error) {
	var out []ScopeRef
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, scope_id FROM kypost_user_state.sys_due_snoozes($1, $2, $3, $4)`, now.Unix(), after.Org, after.Scope, limit)
		if err != nil {
			return err
		}
		var r ScopeRef
		_, err = pgx.ForEachRow(rows, []any{&r.Org, &r.Scope}, func() error {
			out = append(out, r)
			return nil
		})
		return err
	})
	return out, err
}

// sealedPushAuthShared says whether any account of the shared layout holds a
// sealed Web Push secret (kypost_user_state.sys_sealed_push_auth).
func sealedPushAuthShared(ctx context.Context) (sealed bool, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kypost_user_state.sys_sealed_push_auth()`).Scan(&sealed)
	})
	return sealed, err
}

// Routing keys for RoutingOwnerShared.
const (
	RouteDevice     = "device"     // a native device's ID (its secret is checked after)
	RouteSubscriber = "subscriber" // a scope's push subscriber ID
)

var errRouteKind = errors.New("state: unknown routing key kind")

// RoutingOwnerShared resolves a native device ID or push subscriber ID to the
// opaque scope that owns it (kypost_user_state.sys_lookup_routing_owner):
// the bootstrap of device authentication and push routing, which carry no
// capability yet. It returns the (org, scope) pair and nothing else; an
// unknown key, an empty one and a subscriber of a scope that is not active
// all return ok false. Both keys are identifiers, not credentials: the device
// secret is verified under the resolved scope afterwards.
func RoutingOwnerShared(ctx context.Context, kind, key string) (org, scope string, ok bool, err error) {
	if kind != RouteDevice && kind != RouteSubscriber {
		return "", "", false, errRouteKind
	}
	if key == "" || len(key) > 256 {
		return "", "", false, nil
	}
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, scope_id FROM kypost_user_state.sys_lookup_routing_owner($1, $2)`, kind, key)
		if err != nil {
			return err
		}
		org, scope, ok, err = dbbackend.ResolvedScope(rows)
		return err
	})
	return org, scope, ok, err
}

// SESMessageAccountShared is SESMessageAccount on the shared_v2 layout
// (kypost_state.sys_resolve_relay_message, KyPost database redesign PR 3c):
// relay feedback carries only the relay's message ID, so it resolves to the
// sending account and its org binding, and the events are then recorded
// under that scope's capability. An unknown or unbound ID is ("", "") as
// before. The ID is the relay's, not a credential; the notice's signature is
// verified first. No runtime path calls it until the cutover.
func SESMessageAccountShared(ctx context.Context, messageID string) (userID, orgID string, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, scope_id FROM kypost_state.sys_resolve_relay_message($1)`, messageID)
		if err != nil {
			return err
		}
		orgID, userID, _, err = dbbackend.ResolvedScope(rows)
		return err
	})
	return userID, orgID, err
}
