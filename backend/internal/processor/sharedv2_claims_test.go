package processor

import (
	"context"
	"errors"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// On the shared_v2 layout a message claim is a lease of the root store: one
// holder at a time, renewed by the scope's record, and given back on release.
func TestMessageClaimsOnSharedScopeUseTheRootStore(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
 VALUES ('orgA', 'u1', 'user', 'active', 0)`); err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenShared(ctx, "orgA", "u1")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	mine, theirs := &messageClaims{on: true, token: "mine"}, &messageClaims{on: true, token: "theirs"}
	lease, ok := mine.take(store, "u1", "m1")
	if !ok || lease == nil {
		t.Fatal("first claim refused")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_state.replay_ids WHERE id = $1 AND attempt = 'mine'`, lease.Key); n != 1 {
		t.Fatal("the claim is not a root-store lease")
	}
	if _, ok := theirs.take(store, "u1", "m1"); ok {
		t.Fatal("a live claim was taken by another holder")
	}
	if err := store.RecordProcessedDecisionUnder(lease, state.Decision{MessageID: "m1"}); err != nil {
		t.Fatalf("record under the claim: %v", err)
	}
	mine.release()
	if n := e.Int(t, `SELECT count(*) FROM kypost_state.replay_ids WHERE id = $1`, lease.Key); n != 0 {
		t.Fatal("release left the lease")
	}
	if _, ok := theirs.take(store, "u1", "m1"); !ok {
		t.Fatal("a released claim cannot be taken")
	}
	// The released holder's record is refused: its lease is gone.
	if err := store.RecordProcessedDecisionUnder(lease, state.Decision{MessageID: "m2"}); err == nil {
		t.Fatal("a released claim still recorded")
	}
}

// A shared-layout pass that ends with a notification still pending is not
// clean (errNotificationsHeld), so the mailbox stays unsettled until it is
// resent; the ledger's error comes first, then a failed import-verdict pass,
// and none pending ends it cleanly.
func TestSharedPassEndHoldsPendingNotifications(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
 VALUES ('orgA', 'u1', 'user', 'active', 0)`); err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenShared(ctx, "orgA", "u1")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := passEnd(store, nil, nil); err != nil {
		t.Fatalf("nothing pending: %v", err)
	}
	filed := errors.New("filed verdicts")
	if err := passEnd(store, nil, filed); !errors.Is(err, filed) {
		t.Fatalf("a failed import-verdict pass ended clean: %v", err)
	}
	// A worker died after the decision: its notification is leased and pending.
	n := &state.PendingNotification{MessageID: "m1"}
	if err := store.RecordProcessedDecisionNotifying(nil, state.Decision{MessageID: "m1"}, n); err != nil {
		t.Fatal(err)
	}
	if err := passEnd(store, nil, nil); !errors.Is(err, errNotificationsHeld) {
		t.Fatalf("pending notification: %v", err)
	}
	ledger := errors.New("ledger")
	if err := passEnd(store, ledger, filed); !errors.Is(err, ledger) {
		t.Fatalf("ledger error: %v", err)
	}
	if held, err := store.SettlePendingNotification(n, []string{}, []string{}, 0); err != nil || !held {
		t.Fatal(held, err)
	}
	if err := passEnd(store, nil, nil); err != nil {
		t.Fatalf("sent: %v", err)
	}
}
