//go:build linux

package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A new person of an organisation on hold waits without counting as a failed repair, and
// gets the account on the first pass after the hold.
func TestRepairWaitsForAnOrganisationOnHold(t *testing.T) {
	srv := newNativeRuntimeServer(t)
	db := makeMultiTenant(t, srv)
	issuer := srv.ssoStore.Load().IssuerURL
	setOrg(t, db, orgA, "suspended", true, `{}`)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-held", 1, orgUser("held", orgA, true)))
	srv.repairFailingSince.Store(repairBackoffKey(issuer, "held"), time.Now()) // failing before the hold
	srv.repairPass(context.Background(), issuer)
	if _, err := srv.users.GetBySSOSubIssuer(issuer, "held"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("an account was created for an organisation on hold", err)
	}
	for _, m := range []any{firstKey(&srv.repairBackoff), firstKey(&srv.repairFailingSince)} {
		if m != nil {
			t.Fatal("the hold counts as a failed repair")
		}
	}
	setOrg(t, db, orgA, "active", true, `{}`)
	srv.repairPass(context.Background(), issuer)
	if u, err := srv.users.GetBySSOSubIssuer(issuer, "held"); err != nil || u.NativeMailboxSource == "" || u.OrgID != orgA {
		t.Fatal("no account after the hold", err)
	}
}

func firstKey(m interface{ Range(func(k, v any) bool) }) (key any) {
	m.Range(func(k, _ any) bool { key = k; return false })
	return key
}

// The organisation goes on hold after the storage was built, then the person is removed:
// the next pass takes the storage away.
func TestRepairRemovesTheStorageOfARemovedPerson(t *testing.T) {
	srv := newNativeRuntimeServer(t)
	db := makeMultiTenant(t, srv)
	issuer, asked := srv.ssoStore.Load().IssuerURL, 0
	srv.ssoLifecycle.OrgOnHold = func(context.Context, string) (bool, error) { asked++; return asked > 1, nil }
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "ev-gone-1", 1, orgUser("gone", orgA, true)))
	a, reserved, err := srv.ssoLifecycle.NativeAssignment(issuer, "gone")
	if err != nil || !reserved || !hasPreparation(t, srv.stateDir, a.Owner.Mailbox) {
		t.Fatal("no storage was left behind", reserved, err)
	}
	if _, err := srv.users.GetBySSOSubIssuer(issuer, "gone"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal(err)
	}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-gone-2", 2, orgUser("gone", orgA, false)))
	srv.repairPass(context.Background(), issuer)
	if hasPreparation(t, srv.stateDir, a.Owner.Mailbox) {
		t.Fatal("the storage outlived the person")
	}
	if got := subjectOrgRow(t, srv, db, "gone"); got != orgA {
		t.Fatal("the binding changed", got)
	}
}

// hasPreparation is mailbox.HasPreparation for tests in which it must be readable.
func hasPreparation(t testing.TB, root, id string) bool {
	t.Helper()
	found, err := mailbox.HasPreparation(root, id)
	if err != nil {
		t.Fatal(err)
	}
	return found
}
