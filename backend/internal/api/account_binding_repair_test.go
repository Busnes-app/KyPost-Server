package api

import (
	"slices"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// TestRepairBindsFinishedAccounts: provisioning may end between the finished account and its
// user_orgs row. The worker's next pass writes the row, without another event or sign-in.
func TestRepairBindsFinishedAccounts(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for _, layout := range []string{"per_store", "shared_v2"} {
		t.Run(layout, func(t *testing.T) {
			unbind := func(srv *Server, id string) {
				t.Helper()
				if _, err := srv.tenancy.Exec(`DELETE FROM user_orgs WHERE user_id = ?`, id); err != nil {
					t.Fatal(err)
				}
			}
			var px *purgeFixture
			if layout == "shared_v2" {
				px = newSharedErasure(t).purgeFixture
			} else {
				px = newPurgeFixture(t)
				mountServerDocuments(t, px.srv)
			}
			srv, db, ctx := px.srv, px.db, t.Context()
			issuer := px.a.SSOIssuer
			accounts := map[string]users.User{}
			for _, sub := range []string{"cut", "elsewhere", "erased"} {
				w := postDirectory(t, srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
				finishProvisioning(t, srv, w, sub)
				directoryStatus(t, w)
				u, err := srv.users.GetBySSOSub(sub)
				if err != nil {
					t.Fatal(err)
				}
				accounts[sub] = u
				unbind(srv, u.ID)
			}
			if err := tenancy.BindUser(ctx, db, accounts["elsewhere"].ID, orgB); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO org_purges(org_id, subject, step, started_at) VALUES(?, 'erased', 0, 1)`, orgA); err != nil {
				t.Fatal(err)
			}
			unbind(srv, px.b.ID)
			setOrg(t, db, orgB, "deleted", false, `{}`)

			found, err := tenancy.UnboundAccounts(ctx, db, srv.stateDir, issuer)
			if want := []tenancy.UnboundAccount{{User: accounts["cut"].ID, Org: orgA}}; err != nil || !slices.Equal(found, want) {
				t.Fatalf("found %v, want %v: %v", found, want, err)
			}
			srv.repairPass(ctx, issuer)
			for sub, want := range map[string]string{"cut": orgA, "elsewhere": orgB, "erased": ""} {
				if got := userOrgRow(t, db, accounts[sub].ID); got != want {
					t.Errorf("%s is bound to %q, want %q", sub, got, want)
				}
			}
			if got := userOrgRow(t, db, px.b.ID); got != "" {
				t.Errorf("an account of a deleted organization was bound to %q", got)
			}
			if found, err = tenancy.UnboundAccounts(ctx, db, srv.stateDir, issuer); err != nil || len(found) != 0 {
				t.Errorf("after the pass: %v %v", found, err)
			}
		})
	}
}
