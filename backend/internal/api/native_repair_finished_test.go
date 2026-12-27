//go:build linux

package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Records of people who are gone are finished, so the "provisioning stuck" warning names only
// somebody who waits for a mailbox: a person who never had an address, one about whom KyIdentity
// says something again after their erasure, and one whose organisation was deleted. Whoever has no
// mailbox yet in an organisation on hold waits for the organisation and isn't named either.
func TestRepairFinishesPeopleWhoAreGone(t *testing.T) {
	withoutMailbox := func(sub string, active bool) map[string]any {
		u := orgUser(sub, orgA, active)
		u["emails"] = []map[string]any{{"value": sub + "@signin.test", "type": "work", "primary": true}}
		return u
	}
	for _, c := range []struct {
		name, sub string
		tables    bool
		held      bool // the organisation of those who wait
		gone      func(*testing.T, *purgeFixture)
	}{
		{"never had an address", "nobox", false, false, func(t *testing.T, px *purgeFixture) {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "off", 2, withoutMailbox("nobox", false)))
		}},
		{"never had an address, then erased", "nobox", false, false, func(t *testing.T, px *purgeFixture) {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "off", 2, withoutMailbox("nobox", false)))
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.erased", "erased", 3, withoutMailbox("nobox", false)))
		}},
		{"erased, then named again", "member-a2", false, false, func(t *testing.T, px *purgeFixture) {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.erased", "erased", 2, orgUser("member-a2", orgA, false)))
			if err := px.srv.runPurges(t.Context(), time.Now()); err != nil {
				t.Fatal(err)
			}
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "again", 3, orgUser("member-a2", orgA, false)))
		}},
		{"erased, named again, and the organisation deleted", "member-a2", false, true, func(t *testing.T, px *purgeFixture) {
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.erased", "erased", 2, orgUser("member-a2", orgA, false)))
			if err := px.srv.runPurges(t.Context(), time.Now()); err != nil {
				t.Fatal(err)
			}
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "again", 3, orgUser("member-a2", orgA, false)))
			setOrg(t, px.db, orgA, "deleted", true, "{}")
		}},
		{"the organisation was deleted", "member-b", true, false, func(t *testing.T, px *purgeFixture) {
			mountServerDocuments(t, px.srv)
			px.srv.inlineProvisionRate = newKeyedLimiter(0, 0) // the removal is left to the worker
			directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.updated", "off", 2, orgUser("member-b", orgB, false)))
			setOrg(t, px.db, orgB, "deleted", true, "{}")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.tables {
				dbbackend.RequirePostgres(t)
			}
			var err error
			px := newPurgeFixture(t)
			srv := px.srv
			issuer := srv.ssoStore.Load().IssuerURL
			if rec := postDirectory(t, srv, testSyncKey, "user.created", "new", 1, withoutMailbox("nobox", true)); rec.Code != http.StatusOK {
				t.Fatal(rec.Code, rec.Body)
			}
			waiting := withoutMailbox("waiting", true)
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "waiting", 1, waiting))
			c.gone(t, px)
			logs := &syncBuffer{}
			if srv.logger, err = logging.NewWithOutput(logs); err != nil {
				t.Fatal(err)
			}
			start, old := time.Now(), repairNow
			defer func() { repairNow = old }()
			for _, after := range []time.Duration{0, 20 * time.Minute} {
				repairNow = func() time.Time { return start.Add(after) }
				srv.repairPass(t.Context(), issuer)
			}
			left, err := srv.ssoLifecycle.NativeDirectoryRepairSubjects(t.Context(), issuer, srv.users)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"nobox", "waiting"}
			if c.sub == "nobox" {
				want = want[1:]
			}
			if slices.Sort(left); !slices.Equal(left, want) {
				t.Fatalf("still unfinished: %v, want %v: %s", left, want, logs.take())
			}
			// Whoever waits for an address is still reported, unless their organisation is on hold.
			if out := logs.take(); c.held {
				if strings.Contains(out, "provisioning stuck") {
					t.Fatalf("a warning about an organisation on hold: %s", out)
				}
			} else if !strings.Contains(out, "provisioning stuck") || !strings.Contains(out, fmt.Sprintf(`"deferred":"%d"`, len(want))) {
				t.Fatalf("the warning: %s", out)
			}
			a, ok, err := srv.ssoLifecycle.NativeAssignment(issuer, c.sub)
			if err != nil || !ok || a.Status != "applied" || a.DesiredActive {
				t.Fatalf("the record: %+v %v %v", a, ok, err)
			}
		})
	}
}

// Finishing removals in a deleted organisation gives nobody a mailbox there: somebody new, whose
// mailbox was still to be made, gets none, while in a living organisation the same pass makes it.
func TestRepairMakesNoMailboxInADeletedOrganisation(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for _, deleted := range []bool{false, true} {
		t.Run(fmt.Sprintf("deleted=%v", deleted), func(t *testing.T) {
			px := newPurgeFixture(t)
			srv := px.srv
			mountServerDocuments(t, srv)
			srv.inlineProvisionRate = newKeyedLimiter(0, 0) // the mailbox is left to the worker
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "late", 1, orgUser("late", orgB, true)))
			issuer := srv.ssoStore.Load().IssuerURL
			if _, err := srv.users.GetBySSOSubIssuer(issuer, "late"); !errors.Is(err, users.ErrNotFound) {
				t.Fatalf("the account was already made: %v", err)
			}
			if deleted {
				setOrg(t, px.db, orgB, "deleted", true, "{}")
			}
			err := srv.reconcileNativeSubject(t.Context(), issuer, "late")
			_, lookup := srv.users.GetBySSOSubIssuer(issuer, "late")
			_, reserved, aerr := srv.ssoLifecycle.NativeAssignment(issuer, "late")
			if aerr != nil {
				t.Fatal(aerr)
			}
			if deleted && (!errors.Is(err, tenancy.ErrNotServed) || !errors.Is(lookup, users.ErrNotFound) || reserved) {
				t.Fatalf("deleted organisation: %v, account %v, address reserved %v", err, lookup, reserved)
			}
			if !deleted && (err != nil || lookup != nil || !reserved) {
				t.Fatalf("living organisation: %v, account %v, address reserved %v", err, lookup, reserved)
			}
		})
	}
}
