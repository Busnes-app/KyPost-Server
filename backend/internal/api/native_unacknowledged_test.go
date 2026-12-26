//go:build linux

package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// unacknowledged makes sub's account in org by an event and ends the attempt before the
// account's storage is acknowledged. The work left is the worker's.
func unacknowledged(t *testing.T, srv *Server, sub, org string) users.User {
	t.Helper()
	restore := sso.SetAllocationStepForTest(func(step string) error {
		if step == "account" {
			return errKilled
		}
		return nil
	})
	defer restore()
	srv.inlineProvisionRate = newKeyedLimiter(inlineProvisionBurst, 1)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "new-"+sub, 1, orgUser(sub, org, true)))
	srv.inlineProvisionRate = newKeyedLimiter(0, 0)
	u, err := srv.users.GetBySSOSub(sub)
	if err != nil {
		t.Fatal(err)
	}
	if a := ledgerRow(t, srv, sub); u.NativeMailboxSource == "" || a.Source != "" || a.Owner.Mailbox != u.ID {
		t.Fatalf("test setup: account source %q, recorded %+v", u.NativeMailboxSource, a)
	}
	return u
}

func ledgerRow(t *testing.T, srv *Server, sub string) sso.NativeAssignment {
	t.Helper()
	a, ok, err := srv.ssoLifecycle.NativeAssignment(srv.ssoStore.Load().IssuerURL, sub)
	if err != nil || !ok {
		t.Fatal("no ledger row", ok, err)
	}
	return a
}

// inFilesAndTables runs fn with the accounts in files and, on PostgreSQL, in tables.
func inFilesAndTables(t *testing.T, fn func(*testing.T, *purgeFixture)) {
	for _, tables := range []bool{false, true} {
		t.Run(map[bool]string{false: "files", true: "tables"}[tables], func(t *testing.T) {
			if tables {
				dbbackend.RequirePostgres(t)
			}
			px := newPurgeFixture(t)
			if tables {
				mountServerDocuments(t, px.srv)
			}
			fn(t, px)
		})
	}
}

// An account whose storage is not acknowledged yet has no phones: it neither stops the search
// for everybody else's nor the erasure of its own organisation.
func TestUnacknowledgedAccountHasNoPhones(t *testing.T) {
	inFilesAndTables(t, func(t *testing.T, px *purgeFixture) {
		u := unacknowledged(t, px.srv, "newcomer", orgA)
		phones, err := px.srv.readLivePhones(t.Context())
		if err != nil || len(phones) == 0 {
			t.Fatal("the phones of everybody:", len(phones), err)
		}
		px.purgeOrgA(t, 0)
		if _, err := px.srv.users.Get(u.ID); !errors.Is(err, users.ErrNotFound) {
			t.Fatal("the account survived the erasure", err)
		}
		if hasPreparation(t, px.srv.stateDir, u.ID) {
			t.Fatal("its storage survived the erasure")
		}
		px.assertPurged(t)
	})
}

// What the directory says about a person is applied also before their storage is acknowledged.
// The worker then finishes the storage, and somebody removed stays out.
func TestDirectoryEventsReachAnUnacknowledgedAccount(t *testing.T) {
	inFilesAndTables(t, func(t *testing.T, px *purgeFixture) {
		srv := px.srv
		for _, c := range []struct {
			event  string
			active bool
		}{{"user.updated", false}, {"user.deleted", false}, {"user.mfa_reset", true}, {"user.erased", false}} {
			sub := "new-" + c.event[len("user."):]
			u := unacknowledged(t, srv, sub, orgB)
			token, _ := mintSessionForTest(srv, u.ID)
			if rec := postDirectory(t, srv, testSyncKey, c.event, "then-"+sub, 2, orgUser(sub, orgB, c.active)); rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", c.event, rec.Code, rec.Body)
			}
			if _, ok, err := srv.lookupSession(t.Context(), token); err != nil || ok {
				t.Fatalf("%s: the sign-in goes on: %v %v", c.event, ok, err)
			}
			after, err := srv.users.Get(u.ID)
			if err != nil {
				t.Fatal(c.event, err)
			}
			if after.Active != c.active || !c.active && after.CredentialGeneration == u.CredentialGeneration {
				t.Fatalf("%s: active %v, generation %d after %d", c.event, after.Active, after.CredentialGeneration, u.CredentialGeneration)
			}
			if a := ledgerRow(t, srv, sub); a.Source != "" {
				t.Fatalf("%s: acknowledged before the worker came: %+v", c.event, a)
			}
			if c.event == "user.erased" {
				if err := srv.runPurges(t.Context(), time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := srv.users.Get(u.ID); !errors.Is(err, users.ErrNotFound) || hasPreparation(t, srv.stateDir, u.ID) {
					t.Fatal("something survived the erasure", err)
				}
				continue
			}
			srv.repairPass(t.Context(), srv.ssoStore.Load().IssuerURL)
			if after, err = srv.users.Get(u.ID); err != nil || after.Active != c.active {
				t.Fatalf("%s: active %v after the worker: %v", c.event, after.Active, err)
			}
			if a := ledgerRow(t, srv, sub); a.Status != "applied" || a.DesiredActive != c.active || a.Source != u.NativeMailboxSource {
				t.Fatalf("%s: recorded %+v", c.event, a)
			}
		}
		left, err := srv.ssoLifecycle.NativeDirectoryRepairSubjects(t.Context(), srv.ssoStore.Load().IssuerURL, srv.users)
		if err != nil || slices.ContainsFunc(left, func(s string) bool { return s != "new-erased" }) {
			t.Fatal("still unfinished:", left, err)
		}
	})
}

// Only the account the ledger row names is excused: any other mismatch stays an error.
func TestRevocationRefusesAnotherAccountsRow(t *testing.T) {
	px := newPurgeFixture(t)
	srv := px.srv
	u := unacknowledged(t, srv, "newcomer", orgA)
	reached := false
	revoke := func(id string) error {
		return srv.withUserStoreForRevocation(id, func(*state.Store) error { reached = true; return nil })
	}
	if err := revoke(u.ID); err != nil || reached {
		t.Fatal("the account itself:", err, reached)
	}
	for name, change := range map[string]func(*users.User){
		"another person": func(x *users.User) { x.SSOSub = "nobody" },
		"another issuer": func(x *users.User) { x.NativeMailboxIssuer = "https://other.example" },
		"no source":      func(x *users.User) { x.NativeMailboxSource = "" },
	} {
		x := u
		change(&x)
		editStoredUser(t, srv, x)
		if err := revoke(u.ID); err == nil || reached {
			t.Errorf("%s: %v, reached %v", name, err, reached)
		}
	}
}

// editStoredUser writes u over its record in users.json.
func editStoredUser(t *testing.T, srv *Server, u users.User) {
	t.Helper()
	path := filepath.Join(srv.configDir, "users.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]json.RawMessage
	var all []users.User
	if err := errors.Join(json.Unmarshal(raw, &f), json.Unmarshal(f["users"], &all)); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(x users.User) bool { return x.ID == u.ID })
	all[i] = u
	if f["users"], err = json.Marshal(all); err != nil {
		t.Fatal(err)
	}
	if raw, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
