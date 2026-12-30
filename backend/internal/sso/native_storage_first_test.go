//go:build linux

package sso

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

const storageOrg = "1a2b3c4d-0000-4000-8000-00000000000a"

// allocator is one server's stores over shared data directories.
type allocator struct {
	config, root string
	life         *LifecycleStore
	domains      *NativeDomainStore
	accounts     *users.Store
	database     string // its URL in table mode
}

func (a allocator) allocate(sub, org string) (users.User, error) {
	return a.life.AllocateNativeAccount(context.Background(), a.root, nativeIssuer, sub, a.domains, a.accounts, nativeLimits, org)
}

// another is a second server on the same data.
func (a allocator) another(t testing.TB) allocator {
	t.Helper()
	accounts, err := users.OpenExisting(context.Background(), a.config)
	if err != nil {
		t.Fatal(err)
	}
	a.life, a.accounts = NewLifecycleStore(a.config), accounts
	return a
}

func (a allocator) assignment(t testing.TB, sub string) NativeAssignment {
	t.Helper()
	got, ok, err := a.life.NativeAssignment(nativeIssuer, sub)
	if err != nil || !ok {
		t.Fatal("no reservation", ok, err)
	}
	return got
}

func (a allocator) noAccount(t testing.TB, sub string) {
	t.Helper()
	if u, err := a.accounts.GetBySSOSubIssuer(nativeIssuer, sub); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("an account exists", u.ID, err)
	}
}

// at runs fn once, at the named allocation step.
func at(t testing.TB, step string, fn func() error) {
	t.Helper()
	prior := allocationStep
	t.Cleanup(func() { allocationStep = prior })
	allocationStep = func(s string) error {
		if s != step {
			return nil
		}
		allocationStep = prior
		return fn()
	}
}

var errServerDied = errors.New("the server died here")

func died() error { return errServerDied }

// inBothModes runs test on files and, with PostgreSQL, on the tables a hosted cell uses.
func inBothModes(t *testing.T, test func(*testing.T, allocator)) {
	t.Run("files", func(t *testing.T) {
		config, root := t.TempDir(), t.TempDir()
		accounts, err := users.LoadOrMigrate(context.Background(), config, filepath.Join(config, "admin.env"))
		if err != nil {
			t.Fatal(err)
		}
		test(t, allocator{config, root, NewLifecycleStore(config), provenNativeDomain(t, config), accounts, ""})
	})
	t.Run("tables", func(t *testing.T) { test(t, tableAllocator(t)) })
}

func tableAllocator(t *testing.T) allocator {
	t.Helper()
	dbbackend.RequirePostgres(t)
	t.Setenv(dbbackend.EnvPoolSize, strconv.Itoa(2*dbbackend.NativePoolMinimum))
	config, root := t.TempDir(), t.TempDir()
	t.Setenv("CONFIG_DIR", config)
	t.Setenv("STATE_DIR", root)
	database := dbbackend.FreshDatabaseForTest(t)
	st, err := state.New(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	db, err := volumes.Open(root, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	orgs, err := tenancy.Open(root, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = orgs.Close() })
	if err := tenancy.ApplyOrg(context.Background(), orgs, suitedir.Org{ID: storageOrg, Status: suitedir.OrgActive, Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	unmount, err := users.MountAccounts(config, root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unmount)
	accounts, err := users.OpenExisting(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	org := func(ctx context.Context, owner string) (string, error) {
		u, err := accounts.GetContext(ctx, owner)
		return u.OrgID, err
	}
	for dir, name := range map[string]string{config: "config", root: "state"} {
		table, err := vol.NewTable(db, name, vol.TableOptions{MasterKey: bytes.Repeat([]byte{9}, 32), Org: org})
		if err != nil {
			t.Fatal(err)
		}
		release, err := vol.MountFenced(dir, table, state.VolFence(root))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	return allocator{config, root, NewLifecycleStore(config), provenNativeDomain(t, config), accounts, database}
}

// deactivateHeld records sub as inactive without taking the directory fence: what another
// server does once this one has lost it.
func deactivateHeld(t testing.TB, life *LifecycleStore, sub string, revision int) {
	t.Helper()
	raw := []byte(fmt.Sprintf(`{"schemas":[%q],"id":%q,"externalId":%q,"userName":%q,"active":false,"emails":[{"value":%q,"primary":true}],"meta":{"version":%q}}`, scimUserSchema, sub, sub, sub, sub+"@example.test", fmt.Sprintf(`W/"%d"`, revision)))
	var u DirectoryUser
	if err := json.Unmarshal(raw, &u); err != nil {
		t.Fatal(err)
	}
	ev := syncauth.Event{ID: fmt.Sprintf("%s-%d", sub, revision), Type: "user.updated", At: time.Now()}
	if _, err := life.ApplyDirectoryUserHeld(context.Background(), nativeIssuer, ev, u, EventDigest(ev.Type, raw), func(context.Context) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
}

// The storage is complete before the account transaction begins: at that point the
// account does not exist and no serializable transaction is open anywhere.
func TestStorageIsBuiltBeforeTheAccountTransaction(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		reached := false
		at(t, "storage", func() error {
			reached = true
			a.noAccount(t, "one")
			r := a.assignment(t, "one")
			if r.Status != "pending" || r.Source != "" || !hasPreparation(t, a.root, r.Owner.Mailbox) {
				t.Errorf("before the account: %+v", r)
			}
			if a.accountsInTables() {
				var open int
				tx, err := dbbackend.Begin(context.Background())
				if err != nil {
					return err
				}
				defer func() { _ = tx.Rollback() }()
				if err := tx.QueryRow(`SELECT count(*) FROM pg_locks WHERE mode = 'SIReadLock' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&open); err != nil {
					return err
				}
				if open != 0 {
					t.Errorf("%d serializable reads are held while storage is built", open)
				}
			}
			return nil
		})
		u, err := a.allocate("one", "")
		if err != nil || !reached {
			t.Fatal(reached, err)
		}
		if r := a.assignment(t, "one"); r.Status != "applied" || r.Source != u.NativeMailboxSource || r.Owner.Mailbox != u.ID {
			t.Fatalf("acknowledged %+v", r)
		}
	})
}

func (a allocator) accountsInTables() bool { return users.TableMode(a.config) }

// waiting counts the pending databases of account id.
func (a allocator) waiting(t testing.TB, id string) (n int) {
	t.Helper()
	stores, err := dbbackend.Stores(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stores {
		if strings.Contains(s.Path, "users/"+id+"/") && s.Pending() {
			n++
		}
	}
	return n
}

// A server that dies between the storage and the account, or between the account and its
// acknowledgement, leaves work another server finishes with the same ID. Until then nothing
// is admitted, and in table mode no backup sees the storage. An account keeps its storage.
func TestAnotherServerTakesOverPreparedStorage(t *testing.T) {
	for _, step := range []string{"storage", "account"} {
		t.Run(step, func(t *testing.T) {
			inBothModes(t, func(t *testing.T, a allocator) {
				nativeDesired(t, a.life, "one", "one@example.test", 1, true)
				at(t, step, died)
				if _, err := a.allocate("one", ""); !errors.Is(err, errServerDied) {
					t.Fatal(err)
				}
				r := a.assignment(t, "one")
				if step == "storage" {
					a.noAccount(t, "one")
				}
				if r.Status != "pending" || r.Source != "" {
					t.Fatalf("unfinished work was acknowledged: %+v", r)
				}
				if _, err := a.life.AdmitNativeMailbox(t.Context(), a.root, nativeIssuer, r.Owner.Mailbox, r.Owner.Mailbox, a.accounts); err == nil {
					t.Fatal("prepared storage was admitted")
				}
				want := ""
				if step == "account" {
					u, err := a.accounts.Get(r.Owner.Mailbox)
					if err != nil || u.NativeMailboxSource == "" {
						t.Fatal("no account", err)
					}
					want = u.NativeMailboxSource
				}
				if a.accountsInTables() && a.waiting(t, r.Owner.Mailbox) != 2 {
					t.Fatal("unfinished storage is open to everybody")
				}
				b := a.another(t)
				u, err := b.allocate("one", "")
				if err != nil || u.ID != r.Owner.Mailbox || want != "" && u.NativeMailboxSource != want {
					t.Fatal("the work was not finished", u.ID, err)
				}
				if done := b.assignment(t, "one"); done.Status != "applied" || done.Source != u.NativeMailboxSource {
					t.Fatalf("acknowledged %+v", done)
				}
				if a.accountsInTables() && a.waiting(t, u.ID) != 0 {
					t.Fatal("finished storage still waits")
				}
				if _, err := b.life.AdmitNativeMailbox(t.Context(), b.root, nativeIssuer, u.ID, u.ID, b.accounts); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

// A person removed between the two steps gets no account, and the storage goes too. The
// reservation keeps the ID, so a return prepares it again.
func TestRemovalBetweenStorageAndAccountWins(t *testing.T) {
	for name, remove := range map[string]func(*testing.T, allocator) error{
		// The server lost the directory fence and another one applied the removal.
		"fence lost": func(t *testing.T, a allocator) error { deactivateHeld(t, a.life, "one", 2); return nil },
		// The server died; the removal is applied before the next attempt.
		"server died": func(*testing.T, allocator) error { return errServerDied },
	} {
		t.Run(name, func(t *testing.T) {
			inBothModes(t, func(t *testing.T, a allocator) {
				ctx := t.Context()
				nativeDesired(t, a.life, "one", "one@example.test", 1, true)
				at(t, "storage", func() error { return remove(t, a) })
				if _, err := a.allocate("one", ""); !errors.Is(err, ErrNativeProvisioning) && !errors.Is(err, errServerDied) {
					t.Fatal(err)
				}
				b := a.another(t)
				if name == "server died" {
					// Still wanted: a repair must not take it from the next attempt.
					if err := b.life.DiscardUnclaimedStorage(ctx, b.root, nativeIssuer, "one", b.accounts); err != nil || !hasPreparation(t, b.root, b.assignment(t, "one").Owner.Mailbox) {
						t.Fatal("storage of an active person was removed", err)
					}
					nativeDesired(t, b.life, "one", "one@example.test", 2, false)
				}
				b.noAccount(t, "one")
				if _, err := b.allocate("one", ""); !errors.Is(err, ErrNativeProvisioning) {
					t.Fatal(err)
				}
				id := b.assignment(t, "one").Owner.Mailbox
				if !hasPreparation(t, b.root, id) {
					t.Fatal("the test left no storage behind")
				}
				if err := b.life.DiscardUnclaimedStorage(ctx, b.root, nativeIssuer, "one", b.accounts); err != nil {
					t.Fatal(err)
				}
				if hasPreparation(t, b.root, id) {
					t.Fatal("the storage outlived the person")
				}
				nativeDesired(t, b.life, "one", "one@example.test", 3, true)
				if u, err := b.allocate("one", ""); err != nil || u.ID != id {
					t.Fatal("return", u.ID, err)
				}
			})
		})
	}
}

// Storage an account owns stays, whether or not the ledger acknowledged it yet.
func TestDiscardKeepsStorageWithAnAccount(t *testing.T) {
	for _, step := range []string{"account", "none"} {
		t.Run(step, func(t *testing.T) {
			inBothModes(t, func(t *testing.T, a allocator) {
				nativeDesired(t, a.life, "one", "one@example.test", 1, true)
				at(t, step, died)
				if _, err := a.allocate("one", ""); err != nil && !errors.Is(err, errServerDied) {
					t.Fatal(err)
				}
				nativeDesired(t, a.life, "one", "one@example.test", 2, false)
				if err := a.life.DiscardUnclaimedStorage(t.Context(), a.root, nativeIssuer, "one", a.accounts); err != nil {
					t.Fatal(err)
				}
				if !hasPreparation(t, a.root, a.assignment(t, "one").Owner.Mailbox) {
					t.Fatal("an account's storage was removed")
				}
			})
		})
	}
}

// A server that stalled after its checks may only notice later that the person is back: the
// drop itself asks for the account, and the account transaction asks for the storage.
func TestStalledDiscardMeetsAReturn(t *testing.T) {
	ctx := t.Context()
	prepare := func(t *testing.T) allocator {
		a := tableAllocator(t)
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		return a
	}
	usable := func(t *testing.T, a allocator, u users.User) {
		t.Helper()
		if _, err := a.life.AdmitNativeMailbox(ctx, a.root, nativeIssuer, u.ID, u.ID, a.accounts); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("account exists", func(t *testing.T) {
		a := prepare(t)
		at(t, "account", func() error {
			id := a.assignment(t, "one").Owner.Mailbox
			if err := mailbox.DiscardPreparation(ctx, a.root, id); !errors.Is(err, mailbox.ErrPreparation) || a.waiting(t, id) != 2 {
				t.Errorf("waiting storage of an account: %v", err)
			}
			return nil
		})
		u, err := a.allocate("one", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := mailbox.DiscardPreparation(ctx, a.root, u.ID); err != nil {
			t.Fatal(err)
		}
		usable(t, a, u)
	})
	t.Run("account commits meanwhile", func(t *testing.T) {
		a := prepare(t)
		at(t, "storage", died)
		if _, err := a.allocate("one", ""); !errors.Is(err, errServerDied) {
			t.Fatal(err)
		}
		r := a.assignment(t, "one")
		source, err := mailbox.PrepareAccountStorageContext(ctx, a.root, r.Owner, r.Address, r.Limits)
		if err != nil {
			t.Fatal(err)
		}
		discarded := make(chan error, 1)
		var once sync.Once
		_, err = a.accounts.PublishPreparedSSOUser(ctx, r.Owner.Mailbox, "one", users.RoleUser, nativeIssuer, "one", "one", "one@example.test", "", func() (string, error) {
			if err := a.accounts.HoldPreparedStorage(a.root, r.Owner.Mailbox, source); err != nil {
				return "", err
			}
			once.Do(func() {
				go func() { discarded <- mailbox.DiscardPreparation(ctx, a.root, r.Owner.Mailbox) }()
				a.waitForRowLock(t, "kypost_catalog.stores")
			})
			return source, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := <-discarded; !errors.Is(err, mailbox.ErrPreparation) || a.waiting(t, r.Owner.Mailbox) != 2 {
			t.Fatal("the storage of a new account was dropped", err)
		}
		u, err := a.allocate("one", "")
		if err != nil || u.NativeMailboxSource != source {
			t.Fatal(err)
		}
		usable(t, a, u)
	})
	for name, change := range map[string]func(context.Context, allocator, NativeAssignment) error{
		"storage dropped": func(ctx context.Context, a allocator, r NativeAssignment) error {
			return mailbox.DiscardPreparation(ctx, a.root, r.Owner.Mailbox)
		},
		"storage replaced": func(ctx context.Context, a allocator, r NativeAssignment) error {
			_, err := mailbox.PrepareAccountStorageContext(ctx, a.root, r.Owner, r.Address, r.Limits)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := prepare(t)
			at(t, "storage", func() error { return change(ctx, a, a.assignment(t, "one")) })
			if _, err := a.allocate("one", ""); !errors.Is(err, users.ErrNativeAccountConflict) {
				t.Fatal("an account was made for other storage", err)
			}
			a.noAccount(t, "one")
			u, err := a.allocate("one", "")
			if err != nil {
				t.Fatal(err)
			}
			usable(t, a, u)
		})
	}
	t.Run("lost fence", func(t *testing.T) {
		a := prepare(t)
		at(t, "storage", died)
		if _, err := a.allocate("one", ""); !errors.Is(err, errServerDied) {
			t.Fatal(err)
		}
		id := a.assignment(t, "one").Owner.Mailbox
		lost, cancel := context.WithCancel(ctx)
		guard := func(context.Context, *sql.Tx) error { cancel(); return nil }
		if err := dbbackend.Unstage(lost, guard, filepath.Join(a.root, "users", id, "state.db"), filepath.Join(a.root, "users", id, "mailbox", "mailbox.db")); err == nil || a.waiting(t, id) != 2 {
			t.Fatal("dropped after the fence was lost", err)
		}
	})
}

// waitForRowLock returns once somebody waits to lock a row of table. It asks on a connection
// of its own: the waiting transaction may hold the pool's writer lock.
func (a allocator) waitForRowLock(t testing.TB, table string) {
	t.Helper()
	db, err := sql.Open("pgx", a.database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 100 {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1`, "%"+table+"%FOR UPDATE%").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Error("nobody waited for " + table)
}

// A deactivation that arrives before the acknowledgement finishes the account's storage
// first, so the ledger, the account and the manifest agree and the mail stays reachable.
func TestDeactivationFinishesAnUnacknowledgedAccount(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		ctx := t.Context()
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		at(t, "account", died)
		if _, err := a.allocate("one", ""); !errors.Is(err, errServerDied) {
			t.Fatal(err)
		}
		b := a.another(t)
		nativeDesired(t, b.life, "one", "one@example.test", 2, false)
		id := b.assignment(t, "one").Owner.Mailbox
		if _, err := b.life.DisableNativeMailboxContext(ctx, b.root, nativeIssuer, "one", id, "example.test", nativeLimits, b.accounts); err != nil {
			t.Fatal(err)
		}
		u, err := b.accounts.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		r := b.assignment(t, "one")
		if r.Status != "applied" || r.DesiredActive || r.Source == "" || r.Source != u.NativeMailboxSource {
			t.Fatalf("recorded %+v for an account with source %q", r, u.NativeMailboxSource)
		}
		if source, err := mailbox.ValidatePreparedAccount(b.root, r.Owner, r.Address, r.Limits); err != nil || source != r.Source {
			t.Fatal("manifest", source, err)
		}
		if b.accountsInTables() {
			return // the check below reads a restored copy: files
		}
		all, err := b.accounts.List()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.life.ValidateNativeSnapshot(b.root, all); err != nil {
			t.Fatal("a backup would be refused", err)
		}
	})
}

// Storage that cannot be looked up is unknown, not absent: the removal stops and stays due.
func TestDiscardStopsWhenStorageIsUnreadable(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		ctx := t.Context()
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		at(t, "storage", died)
		if _, err := a.allocate("one", ""); !errors.Is(err, errServerDied) {
			t.Fatal(err)
		}
		nativeDesired(t, a.life, "one", "one@example.test", 2, false)
		id := a.assignment(t, "one").Owner.Mailbox
		if err := a.breakStorage(t, true); err != nil {
			t.Fatal(err)
		}
		found, lookup := mailbox.HasPreparation(a.root, id)
		discard := a.life.DiscardUnclaimedStorage(ctx, a.root, nativeIssuer, "one", a.accounts)
		if err := a.breakStorage(t, false); err != nil {
			t.Fatal(err)
		}
		if found || lookup == nil || discard == nil {
			t.Fatal("an unreadable store counted as none", found, lookup, discard)
		}
		if !hasPreparation(t, a.root, id) {
			t.Fatal("the storage is gone")
		}
		if err := a.life.DiscardUnclaimedStorage(ctx, a.root, nativeIssuer, "one", a.accounts); err != nil || hasPreparation(t, a.root, id) {
			t.Fatal("not removed later", err)
		}
	})
}

// breakStorage makes the place where storage is looked up unreadable, or repairs it.
func (a allocator) breakStorage(t testing.TB, broken bool) error {
	t.Helper()
	if !a.accountsInTables() {
		dir := filepath.Join(a.root, "users")
		if broken {
			return errors.Join(os.Rename(dir, dir+".away"), os.WriteFile(dir, nil, 0o600))
		}
		return errors.Join(os.Remove(dir), os.Rename(dir+".away", dir))
	}
	tx, err := dbbackend.Begin(context.Background())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rename := `ALTER TABLE kypost_catalog.stores RENAME TO stores_away`
	if !broken {
		rename = `ALTER TABLE kypost_catalog.stores_away RENAME TO stores`
	}
	if _, err := tx.Exec(rename); err != nil {
		return err
	}
	return tx.Commit()
}

// The account transaction checks again what the storage step relied on.
func TestAccountTransactionChecksTheWorldAgain(t *testing.T) {
	const org = storageOrg
	for name, c := range map[string]struct {
		change func(*testing.T, allocator)
		undo   func(*testing.T, allocator)
		want   error
	}{
		"restore hold": {
			change: func(t *testing.T, a allocator) {
				if err := vol.OpenDocument(filepath.Join(a.root, NativeRestoreHoldFile)).Replace([]byte("held")); err != nil {
					t.Fatal(err)
				}
			},
			undo: func(t *testing.T, a allocator) {
				hold := vol.OpenDocument(filepath.Join(a.root, NativeRestoreHoldFile))
				if _, err := hold.Read(); err != nil {
					t.Fatal(err)
				}
				if err := hold.Remove(); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrNativeRestoreHold,
		},
		"domain proof replaced": {
			change: func(t *testing.T, a allocator) {
				d, err := a.domains.Read()
				if err != nil {
					t.Fatal(err)
				}
				d.VerifiedUntil = 1
				if err := a.domains.persist(d); err != nil {
					t.Fatal(err)
				}
			},
			undo: func(*testing.T, allocator) {}, // the next attempt proves it again
			want: ErrNativeDomain,
		},
		"organisation on hold": {
			change: func(_ *testing.T, a allocator) {
				a.life.OrgOnHold = func(_ context.Context, got string) (bool, error) { return got == org, nil }
			},
			undo: func(_ *testing.T, a allocator) { a.life.OrgOnHold = nil },
			want: ErrOrgOnHold,
		},
		"organisation unreadable": {
			change: func(_ *testing.T, a allocator) {
				a.life.OrgOnHold = func(context.Context, string) (bool, error) { return false, context.DeadlineExceeded }
			},
			undo: func(_ *testing.T, a allocator) { a.life.OrgOnHold = nil },
			want: context.DeadlineExceeded,
		},
		"reservation changed": {
			change: func(t *testing.T, a allocator) {
				f, err := a.life.loadNative()
				if err != nil {
					t.Fatal(err)
				}
				key := directoryKey(nativeIssuer, "one")
				r := f.Accounts[key]
				r.Status, r.Failure = "failed", "address_conflict"
				f.Accounts[key] = r
				if err := a.life.commitNative(f, nil); err != nil {
					t.Fatal(err)
				}
			},
			undo: func(*testing.T, allocator) {},
			want: ErrNativeProvisioning,
		},
	} {
		t.Run(name, func(t *testing.T) {
			inBothModes(t, func(t *testing.T, a allocator) {
				hostedDomainsFixture(t, a.config)
				hostedDesired(t, a.life, "one", "one@example.test", "one@example.test", 1)
				at(t, "storage", func() error { c.change(t, a); return nil })
				if _, err := a.allocate("one", org); !errors.Is(err, c.want) {
					t.Fatalf("got %v, want %v", err, c.want)
				}
				a.noAccount(t, "one")
				id := a.assignment(t, "one").Owner.Mailbox
				c.undo(t, a)
				if u, err := a.allocate("one", org); err != nil || u.ID != id || u.OrgID != org {
					t.Fatal("later attempt", u, err)
				}
			})
		})
	}
}

// An organisation on hold gets no new account and no storage; its existing accounts still
// follow the directory.
func TestOrgOnHoldDefersOnlyNewAccounts(t *testing.T) {
	const org = storageOrg
	inBothModes(t, func(t *testing.T, a allocator) {
		hostedDomainsFixture(t, a.config)
		hostedDesired(t, a.life, "one", "one@example.test", "one@example.test", 1)
		if _, err := a.allocate("one", org); err != nil {
			t.Fatal(err)
		}
		a.life.OrgOnHold = func(context.Context, string) (bool, error) { return true, nil }
		hostedDesired(t, a.life, "one", "one@signin.test", "one@example.test", 2)
		if _, err := a.allocate("one", org); err != nil || a.assignment(t, "one").Revision != 2 {
			t.Fatal("existing account", err)
		}
		hostedDesired(t, a.life, "two", "two@example.test", "two@example.test", 1)
		// Its waiting people ask on every pass: no DNS and no instance-wide fence for them.
		d, err := a.domains.Read()
		if err != nil {
			t.Fatal(err)
		}
		d.VerifiedUntil = 1
		if err := a.domains.persist(d); err != nil {
			t.Fatal(err)
		}
		a.domains.SetLookupForTest(func(context.Context, string) ([]string, error) {
			t.Error("asked DNS for an organisation on hold")
			return nil, context.DeadlineExceeded
		})
		if _, err := a.allocate("two", org); !errors.Is(err, ErrOrgOnHold) {
			t.Fatal(err)
		}
		if _, reserved, err := a.life.NativeAssignment(nativeIssuer, "two"); err != nil || reserved {
			t.Fatal("reserved for an organisation on hold", err)
		}
	})
}

// A name taken by a local account between the steps costs no second storage.
func TestUsernameTakenBetweenStorageAndAccount(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		at(t, "storage", func() error {
			_, err := a.accounts.CreateSSOUser("one", users.RoleUser, "", "", "")
			return err
		})
		u, err := a.allocate("one", "")
		if err != nil || u.Username != "native-"+u.ID {
			t.Fatal(u.Username, err)
		}
	})
}

// Two servers creating the same and several other people's mailboxes at once end with one
// account and one storage each, and no stage left behind.
func TestTwoServersCreateMailboxesAtOnce(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		const people = 4
		for i := range people {
			sub := fmt.Sprintf("p%d", i)
			nativeDesired(t, a.life, sub, sub+"@example.test", 1, true)
		}
		servers := []allocator{a.another(t), a.another(t)}
		ids := make([][2]string, people)
		var wg sync.WaitGroup
		for i := range people {
			for n, server := range servers {
				wg.Go(func() {
					u, err := server.allocate(fmt.Sprintf("p%d", i), "")
					for try := 0; errors.Is(err, state.ErrFenceWait) && try < 20; try++ { // as the worker's next pass does
						u, err = server.allocate(fmt.Sprintf("p%d", i), "")
					}
					if err != nil {
						t.Error(i, n, err)
					}
					ids[i][n] = u.ID
				})
			}
		}
		wg.Wait()
		all, err := a.accounts.List()
		if err != nil {
			t.Fatal(err)
		}
		native := 0
		for _, u := range all {
			if u.NativeMailboxSource != "" {
				native++
			}
		}
		for i := range people {
			r := a.assignment(t, fmt.Sprintf("p%d", i))
			if ids[i][0] != ids[i][1] || r.Owner.Mailbox != ids[i][0] || r.Status != "applied" {
				t.Errorf("person %d: %v %+v", i, ids[i], r)
			}
		}
		stages, err := mailbox.Stages(t.Context(), filepath.Join(a.root, "users"))
		if native != people || err != nil || len(stages) != 0 {
			t.Fatal(native, stages, err)
		}
		if a.accountsInTables() {
			if stores, err := dbbackend.StoresUnder(t.Context(), mailbox.Kind, filepath.Join(a.root, "users")); err != nil || len(stores) != people {
				t.Fatal("storage", stores, err)
			}
		}
	})
}

// What a killed preparation left under its stage name goes, for accounts and for extra
// mailboxes, but never while an attempt runs.
func TestSweepRemovesOnlyAbandonedStages(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		nativeDesired(t, a.life, "one", "one@example.test", 1, true)
		abandoned := []string{filepath.Join(a.root, "users", ".native-prepare-dead"), filepath.Join(a.root, nativeMailboxesDir, ".native-prepare-dead")}
		for _, stage := range abandoned {
			store, err := mailbox.Open(filepath.Join(stage, "mailbox"), mailbox.Owner{Issuer: nativeIssuer, Subject: "one", Mailbox: "dead"}, nativeLimits)
			if err != nil {
				t.Fatal(err)
			}
			_ = store.Close()
		}
		left := func() (n int) {
			for _, stage := range abandoned {
				stages, err := mailbox.Stages(t.Context(), filepath.Dir(stage))
				if err != nil {
					t.Fatal(err)
				}
				n += len(stages)
			}
			return n
		}
		b := a.another(t)
		at(t, "storage", func() error {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if n, err := b.life.SweepAbandonedStages(ctx, b.root); err == nil || n != 0 || left() != 2 {
				t.Errorf("swept %d during a preparation: %v", n, err)
			}
			return nil
		})
		u, err := a.allocate("one", "")
		if err != nil {
			t.Fatal(err)
		}
		if n, err := b.life.SweepAbandonedStages(t.Context(), b.root); err != nil || n != 2 || left() != 0 {
			t.Fatal(n, err)
		}
		if _, err := b.life.AdmitNativeMailbox(t.Context(), b.root, nativeIssuer, u.ID, u.ID, b.accounts); err != nil {
			t.Fatal("the sweep touched a live mailbox", err)
		}
	})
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
