//go:build linux

package app

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// tableReceiving is receivingFixture on the tables and fences a server mounts.
func tableReceiving(t *testing.T) (*receivingRuntime, []users.User) {
	t.Helper()
	dbbackend.RequirePostgres(t)
	t.Setenv(dbbackend.EnvPoolSize, strconv.Itoa(2*dbbackend.NativePoolMinimum))
	configDir, stateDir, secretDir := t.TempDir(), t.TempDir(), t.TempDir()
	for key, dir := range map[string]string{"CONFIG_DIR": configDir, "STATE_DIR": stateDir, "SECRET_DIR": secretDir} {
		t.Setenv(key, dir)
	}
	dbbackend.FreshDatabaseForTest(t)
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := state.New(stateDir)
	ck(err)
	t.Cleanup(func() { _ = st.Close() })
	ck(st.SetSetting("volume_stores", "postgres"))
	db, err := volumes.Open(stateDir, true)
	ck(err)
	ck(db.Close())
	unmount, err := users.MountAccounts(configDir, stateDir)
	ck(err)
	accounts, err := users.OpenExisting(t.Context(), configDir)
	ck(err)
	_, err = accounts.CreateSSOUser("admin", users.RoleAdmin, "", "", "")
	ck(err)
	unmount()
	provisionTableKeys(t, secretDir)
	release, err := startDocuments(t.Context(), configDir, stateDir, secretDir, config.TenancySingle)
	ck(err)
	t.Cleanup(release)
	return receivingFixtureAt(t, configDir, stateDir, 5<<20, "", "")
}

// Accepting and importing mail read beside the domain fence. Those reads come before callers
// that hold nothing, and with no connection left they give the fence back soon: the sender
// is asked to try again, accepted mail stays held, and it arrives once.
func TestReceivingBesideTheDomainFence(t *testing.T) {
	r, created := tableReceiving(t)
	ctx := t.Context()
	var holds, beside, behind atomic.Int32
	var onHold atomic.Pointer[func()]
	var freed atomic.Pointer[time.Time]
	vol.WatchFencesForTest(t, func(name string, held bool) {
		if name != vol.FenceNativeDomains {
			return
		}
		if !held {
			now := time.Now()
			freed.Store(&now)
			holds.Add(-1)
			return
		}
		holds.Add(1)
		if run := onHold.Load(); run != nil {
			(*run)()
		}
	})
	dbbackend.WatchBorrowsForTest(t, func(_ context.Context, first bool) {
		if holds.Load() == 0 {
			return
		}
		beside.Add(1)
		if !first && onHold.Load() == nil {
			behind.Add(1)
			t.Logf("behind others\n%s", debug.Stack())
		}
	})
	raw := []byte("From: sender@outside.test\r\nTo: one@example.test\r\nSubject: held\r\n\r\nbody\r\n")
	const id = "full-pool"
	for _, step := range []struct {
		name string
		do   func(context.Context) error
		want string // the held mail's state after a try that found no connection
	}{
		{"recipient", func(ctx context.Context) error { return r.bind(ctx, id, "sender@outside.test", "one@example.test") }, ""},
		{"message", func(ctx context.Context) error {
			return r.accept(ctx, id, "sender@outside.test", bytes.NewReader(raw))
		}, "staged"},
		{"import", func(ctx context.Context) error { return r.importDelivery(ctx, id) }, "pending"},
	} {
		t.Run(step.name, func(t *testing.T) {
			t.Run("full", func(t *testing.T) {
				var held time.Time
				var fill sync.Once
				run := func() { fill.Do(func() { dbbackend.FillPoolForTest(t, 0); held = time.Now() }) }
				onHold.Store(&run)
				defer onHold.Store(nil)
				err := step.do(ctx)
				if held.IsZero() {
					t.Fatal("the domain fence was never held", err)
				}
				if err == nil || receivingExit(err) != 1 {
					t.Error("not a temporary failure:", err)
				}
				if took := freed.Load().Sub(held); took > sso.HeldReadWait+2*time.Second {
					t.Error("the fence was held too long", took)
				}
			})
			if d, err := r.holding.Get(ctx, receivingGateway, id); step.want != "" && (err != nil || d.State != step.want) {
				t.Fatal("held mail after a full pool:", d.State, err)
			}
			beside.Store(0)
			behind.Store(0)
			if err := step.do(ctx); err != nil {
				t.Fatal(err)
			}
			if beside.Load() == 0 || behind.Load() > 0 {
				t.Errorf("%d of %d reads wait behind others", behind.Load(), beside.Load())
			}
		})
	}
	a, _, err := r.life.NativeAssignment(created[0].NativeMailboxIssuer, created[0].SSOSub)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(r.stateDir, "users", created[0].ID, "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if got, err := box.List(ctx, "INBOX", 0, 10); err != nil || len(got) != 1 {
		t.Error("the message did not arrive once", len(got), err)
	}
}
