//go:build linux

package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
)

// MH4: in table mode a native send takes the domains fence, then the SSO settings fence
// (WithCurrentSettings, table-backed sso.json), then the shared directory fence, on one
// session in fence order: it enqueues and its submission claims the delivery.
func TestFencedNativeOutboundEnqueuesAndClaims(t *testing.T) {
	sender, u, job, _ := fencedOutbound(t)
	ctx := context.Background()
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal("fenced native send did not enqueue", err)
	}
	_, _ = sender.Submit(ctx, u.ID, id, 0) // the loopback relay refuses; the claim is what counts
	statuses, _, err := sender.Status(ctx, u.ID, id)
	if err != nil || len(statuses) != 1 || statuses[0].Attempts != 1 {
		t.Fatal("fenced submission did not claim the delivery", statuses, err)
	}
}

// fencedOutbound is outboundFixture on table-backed documents, with every lock a database
// fence, each held on a session of its own. waiting counts the fence sessions that wait.
func fencedOutbound(t *testing.T) (sender NativeOutbound, u users.User, job mailbox.OutboundJob, waiting func() int) {
	t.Helper()
	dbbackend.RequirePostgres(t)
	fences := t.TempDir()
	t.Setenv("STATE_DIR", fences)
	st, err := state.New(fences)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sender, u, job = outboundFixture(t)
	db, err := volumes.Open(fences, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	table, err := vol.NewTable(db, "config", vol.TableOptions{MasterKey: bytes.Repeat([]byte{7}, 32), Org: func(context.Context, string) (string, error) { return "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(sender.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries { // the platform documents; databases and accounts stay put
		name := e.Name()
		if e.IsDir() || name == "users.json" || strings.Contains(name, ".db") || strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".gate") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(sender.ConfigDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = table.Write(t.Context(), name, body, 0); err != nil {
			t.Fatal(err)
		}
	}
	release, err := vol.MountFenced(sender.ConfigDir, table, state.VolFence(fences))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	vol.FenceRootForTest(t, sender.StateRoot, state.VolFence(fences))
	if !vol.OpenDocument(filepath.Join(sender.ConfigDir, "sso.json")).IsTable() {
		t.Fatal("settings are not table-backed")
	}
	observer, err := dbbackend.Open(filepath.Join(fences, "state.db"), dbbackend.Options{Kind: "state"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close() })
	return sender, u, job, func() (n int) {
		t.Helper()
		if err := observer.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objsubid = 1 AND NOT granted
 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never saw ", what)
		}
	}
}

func queueSend(t *testing.T, sender NativeOutbound, u users.User, job mailbox.OutboundJob) string {
	t.Helper()
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err = sender.Queue(t.Context(), u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	return id
}

// A send and its local delivery run while another send holds the settings, and wait for an
// exclusive holder.
func TestSendsShareTheSettingsFence(t *testing.T) {
	sender, u, job, waiting := fencedOutbound(t)
	raw := []byte("From: one@example.test\r\nTo: one@example.test\r\nSubject: self\r\n\r\nmessage\r\n")
	job.Deliveries = []mailbox.OutboundDelivery{{Recipients: []string{"one@example.test"}, Raw: raw}}
	other := NewStore(sender.ConfigDir)
	err := other.withCurrentSettingsShared(t.Context(), func(context.Context, SSOSettings) error {
		id := queueSend(t, sender, u, job)
		result, err := sender.Submit(t.Context(), u.ID, id, 0)
		if err != nil || !result.Accepted {
			t.Error("a send waited for another one", result, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	id := queueSend(t, sender, u, job)
	done := make(chan error, 1)
	err = other.WithCurrentSettings(t.Context(), func(context.Context, SSOSettings) error {
		go func() { _, err := sender.Submit(t.Context(), u.ID, id, 0); done <- err }()
		until(t, "the send wait for the exclusive holder", func() bool { return waiting() == 1 })
		select {
		case err := <-done:
			t.Error("a send ran beside an exclusive holder", err)
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Each change commits after a send has started and before its delivery is accepted, while the
// send waits at the fence the change is made under. It must stop the send, which other sends
// sharing the settings must not hide.
func TestCommittedChangeStopsAWaitingSend(t *testing.T) {
	directory := func(typ, body string) func(*testing.T, NativeOutbound, users.User) {
		return func(t *testing.T, sender NativeOutbound, _ users.User) {
			var d DirectoryUser
			if err := json.Unmarshal([]byte(body), &d); err != nil {
				t.Error(err)
				return
			}
			ev := syncauth.Event{ID: typ, Type: typ, At: time.Now()}
			if _, err := NewLifecycleStore(sender.ConfigDir).ApplyDirectoryUser(nativeIssuer, ev, d, EventDigest(typ, []byte(body)), func() (bool, error) { return true, nil }); err != nil {
				t.Error(err)
			}
		}
	}
	inactive := fmt.Sprintf(`{"schemas":[%q],"id":"one","externalId":"one","userName":"one","active":false,"emails":[{"value":"one@example.test","primary":true}],"meta":{"version":"W/\"2\""}}`, scimUserSchema)
	for _, c := range []struct {
		name   string
		hold   string // the fence another session holds while the change and the send arrive
		change func(*testing.T, NativeOutbound, users.User)
		waits  bool // the change waits at a fence itself, ahead of the send
	}{
		{"sign-on switched off", "settings", func(t *testing.T, sender NativeOutbound, _ users.User) {
			if err := NewStore(sender.ConfigDir).Save(SSOSettings{IssuerURL: nativeIssuer}); err != nil {
				t.Error(err)
			}
		}, true},
		{"suspension", "directory shared", directory("user.updated", inactive), true},
		{"deletion", "directory shared", directory("user.deleted", inactive), true},
		{"key change", "directory", func(t *testing.T, sender NativeOutbound, u users.User) {
			if _, err := sender.Accounts.SetPGPIdentity(u.ID, strings.Repeat("A", 40), strings.Repeat("A", 16), "public", "private", "generated", time.Now().UTC().Format(time.RFC3339)); err != nil {
				t.Error(err)
			}
		}, false},
		{"restore hold", "directory", func(t *testing.T, sender NativeOutbound, _ users.User) {
			if err := vol.OpenDocument(filepath.Join(sender.StateRoot, NativeRestoreHoldFile)).Replace([]byte(`{"version":1,"epoch":"12345678-1234-4123-8123-123456789abc"}`)); err != nil {
				t.Error(err)
			}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sender, u, job, waiting := fencedOutbound(t)
			id := queueSend(t, sender, u, job)
			held, leave, left := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				wait := func(context.Context, SSOSettings) error { close(held); <-leave; return nil }
				if c.hold == "settings" {
					left <- NewStore(sender.ConfigDir).withCurrentSettingsShared(context.Background(), wait)
					return
				}
				life := NewLifecycleStore(sender.ConfigDir)
				lock := life.LockDirectoryContext
				if c.hold == "directory shared" {
					lock = life.LockDirectorySharedContext
				}
				ctx, release, err := lock(context.Background())
				if err == nil {
					err = wait(ctx, SSOSettings{})
					release()
				} else {
					close(held)
				}
				left <- err
			}()
			<-held
			changed, sent := make(chan struct{}), make(chan error, 1)
			change := func() { defer close(changed); c.change(t, sender, u) }
			submit := func() { _, err := sender.Submit(context.Background(), u.ID, id, 0); sent <- err }
			if c.waits {
				go change()
				until(t, "the change wait", func() bool { return waiting() == 1 })
				go submit()
				until(t, "the send wait behind it", func() bool { return waiting() == 2 })
			} else {
				go submit()
				until(t, "the send wait", func() bool { return waiting() == 1 })
				change()
			}
			close(leave)
			if err := <-left; err != nil {
				t.Fatal(err)
			}
			<-changed
			if err := <-sent; err == nil {
				t.Error("the send went out after the change")
			}
			// a held install does not show the status either
			if err := vol.OpenDocument(filepath.Join(sender.StateRoot, NativeRestoreHoldFile)).Remove(); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			statuses, _, err := sender.Status(context.Background(), u.ID, id)
			if err != nil || len(statuses) != 1 || statuses[0].Attempts != 0 {
				t.Fatal("the send claimed its delivery after the change", statuses, err)
			}
		})
	}
}

// A steady stream of sends, never without one inside and with many more waiting for a session,
// does not hold up a settings change: it waits only for those already inside.
func TestSettingsSaveIsNotStarvedBySends(t *testing.T) {
	sender, _, _, _ := fencedOutbound(t)
	const slots, streams, holds = 3, 45, 300 * time.Millisecond // the last in line waits 4.5 s
	state.FenceSlotsForTest(t, slots)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var stream sync.WaitGroup
	var inside, passed, gaps atomic.Int64
	for i := range streams {
		s := NewStore(sender.ConfigDir)
		stream.Go(func() {
			time.Sleep(time.Duration(min(i, slots)) * holds / slots)
			for ctx.Err() == nil {
				if err := s.withCurrentSettingsShared(ctx, func(context.Context, SSOSettings) error {
					inside.Add(1)
					time.Sleep(holds)
					if inside.Add(-1) == 0 {
						gaps.Add(1)
					}
					passed.Add(1)
					return nil
				}); err != nil && ctx.Err() == nil {
					t.Error(err)
				}
			}
		})
	}
	until(t, "the stream run", func() bool { return passed.Load() >= 2*slots })
	if gaps.Load() != 0 {
		t.Fatal("the stream was not steady, so this shows nothing")
	}
	for i := range 5 {
		start := time.Now()
		if err := NewStore(sender.ConfigDir).Save(SSOSettings{Enabled: i%2 == 0, IssuerURL: nativeIssuer}); err != nil {
			t.Fatal("a settings change gave up behind the sends", err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("a settings change waited %v behind sends of %v", took, holds)
		}
	}
	stop()
	stream.Wait()
}
