//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"net/textproto"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// domainFence follows the domain fence of tableAllocator: holds counts
// its holders, onHold runs as a hold begins, and freed is when the last one ended.
type domainFence struct {
	holds  atomic.Int32
	onHold atomic.Pointer[func()]
	freed  atomic.Pointer[time.Time]
}

func watchDomainFence(t *testing.T) *domainFence {
	t.Helper()
	w := &domainFence{}
	vol.WatchFencesForTest(t, func(name string, held bool) {
		if name != vol.FenceNativeDomains {
			return
		}
		if !held {
			now := time.Now()
			w.freed.Store(&now)
			w.holds.Add(-1)
			return
		}
		w.holds.Add(1)
		if run := w.onHold.Load(); run != nil {
			(*run)()
		}
	})
	return w
}

// tableSender is a sender on the tables a hosted cell uses, and a message to oneself.
func tableSender(t *testing.T) (NativeOutbound, users.User, mailbox.OutboundJob) {
	t.Helper()
	a := tableAllocator(t)
	nativeDesired(t, a.life, "one", "one@example.test", 1, true)
	u, err := a.allocate("one", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := NewStore(a.config)
	if err := settings.Save(SSOSettings{Enabled: true, IssuerURL: nativeIssuer}); err != nil {
		t.Fatal(err)
	}
	secrets := t.TempDir()
	if _, err := mailmsg.SaveDomainRelay(t.Context(), filepath.Join(a.config, "native-relay.json"), filepath.Join(secrets, "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: nativeIssuer, Host: "127.0.0.1", Port: 465, Username: "operator", Password: "test-only"}); err != nil {
		t.Fatal(err)
	}
	holding, err := ingress.Open(filepath.Join(a.root, "receiving"), ingress.ReceivingLimits) // local delivery asks it for blocked senders
	if err != nil {
		t.Fatal(err)
	}
	if err := holding.Close(); err != nil {
		t.Fatal(err)
	}
	job := mailbox.OutboundJob{From: "one@example.test", NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision,
		Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"one@example.test"}, Raw: makeRaw("one@example.test", "one@example.test", "self", "message")}}}
	return NativeOutbound{ConfigDir: a.config, StateRoot: a.root, SecretDir: secrets, Accounts: a.accounts, Domains: a.domains, Settings: settings}, u, job
}

func forwardingAccess(ctx context.Context, s NativeOutbound, u users.User, action func(context.Context, string) error) error {
	return NewLifecycleStore(s.ConfigDir).WithNativeForwardingAccess(ctx, s.StateRoot, s.ConfigDir, s.Settings, s.Domains, s.Accounts, u.ID, "friend@elsewhere.example", action)
}

// Whatever reads beside the domain fence takes its connection before callers that hold nothing.
func TestReadsBesideTheDomainFenceComeFirst(t *testing.T) {
	sender, u, job := tableSender(t)
	fence := watchDomainFence(t)
	watch := func(t *testing.T, what string, do func() error) {
		t.Helper()
		var beside, behind atomic.Int32
		var on atomic.Bool
		dbbackend.WatchBorrowsForTest(t, func(_ context.Context, first bool) {
			if !on.Load() || fence.holds.Load() == 0 {
				return
			}
			stack := debug.Stack()
			if bytes.Contains(stack, []byte("dbbackend.payOwed")) {
				return // an earlier test's claim, given back in the background: it holds no fence
			}
			beside.Add(1)
			if !first {
				behind.Add(1)
				t.Logf("%s: behind others\n%s", what, stack)
			}
		})
		on.Store(true)
		err := do()
		on.Store(false)
		if err != nil {
			t.Fatal(what, err)
		}
		if beside.Load() == 0 || behind.Load() > 0 {
			t.Errorf("%s: %d of %d reads wait behind others", what, behind.Load(), beside.Load())
		}
	}
	id := ""
	watch(t, "queue", func() error { id = queueSend(t, sender, u, job); return nil })
	devices, err := state.OpenNative(filepath.Join(sender.StateRoot, "users", u.ID), u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer devices.Close()
	device := state.NativeDevice{DeviceID: "phone", SecretHash: "credential", Platform: "android", PushToken: "push"}
	if err := devices.UpsertNativeDevice(device); err != nil {
		t.Fatal(err)
	}
	phone := job
	phone.DeviceID, phone.DeviceWitness = device.DeviceID, state.NativeDeviceWitness(device)
	watch(t, "queue from a phone", func() error { queueSend(t, sender, u, phone); return nil })
	watch(t, "local delivery", func() error { _, err := sender.Submit(t.Context(), u.ID, id, 0); return err })
	watch(t, "forwarding", func() error {
		return forwardingAccess(t.Context(), sender, u, func(context.Context, string) error { return nil })
	})
}

// With no connection left beside the domain fence, a send gives the fence back soon and fails
// for now: nothing is queued, a queued message stays and arrives once.
func TestFullPoolBesideTheDomainFence(t *testing.T) {
	sender, u, job := tableSender(t)
	fence := watchDomainFence(t)
	ctx := t.Context()
	full := func(t *testing.T, hold int32, do func() error) { // from the hold-th one on
		t.Helper()
		var held time.Time
		var n atomic.Int32
		run := func() {
			if n.Add(1) == hold {
				dbbackend.FillPoolForTest(t, 0)
				held = time.Now()
			}
		}
		fence.onHold.Store(&run)
		defer fence.onHold.Store(nil)
		err := do()
		if held.IsZero() {
			t.Fatal("the domain fence was never held", err)
		}
		var reply *textproto.Error // local delivery answers as a server would
		if !Temporary(err) && (!errors.As(err, &reply) || reply.Code != 451) {
			t.Error("not a temporary failure:", err)
		}
		if took := fence.freed.Load().Sub(held); took > HeldReadWait+2*time.Second {
			t.Error("the fence was held too long", took)
		}
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("queue", func(t *testing.T) {
		full(t, 1, func() error { return sender.Queue(ctx, u.ID, id, job) })
	})
	stall := func(t *testing.T, frame string, do func() error) { // each connection this function asks for
		t.Helper()
		var since atomic.Pointer[time.Time]
		t.Cleanup(pgdialect.BorrowFaultForTest(func(ctx context.Context, _ bool) error {
			if fence.holds.Load() == 0 || !bytes.Contains(debug.Stack(), []byte(frame)) {
				return nil
			}
			now := time.Now()
			since.CompareAndSwap(nil, &now)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(HeldReadWait + 4*time.Second):
				return dbbackend.ErrPoolWait
			}
		}))
		err := do()
		if since.Load() == nil {
			t.Fatal("it never asked for a connection", err)
		}
		var reply *textproto.Error
		if !Temporary(err) && (!errors.As(err, &reply) || reply.Code != 451) {
			t.Error("not a temporary failure:", err)
		}
		if took := fence.freed.Load().Sub(*since.Load()); took > HeldReadWait+2*time.Second {
			t.Error("the fence was held too long", took)
		}
	}
	t.Run("settings", func(t *testing.T) { // the reads after the first one are bounded too
		stall(t, "withSettingsFence", func() error { return sender.Queue(ctx, u.ID, id, job) })
	})
	if _, _, err := sender.Status(ctx, u.ID, id); err == nil {
		t.Fatal("a refused message is queued")
	}
	if err := sender.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	t.Run("claim", func(t *testing.T) {
		full(t, 1, func() error { _, err := sender.Submit(ctx, u.ID, id, 0); return err })
	})
	t.Run("delivery", func(t *testing.T) {
		full(t, 2, func() error { return sender.Recover(ctx, u.ID, id) })
	})
	due := func() { // the message waits for its next try, which is now
		t.Helper()
		statuses, _, err := sender.Status(ctx, u.ID, id)
		if err != nil || len(statuses) != 1 || statuses[0].State != "retryable" {
			t.Fatal("the message does not wait for its next try", statuses, err)
		}
		mail, err := dbbackend.Open(filepath.Join(sender.StateRoot, "users", u.ID, "mailbox", "mailbox.db"), dbbackend.Options{Kind: mailbox.Kind})
		if err != nil {
			t.Fatal(err)
		}
		_, err = mail.ExecContext(ctx, "UPDATE outbox_deliveries SET next_attempt=0 WHERE job=?", id)
		if err := errors.Join(err, mail.Close()); err != nil {
			t.Fatal(err)
		}
	}
	due()
	for _, frame := range []string{"ingress.OpenExistingContext", "BlockedMailboxes"} {
		t.Run(frame, func(t *testing.T) {
			stall(t, frame, func() error { _, err := sender.Submit(ctx, u.ID, id, 0); return err })
		})
		due()
	}
	if _, err := sender.Submit(ctx, u.ID, id, 0); err != nil {
		t.Fatal(err)
	}
	if statuses, _, err := sender.Status(ctx, u.ID, id); err != nil || len(statuses) != 1 || statuses[0].State != "accepted" {
		t.Fatal("the message never arrived", statuses, err)
	}
	a, _, err := NewLifecycleStore(sender.ConfigDir).NativeAssignment(nativeIssuer, "one")
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(sender.StateRoot, "users", u.ID, "mailbox"), a.Owner, a.Limits, u.NativeMailboxSource)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if got, err := box.List(ctx, "INBOX", 0, 10); err != nil || len(got) != 1 {
		t.Error("the message did not arrive once", len(got), err)
	}
	t.Run("forwarding", func(t *testing.T) {
		full(t, 1, func() error {
			return forwardingAccess(ctx, sender, u, func(context.Context, string) error { t.Error("forwarded unchecked"); return nil })
		})
	})
}

// With no connection left, colleagues' addresses don't turn into outside ones nobody paid for.
func TestFullPoolIsNoUnpaidAddress(t *testing.T) {
	sender, _, _ := tableSender(t)
	unpaid := errors.New("outside sending isn't paid for")
	sender.Orgs = &servedOrgs{err: unpaid}
	check := func() error {
		_, err := sender.checkExternal(t.Context(), "org", []string{"one@example.test"}, mailbox.OutboundJob{})
		return err
	}
	if err := check(); !errors.Is(err, unpaid) {
		t.Fatal("the organisation isn't asked", err)
	}
	dbbackend.FillPoolForTest(t, 0)
	start := time.Now()
	if err := check(); !Temporary(err) {
		t.Error("not a temporary failure:", err)
	}
	if took := time.Since(start); took > HeldReadWait+time.Second {
		t.Error("the check waited too long", took)
	}
}

// Only a read that needs a pool connection is limited. The files' own stores have their limits.
func TestHeldReadLimitsOnlyPostgres(t *testing.T) {
	ctx, end := HeldRead(t.Context())
	defer end()
	if _, limited := ctx.Deadline(); limited != dbbackend.Postgres() {
		t.Error("limited:", limited)
	}
}
