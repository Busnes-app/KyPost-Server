package processor

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// presortMail is a real shared mailbox whose first ClearImportVerdict of failID
// fails, as a worker that died after recording the decision would leave it.
type presortMail struct {
	*mailbox.Client
	mu     sync.Mutex
	failID int64
}

func (m *presortMail) ClearImportVerdict(ctx context.Context, id int64) error {
	m.mu.Lock()
	fail := id == m.failID
	if fail {
		m.failID = 0
	}
	m.mu.Unlock()
	if fail {
		return errors.New("the worker died here")
	}
	return m.Client.ClearImportVerdict(ctx, id)
}

// Mail sorted at import wakes its mailbox by being stored, and is recorded and
// notified exactly once by the wake loop: with its verdict cleared (a write that
// marks the mailbox again), with the clear lost after the decision was recorded,
// and not at all when the sort filed it out of INBOX. The mailbox then settles.
func TestSharedPresortedMailWakesAndNotifiesOnce(t *testing.T) {
	e, uc, _ := sharedNotifyScope(t)
	ctx := context.Background()
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	owner, limits := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-u1", Mailbox: "u1"}, mailbox.NativeLimits(1<<30)
	if _, err := mailbox.PrepareShared(ctx, "orgA", owner, limits, true); err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.OpenShared(ctx, "orgA", owner, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	client, err := mailbox.NewClient(store, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	mail := &presortMail{Client: client}
	uc.mail = mail

	p, _ := newTickTestPoller(t, nil)
	p.users = nil // u1 has a mailbox here and no account; push_recipient_test.go checks recipients
	push, relay := newNotifyPoller(t)
	p.log, p.nativePushDispatcher = push.log, push.nativePushDispatcher

	deliver := func(name string, v mailbox.Verdict) int64 {
		t.Helper()
		v.Label, v.Labels, v.Detail, v.Hosted = "Primary", []string{"Primary"}, "sorted at import", true
		id, err := store.Import(mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner: v}),
			mailbox.Receipt{Gateway: mailbox.LocalDeliveryGateway, Delivery: name, Sender: "a@example.org",
				Recipients: []mailbox.Recipient{{Address: "b@example.org", Generation: 1}}},
			strings.NewReader("From: a@example.org\r\nTo: b@example.org\r\nSubject: "+name+"\r\n\r\nbody\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain, filed, crashed := deliver("plain", mailbox.Verdict{}), deliver("filed", mailbox.Verdict{Folder: "Archive"}), deliver("crashed", mailbox.Verdict{})
	mail.failID = crashed

	// The parts of the mailbox pass (tickMailbox) that sort, record and notify.
	passes := 0
	pass := func(ctx context.Context, _ mailbox.MailboxRef) (passResult, error) {
		passes++
		if err := p.resumePendingNotifications(ctx, uc); err != nil {
			return 0, err
		}
		checkpoint, messages, next, err := p.fetchUnread(ctx, uc)
		if err != nil {
			return 0, err
		}
		res := p.processBatch(ctx, uc, messages, nil, false, nil)
		filedErr := p.recordFiledVerdicts(ctx, uc)
		held := p.commitCheckpoint(uc, checkpoint, next, res.deferredIDs)
		err = passEnd(uc.store, res.ledgerErr, filedErr)
		if res.failed > 0 || len(res.deferredIDs) > 0 || held {
			return passFailed, err
		}
		return passClean, err
	}
	w := newSharedWake(slog.Default(), 1, pass, func(context.Context, mailbox.MailboxRef, int) ([]mailbox.MailboxRef, error) { return nil, nil })
	due := func() int64 {
		return e.Int(t, `SELECT count(*) FROM kypost_mail.mailbox_dirty WHERE dirty_seq > settled_seq`)
	}
	if due() != 1 {
		t.Fatal("storing pre-sorted mail did not make its mailbox due")
	}
	wake := func() {
		t.Helper()
		run, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { w.run(run); close(done) }()
		for deadline := time.Now().Add(40 * time.Second); due() != 0 && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(wakeTick + time.Second) // one more walk: nothing may come back
		cancel()
		<-done
		if n := due(); n != 0 {
			t.Fatalf("the mailbox never settled after %d passes", passes)
		}
	}
	sent := func() map[string]int {
		relay.mu.Lock()
		defer relay.mu.Unlock()
		out := map[string]int{}
		for _, r := range relay.sent {
			out[r.Token+"/"+r.Data["messageId"][strings.LastIndex(r.Data["messageId"], ":")+1:]]++
		}
		return out
	}
	check := func(want ...int64) {
		t.Helper()
		got := sent()
		if len(got) != 2*len(want) {
			t.Fatalf("notifications %v, want one per device for %v", got, want)
		}
		for _, id := range want {
			for _, token := range []string{"token-a", "token-b"} {
				if n := got[token+"/"+strconv.FormatInt(id, 10)]; n != 1 {
					t.Fatalf("message %d reached %s %d times: %v", id, token, n, got)
				}
			}
		}
	}
	wake()
	check(plain, crashed)
	settledAfter := passes
	if settledAfter > 4 {
		t.Fatalf("%d passes for three messages", settledAfter)
	}
	count := map[string]int{}
	for _, d := range mustDecisions(t, uc.store, 10) {
		if d.Status != "applied" {
			t.Fatalf("decision %+v, want applied", d)
		}
		count[d.MessageID]++
	}
	for _, id := range []int64{plain, filed, crashed} {
		if count[strconv.FormatInt(id, 10)] != 1 {
			t.Fatalf("decisions %v, want one for each message", count)
		}
	}

	// The next one wakes the settled mailbox again.
	last := deliver("last", mailbox.Verdict{})
	if due() != 1 {
		t.Fatal("a later pre-sorted delivery did not make the settled mailbox due")
	}
	wake()
	check(plain, crashed, last)
	if n := passes - settledAfter; n > 2 {
		t.Fatalf("%d passes for one message", n)
	}
}

// unclearedVerdict is a mailbox whose message was sorted at import and whose verdict
// row cannot be cleared.
type unclearedVerdict struct{ imapadapter.Client }

func (unclearedVerdict) ImportVerdict(_ context.Context, id int64) (mailbox.ImportVerdict, bool, error) {
	return mailbox.ImportVerdict{ID: id, Sender: "a@example.org", Label: "Primary", Labels: []string{"Primary"}, Detail: "sorted at import"}, true, nil
}
func (unclearedVerdict) FiledImportVerdicts(context.Context) ([]mailbox.ImportVerdict, error) {
	return nil, nil
}
func (unclearedVerdict) ClearImportVerdict(context.Context, int64) error {
	return errors.New("database is locked")
}

// Today's layout: a verdict that cannot be cleared after its decision was recorded
// leaves one "applied" decision and one notification, not a second "failed" pair.
func TestUnclearedImportVerdictNotifiesOnce(t *testing.T) {
	p, u := newTickTestPoller(t, nil)
	push, relay := newNotifyPoller(t)
	p.log, p.nativePushDispatcher = push.log, push.nativePushDispatcher
	store := tickStore(t, p, u)
	if err := store.UpsertNativeDevice(state.NativeDevice{DeviceID: "phone", Platform: "android", PushToken: "token-a"}); err != nil {
		t.Fatal(err)
	}
	uc := userCtx{id: u.ID, store: store, primary: store, mail: unclearedVerdict{&scriptedMailbox{}}, settings: config.UserNotificationSettings{Mode: "all"}}
	for range 2 {
		if res := p.processBatch(context.Background(), uc, []imapadapter.Message{{ID: "7", Sender: "a@example.org", Subject: "hi"}}, nil, false, nil); res.failed != 0 || len(res.deferredIDs) != 0 {
			t.Fatalf("a recorded message was failed or deferred: %+v", res)
		}
	}
	if d := mustDecisions(t, store, 10); len(d) != 1 || d[0].Status != "applied" {
		t.Fatalf("decisions %+v, want one applied", d)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if len(relay.sent) != 1 {
		t.Fatalf("%d notifications, want one: %+v", len(relay.sent), relay.sent)
	}
}
