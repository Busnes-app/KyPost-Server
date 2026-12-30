package sso

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// crashFixture is a message from one account to another on this server, and a server that can
// stop while it works on it.
type crashFixture struct {
	localPairFixture
	t  *testing.T
	db *sql.DB
	id string
}

func newCrashFixture(t *testing.T, size int, sent []byte) crashFixture {
	t.Helper()
	dbbackend.RequirePostgres(t)
	small := nativeLimits
	defer func() { nativeLimits = small }()
	nativeLimits.MessageBytes, nativeLimits.PayloadBytes = 8<<20, 64<<20
	fx := crashFixture{localPairFixture: newLocalPairFixture(t, nativeLimits), t: t}
	scanOutbound(t, &fx.sender)
	db, err := dbbackend.Open(filepath.Join(fx.aliceBox.Dir(fx.stateRoot), "mailbox", "mailbox.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	fx.db = db
	raw := append(makeRaw("alice@example.test", "bob@example.test", "crash", "message"), bytes.Repeat([]byte("a line of the message\r\n"), size/23)...)
	fx.id = queueSend(t, fx.sender, fx.alice, mailbox.OutboundJob{From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision,
		Sent: sent, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}})
	return fx
}

// lapse lets the time pass that a started message is left alone.
func (fx crashFixture) lapse() {
	fx.t.Helper()
	if _, err := fx.db.Exec("UPDATE outbox_deliveries SET next_attempt=0 WHERE job=? AND state IN ('queued','retryable','accepted')", fx.id); err != nil {
		fx.t.Fatal(err)
	}
}

// crash is a server that starts on the message and stops before anything else is stored.
func (fx crashFixture) crash() {
	fx.t.Helper()
	box := openBox(fx.t, fx.stateRoot, fx.aliceBox)
	start, err := box.StartOutbound(fx.t.Context(), fx.id, true)
	if err != nil || len(start.Due) == 0 {
		fx.t.Fatalf("%+v %v", start, err)
	}
	fx.lapse()
}

func (fx crashFixture) recover() {
	fx.t.Helper()
	if err := fx.sender.Recover(fx.t.Context(), fx.alice.ID, fx.id); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx crashFixture) want(what, state string, delivered int, notices ...string) {
	fx.t.Helper()
	statuses, _, err := fx.sender.Status(fx.t.Context(), fx.alice.ID, fx.id)
	if err != nil || len(statuses) != 1 || statuses[0].State != state {
		fx.t.Fatalf("%s: %+v %v, want %s", what, statuses, err, state)
	}
	if got := folderTexts(fx.t, fx.sender, fx.bob.ID, "INBOX"); len(got) != delivered {
		fx.t.Fatalf("%s: arrived %d times, want %d", what, len(got), delivered)
	}
	got := folderTexts(fx.t, fx.sender, fx.alice.ID, "INBOX")
	if len(got) != min(len(notices), 1) {
		fx.t.Fatalf("%s: %d notices:\n%s", what, len(got), strings.Join(got, "\n---\n"))
	}
	for _, words := range notices {
		if !strings.Contains(got[0], words) {
			fx.t.Errorf("%s: %q isn't in\n%s", what, words, got[0])
		}
	}
}

var crashSent = []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: crash\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nmessage\r\n")

// A server that stopped once or twice while it worked on a message delivers it afterwards, once.
func TestRecoverAfterStops(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	for range stopsToReturn - 1 {
		fx.crash()
	}
	fx.recover()
	fx.want("after two stops", "accepted", 1)
	fx.lapse()
	fx.recover()
	fx.want("again", "accepted", 1)
	if got := folderTexts(t, fx.sender, fx.alice.ID, "Sent"); len(got) != 1 {
		t.Fatalf("%d copies in Sent", len(got))
	}
}

// One that stopped three times tries no more: the sender gets the message back.
func TestRecoverReturnsWhatStopsTheServer(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	for range stopsToReturn {
		fx.crash()
	}
	fx.recover()
	notice := []string{"A message wasn't sent", "22 December 2026, 10:00", "stopped working several times", "bob@example.test", "back in Drafts"}
	fx.want("after three stops", "failed", 0, notice...)
	fx.lapse()
	fx.recover()
	fx.want("again", "failed", 0, notice...)
	if got := folderTexts(t, fx.sender, fx.alice.ID, "Drafts"); len(got) != 1 {
		t.Fatalf("%d drafts", len(got))
	}
}

// If the server stops on that too, the message ends without being read again.
func TestRecoverAbandonsWhatCannotBeReturned(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	for range stopsToAbandon {
		fx.crash()
	}
	if _, err := fx.db.Exec("UPDATE outbox SET ciphertext=? WHERE id=?", []byte("not to be read"), fx.id); err != nil {
		t.Fatal(err)
	}
	fx.recover()
	fx.recover()
	if err := fx.sender.Finish(t.Context(), fx.alice.ID); err != nil {
		t.Fatal(err)
	}
	got := folderTexts(t, fx.sender, fx.alice.ID, "INBOX")
	if len(got) != 1 || !strings.Contains(got[0], "A message may not have arrived") || !strings.Contains(got[0], fx.id) {
		t.Fatalf("%d notices: %s", len(got), strings.Join(got, "\n---\n"))
	}
	if ids, err := fx.sender.Pending(t.Context(), fx.alice.ID, 10); err != nil || len(ids) != 0 {
		t.Fatalf("still tried: %q %v", ids, err)
	}
}

// A sent message whose copy in Sent stops the server is called sent.
func TestRecoverAbandonsOnlyTheSentCopy(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	box, key, err := fx.sender.openStorage(fx.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	job, _, _, err := box.ReadOutbound(t.Context(), key, fx.id)
	if err != nil {
		t.Fatal(err)
	}
	_, claim, err := box.ClaimOutbound(t.Context(), key, fx.id, 0, job.RelayGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if err := box.CompleteOutbound(t.Context(), key, fx.id, 0, claim, nil); err != nil {
		t.Fatal(err)
	}
	for range stopsToAbandon {
		fx.crash()
	}
	fx.recover()
	fx.want("only the copy", "accepted", 0, "A message you sent isn't in Sent", "The message itself was sent", fx.id)
}

// Large messages, and those the server stopped on, go one at a time; the others don't wait.
func TestLargeRecoveriesTakeTurns(t *testing.T) {
	small := newCrashFixture(t, 0, nil)
	large := newCrashFixture(t, 2<<20, nil)
	leave, err := largeRecovery(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { leave() }()
	small.recover()
	small.want("a small one", "accepted", 1)

	done := make(chan error, 1)
	go func() { done <- large.sender.Recover(t.Context(), large.alice.ID, large.id) }()
	until(t, "the large one in line", func() bool { return len(largeRecoveries.places) == 2 })
	if _, err := largeRecovery(t.Context()); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Fatalf("a third one: %v", err)
	}
	large.want("in line", "queued", 0)
	select {
	case err := <-done:
		t.Fatalf("it didn't wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	leave()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	large.want("its turn", "accepted", 1)
	if leave, err = largeRecovery(t.Context()); err != nil {
		t.Fatal("the turn wasn't given back: ", err)
	}
}

// Without memory for it a message waits: it is due as before, has used up no attempt and counts
// as no stop. The others are delivered meanwhile.
func TestRecoverWithoutMemoryWaits(t *testing.T) {
	small := newCrashFixture(t, 0, nil)
	large := newCrashFixture(t, 2<<20, crashSent)
	lines := newCrashFixture(t, 0, nil)
	raw := append(makeRaw("alice@example.test", "bob@example.test", "lines", "message"), bytes.Repeat([]byte("\r\n"), 400<<10)...)
	if mailbox.ManyLines(raw) == 0 {
		t.Fatal("not many lines")
	}
	lines.id = queueSend(t, lines.sender, lines.alice, mailbox.OutboundJob{From: "alice@example.test", NativeSendEpoch: lines.alice.NativeSendEpoch, PGPRevision: lines.alice.PGPRevision,
		Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}})
	free := sync.OnceFunc(mailbox.SendBusyForTest())
	defer free()
	waits := func(fx crashFixture) (due bool) { // Status would need memory, too
		t.Helper()
		if err := fx.db.QueryRow("SELECT state='queued' AND attempts=0 AND claim='' AND next_attempt<=? FROM outbox_deliveries WHERE job=?", time.Now().Unix()+60, fx.id).Scan(&due); err != nil {
			t.Fatal(err)
		}
		return due
	}
	for range stopsToAbandon + 1 {
		for name, fx := range map[string]crashFixture{"large": large, "many lines": lines} {
			if err := fx.sender.Recover(t.Context(), fx.alice.ID, fx.id); !errors.Is(err, imapadapter.ErrOpenBusy) {
				t.Fatalf("%s: %v", name, err)
			}
			until(t, name+" given back", func() bool { return waits(fx) })
			fx.lapse()
		}
	}
	small.recover()
	small.want("small", "accepted", 1)
	free()
	large.recover()
	large.want("large, with memory", "accepted", 1)
	if err := lines.sender.Recover(t.Context(), lines.alice.ID, lines.id); err != nil {
		t.Fatal(err)
	}
	if statuses, _, err := lines.sender.Status(t.Context(), lines.alice.ID, lines.id); err != nil || statuses[0].State != "accepted" {
		t.Fatal("many lines, with memory:", statuses, err)
	}
}

// dies is a server that stops while it ends the message, as often as said.
func (fx crashFixture) dies(times int) {
	fx.t.Helper()
	box := openBox(fx.t, fx.stateRoot, fx.aliceBox)
	for i := range times {
		start, err := box.StartFinish(fx.t.Context(), fx.id, time.Now().Add(time.Duration(i-times)*time.Hour), true)
		if err != nil || len(start.Due) != 1 {
			fx.t.Fatalf("%+v %v", start, err)
		}
	}
}

// ends stops the message for good, so that Finish has to end it.
func (fx crashFixture) ends() {
	fx.t.Helper()
	if err := fx.sender.Quarantine(fx.t.Context(), fx.alice.ID, fx.id, 0); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx crashFixture) finish() error { return fx.sender.Finish(fx.t.Context(), fx.alice.ID) }

// A server that stopped while it ended a message tries again, and then ends it unread.
func TestFinishAfterStops(t *testing.T) {
	for _, stops := range []int{1, stopsToReturn - 1, stopsToReturn} {
		t.Run(strconv.Itoa(stops), func(t *testing.T) {
			fx := newCrashFixture(t, 0, crashSent)
			fx.ends()
			fx.dies(stops)
			notice, drafts := "back in Drafts", 1
			if stops == stopsToReturn {
				notice, drafts = fx.id, 0
				if _, err := fx.db.Exec("UPDATE outbox SET ciphertext=? WHERE id=?", []byte("not to be read"), fx.id); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := fx.finish(); err != nil {
					t.Fatal(err)
				}
				if got := folderTexts(t, fx.sender, fx.alice.ID, "INBOX"); len(got) != 1 || !strings.Contains(got[0], notice) {
					t.Fatalf("%d notices: %s", len(got), strings.Join(got, "\n---\n"))
				}
			}
			if got := folderTexts(t, fx.sender, fx.alice.ID, "Drafts"); len(got) != drafts {
				t.Fatalf("%d drafts, want %d", len(got), drafts)
			}
		})
	}
}

// Without memory for it a large message waits for a later pass, which counts as no stop; the
// small ones end meanwhile.
func TestFinishWithoutMemoryWaits(t *testing.T) {
	fx := newCrashFixture(t, 2<<20, crashSent)
	fx.ends()
	small := queueSend(t, fx.sender, fx.alice, mailbox.OutboundJob{From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision,
		Sent: crashSent, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: crashSent}}})
	if err := fx.sender.Quarantine(t.Context(), fx.alice.ID, small, 0); err != nil {
		t.Fatal(err)
	}
	free := sync.OnceFunc(mailbox.SendBusyForTest())
	defer free()
	for range stopsToReturn + 1 {
		if err := fx.finish(); !errors.Is(err, imapadapter.ErrOpenBusy) {
			t.Fatal(err)
		}
		if got := folderTexts(t, fx.sender, fx.alice.ID, "Drafts"); len(got) != 1 {
			t.Fatalf("%d drafts", len(got))
		}
	}
	free()
	if err := fx.finish(); err != nil {
		t.Fatal(err)
	}
	if got := folderTexts(t, fx.sender, fx.alice.ID, "Drafts"); len(got) != 2 {
		t.Fatalf("%d drafts", len(got))
	}
}
