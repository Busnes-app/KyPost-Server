package sso

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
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

// refusingFeedback is a ledger that can't be written.
type refusingFeedback struct{ *state.Store }

func (refusingFeedback) AcceptDirectDelivery(context.Context, string) error {
	return state.ErrDirectFeedback
}

// One that was sent and is in Sent, but isn't counted yet, is counted before nobody looks at it
// any more, and needs no notice.
func TestRecoverCountsWhatItAbandons(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	dir := t.TempDir()
	ledger, err := state.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	db, err := dbbackend.Open(filepath.Join(dir, "state.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, feedback := t.Context(), strings.Repeat("a", 48)
	if err := ledger.RecordDirectAttempt(ctx, state.DirectDelivery{ID: feedback, UserID: fx.alice.ID, Mailbox: fx.alice.ID, Job: fx.id, Recipient: "bob@example.test"}, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	box, key, err := fx.sender.openStorage(fx.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	job, _, _, err := box.ReadOutbound(ctx, key, fx.id)
	if err != nil {
		t.Fatal(err)
	}
	_, claim, err := box.ClaimOutbound(ctx, key, fx.id, 0, job.RelayGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if err := box.CompleteTrackedOutbound(ctx, key, fx.id, 0, claim, nil, feedback); err != nil {
		t.Fatal(err)
	}
	if err := fx.sender.FileSent(ctx, fx.alice.ID, fx.id); err != nil {
		t.Fatal(err)
	}
	for range stopsToAbandon {
		fx.crash()
	}
	if _, err := fx.db.Exec("UPDATE outbox SET ciphertext=? WHERE id=?", []byte("not to be read"), fx.id); err != nil {
		t.Fatal(err)
	}
	counted := func() (n int) {
		t.Helper()
		if err := db.QueryRow("SELECT recipients FROM ses_messages WHERE message_id=?", "direct:"+feedback).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tried := func() int {
		t.Helper()
		ids, err := fx.sender.Pending(ctx, fx.alice.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(ids)
	}
	fx.sender.Feedback = refusingFeedback{ledger}
	if err := fx.sender.Recover(ctx, fx.alice.ID, fx.id); !errors.Is(err, state.ErrDirectFeedback) {
		t.Fatal("the ledger can't be written:", err)
	}
	until(t, "due again", func() bool { return tried() == 1 })
	if n := counted(); n != 0 {
		t.Fatal(n, "counted")
	}
	fx.sender.Feedback = ledger
	fx.recover()
	fx.recover()
	if n, left := counted(), tried(); n != 1 || left != 0 {
		t.Fatalf("%d counted, %d still tried", n, left)
	}
	if got := folderTexts(t, fx.sender, fx.alice.ID, "INBOX"); len(got) != 0 {
		t.Fatalf("%d notices: %s", len(got), got)
	}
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
	for range times {
		start, err := box.StartFinish(fx.t.Context(), fx.id, time.Now(), true)
		if err != nil || len(start.Due) != 1 {
			fx.t.Fatalf("%+v %v", start, err)
		}
		if _, err := fx.db.Exec("UPDATE outbox_deliveries SET claim=substr(claim,1,24)||substr(CAST(1000000000000+unixepoch()-3600 AS text),2) WHERE job=?", fx.id); err != nil {
			fx.t.Fatal(err)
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

// Ending a message unread needs no memory and no turn, so it doesn't wait for them.
func TestAbandonWithoutMemory(t *testing.T) {
	for _, finishing := range []bool{false, true} {
		t.Run(fmt.Sprintf("finishing %v", finishing), func(t *testing.T) {
			fx := newCrashFixture(t, 2<<20, crashSent)
			run := func() error { return fx.sender.Recover(t.Context(), fx.alice.ID, fx.id) }
			if finishing {
				fx.ends()
				fx.dies(stopsToReturn)
				run = fx.finish
			} else {
				for range stopsToAbandon {
					fx.crash()
				}
			}
			defer mailbox.SendBusyForTest()()
			leave, err := largeRecovery(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer leave()
			for range 2 {
				if err := run(); err != nil {
					t.Fatal(err)
				}
			}
			if got := folderTexts(t, fx.sender, fx.alice.ID, "INBOX"); len(got) != 1 || !strings.Contains(got[0], fx.id) {
				t.Fatalf("%d notices: %s", len(got), strings.Join(got, "\n---\n"))
			}
		})
	}
}

// The finishing pass notes a message only while it works on it, so a stop doesn't count for the others.
func TestFinishNotesOneAtATime(t *testing.T) {
	fx := newCrashFixture(t, 0, crashSent)
	fx.ends()
	for range aFew - 1 {
		id := queueSend(t, fx.sender, fx.alice, mailbox.OutboundJob{From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision,
			Sent: crashSent, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: crashSent}}})
		if err := fx.sender.Quarantine(t.Context(), fx.alice.ID, id, 0); err != nil {
			t.Fatal(err)
		}
	}
	most := 0
	fx.sender.Now = func() time.Time {
		var noted int
		if err := fx.db.QueryRow("SELECT count(*) FROM outbox_deliveries WHERE claim LIKE 'final-f%' AND substr(claim,25)<>'000000000000'").Scan(&noted); err != nil {
			t.Error(err)
		}
		most = max(most, noted)
		return time.Now()
	}
	if err := fx.finish(); err != nil {
		t.Fatal(err)
	}
	if most != 1 {
		t.Fatalf("%d messages noted at once, want 1", most)
	}
	if got := folderTexts(t, fx.sender, fx.alice.ID, "Drafts"); len(got) != aFew {
		t.Fatalf("%d drafts", len(got))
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
