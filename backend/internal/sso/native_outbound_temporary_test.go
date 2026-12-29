//go:build linux

package sso

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func TestTemporaryErrorNeverEndsADelivery(t *testing.T) {
	queued := mailbox.OutboundStatus{State: "queued"}
	for _, cause := range []error{ErrNativeUnavailable, dbbackend.ErrPoolWait, state.ErrFenceWait, vol.ErrLockWait, context.DeadlineExceeded, context.Canceled} {
		for _, err := range []error{
			cause,
			authorityErr(cause),
			undecided(cause),
			fmt.Errorf("%w: %w", ErrNativeProvisioning, cause),
			errors.Join(ErrNativeOutboundStale, cause),
		} {
			if endsDelivery(err) || !WillRetry(queued, err) {
				t.Errorf("%v ends a delivery", err)
			}
		}
	}
	if err := authorityErr(errors.New("connection reset")); endsDelivery(err) {
		t.Errorf("%v ends a delivery", err)
	}
	for want, err := range map[string]error{
		"stale_authority": ErrNativeOutboundStale,
		"provisioning":    ErrNativeProvisioning,
		"mail_disabled":   ErrNativeMailDisabled,
		"administrator":   ErrNativeAdministrator,
		"mailbox_unknown": ErrNativeMailboxUnknown,
		"device":          state.ErrNativeSendDevice,
		"suppressed":      ErrNativeOutboundSuppressed,
		"unsealed":        ErrNativeOutboundUnsealed,
		"too_large":       state.ErrSendTooLarge,
		"send_safety":     outboundscan.ErrSpam,
	} {
		wrapped := fmt.Errorf("someone@example.test: %w", err)
		if !endsDelivery(wrapped) || WillRetry(queued, wrapped) {
			t.Errorf("%v no longer ends a delivery", err)
		}
		if got := endReason(wrapped); got != want {
			t.Errorf("%v is logged as %q, want %q", err, got, want)
		}
	}
}

func scanOutbound(t *testing.T, sender *NativeOutbound) {
	t.Helper()
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sender.Safety = store
	spam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"score":0,"action":"no action","is_skipped":false,"symbols":{}}`)
	}))
	t.Cleanup(spam.Close)
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", spam.URL+"/checkv2")
}

// Whichever read of an attempt finds the pool empty, the copy stays queued and arrives once.
func TestEmptyPoolDuringRecoveryKeepsTheCopy(t *testing.T) {
	fail, failed := dbbackend.FailBorrowForTest(t)
	defer dbbackend.OweEveryForTest(20 * time.Millisecond)()
	ctx := t.Context()
	small := nativeLimits // one message for each borrow doesn't fit in them
	defer func() { nativeLimits = small }()
	nativeLimits.Records, nativeLimits.PayloadBytes = 5000, 64<<20
	fx := newLocalPairFixture(t, nativeLimits)
	scanOutbound(t, &fx.sender)
	db, err := dbbackend.Open(filepath.Join(fx.aliceBox.Dir(fx.stateRoot), "mailbox", "mailbox.db"), dbbackend.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	inbox := openBox(t, fx.stateRoot, fx.bobBox)
	arrived := func() int {
		t.Helper()
		msgs, err := inbox.List(ctx, "INBOX", 0, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(msgs)
	}
	kept, done := 0, false
	for n := int32(1); !done; n++ {
		if n > 500 {
			t.Fatal("an attempt never ran without a fault")
		}
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			t.Fatal(err)
		}
		raw := makeRaw("alice@example.test", "bob@example.test", "copy", id)
		job := mailbox.OutboundJob{From: "alice@example.test", NativeSendEpoch: fx.alice.NativeSendEpoch, PGPRevision: fx.alice.PGPRevision,
			Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}}}
		if err := fx.sender.Queue(ctx, fx.alice.ID, id, job); err != nil {
			t.Fatal(err)
		}
		before := arrived()
		fail(n)
		first := fx.sender.Recover(ctx, fx.alice.ID, id)
		done = !failed()
		if done && first != nil {
			t.Fatalf("no fault: %v", first)
		}
		if first != nil {
			kept++
		}
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			statuses, _, err := fx.sender.Status(ctx, fx.alice.ID, id)
			if err != nil || len(statuses) != 1 {
				t.Fatal(n, statuses, err)
			}
			st := statuses[0].State
			if st == "accepted" {
				break
			}
			if st != "queued" && st != "retryable" && st != "submitting" || time.Now().After(end) {
				t.Fatalf("borrow %d: %q after %v", n, st, first)
			}
			if _, err := db.Exec("UPDATE outbox_deliveries SET next_attempt=0 WHERE job=? AND state='retryable'", id); err != nil {
				t.Fatal(err)
			}
			if err := fx.sender.Recover(ctx, fx.alice.ID, id); err != nil {
				t.Fatalf("borrow %d, next attempt: %v (first %v)", n, err, first)
			}
		}
		if got := arrived() - before; got != 1 {
			t.Fatalf("borrow %d: arrived %d times", n, got)
		}
	}
	t.Logf("%d attempts failed and kept the copy", kept)
	if kept < 10 {
		t.Fatalf("only %d attempts failed", kept)
	}
}

// Every step of openStorage and of the safety check says that it couldn't read, not that the
// mailbox is refused.
func TestEmptyPoolIsNoRefusal(t *testing.T) {
	fail, failed := dbbackend.FailBorrowForTest(t)
	sender, u, job := outboundFixture(t)
	scanOutbound(t, &sender)
	for name, step := range map[string]func() error{
		"storage": func() error {
			box, _, err := sender.openStorage(u.ID)
			if box != nil {
				_ = box.Close()
			}
			return err
		},
		"safety": func() error {
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				t.Fatal(err)
			}
			return sender.CheckSafety(t.Context(), u.ID, id, job)
		},
	} {
		faults := 0
		for n := int32(1); ; n++ {
			fail(n)
			err := step()
			if !failed() {
				if err != nil {
					t.Fatalf("%s without a fault: %v", name, err)
				}
				break
			}
			if err != nil {
				faults++
			}
			if endsDelivery(err) {
				t.Errorf("%s, borrow %d: %v ends a delivery", name, n, err)
			}
		}
		t.Logf("%s: %d faults", name, faults)
		if faults < 2 {
			t.Errorf("%s: only %d faults", name, faults)
		}
	}
}

// What is really gone or replaced is still a refusal, and the log says which, never whose.
func TestRefusedDeliveryStillEnds(t *testing.T) {
	ctx := t.Context()
	sender, u, job := outboundFixture(t)
	var logs bytes.Buffer
	var err error
	if sender.Logger, err = logging.NewWithOutput(&logs); err != nil {
		t.Fatal(err)
	}
	if box, _, err := sender.openStorage("00000000-0000-4000-8000-000000000000"); box != nil || !endsDelivery(err) {
		t.Fatalf("unknown mailbox: %v", err)
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Queue(ctx, u.ID, id, job); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Accounts.Deactivate(u.ID); err != nil {
		t.Fatal(err)
	}
	if err := sender.Recover(ctx, u.ID, id); !endsDelivery(err) {
		t.Fatalf("inactive sender: %v", err)
	}
	statuses, _, err := sender.Status(ctx, u.ID, id)
	if err != nil || len(statuses) != 1 || statuses[0].State != "quarantined" || statuses[0].Attempts != 0 {
		t.Fatal(statuses, err)
	}
	out := logs.String()
	if !strings.Contains(out, "native outbox delivery ended unsent") || !strings.Contains(out, id) || !strings.Contains(out, "reason") {
		t.Fatalf("log: %s", out)
	}
	if strings.Contains(out, "@") || strings.Contains(out, u.ID) {
		t.Fatalf("the log names somebody: %s", out)
	}
}
