//go:build linux

package sso

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// A panicking, timed-out, or failing local sorter must never fail, stall, or
// duplicate a same-cell delivery: the message is stored unlabelled for the poller.
func TestLocalDeliverySorterPanicTimeoutAndFaultDeliverUnlabelled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sorter mailbox.Sorter
	}{
		{
			name: "panic",
			sorter: func(context.Context, mailbox.Owner, []byte) (mailbox.Verdict, bool) {
				panic("sorter panic")
			},
		},
		{
			name: "slow-rule-timeout",
			sorter: func(ctx context.Context, _ mailbox.Owner, _ []byte) (mailbox.Verdict, bool) {
				<-ctx.Done()
				return mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}}, true
			},
		},
		{
			name: "fault-returns-false",
			sorter: func(context.Context, mailbox.Owner, []byte) (mailbox.Verdict, bool) {
				return mailbox.Verdict{}, false
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origTimeout := mailbox.LocalSortTimeout
			mailbox.LocalSortTimeout = 40 * time.Millisecond
			t.Cleanup(func() { mailbox.LocalSortTimeout = origTimeout })
			t.Cleanup(mailbox.InstallLocalSorter(tc.sorter))

			ctx := context.Background()
			fx := newLocalPairFixture(t, nativeLimits)
			raw := makeRaw("alice@example.test", "bob@example.test", "fault-resilience-"+tc.name, "body")
			id, err := fsutil.NewUUIDv4()
			if err != nil {
				t.Fatal(err)
			}
			job := mailbox.OutboundJob{
				From:            "alice@example.test",
				NativeSendEpoch: fx.alice.NativeSendEpoch,
				PGPRevision:     fx.alice.PGPRevision,
				Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
				Sent:            raw,
			}
			start := time.Now()
			res, err := fx.sender.Send(ctx, fx.alice.ID, id, job)
			if err != nil || !res.Accepted || !res.SentSaved {
				t.Fatalf("Send failed under sorter %s: res=%+v err=%v", tc.name, res, err)
			}
			if tc.name == "slow-rule-timeout" && time.Since(start) > 2*time.Second {
				t.Fatalf("slow sorter delayed delivery by %s", time.Since(start))
			}

			bobStore := openBox(t, fx.stateRoot, fx.bobBox)
			msgs, err := bobStore.List(ctx, "INBOX", 0, 10)
			if err != nil || len(msgs) != 1 {
				t.Fatalf("bob INBOX = %+v, err=%v; want exactly 1 message", msgs, err)
			}
			if len(msgs[0].Labels) != 0 {
				t.Fatalf("message unexpectedly labelled after sorter %s: %v", tc.name, msgs[0].Labels)
			}
		})
	}
}

// Blocked senders must still drop silently without storing or labelling even when
// a local sorter is active and returns a verdict.
func TestLocalDeliveryBlockedSenderDropsEvenWithSorter(t *testing.T) {
	t.Cleanup(mailbox.InstallLocalSorter(func(context.Context, mailbox.Owner, []byte) (mailbox.Verdict, bool) {
		return mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}, Detail: "sorted at import"}, true
	}))

	ctx := context.Background()
	fx := newLocalPairFixture(t, nativeLimits)
	fx.sender.LocalBlocked = func(context.Context, NativeAssignment, string, string, []byte) (bool, error) {
		return true, nil
	}
	raw := makeRaw("alice@example.test", "bob@example.test", "blocked", "body")
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	job := mailbox.OutboundJob{
		From:            "alice@example.test",
		NativeSendEpoch: fx.alice.NativeSendEpoch,
		PGPRevision:     fx.alice.PGPRevision,
		Deliveries:      []mailbox.OutboundDelivery{{Recipients: []string{"bob@example.test"}, Raw: raw}},
		Sent:            raw,
	}
	res, err := fx.sender.Send(ctx, fx.alice.ID, id, job)
	if err != nil || !res.Accepted {
		t.Fatalf("blocked local Send: res=%+v err=%v", res, err)
	}

	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	msgs, err := bobStore.List(ctx, "INBOX", 0, 10)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("blocked sender stored message in bob INBOX: %+v, err=%v", msgs, err)
	}
}
