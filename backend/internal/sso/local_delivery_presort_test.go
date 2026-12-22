//go:build linux

package sso

import (
	"context"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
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

// Blocked senders must be checked BEFORE pre-sorting so a blocked sender drops
// silently, does zero sort work (no rule cost or timing signal), and still
// increments mail_block_days exactly once.
func TestLocalDeliveryBlockedSenderDropsEvenWithSorter(t *testing.T) {
	for _, viaIngress := range []bool{false, true} {
		name := "hook-blocked"
		if viaIngress {
			name = "ingress-store-blocked"
		}
		t.Run(name, func(t *testing.T) {
			var sortCalls atomic.Int32
			t.Cleanup(mailbox.InstallLocalSorter(func(context.Context, mailbox.Owner, []byte) (mailbox.Verdict, bool) {
				sortCalls.Add(1)
				return mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}, Detail: "sorted at import"}, true
			}))

			ctx := context.Background()
			fx := newLocalPairFixture(t, nativeLimits)
			var holding *ingress.Store
			var scope ingress.MailBlockScope
			if viaIngress {
				var err error
				holding, err = ingress.Open(filepath.Join(fx.stateRoot, "receiving"), ingress.ReceivingLimits)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = holding.Close() })
				scope = ingress.MailBlockScope{Account: fx.bob.ID}
				if _, err := holding.PutMailBlock(ctx, scope, "address", "alice@example.test"); err != nil {
					t.Fatal(err)
				}
			} else {
				fx.sender.LocalBlocked = func(context.Context, NativeAssignment, string, string, []byte) (bool, error) {
					return true, nil
				}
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
			if got := sortCalls.Load(); got != 0 {
				t.Fatalf("blocked sender invoked local sorter %d times; want 0", got)
			}

			bobStore := openBox(t, fx.stateRoot, fx.bobBox)
			msgs, err := bobStore.List(ctx, "INBOX", 0, 10)
			if err != nil || len(msgs) != 0 {
				t.Fatalf("blocked sender stored message in bob INBOX: %+v, err=%v", msgs, err)
			}
			if viaIngress {
				_, days, err := holding.MailBlocks(ctx, scope)
				if err != nil {
					t.Fatal(err)
				}
				var total int64
				for _, d := range days {
					total += d.Count
				}
				if total != 1 {
					t.Fatalf("mail_block_days total = %d, want 1", total)
				}
			}
		})
	}
}

// 50 local deliveries under one whole-send pre-sort budget with slow rules:
// all 50 deliver cleanly, early slots get labelled, and remaining slots skip
// sorting once the single shared budget is spent.
func TestLocalDelivery50RecipientsWholeSendBudget(t *testing.T) {
	origTimeout := mailbox.LocalSortTimeout
	mailbox.LocalSortTimeout = 200 * time.Millisecond
	t.Cleanup(func() { mailbox.LocalSortTimeout = origTimeout })

	var sortCalls atomic.Int32
	t.Cleanup(mailbox.InstallLocalSorter(func(ctx context.Context, _ mailbox.Owner, _ []byte) (mailbox.Verdict, bool) {
		sortCalls.Add(1)
		timer := time.NewTimer(50 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return mailbox.Verdict{Label: "Primary", Labels: []string{"Primary"}, Detail: "sorted at import"}, true
		case <-ctx.Done():
			return mailbox.Verdict{}, false
		}
	}))

	ctx := context.Background()
	bulkLimits := mailbox.Limits{MessageBytes: 1 << 20, PayloadBytes: 8 << 20, Records: 500}
	fx := newLocalPairFixture(t, bulkLimits)
	sendCtx := mailbox.WithLocalSortBudget(ctx)
	for i := range 50 {
		raw := makeRaw("alice@example.test", "bob@example.test", "bulk-"+strconv.Itoa(i), "body-"+strconv.Itoa(i))
		err := fx.sender.deliverLocal(sendCtx, nativeOutboundClaim{
			id:       "bulk-job",
			sequence: i,
			from:     "alice@example.test",
			delivery: mailbox.OutboundDelivery{Recipients: []string{"bob@example.test"}, Raw: raw, Local: true},
		}, raw)
		if err != nil {
			t.Fatalf("deliverLocal slot %d failed: %v", i, err)
		}
	}

	bobStore := openBox(t, fx.stateRoot, fx.bobBox)
	msgs, err := bobStore.List(ctx, "INBOX", 0, 100)
	if err != nil || len(msgs) != 50 {
		t.Fatalf("bob INBOX count = %d, err=%v; want 50", len(msgs), err)
	}
	labelled, unlabelled := 0, 0
	for _, m := range msgs {
		if len(m.Labels) > 0 {
			labelled++
		} else {
			unlabelled++
		}
	}
	if labelled < 1 || unlabelled < 30 {
		t.Fatalf("50 local deliveries: labelled=%d unlabelled=%d sortCalls=%d; want early labelled and rest unlabelled", labelled, unlabelled, sortCalls.Load())
	}
	if sortCalls.Load() > 20 {
		t.Fatalf("sorter invoked %d times across 50 deliveries; want early whole-send budget cutoff", sortCalls.Load())
	}
}
