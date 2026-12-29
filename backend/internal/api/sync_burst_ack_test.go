package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// kyIdentityDeliveryTimeout is KyIdentity's directory client timeout (KyIdentity-server
// internal/sync/sync.go: netguard.Client(5 * time.Second)); a slower answer leaves the
// event "outcome uncertain" and holds the connector.
const kyIdentityDeliveryTimeout = 5 * time.Second

// The two waits in one directory event fit into the sender's timeout with a second to spare, and
// provisioning gets no longer than its own. No clock is read, so a busy machine changes nothing.
func TestDirectoryEventWaitsFitTheTimeout(t *testing.T) {
	useRealInlineBudget(t)
	if spare := kyIdentityDeliveryTimeout - syncFenceBudget - inlineProvisionBudget; spare < time.Second {
		t.Fatalf("locks %s and provisioning %s leave %s of %s", syncFenceBudget, inlineProvisionBudget, spare, kyIdentityDeliveryTimeout)
	}
	fx, _ := newOrgFixture(t)
	asked := false
	err := fx.srv.provisionInline(t.Context(), &provisionJob{reconcile: func(ctx context.Context, _, _ string) error {
		asked = true
		latest := time.Now().Add(provisionLimit)
		if end, ok := ctx.Deadline(); !ok || end.After(latest) {
			t.Errorf("provisioning may run until %v (%v), want %v at the latest", end, ok, latest)
		}
		return nil
	}, issuer: "issuer", subject: "subject"})
	if err != nil || !asked {
		t.Fatalf("not provisioned inline: %v", err)
	}
	// One that doesn't end in time is not waited for: only the budget can end this wait.
	err = fx.srv.provisionInline(t.Context(), &provisionJob{reconcile: func(ctx context.Context, _, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	}, issuer: "issuer", subject: "slow", errorText: error.Error})
	if !errors.Is(err, errProvisioningDeferred) {
		t.Fatalf("an event waited for its provisioning: %v", err)
	}
}

// A burst of sign-ups must be acknowledged inside KyIdentity's timeout, event after event.
// When lock contention hits syncFenceBudget, KyPost answers 503 + Retry-After before the
// 5-second timeout and the sender retries cleanly until every event is applied.
// KT_BURST sets the size (default 100); the PR's table used 1,000 on PostgreSQL. Only with it are
// the times checked: that is a measurement for an idle machine. What the code itself waits for is
// checked without a clock above.
func TestDirectoryBurstAckTime(t *testing.T) {
	useRealInlineBudget(t)
	n := 100
	measured := false
	if v, err := strconv.Atoi(os.Getenv("KT_BURST")); err == nil && v > 0 {
		n, measured = v, true
	}
	fx, _ := newOrgFixture(t)
	issuer := fx.srv.ssoStore.Load().IssuerURL
	var mu sync.Mutex
	var acks []time.Duration
	var allAttempts []time.Duration
	var busyRetries atomic.Int64
	var wg sync.WaitGroup
	next := make(chan int)
	start := time.Now()
	for range 4 { // KyIdentity's dispatchers
		wg.Go(func() {
			for i := range next {
				sub := fmt.Sprintf("ackburst-%d", i)
				for attempt := 0; ; attempt++ {
					at := time.Now()
					rec := postDirectory(t, fx.srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
					d := time.Since(at)
					mu.Lock()
					allAttempts = append(allAttempts, d)
					mu.Unlock()
					if rec.Code == http.StatusServiceUnavailable {
						if rec.Header().Get("Retry-After") == "" {
							t.Errorf("%s: 503 missing Retry-After", sub)
							break
						}
						if measured && d > kyIdentityDeliveryTimeout {
							t.Errorf("%s: 503 took %s, past KyIdentity's %s timeout", sub, d, kyIdentityDeliveryTimeout)
							break
						}
						busyRetries.Add(1)
						if attempt >= 10 {
							t.Errorf("%s: still 503 after %d attempts: %s", sub, attempt+1, rec.Body)
							break
						}
						time.Sleep(25 * time.Millisecond)
						continue
					}
					if rec.Code != http.StatusOK {
						t.Errorf("%s: %d %s", sub, rec.Code, rec.Body)
						break
					}
					mu.Lock()
					acks = append(acks, d)
					mu.Unlock()
					break
				}
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	total := time.Since(start)
	if len(acks) != n {
		t.Fatalf("applied %d/%d events (busy retries=%d)", len(acks), n, busyRetries.Load())
	}
	for i := range n {
		sub := fmt.Sprintf("ackburst-%d", i)
		if d, known, err := fx.srv.ssoLifecycle.Directory(issuer, sub); err != nil || !known || !d.Active || d.Revision != 1 {
			t.Fatalf("subject %s = %+v (known=%v err=%v), want active rev=1", sub, d, known, err)
		}
	}
	slices.Sort(acks)
	slices.Sort(allAttempts)
	p50, p99, worst := acks[len(acks)/2], acks[len(acks)*99/100], acks[len(acks)-1]
	worstAttempt := allAttempts[len(allAttempts)-1]
	t.Logf("RESULT events=%d total=%s events_per_s=%.1f retries=%d ack_p50=%s ack_p99=%s ack_max=%s attempt_max=%s",
		n, total.Round(time.Millisecond), float64(n)/total.Seconds(), busyRetries.Load(), p50, p99, worst, worstAttempt)
	if !measured {
		return
	}
	if worstAttempt > kyIdentityDeliveryTimeout {
		t.Fatalf("an attempt took %s, past KyIdentity's %s timeout", worstAttempt, kyIdentityDeliveryTimeout)
	}
	if p99 > kyIdentityDeliveryTimeout {
		t.Fatalf("successful ack p99 = %s, past KyIdentity's %s timeout", p99, kyIdentityDeliveryTimeout)
	}
}
