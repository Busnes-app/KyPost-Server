package api

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// kyIdentityDeliveryTimeout is KyIdentity's directory client timeout (KyIdentity-server
// internal/sync/sync.go: netguard.Client(5 * time.Second)); a slower answer leaves the
// event "outcome uncertain" and holds the connector.
const kyIdentityDeliveryTimeout = 5 * time.Second

// A burst of sign-ups must be acknowledged inside KyIdentity's timeout, event after event.
// KT_BURST sets the size (default 100); the PR's table used 1,000 on PostgreSQL.
func TestDirectoryBurstAckTime(t *testing.T) {
	n := 100
	if v, err := strconv.Atoi(os.Getenv("KT_BURST")); err == nil && v > 0 {
		n = v
	}
	fx, _ := newOrgFixture(t)
	var mu sync.Mutex
	var acks []time.Duration
	var wg sync.WaitGroup
	next := make(chan int)
	start := time.Now()
	for range 4 { // KyIdentity's dispatchers
		wg.Go(func() {
			for i := range next {
				sub := fmt.Sprintf("ackburst-%d", i)
				at := time.Now()
				rec := postDirectory(t, fx.srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
				d := time.Since(at)
				if rec.Code != 200 {
					t.Errorf("%s: %d %s", sub, rec.Code, rec.Body)
				}
				mu.Lock()
				acks = append(acks, d)
				mu.Unlock()
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	total := time.Since(start)
	slices.Sort(acks)
	p50, p99, worst := acks[len(acks)/2], acks[len(acks)*99/100], acks[len(acks)-1]
	t.Logf("RESULT events=%d total=%s events_per_s=%.1f ack_p50=%s ack_p99=%s ack_max=%s", n, total.Round(time.Millisecond), float64(n)/total.Seconds(), p50, p99, worst)
	if worst > kyIdentityDeliveryTimeout {
		t.Fatalf("an event was acknowledged after %s, past KyIdentity's %s timeout", worst, kyIdentityDeliveryTimeout)
	}
}
