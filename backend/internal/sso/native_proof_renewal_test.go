//go:build linux

package sso

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// leaveProof stores a proof with left remaining and makes its early renewal due.
func leaveProof(t *testing.T, s *NativeDomainStore, left time.Duration) NativeDomain {
	t.Helper()
	d, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	d.Established, d.VerifiedUntil = true, time.Now().Add(left).Unix()
	if err := s.persist(d); err != nil {
		t.Fatal(err)
	}
	proofRenewalOf(s.path, d.Domain).due.Store(int64(nativeProofReuse))
	return d
}

func storedProof(t *testing.T, s *NativeDomainStore) NativeDomain {
	t.Helper()
	d, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// holdDomains holds the domain fence as a send does, until the returned release.
func holdDomains(t *testing.T, s *NativeDomainStore) func() {
	t.Helper()
	_, release, err := vol.Lock(t.Context(), s.path, vol.FenceNativeDomains, vol.Shared)
	if err != nil {
		t.Fatal(err)
	}
	return sync.OnceFunc(release)
}

// While a send holds the fence, a due renewal keeps at most one caller of this process waiting,
// for a bounded time, and every caller goes on with the proof that is still valid.
func TestDueRenewalHoldsUpNoSend(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		s, d := a.domains, leaveProof(t, a.domains, 2*time.Minute)
		release := holdDomains(t, s)
		defer release()
		const callers = 8
		type answer struct {
			proof NativeDomain
			err   error
			took  time.Duration
		}
		answers := make(chan answer, callers)
		for range callers {
			go func() {
				start := time.Now()
				got, err := s.VerifyDomain(t.Context(), d.Domain)
				answers <- answer{got, err, time.Since(start)}
			}()
		}
		slow := 0
		for range callers {
			got := <-answers
			if got.err != nil || got.proof != d {
				t.Fatal("a valid proof was refused", got.proof, got.err)
			}
			if got.took > nativeRenewalWait/2 {
				slow++
			}
			if got.took > nativeRenewalWait+2*time.Second {
				t.Error("the renewal waited", got.took)
			}
		}
		if slow != 1 {
			t.Error("callers that waited for the fence:", slow)
		}
		// The next attempt is not due at once.
		start := time.Now()
		if _, err := s.VerifyDomain(t.Context(), d.Domain); err != nil || time.Since(start) > nativeRenewalWait/2 {
			t.Error("the renewal was tried again at once", time.Since(start), err)
		}
		if got := storedProof(t, s); got != d {
			t.Error("the set changed under a held fence", got)
		}
		release()
		proofRenewalOf(s.path, d.Domain).due.Store(int64(nativeProofReuse))
		if got, err := s.VerifyDomain(t.Context(), d.Domain); err != nil || got.proofLeft() < nativeProofReuse || storedProof(t, s) != got {
			t.Error("the free fence did not renew the proof", got, err)
		}
	})
}

// nativeProofMargin is the edge: from there down a caller needs the fence.
func TestProofMarginEdge(t *testing.T) {
	if nativeProofMargin < 2*30*time.Second || nativeProofMargin >= nativeProofReuse-time.Minute {
		t.Fatal("the margin leaves no room for a request or for a renewal", nativeProofMargin)
	}
	inBothModes(t, func(t *testing.T, a allocator) {
		s := a.domains
		release := holdDomains(t, s)
		defer release()
		for _, c := range []struct {
			left  time.Duration
			waits bool
		}{{nativeProofMargin + 5*time.Second, false}, {nativeProofMargin - time.Second, true}} {
			d := leaveProof(t, s, c.left)
			renewal := proofRenewalOf(s.path, d.Domain)
			renewal.running.Lock() // another caller renews
			ctx := vol.WithLockDeadline(t.Context(), time.Now().Add(300*time.Millisecond))
			_, err := s.VerifyDomain(ctx, d.Domain)
			renewal.running.Unlock()
			if (err != nil) != c.waits {
				t.Error("proof with", c.left, "left:", err)
			}
		}
	})
}

// A caller that waited while another server renewed takes that proof and writes nothing.
func TestRenewalFindsItDone(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		s, d := a.domains, leaveProof(t, a.domains, 2*time.Minute)
		renewed := d
		renewed.VerifiedUntil = time.Now().Add(nativeProofReuse + 30*time.Second).Unix()
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			return []string{d.RecordValue()}, s.persist(renewed)
		})
		if got, err := s.VerifyDomain(t.Context(), d.Domain); err != nil || got != renewed {
			t.Fatal("the other server's proof was not used", got, err)
		}
		if got := storedProof(t, s); got != renewed {
			t.Fatal("the renewal wrote again", got)
		}
	})
}

// A domain that is withdrawn while a renewal is in flight, after its DNS answer and before the
// fence, stays withdrawn, and no proof of it passes the check every send makes under the fence.
func TestDomainWithdrawnDuringRenewal(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		s := a.domains
		other := NewNativeDomainStore(a.config)
		other.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
		for name, withdraw := range map[string]func(NativeDomain) error{
			"record removed": func(d NativeDomain) error {
				if _, err := other.VerifyDomain(t.Context(), d.Domain); !errors.Is(err, ErrNativeDomain) {
					return errors.Join(errors.New("a missing record passed"), err)
				}
				return nil
			},
			"challenge changed": func(d NativeDomain) error {
				d.Token, d.VerifiedUntil = strings.Repeat("ab", 32), 0
				return s.persist(d)
			},
		} {
			for _, left := range []time.Duration{2 * time.Minute, nativeProofMargin / 2} {
				t.Run(name+" "+left.String(), func(t *testing.T) {
					d := leaveProof(t, s, left)
					s.SetLookupForTest(func(context.Context, string) ([]string, error) {
						return []string{d.RecordValue()}, withdraw(d)
					})
					got, err := s.VerifyDomain(t.Context(), d.Domain)
					if !errors.Is(err, ErrNativeDomain) {
						t.Error("a withdrawn domain passed", got, err)
					}
					set, err := s.ReadSet()
					if err != nil || set.Domains[d.Domain].VerifiedUntil != 0 || set.CurrentProof(d) || set.CurrentProof(got) {
						t.Error("the withdrawn domain has a proof", set.Domains[d.Domain], err)
					}
				})
			}
		}
	})
}

// The same while the early renewal cannot get the fence: its caller goes on with the older proof,
// which the check under the fence refuses. A missing record is never answered with that proof.
func TestWithdrawnDomainWhileTheFenceIsBusy(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		s, d := a.domains, leaveProof(t, a.domains, 2*time.Minute)
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			cleared := d
			cleared.VerifiedUntil = 0
			return []string{d.RecordValue()}, s.persist(cleared)
		})
		release := holdDomains(t, s)
		defer release()
		got, err := s.VerifyDomain(vol.WithLockDeadline(t.Context(), time.Now().Add(200*time.Millisecond)), d.Domain)
		if err != nil {
			t.Fatal(err)
		}
		if set, err := s.ReadSet(); err != nil || set.CurrentProof(got) {
			t.Fatal("the check under the fence accepts a cleared proof", err)
		}
		leaveProof(t, s, 2*time.Minute)
		s.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
		if got, err := s.VerifyDomain(vol.WithLockDeadline(t.Context(), time.Now().Add(200*time.Millisecond)), d.Domain); err == nil {
			t.Fatal("a missing record went on with the stored proof", got)
		}
	})
}

// Every call asks DNS, also those that renew nothing.
func TestEveryCallAsksDNS(t *testing.T) {
	inBothModes(t, func(t *testing.T, a allocator) {
		s := a.domains
		for _, left := range []time.Duration{nativeProofReuse + 30*time.Second, 2 * time.Minute} {
			d := leaveProof(t, s, left)
			var asked atomic.Int32
			s.SetLookupForTest(func(context.Context, string) ([]string, error) {
				asked.Add(1)
				return []string{d.RecordValue()}, nil
			})
			renewal := proofRenewalOf(s.path, d.Domain)
			renewal.running.Lock()
			for range 3 {
				if _, err := s.VerifyDomain(t.Context(), d.Domain); err != nil {
					t.Error(err)
				}
			}
			renewal.running.Unlock()
			if asked.Load() != 3 {
				t.Error("DNS was asked", asked.Load(), "times")
			}
		}
	})
}

// Processes renew at different moments, so that they do not line up.
func TestRenewalsAreSpread(t *testing.T) {
	var r proofRenewal
	renewed, failed := map[int64]bool{}, map[int64]bool{}
	for range 50 {
		r.renewed()
		if due := time.Duration(r.due.Load()); due <= nativeProofReuse-time.Minute || due > nativeProofReuse {
			t.Fatal("next renewal at", due)
		}
		renewed[r.due.Load()] = true
		r.failed(2 * time.Minute)
		if due := time.Duration(r.due.Load()); due <= 100*time.Second || due > 110*time.Second {
			t.Fatal("next attempt at", due)
		}
		failed[r.due.Load()] = true
	}
	if len(renewed) < 40 || len(failed) < 40 {
		t.Fatal("the renewals line up", len(renewed), len(failed))
	}
}
