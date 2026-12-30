package sso

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

func provenNativeDomain(t testing.TB, config string) *NativeDomainStore {
	t.Helper()
	s := NewNativeDomainStore(config)
	if _, err := s.Configure(context.Background(), "example.test", nativeIssuer); err != nil {
		t.Fatal(err)
	}
	s.SetLookupForTest(func(_ context.Context, name string) ([]string, error) {
		d, err := s.Read()
		if err != nil {
			return nil, err
		}
		if name != d.RecordName()+"." {
			t.Errorf("wrong purpose %q", name)
		}
		return []string{d.RecordValue()}, nil
	})
	return s
}

// persist replaces one domain's stored proof, as a restored or tampered file would.
func (s *NativeDomainStore) persist(d NativeDomain) error {
	doc := vol.OpenDocument(s.path)
	set, err := s.readSetDocument(context.Background(), doc)
	if err != nil {
		return err
	}
	set.Domains[d.Domain] = d
	return s.persistSetDocument(context.Background(), set, doc)
}

func TestNativeDomainProofAndFailure(t *testing.T) {
	ctx := context.Background()
	s := provenNativeDomain(t, t.TempDir())
	d, err := s.Verify(ctx)
	if err != nil || d.VerifiedUntil <= time.Now().Unix() {
		t.Fatal(d, err)
	}
	for _, change := range []struct{ domain, issuer string }{{"other.test", nativeIssuer}, {"example.test", "https://other.test"}, {"Example.test", nativeIssuer}, {"example.test", nativeIssuer + "/"}} {
		if _, err := s.Configure(ctx, change.domain, change.issuer); !errors.Is(err, ErrNativeDomain) {
			t.Fatal("changed binding", err)
		}
	}
	s.SetLookupForTest(func(context.Context, string) ([]string, error) {
		return []string{"kypost-wkd-verify=" + d.Token, " " + d.RecordValue()}, nil
	})
	if _, err := s.Verify(ctx); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("wrong purpose/whitespace accepted", err)
	}
	if got, _ := s.Read(); got.VerifiedUntil != 0 {
		t.Fatal("stale positive retained")
	}
	dnsErr := errors.New("DNS unavailable")
	s.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, dnsErr })
	if _, err := s.Verify(ctx); !errors.Is(err, dnsErr) {
		t.Fatal("DNS failure hidden", err)
	}
	d.Established = false
	d.ExpiresAt = time.Now().Unix() - 1
	d.VerifiedUntil = 0
	if err := s.persist(d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("expired accepted", err)
	}
	if err := os.WriteFile(s.path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("empty restored claim accepted", err)
	}
}

// A concurrent refresh of the same challenge is not a change: parallel
// deliveries and sends each verify, and the later one must not be refused.
func TestNativeDomainConcurrentRefreshOfSameChallenge(t *testing.T) {
	s := provenNativeDomain(t, t.TempDir())
	calls := 0
	s.SetLookupForTest(func(ctx context.Context, _ string) ([]string, error) {
		calls++
		if calls == 1 {
			if _, err := s.Verify(ctx); err != nil {
				t.Error("inner refresh:", err)
			}
		}
		d, err := s.Read()
		return []string{d.RecordValue()}, err
	})
	d, err := s.Verify(context.Background())
	if err != nil {
		t.Fatal("refresh refused after a concurrent refresh of the same challenge:", err)
	}
	if !d.Established || d.VerifiedUntil <= time.Now().Unix() {
		t.Fatal("proof not refreshed", d)
	}
}

// A fresh matching lookup reuses a recently saved proof without rewriting the
// set; a failed lookup still lapses it.
func TestNativeDomainFreshProofIsNotRewritten(t *testing.T) {
	ctx := context.Background()
	s := provenNativeDomain(t, t.TempDir())
	first, err := s.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Verify(ctx)
	after, statErr := os.Stat(s.path)
	if err != nil || statErr != nil || again != first || !os.SameFile(before, after) {
		t.Fatal("fresh proof rewritten or changed", err, statErr, again, first)
	}
	s.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
	if _, err := s.Verify(ctx); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("failed lookup verified", err)
	}
	if set, err := s.ReadSet(); err != nil || set.CurrentProof(first) {
		t.Fatal("failed lookup left the proof current", err)
	}
}

// A proof taken a second before another delivery's refresh of the same
// challenge stays current; a rotated or lapsed challenge does not.
func TestNativeDomainProofSurvivesLaterRefreshOfSameChallenge(t *testing.T) {
	s := provenNativeDomain(t, t.TempDir())
	proof, err := s.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.ReadSet()
	if err != nil {
		t.Fatal(err)
	}
	stored := set.Domains[proof.Domain]
	stored.VerifiedUntil++
	set.Domains[proof.Domain] = stored
	if !set.CurrentProof(proof) {
		t.Fatal("a later refresh of the same challenge staled the proof")
	}
	for name, change := range map[string]func(*NativeDomain){
		"rotated": func(d *NativeDomain) { d.Token += "x" },
		"lapsed":  func(d *NativeDomain) { d.VerifiedUntil = 0 },
	} {
		d := stored
		change(&d)
		set.Domains[proof.Domain] = d
		if set.CurrentProof(proof) {
			t.Fatal(name, "challenge still current")
		}
	}
}

func TestNativeDomainRotationDuringLookup(t *testing.T) {
	s := provenNativeDomain(t, t.TempDir())
	old, _ := s.Read()
	s.SetLookupForTest(func(ctx context.Context, _ string) ([]string, error) {
		_, err := s.Configure(ctx, old.Domain, old.Issuer)
		return []string{old.RecordValue()}, err
	})
	if _, err := s.Verify(context.Background()); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("stale lookup authorized rotated challenge", err)
	}
	next, _ := s.Read()
	if next.Token == old.Token || next.VerifiedUntil != 0 || next.Established {
		t.Fatal("rotation lost", next)
	}
	s.SetLookupForTest(func(ctx context.Context, _ string) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := s.Verify(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("DNS not cancelled", err)
	}
}

func TestNativeDomainEstablishedProfileRechecksWithoutDailyDNSChanges(t *testing.T) {
	s := provenNativeDomain(t, t.TempDir())
	d, err := s.Verify(context.Background())
	if err != nil || !d.Established {
		t.Fatal(d, err)
	}
	token := d.Token
	d.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	d.VerifiedUntil = 0
	if err = s.persist(d); err != nil {
		t.Fatal(err)
	}
	d, err = s.Verify(context.Background())
	if err != nil || d.Token != token || d.VerifiedUntil <= time.Now().Unix() {
		t.Fatal("established domain needs daily TXT change", d, err)
	}
	s.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
	d, err = s.Verify(context.Background())
	if !errors.Is(err, ErrNativeDomain) || d.VerifiedUntil != 0 {
		t.Fatal("established marker substituted for DNS", d, err)
	}
	rotated, err := s.Configure(context.Background(), d.Domain, d.Issuer)
	if err != nil || rotated.Established || rotated.Token == token {
		t.Fatal("rotation kept authority", rotated, err)
	}
}

func TestNativeDomainRefusesOversizedChallengeName(t *testing.T) {
	prefix := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	s := NewNativeDomainStore(t.TempDir())
	oversized := prefix + strings.Repeat("d", 50)
	if _, err := s.Configure(context.Background(), oversized, nativeIssuer); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("oversized first claim accepted", err)
	}
	d, err := s.Configure(context.Background(), prefix+strings.Repeat("d", 48), nativeIssuer)
	if err != nil || len(d.RecordName()) != 253 {
		t.Fatal("valid boundary refused", d, err)
	}
	d.Domain = oversized
	if err = s.persist(d); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Read(); !errors.Is(err, ErrNativeDomain) {
		t.Fatal("oversized restored profile accepted", err)
	}
}

func TestNativeDomainGenerationSemantics(t *testing.T) {
	ctx := context.Background()
	s := provenNativeDomain(t, t.TempDir())

	set, err := s.ReadSet()
	if err != nil || set.Generation != 1 {
		t.Fatalf("after Configure: gen=%d err=%v, want 1", set.Generation, err)
	}

	// First-time Verify transitions Established false->true and advances Generation.
	d, err := s.Verify(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 2 {
		t.Fatalf("after initial Verify: gen=%d err=%v, want 2", set.Generation, err)
	}

	// Routine background refresh of an already-established, never-lapsed proof
	// (even past nativeProofReuse so it rewrites VerifiedUntil) MUST NOT advance Generation.
	d.VerifiedUntil = time.Now().Add(2 * time.Minute).Unix()
	if err := s.persist(d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyDomain(ctx, d.Domain); err != nil {
		t.Fatal(err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 2 {
		t.Fatalf("routine established refresh bumped Generation to %d, want 2 (err=%v)", set.Generation, err)
	}

	// AdvanceGeneration advances Generation past the observed value (used by admin
	// verify routes when Verify/VerifyDomain reused a fresh proof), and is a no-op
	// once Generation is already past after.
	if err := s.AdvanceGeneration(ctx, 2); err != nil {
		t.Fatal(err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 3 {
		t.Fatalf("after AdvanceGeneration(2): gen=%d err=%v, want 3", set.Generation, err)
	}
	if err := s.AdvanceGeneration(ctx, 2); err != nil {
		t.Fatal(err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 3 {
		t.Fatalf("idempotent AdvanceGeneration(2) bumped to %d, want 3 (err=%v)", set.Generation, err)
	}

	// Failed DNS lookup lapses VerifiedUntil to 0 and MUST NOT advance Generation.
	s.SetLookupForTest(func(context.Context, string) ([]string, error) { return nil, nil })
	if _, err := s.VerifyDomain(ctx, d.Domain); !errors.Is(err, ErrNativeDomain) {
		t.Fatalf("failed VerifyDomain: err=%v, want ErrNativeDomain", err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 3 || set.Domains[d.Domain].VerifiedUntil != 0 {
		t.Fatalf("failed verify changed generation or kept proof: gen=%d verifiedUntil=%d err=%v", set.Generation, set.Domains[d.Domain].VerifiedUntil, err)
	}

	// Recovery from an explicitly lapsed proof (VerifiedUntil == 0) advances Generation.
	s.SetLookupForTest(func(context.Context, string) ([]string, error) {
		cur, e := s.Read()
		return []string{cur.RecordValue()}, e
	})
	if _, err := s.VerifyDomain(ctx, d.Domain); err != nil {
		t.Fatal(err)
	}
	set, err = s.ReadSet()
	if err != nil || set.Generation != 4 {
		t.Fatalf("recovery from lapsed proof: gen=%d err=%v, want 4", set.Generation, err)
	}

	// Negative generation in tampered document is rejected fail-closed.
	if err := os.WriteFile(s.path, []byte(`{"version":1,"issuer":"`+nativeIssuer+`","founding":"example.test","generation":-1,"domains":{"example.test":{"token":"`+d.Token+`","expiresAt":`+`9999999999`+`,"established":true,"verifiedUntil":0}},"retired":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadSet(); !errors.Is(err, ErrNativeDomain) {
		t.Fatalf("negative generation accepted: %v", err)
	}
}

func TestVerifyDomainPreservesVerifiedUntilOnTransientLookupError(t *testing.T) {
	ctx := context.Background()
	s := provenNativeDomain(t, t.TempDir())
	before, err := s.Verify(ctx)
	if err != nil || !before.Established || before.VerifiedUntil <= time.Now().Unix() {
		t.Fatalf("initial proof = %+v (err=%v), want established unexpired", before, err)
	}

	// Transient lookup failures fail this call closed without zeroing stored VerifiedUntil.
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "deadline-exceeded", err: context.DeadlineExceeded},
		{name: "dns-timeout", err: &net.DNSError{Err: "i/o timeout", Name: before.RecordName() + ".", IsTimeout: true}},
		{name: "servfail", err: errors.New("SERVFAIL")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.SetLookupForTest(func(context.Context, string) ([]string, error) {
				return nil, tc.err
			})
			if _, err := s.VerifyDomain(ctx, before.Domain); !errors.Is(err, tc.err) {
				t.Fatalf("VerifyDomain err = %v, want %v", err, tc.err)
			}
			set, err := s.ReadSet()
			if err != nil {
				t.Fatal(err)
			}
			got := set.Domains[before.Domain]
			if got.VerifiedUntil != before.VerifiedUntil {
				t.Fatalf("transient error changed VerifiedUntil from %d to %d", before.VerifiedUntil, got.VerifiedUntil)
			}
			if !set.CurrentProof(before) {
				t.Fatal("transient error invalidated an existing in-flight proof")
			}
		})
	}

	// Authoritative NXDOMAIN (IsNotFound) DOES clear VerifiedUntil.
	t.Run("nxdomain-clears-verified-until", func(t *testing.T) {
		nxErr := &net.DNSError{Err: "no such host", Name: before.RecordName() + ".", IsNotFound: true}
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			return nil, nxErr
		})
		if _, err := s.VerifyDomain(ctx, before.Domain); !errors.Is(err, nxErr) {
			t.Fatalf("VerifyDomain(nxdomain) err = %v, want %v", err, nxErr)
		}
		set, err := s.ReadSet()
		if err != nil {
			t.Fatal(err)
		}
		if got := set.Domains[before.Domain].VerifiedUntil; got != 0 {
			t.Fatalf("NXDOMAIN retained VerifiedUntil=%d, want 0", got)
		}
		if set.CurrentProof(before) {
			t.Fatal("NXDOMAIN left CurrentProof true")
		}
	})

	// Clean non-matching TXT answer ALSO clears VerifiedUntil.
	t.Run("clean-mismatch-clears-verified-until", func(t *testing.T) {
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			return []string{before.RecordValue()}, nil
		})
		refreshed, err := s.VerifyDomain(ctx, before.Domain)
		if err != nil || refreshed.VerifiedUntil <= time.Now().Unix() {
			t.Fatalf("re-verify failed: %+v %v", refreshed, err)
		}
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			return []string{"kypost-mail-verify=wrong"}, nil
		})
		if _, err := s.VerifyDomain(ctx, before.Domain); !errors.Is(err, ErrNativeDomain) {
			t.Fatalf("VerifyDomain(mismatch) err = %v, want ErrNativeDomain", err)
		}
		set, err := s.ReadSet()
		if err != nil {
			t.Fatal(err)
		}
		if got := set.Domains[before.Domain].VerifiedUntil; got != 0 {
			t.Fatalf("clean mismatch retained VerifiedUntil=%d, want 0", got)
		}
	})
}
