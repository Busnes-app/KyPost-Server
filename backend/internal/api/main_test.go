package api

import (
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/password"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// realInlineBudget is the server's own limit, before TestMain changes it.
var realInlineBudget = inlineProvisionBudget

// useRealInlineBudget is for tests of how fast a directory event is answered: they mean nothing
// with TestMain's minute.
func useRealInlineBudget(t *testing.T) {
	t.Helper()
	old := inlineProvisionBudget
	inlineProvisionBudget = realInlineBudget
	t.Cleanup(func() { inlineProvisionBudget = old })
}

// This package's tests are dominated by Argon2id: it mints or verifies one on
// nearly every request that touches auth. Nothing here asserts how expensive a
// hash is, only what the handlers do with one, so the cost is lowered to the
// library's minimum band (8 MiB, t=1) here, in TestMain. hashParams is a plain
// package variable in internal/users, so writing it with tests running
// concurrently would be a data race — see TestNoTestInThisPackageCallsParallel.
//
// Production strength is pinned elsewhere: users' TestHashPasswordUsesCurrentCost
// asserts the actual Argon2id cost parameters the written hash carries, in a
// package that does not apply this override.
// Lowering that cost is also what makes the instance-wide login budget
// meaningless here, so the two overrides belong together. The budget meters
// SECONDS OF DERIVATION, and a second measured in this binary is a cheap hash
// times whatever -race costs on this machine — a ratio that varies by machine
// and turned "fifteen sign-ins" into three on a CI runner. The stopwatch is
// stubbed to bill one loginKDFReserveSeconds flat, which restores the burst to
// exactly loginRateBurst sign-ins everywhere. See loginKDFBilledSeconds; the
// bucket itself stays entirely real, so a test that drains it still gets a 429.
func TestMain(m *testing.M) {
	restoreParams := users.SetHashParamsForTest(password.Params{Memory: 8 * 1024, Time: 1, Threads: 1})
	// Every created account is derived server-side (PBKDF2), which -race makes
	// ~175 ms at the production floor; no test here is about the work factor.
	restoreIterations := users.SetLoginIterationsForTest(1000)
	loginKDFBilledSeconds = func(time.Duration) float64 { return loginKDFReserveSeconds }
	// The drive reserve (5 GiB or more) would tie imports to the host's free
	// space; tests that check it set their own disk.
	fsutil.DiskSpace = func(string) (uint64, uint64, error) { return 1 << 50, 1 << 50, nil }
	// As the api and daemon run: admissions share held mailbox handles.
	mailbox.HoldAdmissionHandles(mailbox.MaxHeldAdmissions())
	// The shipped policy sends every keyless account through encryption setup
	// and holds its mail; the package's other tests are not about that. The
	// encryption setup tests save the policy they test, and
	// TestShippedEncryptionPolicyRequiresAKey checks the shipped default.
	defaultEncryptionPolicy = EncryptionPolicy{Key: policyOptional, Incoming: policyOn}
	// Saving enabled SSO settings runs discovery. Tests that save a made-up
	// issuer must fail it at once rather than reach the network; tests with a
	// real provider install ssotest's transport.
	sso.SetTransport(noNetwork{})
	// Past its second, provisioning inside a directory event is left to the worker, which no
	// test here runs. On a busy machine the next line then finds no account. Tests about that
	// second set their own, and tests of the answer time use the real one (useRealInlineBudget).
	inlineProvisionBudget = time.Minute
	code := m.Run()
	restoreIterations()
	restoreParams()
	os.Exit(code)
}

// withProductionHashCost restores the real Argon2id cost for one test. Use it
// for the tests whose subject is the cost itself.
//
// It is NOT how a budget-sensitive test buys headroom any more. That was the old
// reason to reach for it — the budget billed measured time, so a cheap hash
// admitted far more attempts than the burst nominally held — and it never
// actually worked, because -race pushed the measurement the other way by a
// machine-dependent factor. The stopwatch is stubbed instead, in TestMain.
//
// Registers its own t.Cleanup rather than returning a restore func: a caller who
// forgot to invoke the restore would leak the production cost into every test
// that ran afterwards, with nothing failing to say so.
//
// Safe only because no test in this package calls t.Parallel(), so nothing else
// reads hashParams while this writes it. TestNoTestInThisPackageCallsParallel
// enforces that.
func withProductionHashCost(t *testing.T) {
	t.Helper()
	t.Cleanup(users.SetHashParamsForTest(password.DefaultParams()))
}

// TestProductionBillsTheMeasuredTime pins the cost oracle this binary does NOT
// run. TestMain replaces loginKDFBilledSeconds with a flat charge, so nothing
// else in the package exercises the shipped one — and a budget that bills a
// constant in production is not a budget at all: it degrades to counting
// requests, which is the exact failure loginKDFReserve's comment exists to
// prevent. Asserting billMeasuredTime directly is what keeps the substitution
// confined to the stopwatch.
func TestProductionBillsTheMeasuredTime(t *testing.T) {
	if got := billMeasuredTime(250 * time.Millisecond); got != 0.25 {
		t.Errorf("billMeasuredTime(250ms) = %v, want 0.25: production must bill what the "+
			"derivation actually cost, not a fixed figure", got)
	}
	if got := billMeasuredTime(2 * time.Second); got != 2.0 {
		t.Errorf("billMeasuredTime(2s) = %v, want 2.0: a derivation that costs ten times the "+
			"reserve must drain ten times the budget, or a slow machine admits the same "+
			"number of attempts while burning ten times the CPU", got)
	}
}

// TestTestBinaryBillsExactlyOneReserve pins the other half: the stub's value is
// not arbitrary. At exactly loginKDFReserveSeconds the burst holds exactly
// loginRateBurst sign-ins, which is the arithmetic every login-heavy test in
// this package now relies on. A stub of, say, half the reserve would silently
// double every test's headroom.
func TestTestBinaryBillsExactlyOneReserve(t *testing.T) {
	if got := loginKDFBilledSeconds(37 * time.Millisecond); got != loginKDFReserveSeconds {
		t.Fatalf("the test binary billed %v for a derivation, want a flat %v; "+
			"TestMain's stub is missing or wrong and every budget-sensitive test in this "+
			"package is back to depending on how fast this machine runs the KDF",
			got, loginKDFReserveSeconds)
	}
}

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("test binary: no network; use ssotest")
}
