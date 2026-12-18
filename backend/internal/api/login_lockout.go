package api

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// loginMaxFailures/loginLockoutFor implement a three-strikes, 15-minute cooldown
// on password login: after loginMaxFailures failed attempts for a given
// username+client IP pair, further attempts for that pair are rejected until
// loginLockoutFor has elapsed. Independent of whether the username exists (see
// failureLockout.allowed) so lockout behavior cannot distinguish valid
// usernames, and scoped to the client IP so failures manufactured by an attacker
// cannot lock the account's real owner out from their own machine.
const (
	loginMaxFailures = 3
	loginLockoutFor  = 15 * time.Minute

	// mfaMaxFailures/mfaLockoutFor throttle second-factor verification per account
	// across challenges, keyed on the challenge's UserID. The per-challenge attempt
	// cap (mfa.Store) is not enough on its own: a password-holding attacker can mint
	// unlimited fresh challenges, so without an account-scoped counter the TOTP code
	// is brute forceable online.
	mfaMaxFailures = 10
	mfaLockoutFor  = 15 * time.Minute

	// passwordChangeMaxFailures/passwordChangeLockoutFor throttle the
	// current-credential check on POST /api/auth/password — see
	// handleChangePassword. A session is not proof of the password, so a stolen
	// cookie must not buy unlimited guesses at an endpoint that answers definitively
	// and pays a full password-KDF derivation per attempt. Looser than login's three strikes because
	// mistyping the current password while changing it is ordinary.
	//
	// Keyed on the acting account AND the client IP: on the user ID alone, a thief
	// holding the cookie burns the budget from their own machine and locks the real
	// owner out of changing their password — the control becomes the attack.
	passwordChangeMaxFailures = 10
	passwordChangeLockoutFor  = 15 * time.Minute

	// deviceMaxFailures/deviceLockoutFor guard device secret auth
	// (deviceAuthFromRequest). Bounds guessing, not CPU; against a 192-bit
	// random secret (and 128-bit server-minted device ID) 10 attempts per 60s
	// keeps brute force cryptographically infeasible while bounding same-NAT
	// targeted lockout recovery to <= 60s. Unknown device IDs share one
	// per-source key (deviceUnknownLockoutKey), while known device IDs key on
	// (source, deviceID) (deviceKnownLockoutKey) so valid devices behind one
	// NAT or IPv6 /64 never lock each other out. Both key families share the
	// same 60s window so Retry-After and expiry stay identical for existing vs
	// missing device IDs (no device-ID existence oracle; TestDeviceAuthFailuresAreUniform).
	deviceMaxFailures = 10
	deviceLockoutFor  = 60 * time.Second

	// loginLockoutSweepThreshold is the size at which sweepIfCrowdedLocked runs
	// inline. A stream of distinct nonexistent usernames each gets an entry that
	// never reaches the lockout threshold and is otherwise never removed. Past
	// this size, not-currently-locked entries are swept.
	loginLockoutSweepThreshold = 10_000
	// loginLockoutHardCap bounds each table. A new key past it evicts the
	// stalest unlocked entry; live lockouts are never evicted (that was a
	// lockout bypass), so only a table of nothing but live lockouts sheds new
	// keys with 429. Shedding every new key at the cap let a cheap flood refuse
	// all new sign-ins instance-wide.
	//
	// Eviction can forgive partial strikes, but only after the flood fills the
	// table. Per-account login entries are written only after the CAPTCHA and
	// inside the instance KDF budget (loginKDFDutyCycle), so lockoutFor buys an
	// attacker a few thousand keys, far short of this. Per-IP entries cost one
	// address each, and an attacker with that many addresses can rotate anyway.
	loginLockoutHardCap = 50_000
	// maxLockoutKeyComponentBytes bounds the caller-supplied half of a lockout
	// key.
	//
	// loginLockoutHardCap bounds how MANY entries the table holds; nothing
	// bounded how LARGE each one is. The username reaches the key through
	// users.NormalizeUsername, which folds case and trims but does not truncate,
	// against a 64 KiB request body — so an unauthenticated caller sized the key
	// space directly. At the hard cap that is the difference between ~6 MiB of
	// keys and ~3.1 GiB of them, inside an 8 GiB container shared with Ollama.
	//
	// 128 bytes is far longer than any username the store will accept, so real
	// keys are unaffected and distinct accounts cannot be collided into a shared
	// strike budget by padding — the property the normalisation comment at the
	// key's construction site is protecting.
	maxLockoutKeyComponentBytes = 128
)

// clampLockoutKeyComponent bounds one caller-supplied component of a lockout
// key. Applied at every site that keys a lockout on something a request
// controls, so the bound cannot be forgotten at the next one.
func clampLockoutKeyComponent(s string) string {
	if len(s) <= maxLockoutKeyComponentBytes {
		return s
	}
	return s[:maxLockoutKeyComponentBytes]
}

type loginLockoutEntry struct {
	// strikes holds when each unrefunded strike was reserved, oldest first. The
	// window runs from the newest, so refunded (successful) attempts never extend
	// it. It also lets the sweep tell stale strikes from ones mid-accumulation;
	// with only "is it locked right now?" to go on, a crowded-table sweep deleted
	// every PARTIAL record and the lockout never engaged for anyone.
	strikes     []time.Time
	lockedUntil time.Time
}

// lastStrike is when the newest unrefunded strike was reserved.
func (e *loginLockoutEntry) lastStrike() time.Time {
	if len(e.strikes) == 0 {
		return time.Time{}
	}
	return e.strikes[len(e.strikes)-1]
}

// failureLockout is small in-memory, keyed strike/cooldown state: after
// maxFailures failed attempts for a key, further attempts for that key are
// rejected until lockoutFor has elapsed. handleLogin keys it by username+client
// IP.
type failureLockout struct {
	mu          sync.Mutex
	maxFailures int
	lockoutFor  time.Duration
	entries     map[string]*loginLockoutEntry
	// lastSweep throttles sweepIfCrowdedLocked. It is O(n) and is called from
	// tryAttempt, so once the table sat above the threshold every single attempt
	// paid a full scan — the attacker choosing how much work each of their requests
	// costs the server.
	lastSweep time.Time
	// saturated records that a new key arrived at hardCap. Cleared when a sweep
	// gets the table back under the cap. Read via Saturated.
	saturated bool
	// sweepThreshold and hardCap default to the package constants of the same
	// name and are fields only so a test can prove the shedding behaviour at a
	// fraction of production scale.
	//
	// That behaviour is scale-invariant — "past the cap, refuse keys the table
	// has not seen, never forgive one it has" reads identically at 100 entries
	// and at 50,000 — and proving it at production scale cost 75,000
	// race-instrumented map inserts, which measured as 35% of the entire api
	// package's test runtime.
	//
	// Fields on the struct rather than mutable package vars, deliberately:
	// tests in this package run sequentially precisely BECAUSE an unsynchronized
	// global that tests rewrite is a data race (see users.hashCostN and
	// TestNoTestInThisPackageCallsParallel). Adding another one to save typing
	// would deepen the problem that already forbids t.Parallel here.
	//
	// They move together because the RATIO is load-bearing: the sweep is what
	// keeps a transient flood from reaching the cap, so lowering only the cap
	// exercises a different machine from the one that ships.
	sweepThreshold int
	hardCap        int
	// now is time.Now; a field so tests can drive the window.
	now func() time.Time
	// shared, when set (UseSharedState), holds the strikes in the database instead, under
	// name; the in-memory fields above are then unused.
	shared *state.Store
	name   string
}

// sweepMinInterval is the shortest gap between two crowded-table sweeps, so a
// table parked above the threshold does not scan itself on every attempt. The
// hard cap is still enforced immediately regardless (see sweepIfCrowdedLocked)
// — that one is a memory bound and cannot wait.
const sweepMinInterval = time.Second

func newFailureLockout(maxFailures int, lockoutFor time.Duration) *failureLockout {
	return newFailureLockoutSized(maxFailures, lockoutFor, loginLockoutSweepThreshold, loginLockoutHardCap)
}

// newFailureLockoutSized is newFailureLockout with explicit bounds. Production
// uses the wrapper above; this exists so a test can exercise shedding at a scale
// that does not dominate the package's runtime. See sweepThreshold/hardCap.
func newFailureLockoutSized(maxFailures int, lockoutFor time.Duration, sweepThreshold, hardCap int) *failureLockout {
	return &failureLockout{
		maxFailures:    maxFailures,
		lockoutFor:     lockoutFor,
		entries:        map[string]*loginLockoutEntry{},
		sweepThreshold: sweepThreshold,
		hardCap:        hardCap,
		now:            time.Now,
	}
}

func newLoginLockout() *failureLockout {
	return newFailureLockout(loginMaxFailures, loginLockoutFor)
}

// tryAttempt reports whether username may attempt right now and, if so, spends
// one strike in the same critical section.
//
// Reserving at check time is the point: checking at the top of a handler and
// recording after the credential check lets a concurrent burst all observe
// "allowed" before any has recorded, and sail past the budget together
// (measured at ~7x the login budget). Do not split these two steps.
//
// The caller settles the reservation:
//
//   - recordSuccess on a correct credential, clearing the whole entry
//   - cancelAttempt on a path that never became a credential check, or on a
//     success against an IP-only key, whose other strikes were spent on other
//     accounts
//   - nothing at all on a failure — the strike is already counted
func (l *failureLockout) tryAttempt(username string) (ok bool, retryAfter time.Duration, res lockoutReservation) {
	if l.shared != nil {
		return l.takeShared(username)
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepIfCrowdedLocked(now)

	e, exists := l.entries[username]
	if !exists {
		// At the cap, make room by evicting the stalest unlocked entry; shed only
		// when every entry is a live lockout. See loginLockoutHardCap.
		if len(l.entries) >= l.hardCap {
			l.saturated = true
			if !l.evictOldestUnlockedLocked(now) {
				return false, l.lockoutFor, lockoutReservation{}
			}
		}
		e = &loginLockoutEntry{}
		l.entries[username] = e
	} else if remaining := e.lockedUntil.Sub(now); remaining > 0 {
		return false, remaining, lockoutReservation{}
	} else if !e.lockedUntil.IsZero() {
		// The lockout ran its course; start a fresh set of strikes rather than
		// leaving the old ones to trip the very next attempt.
		e.strikes = e.strikes[:0]
		e.lockedUntil = time.Time{}
	} else if now.Sub(e.lastStrike()) >= l.lockoutFor {
		// Partial strikes gone stale. Forgiving them here rather than only in
		// the sweep means the budget behaves the same whether or not the table
		// happened to be crowded enough to sweep.
		e.strikes = e.strikes[:0]
	}

	e.strikes = append(e.strikes, now)
	if len(e.strikes) >= l.maxFailures {
		e.lockedUntil = now.Add(l.lockoutFor)
	}
	return true, 0, lockoutReservation{key: username, at: now}
}

// lockedFor is how long key stays locked, or 0. Read-only: a pre-check, not a
// reservation.
func (l *failureLockout) lockedFor(key string) time.Duration {
	wait, _ := l.lockedForStrict(key)
	return wait
}

// lockedForStrict is lockedFor, additionally distinguishing a shared-store
// outage (unavailable=true) from an active lockout so callers can answer 503
// instead of 429. Read-only: performs zero database writes.
func (l *failureLockout) lockedForStrict(key string) (wait time.Duration, unavailable bool) {
	if l.shared != nil {
		return l.lockedForSharedStrict(key)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[key]; ok {
		return max(e.lockedUntil.Sub(l.now()), 0), false
	}
	return 0, false
}

// lockoutReservation identifies one strike spent by tryAttempt, so
// cancelAttempt refunds exactly that strike and not a concurrent request's.
type lockoutReservation struct {
	key string
	at  time.Time
	gen int64 // the shared window's generation (UseSharedState)
	// unavailable marks a refusal because the shared counter could not answer: callers
	// that can say so answer 503, never as a credential failure.
	unavailable bool
}

// cancelAttempt returns a strike reserved by tryAttempt, for a path that turned
// out not to be a credential attempt at all — e.g. the KDF slots were full and
// no password was checked.
//
// A reservation whose strike is already gone (the window reset under it) is a
// no-op, so a refund can never become credit for extra attempts.
func (l *failureLockout) cancelAttempt(res lockoutReservation) {
	if res.key == "" {
		return
	}
	if l.shared != nil {
		l.releaseShared(res)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, exists := l.entries[res.key]
	if !exists {
		return
	}
	i := slices.IndexFunc(e.strikes, res.at.Equal)
	if i < 0 {
		return
	}
	e.strikes = slices.Delete(e.strikes, i, i+1)
	// The refunded strike may have been all that kept two failures within the
	// window of each other; drop everything before the newest expired gap.
	for j := len(e.strikes) - 1; j > 0; j-- {
		if e.strikes[j].Sub(e.strikes[j-1]) >= l.lockoutFor {
			e.strikes = e.strikes[j:]
			break
		}
	}
	if len(e.strikes) < l.maxFailures {
		e.lockedUntil = time.Time{}
	}
	if len(e.strikes) == 0 {
		delete(l.entries, res.key)
	}
}

// sweepIfCrowdedLocked bounds the map without a background goroutine. Callers
// must hold l.mu.
//
// It reclaims entries that are neither locked nor mid-accumulation, keying off
// lastStrike and NOT off "is this locked right now" — the latter deleted partial
// strike records, so flooding the table past the threshold erased every real
// key's 1-of-3 and 2-of-3 progress and the lockout stopped engaging at all. An
// entry idle for longer than lockoutFor is safe to drop because its strikes
// would be reset on the next attempt anyway.
//
// Nothing here evicts a live entry; the hard cap is enforced in tryAttempt.
func (l *failureLockout) sweepIfCrowdedLocked(now time.Time) {
	if len(l.entries) < l.sweepThreshold {
		return
	}
	// Throttled unless we are at the hard cap, where the scan is what stands
	// between a transient flood and shedding every new key.
	if len(l.entries) < l.hardCap && now.Sub(l.lastSweep) < sweepMinInterval {
		return
	}
	l.lastSweep = now

	for k, e := range l.entries {
		locked := !e.lockedUntil.IsZero() && now.Before(e.lockedUntil)
		if locked {
			continue
		}
		if now.Sub(e.lastStrike()) >= l.lockoutFor {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.hardCap {
		l.saturated = false
	}
}

// evictOldestUnlockedLocked drops the unlocked entry with the oldest strike and
// reports whether there was one. Live lockouts are never evicted. Callers must
// hold l.mu. ponytail: O(n) per new key at the cap; a heap if that ever shows.
func (l *failureLockout) evictOldestUnlockedLocked(now time.Time) bool {
	var victim string
	var oldest time.Time
	found := false
	for k, e := range l.entries {
		if now.Before(e.lockedUntil) {
			continue
		}
		if !found || e.lastStrike().Before(oldest) {
			victim, oldest, found = k, e.lastStrike(), true
		}
	}
	if found {
		delete(l.entries, victim)
	}
	return found
}

// HardCap is the size past which this table evicts or sheds new keys. Reported by
// logSaturatedLockouts so an operator sees the bound that actually applied,
// rather than the package default.
func (l *failureLockout) HardCap() int { return l.hardCap }

// Saturated reports whether the table has hit its hard cap (evicting or
// shedding) since it last drained below it, which means a flood. Read by
// logSaturatedLockouts.
func (l *failureLockout) Saturated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.saturated
}

// recordSuccess clears any strike history for username, so a successful
// login always starts the next set of attempts with a clean slate.
func (l *failureLockout) recordSuccess(username string) {
	if l.shared != nil {
		l.clearShared(username)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, username)
}

// warmLoginTimingHash derives the timing dummy (see equalizeLoginTiming) during
// server construction, so the first unknown-username login does not pay for it
// and answer slower than a real one. A failure is logged, not fatal: the next
// check derives it instead.
func warmLoginTimingHash(logger *logging.Logger) {
	if _, err := users.VerifySecretHash(context.Background(), "", ""); err != nil {
		logger.Error("could not derive the login timing-equalization hash at startup", "error", err.Error())
	}
}

// chargeLoginKDF runs a password-derivation step under a KDF slot and bills what
// it actually cost to the instance-wide login budget, reconciling against the
// reservation handleLogin took up front.
//
// Every derivation on the login path goes through here, including the
// equalization one on the unknown-username path — the cheap one to abuse (no
// account needed, never trips the per-account lockout) and so the one that must
// be paid for.
//
// The slot and the budget bound different things and both are required. The
// budget admits before the work runs, so it caps sustained CPU but not how many
// derivations are in flight at once: loginRateBurst is 15, and fifteen
// concurrent 64 MiB Argon2id derivations is ~1 GiB. withKDFSlot bounds that memory. The
// measurement is taken inside the slot, so queueing is not billed to this
// attempt.
//
// Returns users.ErrKDFBusy when the slots were saturated. handleLogin must refund both
// lockout strikes and answer 503: no credential was examined, so spending a
// strike would turn a load spike into an account lockout.
//
// held is the reservation handleLogin carries (see loginBudget). This settles it
// on BOTH paths and clears the flag either way, so the caller's deferred refund
// becomes a no-op — taking the flag as a parameter is what stops a future call
// site double-refunding and minting budget out of nothing.
func (s *Server) chargeLoginKDF(ctx context.Context, held *loginBudget, work func(context.Context) bool) (bool, error) {
	var ok bool
	// The slot is taken HERE rather than left to the derivation inside work, so
	// the stopwatch starts after the queue. users.WithKDFSlot hands back a
	// context that already holds the slot, and the derivation work performs
	// reuses it instead of queueing a second time.
	err := users.WithKDFSlot(ctx, func(ctx context.Context) {
		start := time.Now()
		ok = work(ctx)
		held.settle(loginKDFBilledSeconds(time.Since(start)) - loginKDFReserveSeconds)
	})
	if err != nil {
		// The reservation handleLogin took up front bought derivation work that
		// never happened. Give it back, or a shed burst drains the instance
		// budget for the sign-ins that follow.
		held.refund()
		return false, err
	}
	return ok, nil
}

// billMeasuredTime is what a derivation costs the instance-wide budget: the
// wall-clock time it actually took. Metering the work rather than counting the
// requests is the whole point of the budget — see loginKDFReserve — so this is
// the production answer and the only one that should ever ship.
func billMeasuredTime(d time.Duration) float64 { return d.Seconds() }

// loginKDFBilledSeconds is the cost oracle chargeLoginKDF settles against. A var
// for one reason: the internal/api TEST BINARY cannot use the real one and stay
// deterministic.
//
// The budget is denominated in measured seconds, and a measured second in that
// binary means nothing. TestMain drops Argon2id to its minimum cost so the suite
// finishes at all, and -race then inflates what the cheap derivation costs on
// the wall — by a factor that belongs to the machine, not to the code. The two
// do not cancel: a sign-in billed ~0.17 s against the 3.0 s burst on a
// developer's laptop and enough more than that on a CI runner that three of them
// emptied it. Tests about MFA replay, lockout scoping and push approval sign in
// several times each and failed there, and only there, on a 429 about CPU
// capacity that no part of their subject concerns.
//
// So the test binary bills a FIXED loginKDFReserveSeconds per derivation, which
// makes the burst worth exactly loginRateBurst sign-ins on every machine —
// precisely what loginRateBurst already claims to be. The budget is otherwise
// completely live in tests: real sizing, real refill, real shedding, and a test
// that drains it gets the same 429 a caller would. Only the stopwatch is
// stubbed, because the stopwatch is the one part that cannot be honest there.
//
// Assigned in exactly one place, internal/api's TestMain. Nothing in production
// may reassign it; billMeasuredTime is pinned directly by
// TestProductionBillsTheMeasuredTime so weakening it cannot pass unnoticed.
var loginKDFBilledSeconds = billMeasuredTime

// loginBudget is one outstanding reservation against the instance-wide login
// bucket, held from the admitCost at the top of handleLogin until something
// settles it.
//
// handleLogin reserves BEFORE the CAPTCHA check and the per-IP and per-account
// lockouts — deliberately, so an outbound CAPTCHA verification is inside the
// budget too — and any of those can return without reaching a
// derivation. Walking away still holding 200 ms of a bucket that refills at
// 0.2 s/s lets ten empty POSTs a second hold it at zero and answer every
// legitimate login with 429.
//
// A reservation is settled exactly once, by whichever comes first:
//
//   - chargeLoginKDF, billing the real cost or refunding a shed KDF slot
//   - the deferred refund in handleLogin, for paths that never got that far
//
// The zero value (no limiter configured, or no reservation taken) is inert.
type loginBudget struct {
	limiter *keyedLimiter
	gen     int64 // the shared window the reservation came from
}

// settle bills delta (actual cost minus the reservation) and releases the hold. A shared
// budget counts reservations, not seconds: only a full refund hands one back.
func (b *loginBudget) settle(delta float64) {
	if b.limiter == nil {
		return
	}
	if b.limiter.shared == nil {
		b.limiter.settleCost(loginRateLimitKey, delta)
	} else if delta <= -loginKDFReserveSeconds {
		b.limiter.give(loginRateLimitKey, loginKDFReserveSeconds, b.gen)
	}
	b.limiter = nil
}

// refund returns the whole reservation and releases the hold. Idempotent: the
// second call is a no-op, so the deferred refund in handleLogin is safe to arm
// unconditionally on every return path.
func (b *loginBudget) refund() { b.settle(-loginKDFReserveSeconds) }

// equalizeLoginTiming makes the unknown-username (and inactive-account) path
// do the same work as a real wrong-password check, so neither timing nor slot
// contention reveals whether the account exists. An empty hash is verified
// against users' Argon2id dummy at the current cost (see users.verifyHash).
//
// The verdict is discarded; the error is not — a shed slot means no work was
// done, and the caller must refund and answer 503.
func (s *Server) equalizeLoginTiming(ctx context.Context, candidate string) error {
	_, err := users.VerifySecretHash(ctx, "", candidate)
	return err
}

// settleCredentialTiming pads a FAILED credential check, measured from start,
// to one current-cost Argon2id verify (users.DummyVerifyCost). Matched work
// alone cannot hide an account whose stored hash predates a cost raise: it
// verifies cheaper than the dummy until it next signs in. Not for successes or
// 503 (KDF busy) answers; returns early if ctx ends. A failed measurement skips
// padding rather than refusing the answer.
func (s *Server) settleCredentialTiming(ctx context.Context, start time.Time) {
	floor, err := users.DummyVerifyCost(ctx)
	if err != nil {
		s.logger.Error("credential timing floor unavailable; this failure is not padded", "error", err.Error())
		return
	}
	timer := time.NewTimer(floor - time.Since(start))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// Instance-wide login throttle and the per-IP lockout, both added because the
// username+IP lockout above bounds the wrong thing: the username comes from the
// request body, so a caller who never repeats one never trips it, while every
// attempt against an unknown account runs an Argon2id derivation on purpose
// (equalizeLoginTiming, so timing does not reveal whether the account exists) —
// tens of milliseconds for a 200-byte request, on a host whose other job is
// running an LLM.
const (
	// The instance-wide login budget is denominated in SECONDS OF KEY-DERIVATION
	// WORK, not in requests.
	//
	// Counting requests requires assuming a cost per request, and that assumption
	// fails exactly when it matters: the same one-per-second that is a fifth of a
	// core here is two full cores where a derivation costs ten times as much — a
	// slower machine, contention with the LLM, or a raise to hashParams — while the
	// counter keeps admitting at the same rate. Metering the work needs no
	// assumption.
	//
	// Instance-wide rather than per-IP because the CPU being protected is shared,
	// and a per-IP limit is defeated by using more IPs.

	// loginKDFReserve is what one attempt is assumed to cost when it starts.
	// An Argon2id derivation at HashPassword's parameters (the RFC 9106
	// 64 MiB/t=3/p=4 profile) measures ~38 ms on a 20-core box; this is
	// deliberately above that for slower hosts. It is only the opening
	// reservation — what an attempt finally pays is what it actually took,
	// reconciled by settleCost.
	loginKDFReserve        = 200 * time.Millisecond
	loginKDFReserveSeconds = float64(loginKDFReserve) / float64(time.Second)

	// loginKDFDutyCycle is the share of one core the instance will spend on
	// login derivations in the steady state. At the reference cost that is the
	// same one attempt per second this allowed before, and unlike that figure it
	// stays true when an attempt costs more.
	loginKDFDutyCycle = 0.2

	// loginRateBurst stays expressed in attempts, because it is a statement
	// about sign-ins: fifty users arriving at 9am must not meet a 429.
	// loginKDFBurstSeconds is what the bucket actually holds.
	loginRateBurst       = 15
	loginKDFBurstSeconds = loginRateBurst * loginKDFReserveSeconds

	// loginIPMaxFailures/loginIPLockoutFor cut off one address that is cycling
	// through usernames. Deliberately much looser than the 3-strike per-account
	// budget: a shared NAT egress, a family, or an office all legitimately produce
	// several failures from one address, and this must not become an easier way to
	// lock out a building than an account.
	loginIPMaxFailures = 50
	loginIPLockoutFor  = 15 * time.Minute

	// loginParamsBurst/loginParamsRefillPerSec meter the pre-login handshake PER IP,
	// in requests. It does no derivation — one cached lookup and one HMAC — so
	// pricing it in derivation seconds against the instance bucket was a ~40,000x
	// overcharge that let one address deny sign-in globally. Generous, because a
	// browser calls this once per sign-in and the re-authentication flows call it
	// again.
	loginParamsBurst        = 30
	loginParamsRefillPerSec = 1
)

// deviceRescanInterval is the floor between full device-index rebuilds.
// Long enough that a flood of unknown device ids cannot drive them, short
// enough that a device paired on another process shows up promptly.
const deviceRescanInterval = 30 * time.Second

// The derivation slots themselves live in package users, next to the KDF
// call they bound — see users.WithKDFSlot and the file comment on users/kdf.go.
// They used to live here as a Server field that every caller had to remember to
// wrap itself, and half of them did not.
func kdfMaxQueueWait() time.Duration { return users.KDFMaxQueueWait }

// writeKDFBusy answers a shed derivation. 503 rather than 429: the caller did
// nothing wrong and no per-caller budget was exceeded — this instance is out of
// derivation capacity.
func writeKDFBusy(w http.ResponseWriter) {
	// Derived from the queue tolerance rather than hardcoded: a caller told to
	// come back sooner than the queue takes to drain just rejoins the same
	// saturated queue.
	retrySeconds := int(kdfMaxQueueWait().Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"error":             "server is busy verifying credentials, try again shortly",
		"retryAfterSeconds": retrySeconds,
	})
}

// loginRateLimitKey is the single bucket key for the instance-wide login
// throttle. keyedLimiter is keyed, so a constant key gives one shared bucket
// rather than one per caller — which is the whole point here.
const loginRateLimitKey = "instance"
