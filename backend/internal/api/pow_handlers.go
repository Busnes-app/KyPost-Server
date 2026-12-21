package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/captcha"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// powSweepInterval is a var rather than an inline literal (like
// cooldownSweepInterval) solely so tests can shrink it; production
// always runs the 10-minute default. Challenges live 5 minutes, so this
// reclaims an entry within two of its expiry at worst.
var powSweepInterval = 10 * time.Minute

// powSecretMinLen is the shortest POW_SECRET this will accept. The key is an
// HMAC key over a challenge whose every field the client already sees, so a
// guessable one (POW_SECRET=changeme) is recoverable offline from a single
// issued challenge. Whoever recovers it mints their own challenges —
// maxnumber 0, number 0, an expiry years out, a signature that verifies — and
// the proof-of-work becomes a silent no-op that still reports success. 16
// bytes is the floor; the documented `openssl rand -base64 32` gives 44.
const powSecretMinLen = 16

// resolvePoWSecret returns the HMAC key that signs proof-of-work challenges,
// mirroring resolvePairingSecret's precedence: an operator-supplied
// POW_SECRET wins, otherwise a generated-and-persisted key at keyPath.
//
// A POW_SECRET shorter than powSecretMinLen returns nil, which makes
// captcha.NewVerifier fail and NewServer install misconfiguredCaptchaVerifier:
// login rejects every attempt with a logged reason, and the server still
// starts. Falling back to a generated key instead would be worse than it
// looks — it would silently ignore the operator's configuration, so a
// multi-replica deployment would end up with a different key per replica and
// challenges that verify nowhere but where they were issued.
//
// Where it deliberately differs from resolvePairingSecret is the failure
// path. A pairing secret that cannot be written disables an optional feature,
// so returning "" and failing closed is right there. Here, failing closed
// means nobody can log into the mail server at all — a read-only secrets
// volume would brick the install. So a persistence failure falls back to a
// per-process random key: challenges issued before a restart stop verifying,
// which costs a stale tab one retry, and a multi-replica deployment has to
// set POW_SECRET so every replica agrees. Both are logged loudly. Neither is
// a weak key, which is the outcome that would actually matter.
func resolvePoWSecret(keyPath string, logger *logging.Logger) []byte {
	if fromEnv := strings.TrimSpace(os.Getenv("POW_SECRET")); fromEnv != "" {
		if len(fromEnv) < powSecretMinLen {
			if logger != nil {
				logger.Error("POW_SECRET is too short to be an HMAC key; the login CAPTCHA will "+
					"reject every attempt until it is fixed. A short key can be recovered offline "+
					"from one issued challenge, after which the proof-of-work verifies forged "+
					"challenges and protects nothing. Generate one with: openssl rand -base64 32",
					"length", strconv.Itoa(len(fromEnv)), "minimum", strconv.Itoa(powSecretMinLen))
			}
			return nil
		}
		return []byte(fromEnv)
	}
	key, err := cryptutil.LoadOrCreateKey(keyPath)
	if err == nil {
		return key
	}
	if logger != nil {
		logger.Error("could not persist the proof-of-work key; falling back to a per-process key. "+
			"Challenges issued before a restart will stop verifying, and a multi-replica deployment "+
			"must set POW_SECRET so every replica agrees on one key.",
			"path", keyPath, "error", err.Error())
	}
	ephemeral := make([]byte, 32)
	// Go 1.24+ crypto/rand.Read never returns an error.
	_, _ = rand.Read(ephemeral)
	return ephemeral
}

// CheckSharedPoWKey refuses a PostgreSQL replica start whose proof-of-work key cannot be
// persisted to SECRET_DIR: the per-process fallback would make every replica refuse the
// others' challenges. Run before NewServer; nothing to check for another provider or with
// POW_SECRET set.
func CheckSharedPoWKey() error {
	if resolveCaptchaProvider(os.Getenv("CAPTCHA_PROVIDER")) != captcha.ProviderPoW || strings.TrimSpace(os.Getenv("POW_SECRET")) != "" {
		return nil
	}
	path := config.SecretFile("POW_SECRET_FILE", "pow.key")
	if _, err := cryptutil.LoadOrCreateKey(path); err != nil {
		return fmt.Errorf("the proof-of-work key %s cannot be persisted, and replicas cannot each use a key of their own: %w", path, err)
	}
	return nil
}

// handlePoWChallenge issues a proof-of-work challenge for the login form. It
// is public and pre-session by necessity — it runs before anyone has typed a
// password — which is why it is rate limited per client IP.
func (s *Server) handlePoWChallenge(w http.ResponseWriter, r *http.Request) {
	if s.powVerifier == nil {
		// Not the configured provider. 404 rather than a stub response so
		// the endpoint simply does not exist on a default install.
		http.Error(w, "proof-of-work is not enabled", http.StatusNotFound)
		return
	}
	// The exact address for the challenge binding below, and its limiterAddr bucket
	// (IPv4, or IPv6 by its /64) for the two budgets — an IPv6 client can otherwise mint a fresh budget per request by
	// rotating inside its own prefix. The binding stays on the full address on
	// purpose: it is what stops a cheap challenge fetched from one address being
	// spent from an escalated one, and a client whose address moves mid-solve is
	// refunded by handleLogin rather than penalised.
	ip := clientIP(r)
	budgetKey := s.limiterAddr(r)
	if !s.officeDraw(r, s.officePoW) {
		if ok, retryAfter := s.powChallenges.allow(budgetKey); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
			http.Error(w, "too many challenge requests, try again shortly", http.StatusTooManyRequests)
			return
		}
	}
	// Difficulty rises with this client's recent failed logins, so an honest
	// first login stays nearly free. Priced per budgetKey but bound to the exact
	// address: otherwise an attacker whose address had been escalated would just
	// fetch base-difficulty challenges from a clean one and submit them here, and
	// escalation would price nobody but the honest user who mistyped. Pricing on
	// the /64 is what keeps that true for IPv6, where "a clean address" is one
	// `ip -6 addr add` away.
	maxNumber := s.powDifficulty.maxNumberFor(budgetKey, s.powVerifier.BaseMaxNumber(), time.Now())
	maxNumber = max(maxNumber, s.challengeFrictionPrice(r))
	ch, err := s.powVerifier.IssueAt(ip, maxNumber)
	if err != nil {
		s.logger.Error("could not issue a proof-of-work challenge", "error", err.Error())
		http.Error(w, "could not issue a challenge", http.StatusInternalServerError)
		return
	}
	// A cached challenge is a replayed challenge: every one must be unique
	// and single-use, so no shared cache or proxy may hand the same one to
	// a second client.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, ch)
}

// StartPoWSweeper reclaims spent salts, refilled rate-limit buckets, and decayed
// per-IP difficulty escalation on an interval for the process lifetime,
// mirroring StartSendAsCooldownSweeper's ticker/select pattern. All three maps
// are fed by unauthenticated callers, so all three need a real sweep rather
// than lazy eviction (backend/AGENTS.md). Call once after NewServer, in both
// app.go mode blocks.
//
// Two of the three maps only ever gain entries when pow is the configured
// provider, so they are skipped otherwise. powDifficulty is swept
// unconditionally, and that asymmetry is the point: handleLogin calls
// powDifficulty.recordFailure on every failed login regardless of
// CAPTCHA_PROVIDER, so a default install (provider unset) and a
// Turnstile/Friendly install both accumulate one entry per failing client IP.
// Returning early on powVerifier == nil, as this used to, left exactly those
// installs — the ones that never opted into proof-of-work — with an
// unbounded, remotely-triggerable map.
func (s *Server) StartPoWSweeper(ctx context.Context) {
	ticker := time.NewTicker(powSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			s.powDifficulty.sweepExpired(now)
			if s.powVerifier == nil {
				continue
			}
			s.powVerifier.SweepExpired(now)
			s.powChallenges.sweep()
		}
	}
}

// resolveCaptchaProvider maps the CAPTCHA_PROVIDER environment variable onto a
// provider, defaulting to the self-hosted proof-of-work.
//
// UNSET NOW MEANS pow, NOT off. The login endpoint is unauthenticated and runs
// Argon2id on every attempt by design (equalizeLoginTiming), so leaving it
// entirely ungated by default made the default deployment an unauthenticated
// CPU amplifier. Proof-of-work is the only provider that can be on by default:
// it is self-hosted, needs no account with anyone, no site key, no secret key,
// and no third-party origin in the CSP (pinned by
// TestCSPAddsNothingForSelfHostedPoW). Its HMAC key is generated and persisted
// like every other key here — see resolvePoWSecret.
//
// An operator who genuinely wants no CAPTCHA writes CAPTCHA_PROVIDER=none. That
// spelling exists precisely so "off" is something you can say out loud, rather
// than being what you get by saying nothing.
func resolveCaptchaProvider(raw string) captcha.Provider {
	switch p := captcha.Provider(strings.ToLower(strings.TrimSpace(raw))); p {
	case captcha.ProviderNone:
		return captcha.ProviderPoW
	case captcha.ProviderDisabled:
		return captcha.ProviderNone
	default:
		// Including unrecognized values: NewVerifier rejects those, and
		// handleLogin then fails closed via misconfiguredCaptchaVerifier rather
		// than silently running with no check.
		return p
	}
}

// warnIfPoWDefaultMayLockOutPlainHTTP flags the one way the proof-of-work
// default can go wrong.
//
// The browser half of the PoW check uses crypto.subtle, which browsers expose
// only in a secure context. localhost counts as one; a LAN address over plain
// http does not. So on an install reached at http://192.168.1.10:5866 the check
// cannot run, and since the server requires a solution, NOBODY CAN SIGN IN.
//
// The login form reports this rather than failing silently, but a self-hoster
// upgrading into a default they never chose deserves to find out from the log at
// boot, not from a locked-out user. Both escapes are named explicitly.
//
// Heuristic on purpose: there is no reliable way to know at startup how users
// reach this server. It warns when nothing in the configuration suggests TLS is
// in front, and stays quiet when something does.
func warnIfPoWDefaultMayLockOutPlainHTTP(logger *logging.Logger, provider captcha.Provider, explicit string) {
	if logger == nil || provider != captcha.ProviderPoW {
		return
	}
	// An operator who asked for pow by name already knows.
	if strings.TrimSpace(explicit) != "" {
		return
	}
	// Signals that TLS terminates somewhere in front of this process.
	if len(trustedProxyNets) > 0 {
		return
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(os.Getenv("SERVER_BASE_URL"))), "https://") {
		return
	}
	logger.Error("login proof-of-work is ON by default but no TLS was detected in front of this server. " +
		"The browser half needs crypto.subtle, which requires a secure context: http://localhost works, " +
		"but reaching this server at a plain http:// LAN address means NOBODY CAN SIGN IN. " +
		"Fix it either way: put a TLS-terminating reverse proxy in front and set TRUSTED_PROXY_CIDRS " +
		"(see README), or set CAPTCHA_PROVIDER=none to turn the check off.")
}
