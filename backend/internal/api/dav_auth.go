package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// davCredentialTTL bounds how long a verified Basic Auth credential is
// trusted before re-checking against the password KDF. Native CardDAV clients
// (macOS/iOS Contacts, Nextcloud) commonly re-authenticate on every
// PROPFIND/REPORT within a sync session; without this cache each of those
// would pay the password KDF's cost again.
const davCredentialTTL = 90 * time.Second

type davCredentialCacheEntry struct {
	authContext AuthContext
	expiresAt   time.Time
	file        fileIdentity // carddav-auth.json as it stood before the verification
}

// fileIdentity identifies one version of a file. On PostgreSQL replicas another replica may
// revoke an app password by deleting or rewriting carddav-auth.json on the shared volume; a
// cached credential is used only while the file is the one it was verified against.
type fileIdentity struct {
	size     int64
	revision int64
	mod      time.Time
	ino      uint64
	ok       bool
}

func fileIdentityOf(path string) fileIdentity {
	if rev, table, err := vol.OpenDocument(path).Version(); table {
		return fileIdentity{revision: rev, ok: err == nil}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return fileIdentity{}
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if st == nil {
		return fileIdentity{}
	}
	return fileIdentity{size: fi.Size(), mod: fi.ModTime(), ino: st.Ino, ok: true}
}

// davCredentialCache is a short-lived, in-memory cache of verified CardDAV
// Basic Auth credentials, keyed by a hash of username+password.
//
// `generation` is what makes revocation immediate rather than eventually
// immediate. Clearing the map is not enough on its own: a request that read the
// credential file just before revokeAllUserCredentials deleted it is still in
// flight, and its `put` lands after the clear — re-admitting a credential that
// no longer exists for a full davCredentialTTL. Callers therefore snapshot the
// generation BEFORE they read the credential they are about to verify, and
// `put` drops the entry if invalidation bumped it in between.
type davCredentialCache struct {
	mu         sync.Mutex
	entries    map[string]davCredentialCacheEntry
	generation uint64
}

func newDAVCredentialCache() davCredentialCache {
	return davCredentialCache{entries: map[string]davCredentialCacheEntry{}}
}

// davCredentialCacheKey folds the username the same way GetByUsername resolves
// it, so the two spellings of one account share one cache entry rather than
// silently paying the password KDF again per spelling — and so nothing here
// re-learns the lesson handleLogin's lockout key did (see users.NormalizeUsername).
func davCredentialCacheKey(username, password string) string {
	sum := sha256.Sum256([]byte(users.NormalizeUsername(username) + "\x00" + password))
	return hex.EncodeToString(sum[:])
}

func (c *davCredentialCache) get(username, password string) (AuthContext, fileIdentity, bool) {
	key := davCredentialCacheKey(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || time.Now().After(entry.expiresAt) {
		delete(c.entries, key)
		return AuthContext{}, fileIdentity{}, false
	}
	return entry.authContext, entry.file, true
}

// currentGeneration snapshots the invalidation counter. Take it BEFORE reading
// the credential that is about to be verified, and hand it back to put.
func (c *davCredentialCache) currentGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// put caches a verified credential, unless the cache was invalidated since gen
// was taken — in which case the credential this verification was based on may
// already have been deleted, and caching it would resurrect it.
func (c *davCredentialCache) put(gen uint64, file fileIdentity, username, password string, ac AuthContext) {
	c.putWithTTL(gen, file, username, password, ac, davCredentialTTL)
}

func (c *davCredentialCache) putWithTTL(gen uint64, file fileIdentity, username, password string, ac AuthContext, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	key := davCredentialCacheKey(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation != gen {
		return
	}
	c.entries[key] = davCredentialCacheEntry{authContext: ac, expiresAt: time.Now().Add(ttl), file: file}
}

// invalidateUser drops every cached credential. There's no way to know which
// cache keys belonged to a given username without recomputing every
// possible password hash, so password regeneration/revocation just clears
// the whole cache — cheap at the expected scale (a handful of self-hosted
// users).
//
// The generation bump is the half that closes the window: clearing the map
// evicts what is already cached, bumping the generation rejects what verifiers
// still in flight are about to cache.
func (c *davCredentialCache) invalidateUser(_ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = map[string]davCredentialCacheEntry{}
	c.generation++
}

// withDAVBasicAuth authenticates a CardDAV request via HTTP Basic Auth
// against the caller's app-specific CardDAV password (not their login
// password — see handleContactsDAVPassword), and injects an AuthContext into
// the request context so downstream code can use authFromContext uniformly
// with session-authenticated handlers.
func (s *Server) withDAVBasicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || strings.TrimSpace(username) == "" || password == "" {
			// A missing-credentials 401 is the normal Basic Auth challenge
			// round every client starts with, so it never counts as a strike.
			s.requireDAVAuth(w)
			return
		}

		// Per-IP lockout: unlike login, every failed DAV attempt below pays a
		// full password KDF verification, so an uncapped attacker is a
		// CPU-exhaustion vector even though guessing the server-generated
		// password is hopeless. Checked before the credential cache so a
		// locked-out IP is refused outright.
		lockKey := lockoutKeyForIP(clientIP(r))
		allowed, retryAfter, strike := s.davLockout.tryAttempt(lockKey)
		if !allowed && strike.unavailable {
			// The shared counter could not answer: not a failure, not a 401 a client would
			// take as a wrong password. Nothing was counted.
			writeUnavailable(w)
			return
		}
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
			return
		}

		ac, file, cached := s.davCredentials.get(username, password)
		if cached && s.shared != nil && fileIdentityOf(s.userCardDAVAuthPath(ac.UserID)) != file {
			// Changed or revoked on the shared volume since it was verified.
			cached = false
		}
		if cached {
			// A cache hit is a successful authentication and must refund the
			// strike tryAttempt just reserved, or a polling client locks itself
			// out. Refund, not clear: the key is the IP alone, and one valid
			// app password must not reset failures spent on other accounts.
			s.davLockout.cancelAttempt(strike)
			// Re-check the account live even on a hit. revokeAllUserCredentials
			// clears this cache on deactivate/reset, but a request that read
			// Active==true just before the deactivation can still `put` just
			// after that clear — so the cache alone left a deactivated account
			// with full CardDAV read/write for up to davCredentialTTL. This is a
			// map lookup and a KDF-free field read; the password KDF verification
			// the cache exists to skip is still skipped.
			u, err := s.users.Get(ac.UserID)
			active, orgErr := false, error(nil)
			if err == nil {
				active, orgErr = s.davAccountActive(u)
			}
			if orgErr != nil {
				writeKDFBusy(w)
				return
			}
			if !active {
				s.davCredentials.invalidateUser(ac.Username)
				s.requireDAVAuth(w)
				return
			}
			// Role is re-read for the same reason currentUser does not snapshot
			// it into the session: an admin demoted mid-sync must not keep the
			// old role for the rest of the cache TTL.
			ac.Role = u.Role
			if !s.meterAccountWrite(w, r, ac.UserID) {
				return
			}
			next.ServeHTTP(w, r.WithContext(withAuthContext(r.Context(), ac)))
			return
		}

		// Snapshot the invalidation counter before anything below reads the
		// account or the credential file, so a revocation that races this
		// verification is guaranteed to be seen by the put at the end (see
		// davCredentialCache).
		gen := s.davCredentials.currentGeneration()
		var stamp fileIdentity // set once the account is known, before its file is read

		credentialStart := time.Now() // failures padded from here; see settleCredentialTiming
		u, err := s.users.GetByUsername(username)
		// orgErr is answered only after the password, so an outage reveals no usernames.
		active, orgErr := false, error(nil)
		if err == nil {
			active, orgErr = s.davAccountActive(u)
		}
		if err != nil || !active && orgErr == nil {
			// Do the same derivation work a real password check would, so slot
			// contention doesn't reveal whether the username exists — mirrors
			// equalizeLoginTiming's use on the login endpoint. Under the shared
			// KDF slot: this is unauthenticated, and 64 MiB per concurrent
			// attempt is otherwise an OOM primitive.
			if err := s.equalizeLoginTiming(r.Context(), password); err != nil {
				s.davLockout.cancelAttempt(strike)
				writeKDFBusy(w)
				return
			}
			s.settleCredentialTiming(r.Context(), credentialStart)
			s.requireDAVAuth(w)
			return
		}
		stamp = fileIdentityOf(s.userCardDAVAuthPath(u.ID))
		passFile, exists, err := s.readDAVPassword(u.ID)
		if err != nil || !exists {
			// No CardDAV app-password configured for this account: still pay
			// the password KDF cost so this path isn't distinguishable by timing
			// from a wrong-password attempt against a configured account.
			if err := s.equalizeLoginTiming(r.Context(), password); err != nil {
				s.davLockout.cancelAttempt(strike)
				writeKDFBusy(w)
				return
			}
			s.settleCredentialTiming(r.Context(), credentialStart)
			s.requireDAVAuth(w)
			return
		}
		// Shedding answers 503 rather than the 401 requireDAVAuth would send. A
		// CardDAV client that receives 401 for a correct password commonly
		// discards its stored credential and prompts the user, so reporting
		// overload as a rejection would log every synced device out during a
		// load spike.
		verified, err := users.VerifySecretHash(r.Context(), passFile.Hash, password)
		if err != nil {
			s.davLockout.cancelAttempt(strike)
			writeKDFBusy(w)
			return
		}
		if !verified {
			s.settleCredentialTiming(r.Context(), credentialStart)
			s.requireDAVAuth(w)
			return
		}

		s.davLockout.cancelAttempt(strike)
		if orgErr != nil {
			writeKDFBusy(w)
			return
		}
		if s.multiTenant() && u.OrgID == "" {
			s.requireDAVAuth(w)
			return
		}
		cacheTTL := davCredentialTTL
		if s.multiTenant() {
			now := time.Now().UTC()
			updated, exp, okExp, berr := s.ensureHostedDAVPasswordExpiry(u.ID, passFile, now)
			if berr != nil {
				writeKDFBusy(w)
				return
			}
			if !okExp || !now.Before(exp) {
				s.requireDAVAuth(w)
				return
			}
			if updated.ExpiresAt != passFile.ExpiresAt {
				stamp = fileIdentityOf(s.userCardDAVAuthPath(u.ID))
			}
			if rem := exp.Sub(now); rem < cacheTTL {
				cacheTTL = rem
			}
		}
		ac = AuthContext{UserID: u.ID, OrgID: u.OrgID, Username: u.Username, Role: u.Role}
		// Cache BEFORE the rehash. A native client opens several connections
		// and re-authenticates per PROPFIND/REPORT — the whole reason this
		// cache exists — so on the first sync after an upgrade every one of
		// those parallel requests would otherwise miss the cache, pay a
		// verify AND an Argon2id derivation, and only then publish the result.
		// A rehash that fails to persist must still leave the credential
		// cached: the write is an optimisation, the verification is the answer.
		s.davCredentials.putWithTTL(gen, stamp, username, password, ac, cacheTTL)

		// The credential just verified, so a stale hash
		// (Argon2id below the current cost) is upgraded now — the
		// only moment the plaintext is legitimately in hand. See
		// rehashDAVAppPassword for why this is guarded rather than an
		// unconditional write.
		if users.NeedsRehash(passFile.Hash) {
			s.rehashDAVAppPassword(r.Context(), u.ID, passFile.Hash, password, gen)
		}

		if !s.meterAccountWrite(w, r, ac.UserID) {
			return
		}
		next.ServeHTTP(w, r.WithContext(withAuthContext(r.Context(), ac)))
	})
}

// Restored account flags cannot authorize CardDAV while native recovery is held.
// Check even cache hits; offline restore also removes historical app passwords.
// err is an unreadable or stale org cache, which CardDAV and MCP answer 503: a 401
// would make a client discard a working credential. The org is read once, so the
// answer cannot come from two reads that disagree.
func (s *Server) davAccountActive(u users.User) (bool, error) {
	if !u.Active || s.requireAccountRestoreReleased(u) != nil {
		return false, nil
	}
	return s.orgServed(context.Background(), u)
}

// rehashDAVAppPassword re-derives an app password's hash at the current cost
// and persists it, but only if nothing has revoked or replaced the credential
// since gen was snapshotted (before the file was read) and verifiedHash was
// read from it. Best-effort and silent on every abort: the caller's request
// already has its answer, and the next successful auth against whatever
// credential is current retries the upgrade.
//
// The guard exists because this runs after TWO derivations queue for up to
// KDFMaxQueueWait each (VerifySecretHash in the caller, then HashPassword
// here) — long enough for the credential this is about to persist to have
// been revoked or replaced underneath it. Three writers race this: DELETE and
// POST-regenerate in contacts_handlers.go, and revokeAllUserCredentialsExcept
// in server_userscope.go (password reset, MFA clear). Skipping the generation
// or hash check would let a rehash that started before one of them finished
// resurrect a deleted credential, or clobber a freshly regenerated one with a
// re-derivation of the OLD password.
//
// The generation check catches a writer that finished BEFORE the re-read. What
// closes the rest is fsutil.LockFile: the re-read and the write are one
// critical section, and all three writers take the same lock, so there is no
// longer a window between "the file still holds the hash I verified" and the
// rename that replaces it. That window was not microseconds — writeDAVPassword
// is an AtomicWriteFile, which fsyncs the temp file and the directory — and a
// DELETE landing inside it resurrected a revoked credential permanently, since
// nothing would ever delete it again. Same shape users.Store.RehashPassword
// uses on the login password; the lock this file "has none of" was a choice,
// not a constraint.
func (s *Server) rehashDAVAppPassword(ctx context.Context, userID, verifiedHash, password string, gen uint64) {
	hash, err := users.HashPassword(ctx, password)
	if err != nil {
		s.logger.Error("carddav app-password hash upgrade failed", "user_id", userID, "error", err.Error())
		return
	}
	if s.davCredentials.currentGeneration() != gen {
		return
	}
	doc := vol.OpenDocument(s.userCardDAVAuthPath(userID))
	err = doc.Update(func() error {
		current, exists, err := readDAVDocument(doc)
		if err != nil || !exists || current.Hash != verifiedHash {
			return nil
		}
		body, err := json.MarshalIndent(davPasswordFile{Hash: hash, CreatedAt: current.CreatedAt, ExpiresAt: current.ExpiresAt}, "", "  ")
		if err != nil {
			return err
		}
		return doc.Write(body)
	})
	if err != nil {
		s.logger.Error("carddav app-password hash upgrade failed to persist", "user_id", userID, "error", err.Error())
	}
}

func (s *Server) requireDAVAuth(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="kypost"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}
