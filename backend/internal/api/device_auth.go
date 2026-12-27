package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Headers a paired native client presents on every ongoing request (mail
// sync, contacts sync, App Pull, push-MFA-approve, self-deregister) to prove
// it is a specific device that is still in the account's NativeDevices list.
// Each device has its own secret minted at registration time — there is no
// account-wide shared secret and no legacy query-param fallback.
const (
	// maxDeviceIDLen matches users.maxDeviceSlotIDLen: a device id becomes the
	// `device:<id>` envelope slot name, so the two bounds must not disagree.
	maxDeviceIDLen = 128

	headerDeviceID     = "X-Kypost-Device-Id"
	headerDeviceSecret = "X-Kypost-Device-Secret"
)

// maxDeviceSecretLen bounds the secret header. Minted secrets are a fixed
// 192-bit random value in hex/base64; nothing legitimate approaches this.
const maxDeviceSecretLen = 512

// deviceCredentialsFromRequest reads the two device headers, rejecting any
// value too long to have been registered.
//
// IDs share the registration bound; secrets have their own cap. Reject them
// before owner lookup or credential verification.
func deviceCredentialsFromRequest(r *http.Request) (deviceID, deviceSecret string) {
	deviceID = strings.TrimSpace(r.Header.Get(headerDeviceID))
	deviceSecret = r.Header.Get(headerDeviceSecret)
	if len(deviceID) > maxDeviceTextLen || len(deviceSecret) > maxDeviceSecretLen {
		return "", ""
	}
	return deviceID, deviceSecret
}

const (
	deviceUnknownLockoutPrefix = "device-unknown:"
	deviceKnownLockoutPrefix   = "device:"

	// deviceSecretCacheGenCap bounds each generation of the verified-secret
	// cache (two generations => at most 16,384 cached devices per replica).
	deviceSecretCacheGenCap = 8192
)

type verifiedDeviceEntry struct {
	storedHash string
	digest     [sha256.Size]byte
}

type deviceVerifyFlightKey struct {
	deviceID   string
	storedHash string
	digest     [sha256.Size]byte
}

type deviceVerifyResult uint8

const (
	deviceVerifyValid   deviceVerifyResult = iota + 1 // secret verified; cache populated
	deviceVerifyInvalid                               // secret verified false
	deviceVerifyBusy                                  // KDF or store fault
	deviceVerifyAborted                               // leader did not run KDF; followers retry
)

type deviceVerifyFlight struct {
	done    chan struct{}
	result  deviceVerifyResult
	waiters int
}

// deviceSecretCache stores per-process keyed HMAC-SHA256 digests of verified
// device secrets keyed by (deviceID, live dev.SecretHash), and coalesces
// concurrent cold-cache verifications per (deviceID, live dev.SecretHash,
// keyed digest). Plaintext secrets are never retained in memory; callers
// always read the live device row first so deletion or secret rotation
// invalidates cached entries immediately.
type deviceSecretCache struct {
	key      [32]byte
	mu       sync.RWMutex
	curr     map[string]verifiedDeviceEntry
	prev     map[string]verifiedDeviceEntry
	flightMu sync.Mutex
	inflight map[deviceVerifyFlightKey]*deviceVerifyFlight
}

func newDeviceSecretCache() *deviceSecretCache {
	c := &deviceSecretCache{
		curr:     make(map[string]verifiedDeviceEntry),
		prev:     make(map[string]verifiedDeviceEntry),
		inflight: make(map[deviceVerifyFlightKey]*deviceVerifyFlight),
	}
	if _, err := rand.Read(c.key[:]); err != nil {
		panic("api: crypto/rand failed initializing device secret cache: " + err.Error())
	}
	return c
}

func (c *deviceSecretCache) digest(deviceID, storedHash, rawSecret string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, c.key[:])
	var lenBuf [8]byte
	for _, part := range [3]string{deviceID, storedHash, rawSecret} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(part)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(part))
	}
	var out [sha256.Size]byte
	mac.Sum(out[:0])
	return out
}

func (c *deviceSecretCache) matchesDigest(deviceID, storedHash string, want [sha256.Size]byte) bool {
	if c == nil || deviceID == "" || storedHash == "" {
		return false
	}
	c.mu.RLock()
	entry, ok := c.curr[deviceID]
	if !ok {
		entry, ok = c.prev[deviceID]
	}
	c.mu.RUnlock()
	if !ok || entry.storedHash != storedHash {
		return false
	}
	return subtle.ConstantTimeCompare(entry.digest[:], want[:]) == 1
}

func (c *deviceSecretCache) putDigest(deviceID, storedHash string, digest [sha256.Size]byte) {
	if c == nil || deviceID == "" || storedHash == "" {
		return
	}
	entry := verifiedDeviceEntry{
		storedHash: storedHash,
		digest:     digest,
	}
	c.mu.Lock()
	if _, exists := c.curr[deviceID]; !exists && len(c.curr) >= deviceSecretCacheGenCap {
		c.prev = c.curr
		c.curr = make(map[string]verifiedDeviceEntry, deviceSecretCacheGenCap/4)
	}
	c.curr[deviceID] = entry
	delete(c.prev, deviceID)
	c.mu.Unlock()
}

func (c *deviceSecretCache) acquireFlight(key deviceVerifyFlightKey) (*deviceVerifyFlight, bool) {
	c.flightMu.Lock()
	defer c.flightMu.Unlock()
	if c.inflight == nil {
		c.inflight = make(map[deviceVerifyFlightKey]*deviceVerifyFlight)
	}
	if f, ok := c.inflight[key]; ok {
		f.waiters++
		return f, false
	}
	f := &deviceVerifyFlight{done: make(chan struct{})}
	c.inflight[key] = f
	return f, true
}

func (c *deviceSecretCache) finishFlight(key deviceVerifyFlightKey, f *deviceVerifyFlight, res deviceVerifyResult) {
	c.flightMu.Lock()
	delete(c.inflight, key)
	f.result = res
	close(f.done)
	c.flightMu.Unlock()
}

func (c *deviceSecretCache) delete(deviceID string) {
	if c == nil || deviceID == "" {
		return
	}
	c.mu.Lock()
	delete(c.curr, deviceID)
	delete(c.prev, deviceID)
	c.mu.Unlock()
}

// While the shared list of phones is unfinished, a phone it lacks costs no strike. An address
// may ask 600 times at once and 20 times a second for as long, on each server: a whole office
// whose phones all retry every 30 seconds. Past it the answer is 429, wait that long.
const (
	deviceUnlistedBurst        = 600
	deviceUnlistedRefillPerSec = 20
	deviceUnlistedWait         = 30 * time.Second
)

// deviceUnknownLockoutKey meters unknown device IDs per client source (IPv6
// addresses share their /64 budget via limiterAddr). Unknown-ID floods
// stay isolated from known paired devices behind the same NAT or /64.
func (s *Server) deviceUnknownLockoutKey(r *http.Request) string {
	return deviceUnknownLockoutPrefix + s.limiterAddr(r)
}

// deviceKnownLockoutKey meters failed secret verification for an existing
// device per (client source, deviceID), preventing both shared-NAT self-lockout
// across distinct devices and remote victim-wide lockout.
//
// No account-keyed fleet bound sits behind these (#477): limiterAddr counts per
// replica, which multiplies an address's budget by the replica count, but a device
// secret is 24 bytes from crypto/rand (users.HashDeviceSecret), so no budget makes
// it guessable. These windows bound verification load, not a guessable secret.
func (s *Server) deviceKnownLockoutKey(r *http.Request, deviceID string) string {
	return deviceKnownLockoutPrefix + s.limiterAddr(r) + ":" + deviceID
}

// retryAfterKDFBusy is the retryAfter deviceAuthFromRequest returns when the
// device secret was never compared because the derivation slots were saturated.
// Negative so it can never read as a lockout cooldown — every caller tests
// retryAfter > 0 for that — and so writeDeviceAuthFailure can answer
// writeKDFBusy's 503, which is what every other shed path in this package does.
const (
	retryAfterKDFBusy        = -1 * time.Second
	retryAfterDeviceRevoked  = -2 * time.Second
	retryAfterSessionExpired = -3 * time.Second
	// The person's organisation is known not to be served now: nothing is wrong with the
	// device or the person, and both go on once it is.
	retryAfterOrgNotActive = -4 * time.Second
	// The device was not listed and is now: look again (deviceAuthSnapshot).
	retryAfterDeviceFound = -5 * time.Second
)

// verifyDeviceSecret is users.VerifyDeviceSecret; tests override it to count
// and synchronize concurrent verification calls.
var verifyDeviceSecret = users.VerifyDeviceSecret

// checkRevokedNativeDevice consults the 100-day revocation tombstones in root state.db
// and emits retryAfterDeviceRevoked (or retryAfterSessionExpired, when only the sign-in
// ended and the person still has their access, which it can't tell under a restore hold: 503) ONLY after constant-time secret verification succeeds
// (preventing device-ID enumeration). A database fault returns retryAfterKDFBusy (503).
func (s *Server) checkRevokedNativeDevice(ctx context.Context, deviceID, deviceSecret string, strike lockoutReservation) time.Duration {
	flowStore := s.nativeFlowStore()
	if flowStore == nil {
		return 0
	}
	tomb, ok, err := flowStore.GetRevokedNativeDevice(ctx, deviceID, time.Now().UTC())
	if err != nil {
		s.deviceLockout.cancelAttempt(strike)
		return retryAfterKDFBusy
	}
	if !ok {
		return 0
	}
	okSecret, err := verifyDeviceSecret(ctx, tomb.SecretHash, deviceSecret)
	if err != nil {
		s.deviceLockout.cancelAttempt(strike)
		return retryAfterKDFBusy
	}
	if !okSecret {
		return 0
	}
	s.deviceLockout.cancelAttempt(strike)
	if !tomb.SignInAgain {
		return retryAfterDeviceRevoked
	}
	// While a restore hold stands nobody has said yet who still has access.
	if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
		return retryAfterKDFBusy
	}
	// Somebody who lost their access since is gone, whatever ended the sign-in first.
	u, err := s.users.Get(tomb.UserID)
	if errors.Is(err, users.ErrNotFound) {
		return retryAfterDeviceRevoked
	}
	if err != nil {
		return retryAfterKDFBusy
	}
	temporary, standing := s.accountStanding(u, s.multiTenant(), s.orgServe(ctx, u.OrgID), nil)
	switch {
	case standing != nil && !temporary:
		return s.standingRefusal(ctx, u, standing)
	// An old organisation list still says active: the sign-in is over either way.
	case standing != nil && !errors.Is(standing, tenancy.ErrStale):
		return retryAfterKDFBusy
	}
	return retryAfterSessionExpired
}

// checkErasedNativeDevice answers a device the list (on SQLite the index) doesn't know and that has no tombstone:
// revoked when its secret is one an erasure kept (state.NativeDeviceErased) and no phone of any
// account has it now, unavailable when either cannot be told, else 0. The strike goes back in
// both cases, as checkRevokedNativeDevice does it.
//
// The list alone is no proof: it can miss a phone, and the answer makes the phone erase its
// mail. So every account is read, by secret and not by ID. A phone found that way is listed
// again, one that shows its secret under another ID is refused like any wrong ID.
func (s *Server) checkErasedNativeDevice(ctx context.Context, deviceID, deviceSecret string, strike lockoutReservation) time.Duration {
	flowStore := s.nativeFlowStore()
	if flowStore == nil || !s.multiTenant() { // only the org purge writes them
		return 0
	}
	hash := users.HashDeviceSecret(deviceSecret)
	erased, err := flowStore.NativeDeviceErased(ctx, hash, time.Now())
	if err != nil {
		s.deviceLockout.cancelAttempt(strike)
		return retryAfterKDFBusy
	}
	if !erased {
		return 0
	}
	phones, err := s.livePhones(ctx)
	if err != nil {
		s.deviceLockout.cancelAttempt(strike)
		s.logger.Error("an erased phone waits: not every account's phones could be read", "error", err.Error())
		return retryAfterKDFBusy
	}
	phone, there := phones[hash]
	switch {
	case !there:
		s.deviceLockout.cancelAttempt(strike)
		return retryAfterDeviceRevoked
	case phone.DeviceID != deviceID:
		return 0 // a phone's secret with another's ID
	}
	s.deviceLockout.cancelAttempt(strike)
	if dbbackend.Postgres() {
		if err := dbbackend.RelistDevices(ctx, s.usersStateDir(), phone.UserID); err != nil {
			s.logger.Error("the phones of an account are not listed again", "user_id", phone.UserID, "device_id", deviceID, "error", err.Error())
			return retryAfterKDFBusy
		}
		return retryAfterDeviceFound
	}
	s.userMu.Lock()
	s.deviceIndex[deviceID] = phone.UserID
	s.userMu.Unlock()
	return retryAfterDeviceFound
}

// phoneScan is one reading of every phone of every account; done is closed once the rest is set.
type phoneScan struct {
	done  chan struct{}
	at    time.Time
	found map[string]state.NativeDevice
	err   error
}

var (
	// livePhonesWait is how long a phone waits for a search, and livePhonesLimit how long one may
	// take. ponytail: about 1 ms an account on a local PostgreSQL, so
	// roughly 8,000 accounts in that wait; where a search takes longer, a phone gets 503 and has to ask
	// again within deviceRescanInterval after it; a table of phones across accounts is the way out.
	livePhonesWait  = 10 * time.Second
	livePhonesLimit = 5 * time.Minute
)

// livePhones is every phone of every account by the hash of its secret, or an error when one
// account could not be read or it takes too long. Only the holder of an erased phone's secret
// causes the search. There is never more than one, and its result, failed or not, serves
// everybody for deviceRescanInterval. What it found can be that old: a row comes back only with
// a restored database, for which every server is stopped.
func (s *Server) livePhones(ctx context.Context) (map[string]state.NativeDevice, error) {
	s.livePhonesMu.Lock()
	scan := s.livePhonesScan
	if scan != nil {
		select {
		case <-scan.done:
			if time.Since(scan.at) >= deviceRescanInterval {
				scan = nil
			}
		default:
		}
	}
	if scan == nil {
		scan = &phoneScan{done: make(chan struct{})}
		s.livePhonesScan = scan
		go func() { // not the first caller's request: the others wait for it too
			defer close(scan.done)
			ctx, cancel := context.WithTimeout(context.Background(), livePhonesLimit)
			defer cancel()
			scan.found, scan.err = s.readLivePhones(ctx)
			scan.at = time.Now()
		}()
	}
	s.livePhonesMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, livePhonesWait)
	defer cancel()
	select {
	case <-scan.done:
		return scan.found, scan.err
	case <-ctx.Done():
		return nil, fmt.Errorf("the search for a phone has not ended: %w", ctx.Err())
	}
}

// readLivePhonesHook, when set by a test, runs before each account is read.
var readLivePhonesHook func(userID string)

func (s *Server) readLivePhones(ctx context.Context) (map[string]state.NativeDevice, error) {
	all, err := s.users.List()
	if err != nil {
		return nil, err
	}
	out := map[string]state.NativeDevice{}
	for _, u := range all {
		if readLivePhonesHook != nil {
			readLivePhonesHook(u.ID)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		devices, err := s.everyDevice(u.ID)
		if err != nil {
			return nil, fmt.Errorf("read the phones of %s: %w", u.ID, err)
		}
		for _, d := range devices {
			out[d.SecretHash] = state.NativeDevice{DeviceID: d.DeviceID, UserID: u.ID}
		}
	}
	return out, nil
}

// everyDevice is every device row of userID, or an error: none only when there is provably
// none. An account's state from before SQLite (state.json) is imported by reading it; where it
// was not, as beside a native account's store, its phones are unknown.
func (s *Server) everyDevice(userID string) ([]state.NativeDevice, error) {
	if !s.userHasState(userID) {
		return nil, nil
	}
	devices, err := s.deviceDiscoveryRows(userID)
	if err != nil {
		return nil, err
	}
	if s.userHasOldState(userID) {
		return nil, errors.New("the account's state.json was not imported")
	}
	return devices, nil
}

// standingRefusal is what a device whose secret was verified is told for accountStanding's
// final refusal of its person. That answers everything about the person first, so
// ErrNotServed is only ever the organisation: the app must not take it for a removed
// device. Deleted is final, though: its members are gone, not waiting.
func (s *Server) standingRefusal(ctx context.Context, u users.User, standing error) time.Duration {
	if errors.Is(standing, errPaused) {
		return retryAfterOrgNotActive
	}
	if !errors.Is(standing, tenancy.ErrNotServed) {
		return retryAfterDeviceRevoked
	}
	o, err := tenancy.LookupOrg(ctx, s.tenancy, u.OrgID)
	switch {
	case err != nil:
		return retryAfterKDFBusy
	case o.Status == suitedir.OrgDeleted:
		return retryAfterDeviceRevoked
	}
	return retryAfterOrgNotActive
}

// finishDeviceRemoval tries the delete again that failed when dev's tombstone was written,
// then lets the tombstone lapse. Until it works the tombstone keeps refusing the phone. A row
// that is no longer dev's, or gone, is left to releaseGoneDevices: dev was read before.
func (s *Server) finishDeviceRemoval(ctx context.Context, store *state.Store, dev state.NativeDevice) {
	removed, err := store.RemoveNativeDeviceWithSecret(dev.DeviceID, dev.SecretHash)
	if err == nil && removed {
		if flowStore := s.nativeFlowStore(); flowStore != nil {
			err = flowStore.ReleaseRevokedNativeDevice(ctx, dev.DeviceID, dev.SecretHash)
		}
	}
	if err != nil {
		s.logger.Error("removed device's row still not deleted", "user_id", dev.UserID, "device_id", dev.DeviceID, "error", err.Error())
	}
}

// deviceAuthFromRequest resolves and authenticates the paired device calling
// r: it extracts deviceId/deviceSecret from headers, finds which user owns
// deviceId, loads that user's live NativeDevice record by ID, and verifies
// deviceSecret against the stored SecretHash. ok=false covers missing
// headers, an unknown device, a wrong secret, and a deviceId that once
// existed but has since been removed (unpaired) — that last case is what
// makes removing a device an immediate, real revocation.
//
// retryAfter is positive exactly when the source is currently locked out after
// deviceMaxFailures failed attempts (see s.deviceLockout), and
// retryAfterKDFBusy when the secret was never checked because the derivation
// slots were saturated; callers must distinguish both ("come back later") from
// an ordinary ok=false ("bad credentials") and answer 429 or 503 rather than
// 401 — see writeDeviceAuthFailure. Every failure branch below that follows the
// lockout check pays toward the source's strike count; a correct secret
// against a deactivated account does not, since the secret itself was valid and
// brute-forcing it is not what happened, and neither does a shed one, since no
// secret was examined at all.
//
// Unknown device IDs atomically reserve against one per-source key
// (deviceUnknownLockoutKey), bounding table cardinality and isolating
// unknown-ID floods from paired devices behind the same NAT or IPv6 /64.
// Known devices read the live device row first, check read-only whether
// (source, deviceID) is locked out, and strictly after that consult the
// verified-secret cache (skipping security_windows writes and secret
// derivation on cache hits). Cold-cache misses coalesce in single-flight per
// (deviceID, live dev.SecretHash, keyed digest): the leader reserves against
// (source, deviceID) with the bounded 60-second cooldown (deviceLockoutFor)
// before VerifyDeviceSecret, populates the cache and refunds on valid
// credentials (admitting all coalesced valid followers with zero extra strikes
// or KDF calls), refunds on transient KDF/store faults, and retains its strike
// on wrong secrets while each coalesced wrong-secret follower still charges
// its own (source, deviceID) budget. Distinct wrong secrets have distinct
// digests and each reserves before VerifyDeviceSecret. Both unknown and known
// device keys share the 60-second window so 429 Retry-After and cooldown
// expiry remain uniform across existing and missing device IDs.
func (s *Server) deviceAuthFromRequest(r *http.Request) (userID string, device state.NativeDevice, ok bool, retryAfter time.Duration) {
	userID, device, _, ok, retryAfter = s.deviceAuthSnapshot(r)
	return
}

// Retain the exact user authority snapshot that admitted the credential, rather
// than attaching a newer account epoch after verification completed.
func (s *Server) deviceAuthSnapshot(r *http.Request) (userID string, device state.NativeDevice, epoch uint64, ok bool, retryAfter time.Duration) {
	userID, device, epoch, ok, retryAfter = s.deviceAuthOnce(r)
	if retryAfter == retryAfterDeviceFound {
		userID, device, epoch, ok, retryAfter = s.deviceAuthOnce(r)
	}
	if retryAfter == retryAfterDeviceFound { // gone again since it was found
		retryAfter = retryAfterKDFBusy
	}
	return
}

func (s *Server) deviceAuthOnce(r *http.Request) (userID string, device state.NativeDevice, epoch uint64, ok bool, retryAfter time.Duration) {
	deviceID, deviceSecret := deviceCredentialsFromRequest(r)
	if deviceID == "" || deviceSecret == "" {
		return "", state.NativeDevice{}, 0, false, 0
	}
	unknownKey := s.deviceUnknownLockoutKey(r)
	unlisted := false
	failUnknown := func() (string, state.NativeDevice, uint64, bool, time.Duration) {
		allowed, wait, strike := s.deviceLockout.tryAttempt(unknownKey)
		if !allowed {
			if strike.unavailable {
				return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
			}
			return "", state.NativeDevice{}, 0, false, wait
		}
		// A phone that was ended has its reason on record for every server, so it hears that
		// first, however many others ask from its address.
		wait = s.checkRevokedNativeDevice(r.Context(), deviceID, deviceSecret, strike)
		if wait == 0 {
			wait = s.checkErasedNativeDevice(r.Context(), deviceID, deviceSecret, strike)
		}
		if wait == 0 && unlisted {
			// It may be one that is not listed yet: "come back later". That costs no strike, so it
			// has a limit of its own.
			s.deviceLockout.cancelAttempt(strike)
			wait = retryAfterKDFBusy
			if ok, _ := s.deviceUnlistedLimiter.allow(s.limiterAddr(r)); !ok {
				wait = deviceUnlistedWait
			}
		}
		return "", state.NativeDevice{}, 0, false, wait
	}
	ownerID, okOwner, err := s.lookupUserByDevice(r.Context(), deviceID)
	unlisted = errors.Is(err, errDevicesUnlisted)
	if err != nil && !unlisted {
		s.logger.Error("device owner lookup failed", "device_id", deviceID, "error", err.Error())
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	if !okOwner {
		return failUnknown()
	}
	store, err := s.userStore(ownerID)
	if err != nil {
		if errors.Is(err, sso.ErrNativeRestoreHold) {
			return "", state.NativeDevice{}, 0, false, 0
		}
		if errors.Is(err, users.ErrNotFound) {
			return failUnknown()
		}
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	dev, okDev, err := store.GetNativeDevice(deviceID)
	if err != nil {
		if s.logger != nil {
			s.logger.Error("device auth state read failed", "user_id", ownerID, "device_id", deviceID, "error", err.Error())
		}
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	if !okDev {
		return failUnknown()
	}
	knownKey := s.deviceKnownLockoutKey(r, deviceID)
	wait, unavailable := s.deviceLockout.lockedForStrict(knownKey)
	if unavailable {
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	if wait > 0 {
		return "", state.NativeDevice{}, 0, false, wait
	}
	// A device paired again under its ID answers for its present secret only. An earlier one
	// is a plain 401, whatever a tombstone says of it: that phone was superseded, not removed,
	// and it is usually the same phone, which would erase what it has just fetched when a late
	// request with its old secret heard device_revoked.
	//
	// Secret verification refunds any reservation on success so downstream
	// checks (tombstone, deactivation, expiry) hold no lockout strike.
	if okSecret, secretRetry := s.verifyKnownDeviceSecret(r, knownKey, unknownKey, deviceID, dev.SecretHash, deviceSecret); !okSecret {
		return "", state.NativeDevice{}, 0, false, secretRetry
	}
	var strike lockoutReservation
	// Reject a live device whose tombstone exists already (crash or delete failure between
	// writing the tombstone and removing the live row). Only one with this secret counts: a
	// device paired again has another.
	//
	// When tombstones cannot be read, every device waits (503): a row that is still there does
	// not show that it was not removed.
	if s.nativeFlowStore() == nil {
		s.deviceLockout.cancelAttempt(strike)
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	revRetry := s.checkRevokedNativeDevice(r.Context(), deviceID, deviceSecret, strike)
	if revRetry != 0 {
		if revRetry != retryAfterKDFBusy {
			s.deviceSecretCache.delete(deviceID)
			s.finishDeviceRemoval(r.Context(), store, dev)
		}
		return "", state.NativeDevice{}, 0, false, revRetry
	}
	// Deactivation must revoke device access immediately, exactly as
	// currentUser enforces it on the session path — not only once the device
	// secret is separately purged.
	//
	// cancelAttempt, not a bare return: the secret was CORRECT, so the strike
	// goes back. Counting it would burn a deactivated account's phone through
	// deviceMaxFailures at its normal retry cadence and answer 429, so a client
	// following writeDeviceAuthFailure's contract backs off forever instead of
	// telling its user to re-pair.
	// Multi mode refuses an account with no org like a deactivated one (tenancy K5).
	u, err := s.users.Get(ownerID)
	if err != nil && !errors.Is(err, users.ErrNotFound) {
		s.deviceLockout.cancelAttempt(strike)
		return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
	}
	// Multi mode refuses a revoked link for every device. userStore above has
	// already answered for a restore hold.
	temporary, standing := false, err
	if err == nil {
		temporary, standing = s.accountStanding(u, s.multiTenant(), s.orgServe(r.Context(), u.OrgID), nil)
	}
	if standing != nil && !temporary {
		s.deviceLockout.cancelAttempt(strike)
		return "", state.NativeDevice{}, 0, false, s.standingRefusal(r.Context(), u, standing)
	}
	// MustChangePassword confines a SESSION to the password-change and logout
	// routes (see withAuth and withMailAuth). A device credential was exempt
	// from that entirely, which mattered because an admin password reset is the
	// standard response to a compromised account: it sets this flag, and a
	// device credential minted around that moment kept full mail and contacts
	// access on an account the admin had just confined.
	//
	// Refused rather than confined: unlike a browser, a device has nothing
	// useful to do inside the confinement — it cannot present the
	// password-change form — so the honest answer is that this credential is
	// not usable until the account's owner completes the change.
	//
	// cancelAttempt for the same reason as the deactivation branch above: the
	// secret was correct, so the strike goes back rather than backing the client
	// off forever.
	if u.MustChangePassword {
		s.deviceLockout.cancelAttempt(strike)
		return "", state.NativeDevice{}, 0, false, 0
	}
	// SSO devices also require the issuer and client that minted the credential.
	if dev.SSOIssuer != "" {
		if s.ssoStore == nil {
			s.deviceLockout.cancelAttempt(strike)
			return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
		}
		settings, err := s.ssoStore.LoadStrict(r.Context())
		if err != nil {
			s.deviceLockout.cancelAttempt(strike)
			return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
		}
		if !settings.Enabled || settings.IssuerURL == "" || settings.ClientID == "" ||
			dev.SSOIssuer != settings.IssuerURL || dev.SSOClientID != settings.ClientID {
			// The credential is over, the person is not: sign in again.
			s.deviceLockout.cancelAttempt(strike)
			return "", state.NativeDevice{}, 0, false, retryAfterSessionExpired
		}
	}
	if s.multiTenant() {
		if dev.SSOSubject != "" && u.SSOSub != dev.SSOSubject {
			s.deviceLockout.cancelAttempt(strike)
			if dev.SSOIssuer != "" {
				return "", state.NativeDevice{}, 0, false, retryAfterDeviceRevoked
			}
			return "", state.NativeDevice{}, 0, false, 0
		}
		if dev.SSOSubject != "" {
			loggedOut, signInAgain, lerr := s.ssoLifecycle.LoggedOutHow(deviceSSOIdentity(dev))
			if lerr != nil {
				s.deviceLockout.cancelAttempt(strike)
				return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
			}
			if loggedOut {
				s.deviceLockout.cancelAttempt(strike)
				switch {
				case dev.SSOIssuer == "":
					return "", state.NativeDevice{}, 0, false, 0
				case signInAgain:
					return "", state.NativeDevice{}, 0, false, retryAfterSessionExpired
				}
				return "", state.NativeDevice{}, 0, false, retryAfterDeviceRevoked
			}
		}
		now := time.Now().UTC()
		nowUnix := now.Unix()
		idleExp, hardExp, okBounds := state.HostedNativeDeviceBounds(dev)
		if !okBounds || nowUnix >= idleExp || nowUnix >= hardExp {
			s.deviceLockout.cancelAttempt(strike)
			return "", state.NativeDevice{}, 0, false, retryAfterSessionExpired
		}
		// Last, so it hides none of the refusals above: a stale or unreadable org
		// cache is "come back later", not a dead credential.
		if temporary {
			s.deviceLockout.cancelAttempt(strike)
			return "", state.NativeDevice{}, 0, false, retryAfterKDFBusy
		}
		nextExp := min(now.Add(state.HostedNativeDeviceIdleTTL).Unix(), hardExp)
		needsWrite := dev.ExpiresAt == 0 || dev.HardExpiresAt == 0 ||
			(nextExp > dev.ExpiresAt && (nextExp-dev.ExpiresAt >= int64(state.HostedNativeDeviceSlideWindow/time.Second) || nextExp == hardExp))
		if needsWrite {
			if renewed, rerr := store.RenewNativeDeviceExpiry(r.Context(), dev.DeviceID, dev.SecretHash, dev.ExpiresAt, hardExp, nextExp); rerr != nil {
				if s.logger != nil {
					s.logger.Warn("failed to renew native device expiry", "device_id", dev.DeviceID, "error", rerr.Error())
				}
			} else if renewed {
				dev.ExpiresAt = nextExp
				dev.HardExpiresAt = hardExp
			}
		}
	}
	s.deviceLockout.cancelAttempt(strike)
	return ownerID, dev, u.NativeSendEpoch, true, 0
}

// verifyKnownDeviceSecret checks the verified-secret cache and, on cold misses,
// coalesces concurrent verifications per (deviceID, storedHash, keyed digest).
// The leader runs VerifyDeviceSecret under a context detached from its own
// request cancellation so one cancelled caller cannot abort valid followers;
// followers respect their own request context while waiting.
func (s *Server) verifyKnownDeviceSecret(r *http.Request, knownKey, unknownKey, deviceID, storedHash, deviceSecret string) (bool, time.Duration) {
	unknownWrongRetry := func() time.Duration {
		// If this source is already locked out on unknown IDs, return that
		// cooldown on wrong secrets too so a locked source cannot probe
		// known vs unknown device IDs via 401 vs 429.
		if unknownWait, unavail := s.deviceLockout.lockedForStrict(unknownKey); unavail {
			return retryAfterKDFBusy
		} else if unknownWait > 0 {
			return unknownWait
		}
		return 0
	}
	if s.deviceSecretCache == nil {
		allowed, wait, strike := s.deviceLockout.tryAttempt(knownKey)
		if !allowed {
			if strike.unavailable {
				return false, retryAfterKDFBusy
			}
			return false, wait
		}
		okSecret, err := verifyDeviceSecret(r.Context(), storedHash, deviceSecret)
		if err != nil {
			s.deviceLockout.cancelAttempt(strike)
			return false, retryAfterKDFBusy
		}
		if !okSecret {
			return false, unknownWrongRetry()
		}
		s.deviceLockout.cancelAttempt(strike)
		return true, 0
	}
	digest := s.deviceSecretCache.digest(deviceID, storedHash, deviceSecret)
	if s.deviceSecretCache.matchesDigest(deviceID, storedHash, digest) {
		return true, 0
	}
	flightKey := deviceVerifyFlightKey{
		deviceID:   deviceID,
		storedHash: storedHash,
		digest:     digest,
	}
	for {
		if r.Context().Err() != nil {
			return false, retryAfterKDFBusy
		}
		flight, leader := s.deviceSecretCache.acquireFlight(flightKey)
		if leader {
			flightRes := deviceVerifyBusy
			defer func() {
				s.deviceSecretCache.finishFlight(flightKey, flight, flightRes)
			}()
			// Re-check cache after winning leadership to close the window
			// between the initial cache miss and a prior leader finishing.
			if s.deviceSecretCache.matchesDigest(deviceID, storedHash, digest) {
				flightRes = deviceVerifyValid
				return true, 0
			}
			allowed, wait, strike := s.deviceLockout.tryAttempt(knownKey)
			if !allowed {
				flightRes = deviceVerifyAborted
				if strike.unavailable {
					return false, retryAfterKDFBusy
				}
				return false, wait
			}
			// Detach from leader request cancellation so a cancelled leader
			// does not abort coalesced valid followers; cap derivation wait.
			verifyCtx, cancelVerify := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
			okSecret, err := verifyDeviceSecret(verifyCtx, storedHash, deviceSecret)
			cancelVerify()
			if err != nil {
				s.deviceLockout.cancelAttempt(strike)
				flightRes = deviceVerifyBusy
				return false, retryAfterKDFBusy
			}
			if !okSecret {
				flightRes = deviceVerifyInvalid
				if r.Context().Err() != nil {
					return false, retryAfterKDFBusy
				}
				return false, unknownWrongRetry()
			}
			s.deviceSecretCache.putDigest(deviceID, storedHash, digest)
			s.deviceLockout.cancelAttempt(strike)
			flightRes = deviceVerifyValid
			if r.Context().Err() != nil {
				return false, retryAfterKDFBusy
			}
			return true, 0
		}
		select {
		case <-flight.done:
		case <-r.Context().Done():
			return false, retryAfterKDFBusy
		}
		switch flight.result {
		case deviceVerifyValid:
			return true, 0
		case deviceVerifyBusy:
			return false, retryAfterKDFBusy
		case deviceVerifyInvalid:
			// Charge each coalesced wrong-secret follower against its own
			// (source, deviceID) failure budget without repeating KDF work.
			allowed, wait, strike := s.deviceLockout.tryAttempt(knownKey)
			if !allowed {
				if strike.unavailable {
					return false, retryAfterKDFBusy
				}
				return false, wait
			}
			return false, unknownWrongRetry()
		case deviceVerifyAborted:
			wait, unavailable := s.deviceLockout.lockedForStrict(knownKey)
			if unavailable {
				return false, retryAfterKDFBusy
			}
			if wait > 0 {
				return false, wait
			}
			if s.deviceSecretCache.matchesDigest(deviceID, storedHash, digest) {
				return true, 0
			}
		}
	}
}

func deviceSSOIdentity(dev state.NativeDevice) sso.SessionIdentity {
	return sso.SessionIdentity{
		Issuer:    dev.SSOIssuer,
		ClientID:  dev.SSOClientID,
		Subject:   dev.SSOSubject,
		SessionID: dev.SSOSID,
		IssuedAt:  time.Unix(dev.SSOIssuedAt, 0),
	}
}

func applyDeviceSSOIdentity(dev *state.NativeDevice, id *sso.SessionIdentity) {
	if id == nil || id.Subject == "" {
		return
	}
	dev.SSOIssuer = id.Issuer
	dev.SSOClientID = id.ClientID
	dev.SSOSubject = id.Subject
	dev.SSOSID = id.SessionID
	dev.SSOIssuedAt = id.IssuedAt.Unix()
}

// meterDeviceWrite applies the per-account write meter to a device-authenticated
// MUTATING route. Call it after deviceAuthFromRequest has succeeded; it reports
// whether the handler should continue.
//
// withAuth, withMailAuth and withDAVBasicAuth all call meterAccountWrite, so
// every other credential type is capped at accountWriteBurst. withDeviceAuth
// cannot: it is an inert marker (route_auth_markers.go) with no shared
// middleware to hang the call on, so commit a8904dd — "meter every auth
// wrapper" — closed the other three legs and left this one. Four mutating
// routes accepted an unbounded request rate as a result, which left a device
// credential STRONGER than a session on this one axis while the trust model
// ranks it weaker.
//
// Called explicitly at each site rather than folded into deviceAuthFromRequest:
// that function is used by seven production call sites and roughly thirty
// tests, and it has no ResponseWriter, so metering inside it would mean
// churning all of them to reach four. Explicit also keeps the double-response
// hazard visible — meterAccountWrite writes its own 429, so a caller must
// return immediately rather than fall through to writeDeviceAuthFailure.
//
// Safe on a handler serving both verbs: meterAccountWrite returns true
// immediately for GET, HEAD and OPTIONS, so reads are never throttled.
func (s *Server) meterDeviceWrite(w http.ResponseWriter, r *http.Request, userID string) bool {
	return s.meterAccountWrite(w, r, userID)
}

// writeDeviceAuthFailure writes the HTTP response for a failed
// deviceAuthFromRequest call: 503 with Retry-After when the secret could not be
// checked at all (retryAfterKDFBusy), 429 with a Retry-After header when
// retryAfter is positive (the source is locked out), 401 otherwise
// (missing/unknown/wrong credentials). Shared by every handler that
// authenticates directly via deviceAuthFromRequest and writes to w itself;
// server_userscope.go's resolveMailAuthContext doesn't have a ResponseWriter at
// that point, so it signals the same distinctions via a sentinel error instead
// (see mailLockedOutError in server_userscope.go).
// retryAfterHeaderSeconds converts a positive wait duration into an integer
// HTTP Retry-After header rounded up to whole seconds (minimum 1) without
// exceeding exact-second window bounds (e.g. 60s -> "60", not "61").
func retryAfterHeaderSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return int((d + time.Second - 1) / time.Second)
}

func writeDeviceAuthFailure(w http.ResponseWriter, retryAfter time.Duration) {
	if retryAfter == retryAfterKDFBusy {
		writeKDFBusy(w)
		return
	}
	if retryAfter == retryAfterDeviceRevoked {
		writeNativeError(w, http.StatusUnauthorized, "device_revoked")
		return
	}
	if retryAfter == retryAfterSessionExpired {
		writeNativeError(w, http.StatusUnauthorized, "session_expired")
		return
	}
	if retryAfter == retryAfterOrgNotActive {
		writeNativeError(w, http.StatusForbidden, "org_not_active")
		return
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterHeaderSeconds(retryAfter)))
		http.Error(w, "too many failed attempts, try again later", http.StatusTooManyRequests)
		return
	}
	http.Error(w, "invalid device credentials", http.StatusUnauthorized)
}

// validDeviceID reports whether a NEW device id is safe to hash.
//
// deviceId is client-chosen and becomes part of the enrollment code's hash
// preimage: SHA-256(rawKey ‖ uint16BE(len(idUtf8)) ‖ idUtf8 ‖ uint64BE(bucket)).
// Three independent implementations — browser, Android, Qt — must produce the
// same bytes from the same id, and the spec mandates UTF-8 and a length prefix
// but says nothing about normalisation or character set.
//
// That gap is dangerous out of proportion to its size. If any implementation
// normalises differently (NFC vs NFD), or a JSON round-trip alters the string,
// the derived codes never match — and the browser reports a mismatch as "the
// key this server gave the browser is not the key on that device", the most
// alarming message in the product. A user cannot tell that apart from a hostile
// server. An encoding bug would present as an attack.
//
// Restricting new ids to an unambiguous ASCII subset removes the class rather
// than documenting a rule nothing enforces. The set is deliberately narrow:
// every character survives UTF-8, NFC and NFD identically, and none of them
// needs escaping in the `device:<id>` envelope slot name.
func validDeviceID(id string) bool {
	if id == "" || len(id) > maxDeviceIDLen {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == ':', r == '-':
		default:
			return false
		}
	}
	return true
}
