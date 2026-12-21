package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func TestDeviceCredentialsFromRequest_Headers(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
	req.Header.Set(headerDeviceID, "device-1")
	req.Header.Set(headerDeviceSecret, "secret-1")

	id, secret := deviceCredentialsFromRequest(req)
	if id != "device-1" {
		t.Fatalf("deviceID = %q, want %q", id, "device-1")
	}
	if secret != "secret-1" {
		t.Fatalf("deviceSecret = %q, want %q", secret, "secret-1")
	}
}

func TestDeviceCredentialsFromRequest_MissingHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)

	id, secret := deviceCredentialsFromRequest(req)
	if id != "" || secret != "" {
		t.Fatalf("deviceID=%q deviceSecret=%q, want both empty", id, secret)
	}
}

func TestDeviceCredentialsFromRequest_NoQueryParamFallback(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/inbox?device=device-2&secret=secret-2", nil)

	id, secret := deviceCredentialsFromRequest(req)
	if id != "" || secret != "" {
		t.Fatalf("deviceID=%q deviceSecret=%q, want both empty (query params are not accepted)", id, secret)
	}
}

func TestDeviceAuthFromRequest_ValidCredentials(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-x")

	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)

	gotUserID, device, ok, _ := srv.deviceAuthFromRequest(req)
	if !ok {
		t.Fatalf("deviceAuthFromRequest ok = false, want true")
	}
	if gotUserID != userID {
		t.Fatalf("userID = %q, want %q", gotUserID, userID)
	}
	if device.DeviceID != deviceID {
		t.Fatalf("device.DeviceID = %q, want %q", device.DeviceID, deviceID)
	}
}

func TestDeviceAuthFromRequest_WrongSecret(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	deviceID, _ := pairNativeDevice(t, srv, all[0].ID, "device-y")

	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, deviceID, "not-the-real-secret")

	if _, _, ok, _ := srv.deviceAuthFromRequest(req); ok {
		t.Fatalf("deviceAuthFromRequest ok = true, want false for a wrong secret")
	}
}

func TestDeviceAuthFromRequest_UnknownDevice(t *testing.T) {
	srv := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, "never-registered", "whatever")

	if _, _, ok, _ := srv.deviceAuthFromRequest(req); ok {
		t.Fatalf("deviceAuthFromRequest ok = true, want false for an unknown device")
	}
}

// TestDeviceAuthFromRequest_RemovedDeviceIsRejected is the core regression
// test for this fix: previously a device's shared account-wide credential
// kept working forever, so removing it from the paired-devices list (e.g.
// via the web UI) did not actually revoke its access. With per-device
// secrets, auth resolves through store.GetNativeDevice, so removing the row
// must reject the device's still-known credentials immediately.
func TestDeviceAuthFromRequest_RemovedDeviceIsRejected(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-z")

	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)
	if _, _, ok, _ := srv.deviceAuthFromRequest(req); !ok {
		t.Fatalf("deviceAuthFromRequest ok = false before removal, want true")
	}

	store, err := srv.userStore(userID)
	if err != nil {
		t.Fatalf("userStore: %v", err)
	}
	if _, err := store.RemoveNativeDevice(deviceID); err != nil {
		t.Fatalf("RemoveNativeDevice: %v", err)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req2, deviceID, deviceSecret)
	if _, _, ok, _ := srv.deviceAuthFromRequest(req2); ok {
		t.Fatalf("deviceAuthFromRequest ok = true after removal, want false (revocation must be immediate)")
	}
}

func TestDeviceAuthFromRequest_CrossUserIsolation(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	otherUserID := newStoreCacheUser(t, srv, "device-other").ID

	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-owned")
	otherDeviceID, _ := pairNativeDevice(t, srv, otherUserID, "device-elsewhere")

	// Device A's real credentials must resolve to its own owner, never the
	// other account.
	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)
	gotUserID, _, ok, _ := srv.deviceAuthFromRequest(req)
	if !ok || gotUserID != userID {
		t.Fatalf("deviceAuthFromRequest = (%q, ok=%v), want (%q, true)", gotUserID, ok, userID)
	}

	// Device A's secret does not authenticate as device B's ID.
	crossReq := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(crossReq, otherDeviceID, deviceSecret)
	if _, _, ok, _ := srv.deviceAuthFromRequest(crossReq); ok {
		t.Fatalf("deviceAuthFromRequest ok = true using device A's secret against device B's id, want false")
	}
}

// A source with deviceMaxFailures failed requests is refused until expiry,
// including when its next request presents the correct credential.
func TestDeviceAuthFromRequest_LocksOutAfterMaxFailures(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-lockout")

	wrongReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
		setDeviceHeaders(req, deviceID, "definitely-not-the-secret")
		return req
	}

	for i := 0; i < deviceMaxFailures; i++ {
		if _, _, ok, retryAfter := srv.deviceAuthFromRequest(wrongReq()); ok || retryAfter > 0 {
			t.Fatalf("attempt %d: ok=%v retryAfter=%v, want ok=false retryAfter=0 (not yet locked out)", i+1, ok, retryAfter)
		}
	}

	// The source is now locked out, including correct-credential requests.
	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)
	_, _, ok, retryAfter := srv.deviceAuthFromRequest(req)
	if ok {
		t.Fatal("deviceAuthFromRequest ok = true for a locked-out device, want false")
	}
	if retryAfter <= 0 {
		t.Fatalf("retryAfter = %v, want > 0 once locked out", retryAfter)
	}
}

// Unknown device IDs share one per-source budget without locking out valid
// paired devices on that same source, while failures against a known device
// lock only (source, deviceID) and leave both other devices on the same source
// and the same device from another source usable.
func TestDeviceAuthFromRequest_LockoutIsPerSource(t *testing.T) {
	srv := newTestServer(t)
	userID := srv.mustBootstrapUserID(t)
	id, secret := pairNativeDevice(t, srv, userID, "device-fine")
	id2, secret2 := pairNativeDevice(t, srv, userID, "device-sibling")

	// Flood unknown IDs past the per-source unknown budget.
	for i := 0; i < deviceMaxFailures; i++ {
		srv.deviceAuthFromRequest(deviceRequest("missing-"+strconv.Itoa(i), "wrong"))
	}
	// Further unknown IDs from this source are locked out (429).
	if _, _, ok, wait := srv.deviceAuthFromRequest(deviceRequest("missing-extra", "wrong")); ok || wait <= 0 {
		t.Fatalf("unknown source limit: ok=%v wait=%v, want ok=false wait>0", ok, wait)
	}
	// A valid paired device on the EXACT same source must still authenticate.
	if _, _, ok, wait := srv.deviceAuthFromRequest(deviceRequest(id, secret)); !ok || wait != 0 {
		t.Fatalf("valid device on same source after unknown flood: ok=%v wait=%v, want ok=true wait=0", ok, wait)
	}

	// Wrong guesses against id from source A lock out (source A, id) only.
	srcA := "198.51.100.50:1234"
	for i := 0; i < deviceMaxFailures; i++ {
		req := deviceRequest(id, "wrong-secret")
		req.RemoteAddr = srcA
		srv.deviceAuthFromRequest(req)
	}
	locked := deviceRequest(id, secret)
	locked.RemoteAddr = srcA
	if _, _, ok, wait := srv.deviceAuthFromRequest(locked); ok || wait <= 0 {
		t.Fatalf("(sourceA, id) lockout: ok=%v wait=%v, want ok=false wait>0", ok, wait)
	}
	sibling := deviceRequest(id2, secret2)
	sibling.RemoteAddr = srcA
	if _, _, ok, wait := srv.deviceAuthFromRequest(sibling); !ok || wait != 0 {
		t.Fatalf("sibling device on same source: ok=%v wait=%v, want ok=true wait=0", ok, wait)
	}
	other := deviceRequest(id, secret)
	other.RemoteAddr = "198.51.100.99:1234"
	if _, _, ok, wait := srv.deviceAuthFromRequest(other); !ok || wait != 0 {
		t.Fatalf("unrelated source: ok=%v wait=%v, want ok=true wait=0", ok, wait)
	}
}

// TestDeviceAuthFromRequest_LockoutClearsAfterExpiry proves the lockout is
// time-bounded rather than permanent. failureLockout has no injectable clock
// (see login_lockout.go), so — as a whitebox test in the same package — this
// reaches directly into the lockout's internal entry to simulate elapsed
// time instead of sleeping deviceLockoutFor (15 real minutes) in a test.
func TestDeviceAuthFromRequest_LockoutClearsAfterExpiry(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-expiring")

	for i := 0; i < deviceMaxFailures; i++ {
		srv.deviceAuthFromRequest(deviceRequest(deviceID, "wrong-secret"))
	}
	if _, _, ok, retryAfter := srv.deviceAuthFromRequest(deviceRequest(deviceID, deviceSecret)); ok || retryAfter <= 0 {
		t.Fatalf("expected device to be locked out before simulating expiry: ok=%v retryAfter=%v", ok, retryAfter)
	}

	// Simulate deviceLockoutFor having elapsed by rewinding the entry's
	// lockedUntil into the past, exactly as if real time had passed.
	// The known-device lockout is keyed on (source, deviceID).
	lockKey := srv.deviceKnownLockoutKey(deviceRequest(deviceID, deviceSecret), deviceID)
	srv.deviceLockout.mu.Lock()
	entry, exists := srv.deviceLockout.entries[lockKey]
	if !exists {
		srv.deviceLockout.mu.Unlock()
		t.Fatal("expected a lockout entry for deviceID after failures were recorded")
	}
	entry.lockedUntil = time.Now().Add(-time.Second)
	srv.deviceLockout.mu.Unlock()

	gotUserID, _, ok, retryAfter := srv.deviceAuthFromRequest(deviceRequest(deviceID, deviceSecret))
	if !ok || retryAfter != 0 {
		t.Fatalf("expected the device to authenticate again once the lockout window elapsed: ok=%v retryAfter=%v", ok, retryAfter)
	}
	if gotUserID != userID {
		t.Fatalf("userID = %q, want %q", gotUserID, userID)
	}
}

// TestDeviceAuthFromRequest_LockoutHTTP429 is the end-to-end proof that a
// locked-out device gets a 429 with Retry-After from an actual handler route,
// not just from deviceAuthFromRequest in isolation.
func TestDeviceAuthFromRequest_LockoutHTTP429(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, _ := pairNativeDevice(t, srv, userID, "device-http-lockout")

	for i := 0; i < deviceMaxFailures; i++ {
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, deviceRequest(deviceID, "wrong-secret"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want %d before lockout", i+1, rec.Code, http.StatusUnauthorized)
		}
	}

	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, deviceRequest(deviceID, "wrong-secret"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d once locked out", rec.Code, http.StatusTooManyRequests)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected a Retry-After header on the 429 response")
	}
}

// TestResolveMailAuthContext_LockoutIs429 exercises the resolveMailAuthContext
// / withMailAuth path specifically (as opposed to the direct
// deviceAuthFromRequest call sites already covered above): resolveMailAuthContext
// has no http.ResponseWriter of its own, so it must signal a locked-out device
// via the mailLockedOutError sentinel, and withMailAuth must translate that
// into a 429 with Retry-After rather than the ordinary 401.
func TestResolveMailAuthContext_LockoutIs429(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, _ := pairNativeDevice(t, srv, userID, "device-mail-lockout")

	mailReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
		setDeviceHeaders(req, deviceID, "wrong-secret")
		return req
	}

	for i := 0; i < deviceMaxFailures; i++ {
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, mailReq())
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want %d before lockout", i+1, rec.Code, http.StatusUnauthorized)
		}
	}

	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, mailReq())
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("GET /api/inbox status = %d, want %d once the device is locked out", rec.Code, http.StatusTooManyRequests)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected a Retry-After header on the 429 response")
	}
}

// Rotating IDs retains one source entry and leaves another source usable.
func TestUnknownDeviceIDsShareOneSourceBudget(t *testing.T) {
	srv := newTestServer(t)
	id, secret := pairNativeDevice(t, srv, srv.mustBootstrapUserID(t), "device-flood-control")
	for i := 0; i < 200; i++ {
		if _, _, ok, _ := srv.deviceAuthFromRequest(deviceRequest("flood-"+strconv.Itoa(i), "x")); ok {
			t.Fatal("unknown device authenticated")
		}
	}
	if resident := len(srv.deviceLockout.entries); resident != 1 {
		t.Fatalf("source entries = %d, want 1", resident)
	}
	r := deviceRequest(id, secret)
	r.RemoteAddr = "198.51.100.99:1234"
	if _, _, ok, wait := srv.deviceAuthFromRequest(r); !ok || wait != 0 {
		t.Fatalf("unrelated source: ok=%v wait=%v", ok, wait)
	}
}

// TestOverlongDeviceCredentialsAreRejected is F2's memory variant. The entry
// COUNT was capped; the key BYTES were not, and sweepIfCrowdedLocked returns
// immediately below loginLockoutSweepThreshold so sub-threshold entries are
// never reclaimed. Go's 1 MiB DefaultMaxHeaderBytes is a total per-connection
// budget with no per-header limit, so a 1,024,000-byte device id is accepted
// and ~9,999 of them hold 9.76 GiB against the compose file's mem_limit of 8g.
//
// maxDeviceTextLen is the same cap handleNativeRegister applies when a device
// id is stored, so anything longer could never have been registered.
func TestOverlongDeviceCredentialsAreRejected(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, strings.Repeat("a", maxDeviceTextLen+1), "secret")
	if id, secret := deviceCredentialsFromRequest(req); id != "" || secret != "" {
		t.Fatalf("an over-length device id was accepted: len(id)=%d", len(id))
	}

	req = httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, "device-1", strings.Repeat("b", maxDeviceSecretLen+1))
	if id, secret := deviceCredentialsFromRequest(req); id != "" || secret != "" {
		t.Fatalf("an over-length device secret was accepted: len(secret)=%d", len(secret))
	}

	// A device id at the registration cap still works.
	req = httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	setDeviceHeaders(req, strings.Repeat("a", maxDeviceTextLen), "secret")
	if id, _ := deviceCredentialsFromRequest(req); len(id) != maxDeviceTextLen {
		t.Fatalf("a device id at the registration cap was rejected (len=%d)", len(id))
	}
}

// TestServerCapsHeaderBytes pins the MaxHeaderBytes that closes F2's OOM at
// the transport rather than at one handler. net/http's zero value means the
// 1 MiB default, so this must be set explicitly.
func TestServerCapsHeaderBytes(t *testing.T) {
	srv := newTestServer(t)
	srv.Prepare()
	if srv.httpServer.MaxHeaderBytes == 0 {
		t.Fatal("MaxHeaderBytes is unset, so net/http applies its 1 MiB default — a single " +
			"request may carry a 1,024,000-byte header value")
	}
	if srv.httpServer.MaxHeaderBytes > 128<<10 {
		t.Fatalf("MaxHeaderBytes = %d, larger than any legitimate request here", srv.httpServer.MaxHeaderBytes)
	}
}

// holdEveryKDFSlot fills the process-wide derivation semaphore for the rest of
// the test, so the next scrypt verification sheds with users.ErrKDFBusy instead
// of running. Same mechanism as users' own withSaturatedKDF; that one writes to
// the unexported slot channel, so from here the slots are held through the
// exported users.WithKDFSlot. The queue tolerance is shrunk once the slots are
// held, so a shed costs milliseconds rather than the production two seconds.
func holdEveryKDFSlot(t *testing.T) {
	t.Helper()
	release := make(chan struct{})
	holding := make(chan struct{}, users.MaxConcurrentKDF)
	var wg sync.WaitGroup
	for i := 0; i < users.MaxConcurrentKDF; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := users.WithKDFSlot(context.Background(), func(context.Context) {
				holding <- struct{}{}
				<-release
			})
			if err != nil {
				t.Errorf("could not take a derivation slot to saturate: %v", err)
				holding <- struct{}{}
			}
		}()
	}
	for i := 0; i < users.MaxConcurrentKDF; i++ {
		<-holding
	}
	previousWait := users.KDFMaxQueueWait
	users.KDFMaxQueueWait = 50 * time.Millisecond
	t.Cleanup(func() {
		users.KDFMaxQueueWait = previousWait
		close(release)
		wg.Wait()
	})
}

// TestDeviceAuthKDFBusyIsBusyNotBadCredentials is F-01-4.
//
// A device paired before HashDeviceSecret holds an scrypt secret hash, so
// verifying it takes a derivation slot and can be SHED. The shed branch
// returned like a wrong secret: the strike tryAttempt had just reserved was
// spent, and retryAfter=0 made writeDeviceAuthFailure answer 401 "invalid
// device credentials". That is the failure users.ErrKDFBusy exists to prevent
// — a load spike reported as a dead credential, and four of them locking the
// phone out for deviceLockoutFor while its secret was never once examined.
func TestDeviceAuthKDFBusyIsBusyNotBadCredentials(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	deviceID, deviceSecret := pairNativeDevice(t, srv, all[0].ID, "device-kdf-shed")

	holdEveryKDFSlot(t)

	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, deviceRequest(deviceID, deviceSecret))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d: a shed derivation is the server being out of "+
			"capacity, not the device's credentials being wrong", rec.Code, http.StatusServiceUnavailable)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("expected a Retry-After header on the 503, so a client knows when to come back")
	}

	lockKey := srv.deviceKnownLockoutKey(deviceRequest(deviceID, deviceSecret), deviceID)
	srv.deviceLockout.mu.Lock()
	entry, tracked := srv.deviceLockout.entries[lockKey]
	failures := 0
	if tracked {
		failures = len(entry.strikes)
	}
	srv.deviceLockout.mu.Unlock()
	if failures != 0 {
		t.Fatalf("the shed attempt spent %d lockout strike(s); no credential was examined, "+
			"so deviceMaxFailures shed requests would lock a valid device out", failures)
	}
}

// The withMailAuth wrapper renders the same shed itself, through
// mailLockedOutError, rather than through writeDeviceAuthFailure — and mail
// sync is the request a phone makes constantly, so it is the one most likely to
// meet a saturated queue. It must not answer 429 "too many failed attempts"
// either: nothing was attempted.
func TestMailAuthKDFBusyIsBusyNotLockedOut(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	deviceID, deviceSecret := pairNativeDevice(t, srv, all[0].ID, "device-kdf-shed-mail")

	holdEveryKDFSlot(t)

	req := httptest.NewRequest(http.MethodGet, "/api/inbox", nil)
	setDeviceHeaders(req, deviceID, deviceSecret)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d (body=%s)", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("expected a Retry-After header on the 503, so a client knows when to come back")
	}
}

func TestGetNativeDeviceDecryptionErrorPropagatesAtCallers(t *testing.T) {
	srv := newTestServer(t)
	all, err := srv.users.List()
	if err != nil || len(all) == 0 {
		t.Fatalf("no test user available: %v", err)
	}
	userID := all[0].ID
	deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-corrupt-auth")

	// Corrupt the sealed push auth value so openPushAuth fails authentication.
	dbPath := filepath.Join(srv.userStateDir(userID), "state.db")
	var db *sql.DB
	if dbbackend.Postgres() {
		db, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: state.Kind})
	} else {
		db, err = dbbackend.OpenSQLiteFile(dbPath, "_pragma=busy_timeout(5000)")
	}
	if err != nil {
		t.Fatalf("open user state db: %v", err)
	}
	const badSealed = `kpps1:{"version":1,"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`
	if _, err := db.Exec(`UPDATE native_devices SET auth = ? WHERE device_id = ?`, badSealed, deviceID); err != nil {
		_ = db.Close()
		t.Fatalf("corrupt native_devices.auth: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Device-authenticated endpoint must answer 503 (not 401) and spend no lockout strike.
	req := httptest.NewRequest(http.MethodGet, "/api/notifications/native/pull", nil)
	req.RemoteAddr = "198.51.100.77:12345"
	setDeviceHeaders(req, deviceID, deviceSecret)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("device auth status = %d, want %d (body=%s)", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	srv.deviceLockout.mu.Lock()
	var strikes int
	if entry := srv.deviceLockout.entries[srv.deviceKnownLockoutKey(req, deviceID)]; entry != nil {
		strikes = len(entry.strikes)
	}
	srv.deviceLockout.mu.Unlock()
	if strikes != 0 {
		t.Fatalf("device auth decryption error spent %d lockout strike(s), want 0", strikes)
	}

	// 2. putDeviceEnvelope must answer 500 (not 404).
	recPut := httptest.NewRecorder()
	srv.putDeviceEnvelope(recPut, httptest.NewRequest(http.MethodPut, "/", nil), userID, deviceID, "env", "pk", "fp", nil, nil)
	if recPut.Code != http.StatusInternalServerError {
		t.Fatalf("putDeviceEnvelope status = %d, want %d (body=%s)", recPut.Code, http.StatusInternalServerError, recPut.Body.String())
	}

	// 3. clearDeviceEnrollment must answer 500 and return false (not silently return true).
	recClear := httptest.NewRecorder()
	if cleared := srv.clearDeviceEnrollment(recClear, userID, deviceID); cleared {
		t.Fatal("clearDeviceEnrollment returned true despite decryption error")
	}
	if recClear.Code != http.StatusInternalServerError {
		t.Fatalf("clearDeviceEnrollment status = %d, want %d (body=%s)", recClear.Code, http.StatusInternalServerError, recClear.Body.String())
	}
}

// TestDeviceAuthConcurrentBurstRespectsFailureBudget proves that pre-verification
// atomic strike reservation bounds concurrent guesses from one source to at most
// deviceMaxFailures calls through VerifyDeviceSecret, both in memory and on the
// shared security_windows store, and that a shared store outage answers 503.
func TestDeviceAuthConcurrentBurstRespectsFailureBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
	}{
		{name: "in-memory", shared: false},
		{name: "shared-state", shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			if tc.shared {
				srv.UseSharedState(srv.globalStore)
			}
			userID := srv.mustBootstrapUserID(t)
			deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-burst")

			var verifyCalls atomic.Int64
			prevVerify := verifyDeviceSecret
			verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
				verifyCalls.Add(1)
				time.Sleep(25 * time.Millisecond)
				return prevVerify(ctx, encoded, candidate)
			}
			t.Cleanup(func() { verifyDeviceSecret = prevVerify })

			const burst = 20
			start := make(chan struct{})
			var (
				wg            sync.WaitGroup
				authed        atomic.Int64
				admittedFails atomic.Int64
				lockedOut     atomic.Int64
				busyCount     atomic.Int64
			)
			for i := range burst {
				wg.Go(func() {
					req := deviceRequest(deviceID, "wrong-secret-"+strconv.Itoa(i))
					req.RemoteAddr = "198.51.100.41:12345"
					<-start
					_, _, ok, retryAfter := srv.deviceAuthFromRequest(req)
					switch {
					case ok:
						authed.Add(1)
					case retryAfter == retryAfterKDFBusy:
						busyCount.Add(1)
					case retryAfter > 0:
						lockedOut.Add(1)
					default:
						admittedFails.Add(1)
					}
				})
			}
			close(start)
			wg.Wait()

			if got := authed.Load(); got != 0 {
				t.Fatalf("wrong-secret burst authenticated %d request(s), want 0", got)
			}
			if got := busyCount.Load(); got != 0 {
				t.Fatalf("wrong-secret burst hit %d busy response(s), want 0", got)
			}
			if got := verifyCalls.Load(); got != deviceMaxFailures {
				t.Fatalf("VerifyDeviceSecret called %d time(s) for %d concurrent wrong guesses, want %d", got, burst, deviceMaxFailures)
			}
			if got := admittedFails.Load(); got != deviceMaxFailures {
				t.Fatalf("admitted failures (401) = %d, want %d", got, deviceMaxFailures)
			}
			if got := lockedOut.Load(); got != burst-deviceMaxFailures {
				t.Fatalf("pre-verification lockouts (429) = %d, want %d", got, burst-deviceMaxFailures)
			}

			// Concurrent burst of unknown device IDs from a second source is capped
			// atomically at deviceMaxFailures without touching VerifyDeviceSecret.
			verifyCalls.Store(0)
			admittedFails.Store(0)
			lockedOut.Store(0)
			startUnknown := make(chan struct{})
			for i := range burst {
				wg.Go(func() {
					req := deviceRequest("unknown-burst-"+strconv.Itoa(i), "wrong-unknown-"+strconv.Itoa(i))
					req.RemoteAddr = "198.51.100.42:12345"
					<-startUnknown
					_, _, ok, retryAfter := srv.deviceAuthFromRequest(req)
					switch {
					case ok:
						authed.Add(1)
					case retryAfter > 0:
						lockedOut.Add(1)
					case retryAfter == 0:
						admittedFails.Add(1)
					default:
						busyCount.Add(1)
					}
				})
			}
			close(startUnknown)
			wg.Wait()

			if got := verifyCalls.Load(); got != 0 {
				t.Fatalf("unknown burst called VerifyDeviceSecret %d time(s), want 0", got)
			}
			if got := admittedFails.Load(); got != deviceMaxFailures {
				t.Fatalf("unknown burst admitted failures = %d, want %d", got, deviceMaxFailures)
			}
			if got := lockedOut.Load(); got != burst-deviceMaxFailures {
				t.Fatalf("unknown burst lockouts = %d, want %d", got, burst-deviceMaxFailures)
			}

			if tc.shared {
				// Warm the verified-secret cache first, then prove a shared lockout store
				// outage still fails closed with retryAfterKDFBusy (503), never 200/429/401.
				warmReq := deviceRequest(deviceID, deviceSecret)
				warmReq.RemoteAddr = "198.51.100.88:9999"
				if _, _, ok, retryAfter := srv.deviceAuthFromRequest(warmReq); !ok || retryAfter != 0 {
					t.Fatalf("warm valid auth before outage: ok=%v retryAfter=%v", ok, retryAfter)
				}
				if err := srv.globalStore.Close(); err != nil {
					t.Fatalf("close globalStore: %v", err)
				}
				req := deviceRequest(deviceID, deviceSecret)
				req.RemoteAddr = "198.51.100.88:9999"
				if _, _, ok, retryAfter := srv.deviceAuthFromRequest(req); ok || retryAfter != retryAfterKDFBusy {
					t.Fatalf("lockout store outage: ok=%v retryAfter=%v, want ok=false retryAfterKDFBusy", ok, retryAfter)
				}
			}
		})
	}
}

// TestDeviceAuthValidBurstSharedSourceNoLockoutOrWrites proves that 20+
// concurrent valid requests from distinct paired devices behind ONE shared IPv4
// NAT and behind ONE shared IPv6 /64 across 2 API replicas all authenticate
// with zero 429s, and that steady-state repeat requests perform zero
// security_windows writes and zero VerifyDeviceSecret calls while still
// immediately invalidating on secret rotation.
func TestDeviceAuthValidBurstSharedSourceNoLockoutOrWrites(t *testing.T) {
	for _, shared := range []bool{false, true} {
		name := "in-memory"
		if shared {
			name = "shared-state-two-replicas"
		}
		t.Run(name, func(t *testing.T) {
			var a, b *Server
			if shared {
				if dbbackend.Postgres() {
					a, b = sharedPair(t)
				} else {
					a = newTestServer(t)
					b = replicaOf(t, a)
					a.UseSharedState(a.globalStore)
					b.UseSharedState(a.globalStore)
				}
			} else {
				a = newTestServer(t)
				b = a
			}
			userID := a.mustBootstrapUserID(t)
			const numDevices = 20
			type cred struct {
				id, secret string
			}
			creds := make([]cred, numDevices)
			for i := range numDevices {
				id, sec := pairNativeDevice(t, a, userID, fmt.Sprintf("nat-dev-%02d", i))
				creds[i] = cred{id: id, secret: sec}
				if b != a {
					// Populate replica B's in-memory device index hint without touching auth.
					b.userMu.Lock()
					b.deviceIndex[id] = userID
					b.userMu.Unlock()
				}
			}

			var verifyCalls atomic.Int64
			prevVerify := verifyDeviceSecret
			verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
				verifyCalls.Add(1)
				return prevVerify(ctx, encoded, candidate)
			}
			t.Cleanup(func() { verifyDeviceSecret = prevVerify })

			runWave := func(label string, addrFor func(int) string, replicaFor func(int) *Server) []time.Duration {
				start := make(chan struct{})
				var wg sync.WaitGroup
				var okCount, rateLimited, failed atomic.Int64
				latencies := make([]time.Duration, numDevices)
				for i := range numDevices {
					wg.Go(func() {
						req := deviceRequest(creds[i].id, creds[i].secret)
						req.RemoteAddr = addrFor(i)
						srv := replicaFor(i)
						<-start
						t0 := time.Now()
						gotUser, _, ok, retryAfter := srv.deviceAuthFromRequest(req)
						latencies[i] = time.Since(t0)
						switch {
						case ok && gotUser == userID && retryAfter == 0:
							okCount.Add(1)
						case retryAfter > 0:
							rateLimited.Add(1)
						default:
							failed.Add(1)
						}
					})
				}
				close(start)
				wg.Wait()
				if got := rateLimited.Load(); got != 0 {
					t.Fatalf("%s: got %d 429 lockout(s), want 0", label, got)
				}
				if got := okCount.Load(); got != numDevices {
					t.Fatalf("%s: authenticated %d/%d (failed=%d)", label, got, numDevices, failed.Load())
				}
				return latencies
			}

			// 1. Cold wave behind ONE shared IPv4 NAT across replicas A and B.
			runWave("ipv4-cold", func(int) string { return "198.51.100.10:4444" }, func(i int) *Server {
				if i%2 == 0 {
					return a
				}
				return b
			})
			// Also warm the other replica for each device so both caches are warm.
			runWave("ipv4-warm-other-replica", func(int) string { return "198.51.100.10:4444" }, func(i int) *Server {
				if i%2 == 0 {
					return b
				}
				return a
			})

			// 2. Steady-state wave behind ONE IPv4 AND behind ONE IPv6 /64:
			// must perform ZERO VerifyDeviceSecret calls and ZERO security_windows writes.
			var stateDB *sql.DB
			var beforeRows int
			if shared {
				dbPath := filepath.Join(a.stateDir, "state.db")
				var err error
				if dbbackend.Postgres() {
					stateDB, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: state.Kind})
				} else {
					stateDB, err = dbbackend.OpenSQLiteFile(dbPath, "_pragma=busy_timeout(5000)")
				}
				if err != nil {
					t.Fatalf("open state db: %v", err)
				}
				defer stateDB.Close()
				if _, err := stateDB.Exec(`DELETE FROM security_windows`); err != nil {
					t.Fatalf("clear security_windows: %v", err)
				}
				if err := stateDB.QueryRow(`SELECT count(*) FROM security_windows`).Scan(&beforeRows); err != nil {
					t.Fatalf("count security_windows: %v", err)
				}
			}

			verifyCalls.Store(0)
			ipv4Lat := runWave("ipv4-steady", func(int) string { return "198.51.100.10:5555" }, func(i int) *Server {
				if i%2 == 0 {
					return a
				}
				return b
			})
			ipv6Lat := runWave("ipv6-slash64-steady", func(i int) string {
				return fmt.Sprintf("[2001:db8:abcd:1234::%x]:6666", i+1)
			}, func(i int) *Server {
				if i%2 == 0 {
					return a
				}
				return b
			})

			// 20 concurrent steady-state requests from ONE SINGLE paired device must also succeed with 0 429s.
			{
				start := make(chan struct{})
				var wg sync.WaitGroup
				var singleOK atomic.Int64
				for i := range numDevices {
					wg.Go(func() {
						req := deviceRequest(creds[0].id, creds[0].secret)
						req.RemoteAddr = "198.51.100.10:7777"
						srv := a
						if i%2 == 1 {
							srv = b
						}
						<-start
						if _, _, ok, wait := srv.deviceAuthFromRequest(req); ok && wait == 0 {
							singleOK.Add(1)
						}
					})
				}
				close(start)
				wg.Wait()
				if got := singleOK.Load(); got != numDevices {
					t.Fatalf("single-device steady burst authenticated %d/%d", got, numDevices)
				}
			}

			if got := verifyCalls.Load(); got != 0 {
				t.Fatalf("steady-state valid waves called VerifyDeviceSecret %d time(s), want 0", got)
			}
			if shared {
				var afterRows int
				if err := stateDB.QueryRow(`SELECT count(*) FROM security_windows`).Scan(&afterRows); err != nil {
					t.Fatalf("count security_windows after steady waves: %v", err)
				}
				if afterRows != beforeRows {
					t.Fatalf("steady-state valid waves wrote %d security_windows row(s), want 0", afterRows-beforeRows)
				}
			}

			allLat := append(ipv4Lat, ipv6Lat...)
			slices.Sort(allLat)
			p50 := allLat[len(allLat)/2]
			p95 := allLat[(len(allLat)*95)/100]
			p99 := allLat[(len(allLat)*99)/100]
			t.Logf("%s steady-state valid auth (40 reqs, 0 security_windows writes): p50=%v p95=%v p99=%v", name, p50, p95, p99)

			// 3. Secret rotation in DB immediately invalidates the cache on both replicas.
			store, err := a.userStore(userID)
			if err != nil {
				t.Fatalf("userStore: %v", err)
			}
			dev, okDev, err := store.GetNativeDevice(creds[0].id)
			if err != nil || !okDev {
				t.Fatalf("GetNativeDevice: ok=%v err=%v", okDev, err)
			}
			newSecret := "rotated-secret-value-for-device-0"
			dev.SecretHash = users.HashDeviceSecret(newSecret)
			if err := store.UpsertNativeDevice(dev); err != nil {
				t.Fatalf("UpsertNativeDevice(rotated): %v", err)
			}
			oldReq := deviceRequest(creds[0].id, creds[0].secret)
			oldReq.RemoteAddr = "198.51.100.10:8888"
			if _, _, ok, _ := a.deviceAuthFromRequest(oldReq); ok {
				t.Fatal("rotated old secret still authenticated on replica A")
			}
			if _, _, ok, _ := b.deviceAuthFromRequest(oldReq); ok {
				t.Fatal("rotated old secret still authenticated on replica B")
			}
			newReq := deviceRequest(creds[0].id, newSecret)
			newReq.RemoteAddr = "198.51.100.10:8888"
			if _, _, ok, wait := a.deviceAuthFromRequest(newReq); !ok || wait != 0 {
				t.Fatalf("rotated new secret on A: ok=%v wait=%v", ok, wait)
			}
			if _, _, ok, wait := b.deviceAuthFromRequest(newReq); !ok || wait != 0 {
				t.Fatalf("rotated new secret on B: ok=%v wait=%v", ok, wait)
			}
		})
	}
}

// TestDeviceAuthSameSourceAttackerVictimIsolation proves that an attacker
// flooding unknown device IDs from the same IPv4 NAT or IPv6 /64 hits 429
// without denying a victim's valid paired device on that exact same source,
// and cannot distinguish known vs unknown device IDs via 401 vs 429 once
// locked out.
func TestDeviceAuthSameSourceAttackerVictimIsolation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		attackerIP string
		victimIP   string
	}{
		{name: "shared-ipv4-nat", attackerIP: "203.0.113.10:1111", victimIP: "203.0.113.10:2222"},
		{name: "shared-ipv6-slash64", attackerIP: "[2001:db8:feed:cafe::1]:1111", victimIP: "[2001:db8:feed:cafe::2]:2222"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a, b *Server
			if dbbackend.Postgres() {
				a, b = sharedPair(t)
			} else {
				a = newTestServer(t)
				b = replicaOf(t, a)
				a.UseSharedState(a.globalStore)
				b.UseSharedState(a.globalStore)
			}
			shareLimiterKey(a, b)
			userID := a.mustBootstrapUserID(t)
			victimID, victimSecret := pairNativeDevice(t, a, userID, "victim-phone")
			b.userMu.Lock()
			b.deviceIndex[victimID] = userID
			b.userMu.Unlock()

			// Attacker floods 20 unknown device IDs across both replicas from the shared source.
			var lockedOut atomic.Int64
			for i := range deviceMaxFailures + 5 {
				req := deviceRequest(fmt.Sprintf("attacker-unknown-%d", i), "bad")
				req.RemoteAddr = tc.attackerIP
				srv := a
				if i%2 == 1 {
					srv = b
				}
				_, _, ok, wait := srv.deviceAuthFromRequest(req)
				if ok {
					t.Fatal("unknown device authenticated")
				}
				if wait > 0 {
					lockedOut.Add(1)
				}
			}
			if got := lockedOut.Load(); got != 5 {
				t.Fatalf("attacker unknown-ID 429 count = %d, want 5", got)
			}

			// Victim's valid paired device on the EXACT same IPv4 / IPv6 /64 authenticates
			// cleanly on both cold and warm replicas.
			for _, srv := range []*Server{a, b, a, b} {
				req := deviceRequest(victimID, victimSecret)
				req.RemoteAddr = tc.victimIP
				gotUser, _, ok, wait := srv.deviceAuthFromRequest(req)
				if !ok || wait != 0 || gotUser != userID {
					t.Fatalf("victim valid auth behind locked NAT: user=%q ok=%v wait=%v", gotUser, ok, wait)
				}
			}

			// Attacker probing victimID with a wrong secret from the locked NAT gets 429
			// (same status as unknown IDs, closing the 401-vs-429 existence oracle).
			probe := deviceRequest(victimID, "wrong-guess")
			probe.RemoteAddr = tc.attackerIP
			if _, _, ok, wait := a.deviceAuthFromRequest(probe); ok || wait <= 0 {
				t.Fatalf("locked attacker probing known ID with wrong secret: ok=%v wait=%v, want ok=false wait>0", ok, wait)
			}
		})
	}
}

// TestDeviceAuthRemoteAttackerAndTwoReplicaWrongBurst proves that:
//  1. A concurrent wrong-secret burst of 20 guesses against victimDevID from
//     attackerIP across 2 shared-state replicas calls VerifyDeviceSecret at most
//     deviceMaxFailures (10) times, refuses the rest with 429, and locks out
//     (attackerIP, victimDevID) on both replicas.
//  2. Victim on victimIP authenticates victimDevID 200 cleanly on both replicas.
func TestDeviceAuthRemoteAttackerAndTwoReplicaWrongBurst(t *testing.T) {
	var a, b *Server
	if dbbackend.Postgres() {
		a, b = sharedPair(t)
	} else {
		a = newTestServer(t)
		b = replicaOf(t, a)
		a.UseSharedState(a.globalStore)
		b.UseSharedState(a.globalStore)
	}
	shareLimiterKey(a, b)
	userID := a.mustBootstrapUserID(t)
	victimID, victimSecret := pairNativeDevice(t, a, userID, "victim-remote")
	b.userMu.Lock()
	b.deviceIndex[victimID] = userID
	b.userMu.Unlock()

	// Warm victim's valid secret on replica A so we also prove cache hits do not
	// weaken wrong-secret rejection or bypass lockouts.
	warm := deviceRequest(victimID, victimSecret)
	warm.RemoteAddr = "198.51.100.200:4444"
	if _, _, ok, wait := a.deviceAuthFromRequest(warm); !ok || wait != 0 {
		t.Fatalf("initial victim auth: ok=%v wait=%v", ok, wait)
	}

	var verifyCalls atomic.Int64
	prevVerify := verifyDeviceSecret
	verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
		verifyCalls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return prevVerify(ctx, encoded, candidate)
	}
	t.Cleanup(func() { verifyDeviceSecret = prevVerify })

	const burst = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	var authed, admittedFails, lockedOut, busy atomic.Int64
	for i := range burst {
		wg.Go(func() {
			req := deviceRequest(victimID, fmt.Sprintf("remote-wrong-%d", i))
			req.RemoteAddr = "203.0.113.99:5555"
			srv := a
			if i%2 == 1 {
				srv = b
			}
			<-start
			_, _, ok, wait := srv.deviceAuthFromRequest(req)
			switch {
			case ok:
				authed.Add(1)
			case wait == retryAfterKDFBusy:
				busy.Add(1)
			case wait > 0:
				lockedOut.Add(1)
			default:
				admittedFails.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()

	if got := authed.Load(); got != 0 {
		t.Fatalf("remote wrong burst authenticated %d, want 0", got)
	}
	if got := busy.Load(); got != 0 {
		t.Fatalf("remote wrong burst busy = %d, want 0", got)
	}
	if got := verifyCalls.Load(); got != deviceMaxFailures {
		t.Fatalf("VerifyDeviceSecret calls across 2 replicas = %d, want %d", got, deviceMaxFailures)
	}
	if got := admittedFails.Load(); got != deviceMaxFailures {
		t.Fatalf("admitted 401 failures = %d, want %d", got, deviceMaxFailures)
	}
	if got := lockedOut.Load(); got != burst-deviceMaxFailures {
		t.Fatalf("pre-verification 429 lockouts = %d, want %d", got, burst-deviceMaxFailures)
	}

	// Even with the valid secret, attackerIP is now locked out on BOTH replicas.
	for _, srv := range []*Server{a, b} {
		req := deviceRequest(victimID, victimSecret)
		req.RemoteAddr = "203.0.113.99:5555"
		if _, _, ok, wait := srv.deviceAuthFromRequest(req); ok || wait <= 0 {
			t.Fatalf("attackerIP with valid secret after lockout: ok=%v wait=%v, want ok=false wait>0", ok, wait)
		}
	}

	// Victim on victimIP still authenticates cleanly on BOTH replicas.
	for _, srv := range []*Server{a, b} {
		req := deviceRequest(victimID, victimSecret)
		req.RemoteAddr = "198.51.100.200:4444"
		if gotUser, _, ok, wait := srv.deviceAuthFromRequest(req); !ok || wait != 0 || gotUser != userID {
			t.Fatalf("victimIP after remote attacker lockout: user=%q ok=%v wait=%v", gotUser, ok, wait)
		}
	}
}

// TestDeviceAuthKnownDeviceSameSourceBoundedCooldownRecovery proves that a
// known paired device's per-(source, deviceID) failure lockout uses a short,
// bounded 60-second cooldown (shared uniformly with unknown device IDs so
// Retry-After never leaks device-ID existence), enforces cache-after-lockout
// ordering during cooldown, recovers automatically once the 60s cooldown
// elapses, and caps a fresh brute-force burst at deviceMaxFailures again — in
// both in-memory and shared-state modes.
func TestDeviceAuthKnownDeviceSameSourceBoundedCooldownRecovery(t *testing.T) {
	if deviceLockoutFor > 60*time.Second {
		t.Fatalf("deviceLockoutFor = %v, want <= 60s", deviceLockoutFor)
	}
	maxRetrySec := int(deviceLockoutFor.Seconds())

	parseRetryAfter := func(t *testing.T, rec *httptest.ResponseRecorder) int {
		t.Helper()
		raw := rec.Header().Get("Retry-After")
		if raw == "" {
			t.Fatal("missing Retry-After header on 429 response")
		}
		sec, err := strconv.Atoi(raw)
		if err != nil {
			t.Fatalf("parse Retry-After=%q: %v", raw, err)
		}
		return sec
	}

	t.Run("in-memory", func(t *testing.T) {
		srv := newTestServer(t)
		userID := srv.mustBootstrapUserID(t)
		deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "victim-bounded-mem")

		now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
		srv.deviceLockout.now = func() time.Time { return now }

		const sharedSource = "198.51.100.77:43210"

		// Warm the verified-secret cache on the victim device so we prove the
		// known-device lockout is checked strictly BEFORE the cache.
		warmReq := deviceRequest(deviceID, deviceSecret)
		warmReq.RemoteAddr = sharedSource
		warmRec := httptest.NewRecorder()
		srv.routes().ServeHTTP(warmRec, warmReq)
		if warmRec.Code != http.StatusOK {
			t.Fatalf("warm valid auth status = %d, want 200", warmRec.Code)
		}

		var verifyCalls atomic.Int64
		prevVerify := verifyDeviceSecret
		verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
			verifyCalls.Add(1)
			return prevVerify(ctx, encoded, candidate)
		}
		t.Cleanup(func() { verifyDeviceSecret = prevVerify })

		// 1. Same-source attacker sends deviceMaxFailures (10) wrong secrets.
		for i := range deviceMaxFailures {
			req := deviceRequest(deviceID, fmt.Sprintf("wrong-%d", i))
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("wrong attempt %d: status = %d, want 401", i+1, rec.Code)
			}
		}
		// 11th wrong guess -> 429, Retry-After <= 60, VerifyDeviceSecret <= 10.
		overReq := deviceRequest(deviceID, "wrong-over")
		overReq.RemoteAddr = sharedSource
		overRec := httptest.NewRecorder()
		srv.routes().ServeHTTP(overRec, overReq)
		if overRec.Code != http.StatusTooManyRequests {
			t.Fatalf("11th wrong guess status = %d, want 429", overRec.Code)
		}
		if sec := parseRetryAfter(t, overRec); sec < 1 || sec > maxRetrySec {
			t.Fatalf("known-device 11th wrong Retry-After = %ds, want in [1, %d]", sec, maxRetrySec)
		}
		if got := verifyCalls.Load(); got != deviceMaxFailures {
			t.Fatalf("VerifyDeviceSecret calls = %d, want %d", got, deviceMaxFailures)
		}

		// 2. Victim's valid device (even with warm cache!) is temporarily held
		// during the bounded cooldown (cache-after-lockout ordering).
		heldReq := deviceRequest(deviceID, deviceSecret)
		heldReq.RemoteAddr = sharedSource
		heldRec := httptest.NewRecorder()
		srv.routes().ServeHTTP(heldRec, heldReq)
		if heldRec.Code != http.StatusTooManyRequests {
			t.Fatalf("victim valid request during cooldown status = %d, want 429", heldRec.Code)
		}
		if sec := parseRetryAfter(t, heldRec); sec < 1 || sec > maxRetrySec {
			t.Fatalf("victim cooldown Retry-After = %ds, want in [1, %d]", sec, maxRetrySec)
		}

		// 3. Advance clock past the bounded 60s cooldown: victim immediately
		// authenticates 200 OK.
		now = now.Add(deviceLockoutFor + time.Second)

		okReq := deviceRequest(deviceID, deviceSecret)
		okReq.RemoteAddr = sharedSource
		okRec := httptest.NewRecorder()
		srv.routes().ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("victim valid request after 60s cooldown status = %d, want 200", okRec.Code)
		}

		// Fresh brute-force burst after cooldown recovery is again capped at 10.
		verifyCalls.Store(0)
		for i := range deviceMaxFailures + 3 {
			req := deviceRequest(deviceID, fmt.Sprintf("fresh-wrong-%d", i))
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if i < deviceMaxFailures {
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("fresh burst %d: status = %d, want 401", i+1, rec.Code)
				}
			} else {
				if rec.Code != http.StatusTooManyRequests {
					t.Fatalf("fresh burst %d: status = %d, want 429", i+1, rec.Code)
				}
				if sec := parseRetryAfter(t, rec); sec < 1 || sec > maxRetrySec {
					t.Fatalf("fresh burst %d Retry-After = %ds, want in [1, %d]", i+1, sec, maxRetrySec)
				}
			}
		}
		if got := verifyCalls.Load(); got != deviceMaxFailures {
			t.Fatalf("fresh burst VerifyDeviceSecret calls = %d, want %d", got, deviceMaxFailures)
		}
	})

	t.Run("shared-state", func(t *testing.T) {
		var a, b *Server
		if dbbackend.Postgres() {
			a, b = sharedPair(t)
		} else {
			a = newTestServer(t)
			b = replicaOf(t, a)
			a.UseSharedState(a.globalStore)
			b.UseSharedState(a.globalStore)
		}
		shareLimiterKey(a, b)
		userID := a.mustBootstrapUserID(t)
		deviceID, deviceSecret := pairNativeDevice(t, a, userID, "victim-bounded-shared")
		b.userMu.Lock()
		b.deviceIndex[deviceID] = userID
		b.userMu.Unlock()

		const sharedSource = "198.51.100.88:54321"

		// Warm verified-secret cache on both replicas to prove cache-after-lockout.
		for _, srv := range []*Server{a, b} {
			req := deviceRequest(deviceID, deviceSecret)
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("warm valid auth status = %d, want 200", rec.Code)
			}
		}

		var verifyCalls atomic.Int64
		prevVerify := verifyDeviceSecret
		verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
			verifyCalls.Add(1)
			return prevVerify(ctx, encoded, candidate)
		}
		t.Cleanup(func() { verifyDeviceSecret = prevVerify })

		// 1. Same-source attacker sends 10 wrong secrets across replicas A and B.
		for i := range deviceMaxFailures {
			req := deviceRequest(deviceID, fmt.Sprintf("shared-wrong-%d", i))
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv := a
			if i%2 == 1 {
				srv = b
			}
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("shared wrong attempt %d: status = %d, want 401", i+1, rec.Code)
			}
		}
		// 11th wrong guess -> 429, Retry-After <= 60, VerifyDeviceSecret <= 10.
		overReq := deviceRequest(deviceID, "shared-wrong-over")
		overReq.RemoteAddr = sharedSource
		overRec := httptest.NewRecorder()
		b.routes().ServeHTTP(overRec, overReq)
		if overRec.Code != http.StatusTooManyRequests {
			t.Fatalf("shared 11th wrong guess status = %d, want 429", overRec.Code)
		}
		if sec := parseRetryAfter(t, overRec); sec < 1 || sec > maxRetrySec {
			t.Fatalf("shared known-device Retry-After = %ds, want in [1, %d]", sec, maxRetrySec)
		}
		if got := verifyCalls.Load(); got != deviceMaxFailures {
			t.Fatalf("shared VerifyDeviceSecret calls = %d, want %d", got, deviceMaxFailures)
		}

		// 2. Victim's warm-cached valid device is held on BOTH replicas during cooldown.
		for _, srv := range []*Server{a, b} {
			req := deviceRequest(deviceID, deviceSecret)
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("shared victim during cooldown status = %d, want 429", rec.Code)
			}
			if sec := parseRetryAfter(t, rec); sec < 1 || sec > maxRetrySec {
				t.Fatalf("shared victim cooldown Retry-After = %ds, want in [1, %d]", sec, maxRetrySec)
			}
		}

		// 3. Advance the shared window past the 60s cooldown in security_windows
		// (keeping the row in place so TakeAttempt's expiry reset path is exercised).
		dbPath := filepath.Join(a.stateDir, "state.db")
		var stateDB *sql.DB
		var err error
		if dbbackend.Postgres() {
			stateDB, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: state.Kind})
		} else {
			stateDB, err = dbbackend.OpenSQLiteFile(dbPath, "_pragma=busy_timeout(5000)")
		}
		if err != nil {
			t.Fatalf("open state.db: %v", err)
		}
		defer func() { _ = stateDB.Close() }()
		probeReq := deviceRequest(deviceID, deviceSecret)
		probeReq.RemoteAddr = sharedSource
		knownStoredKey := sharedKey(a.deviceLockout.name, a.deviceKnownLockoutKey(probeReq, deviceID))
		shiftMs := (deviceLockoutFor + time.Second).Milliseconds()
		res, err := stateDB.Exec(`UPDATE security_windows SET expires_at = expires_at - ? WHERE key = ?`, shiftMs, knownStoredKey)
		if err != nil {
			t.Fatalf("advance known-device security_window: %v", err)
		}
		if rows, _ := res.RowsAffected(); rows != 1 {
			t.Fatalf("expected 1 known-device security_windows row to advance, got %d", rows)
		}

		// Victim immediately authenticates 200 OK on BOTH replicas.
		for _, srv := range []*Server{a, b} {
			req := deviceRequest(deviceID, deviceSecret)
			req.RemoteAddr = sharedSource
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("shared victim after 60s cooldown status = %d, want 200", rec.Code)
			}
		}

		// Fresh concurrent brute-force burst across both replicas is again capped at 10.
		verifyCalls.Store(0)
		const freshBurst = 15
		start := make(chan struct{})
		var wg sync.WaitGroup
		var got401, got429, badRetry atomic.Int64
		for i := range freshBurst {
			wg.Go(func() {
				req := deviceRequest(deviceID, fmt.Sprintf("shared-fresh-wrong-%d", i))
				req.RemoteAddr = sharedSource
				rec := httptest.NewRecorder()
				srv := a
				if i%2 == 1 {
					srv = b
				}
				<-start
				srv.routes().ServeHTTP(rec, req)
				switch rec.Code {
				case http.StatusUnauthorized:
					got401.Add(1)
				case http.StatusTooManyRequests:
					got429.Add(1)
					sec, err := strconv.Atoi(rec.Header().Get("Retry-After"))
					if err != nil || sec < 1 || sec > maxRetrySec {
						badRetry.Add(1)
					}
				}
			})
		}
		close(start)
		wg.Wait()

		if got := verifyCalls.Load(); got != deviceMaxFailures {
			t.Fatalf("shared fresh burst VerifyDeviceSecret calls = %d, want %d", got, deviceMaxFailures)
		}
		if got := got401.Load(); got != deviceMaxFailures {
			t.Fatalf("shared fresh burst 401 count = %d, want %d", got, deviceMaxFailures)
		}
		if got := got429.Load(); got != freshBurst-deviceMaxFailures {
			t.Fatalf("shared fresh burst 429 count = %d, want %d", got, freshBurst-deviceMaxFailures)
		}
		if got := badRetry.Load(); got != 0 {
			t.Fatalf("shared fresh burst had %d 429s with Retry-After outside [1, %d]", got, maxRetrySec)
		}
	})
}

// TestDeviceAuthColdCacheValidBurstNoLockout verifies that single-flight
// coalescing per (deviceID, live SecretHash, keyed digest) lets a cold-cache
// burst of > deviceMaxFailures concurrent valid requests (fresh replica,
// restart, eviction, or post-rotation) succeed with 200 OK, zero 429s, and a
// single VerifyDeviceSecret call, while preserving strict failure-budget
// enforcement for both identical and distinct wrong-secret bursts and
// protecting valid followers from a cancelled leader context.
func TestDeviceAuthColdCacheValidBurstNoLockout(t *testing.T) {
	maxRetrySec := int(deviceLockoutFor.Seconds())

	waitForInflightWaiters := func(t *testing.T, srv *Server, want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			srv.deviceSecretCache.flightMu.Lock()
			total := 0
			for _, f := range srv.deviceSecretCache.inflight {
				total += f.waiters
			}
			srv.deviceSecretCache.flightMu.Unlock()
			if total >= want {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %d coalesced single-flight follower(s)", want)
	}

	for _, tc := range []struct {
		name   string
		shared bool
	}{
		{name: "in-memory", shared: false},
		{name: "shared-state", shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer(t)
			if tc.shared {
				srv.UseSharedState(srv.globalStore)
			}
			userID := srv.mustBootstrapUserID(t)
			deviceID, deviceSecret := pairNativeDevice(t, srv, userID, "device-cold-valid")
			handler := srv.routes()

			const burst = 20
			const clientIP = "198.51.100.120:4444"

			prevVerify := verifyDeviceSecret
			t.Cleanup(func() { verifyDeviceSecret = prevVerify })

			// 1. Fresh cold cache: 20 concurrent valid requests -> 20x 200, 0x 429, 1 KDF call.
			runValidBurst := func(t *testing.T, secret string) {
				t.Helper()
				var verifyCalls atomic.Int64
				releaseVerify := make(chan struct{})
				verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
					verifyCalls.Add(1)
					<-releaseVerify
					return prevVerify(ctx, encoded, candidate)
				}
				start := make(chan struct{})
				var wg sync.WaitGroup
				var got200, got429, gotOther atomic.Int64
				for range burst {
					wg.Go(func() {
						req := deviceRequest(deviceID, secret)
						req.RemoteAddr = clientIP
						rec := httptest.NewRecorder()
						<-start
						handler.ServeHTTP(rec, req)
						switch rec.Code {
						case http.StatusOK:
							got200.Add(1)
						case http.StatusTooManyRequests:
							got429.Add(1)
						default:
							gotOther.Add(1)
						}
					})
				}
				close(start)
				waitForInflightWaiters(t, srv, burst-1)
				close(releaseVerify)
				wg.Wait()
				if got200.Load() != burst || got429.Load() != 0 || gotOther.Load() != 0 {
					t.Fatalf("cold-cache valid burst: 200=%d 429=%d other=%d, want %d/0/0",
						got200.Load(), got429.Load(), gotOther.Load(), burst)
				}
				if got := verifyCalls.Load(); got != 1 {
					t.Fatalf("cold-cache valid burst called VerifyDeviceSecret %d time(s), want 1", got)
				}
			}
			runValidBurst(t, deviceSecret)

			// 2. Post-rotation cold burst: rotate stored secret hash so warm cache entry
			// is stale; 20 concurrent valid requests with the new secret -> 20x 200, 1 KDF call.
			store, err := srv.userStore(userID)
			if err != nil {
				t.Fatalf("userStore: %v", err)
			}
			dev, okDev, err := store.GetNativeDevice(deviceID)
			if err != nil || !okDev {
				t.Fatalf("GetNativeDevice: ok=%v err=%v", okDev, err)
			}
			rotatedSecret := "rotated-valid-secret-0123456789abcdef"
			rotatedHash := users.HashDeviceSecret(rotatedSecret)
			dev.SecretHash = rotatedHash
			if err := store.UpsertNativeDevice(dev); err != nil {
				t.Fatalf("UpsertNativeDevice(rotated): %v", err)
			}
			runValidBurst(t, rotatedSecret)

			// 3. Cancelled leader must not abort coalesced valid followers.
			srv.deviceSecretCache.delete(deviceID)
			var verifyCalls atomic.Int64
			leaderEntered := make(chan struct{})
			releaseVerify := make(chan struct{})
			var enterOnce sync.Once
			verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
				verifyCalls.Add(1)
				enterOnce.Do(func() { close(leaderEntered) })
				<-releaseVerify
				return prevVerify(ctx, encoded, candidate)
			}

			leaderCtx, cancelLeader := context.WithCancel(t.Context())
			leaderReq := deviceRequest(deviceID, rotatedSecret).WithContext(leaderCtx)
			leaderReq.RemoteAddr = clientIP
			leaderDone := make(chan int, 1)
			go func() {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, leaderReq)
				leaderDone <- rec.Code
			}()
			<-leaderEntered

			const followers = 5
			var followerWG sync.WaitGroup
			var follower200 atomic.Int64
			for range followers {
				followerWG.Go(func() {
					req := deviceRequest(deviceID, rotatedSecret)
					req.RemoteAddr = clientIP
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					if rec.Code == http.StatusOK {
						follower200.Add(1)
					}
				})
			}
			waitForInflightWaiters(t, srv, followers)
			cancelLeader()
			close(releaseVerify)
			followerWG.Wait()
			<-leaderDone
			if got := follower200.Load(); got != followers {
				t.Fatalf("followers succeeding despite cancelled leader = %d, want %d", got, followers)
			}
			if got := verifyCalls.Load(); got != 1 {
				t.Fatalf("cancelled-leader flight called VerifyDeviceSecret %d time(s), want 1", got)
			}

			// 4. 20 concurrent IDENTICAL wrong secrets: 1 KDF call, 10x 401 + 10x 429 (Retry-After <= 60).
			verifyCalls.Store(0)
			releaseWrong := make(chan struct{})
			verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
				verifyCalls.Add(1)
				<-releaseWrong
				return prevVerify(ctx, encoded, candidate)
			}
			const wrongIP = "198.51.100.121:4444"
			startWrong := make(chan struct{})
			var wrongWG sync.WaitGroup
			var got401, got429, gotOther, badRetry atomic.Int64
			for range burst {
				wrongWG.Go(func() {
					req := deviceRequest(deviceID, "identical-wrong-secret")
					req.RemoteAddr = wrongIP
					rec := httptest.NewRecorder()
					<-startWrong
					handler.ServeHTTP(rec, req)
					switch rec.Code {
					case http.StatusUnauthorized:
						got401.Add(1)
					case http.StatusTooManyRequests:
						got429.Add(1)
						sec, err := strconv.Atoi(rec.Header().Get("Retry-After"))
						if err != nil || sec < 1 || sec > maxRetrySec {
							badRetry.Add(1)
						}
					default:
						gotOther.Add(1)
					}
				})
			}
			close(startWrong)
			waitForInflightWaiters(t, srv, burst-1)
			close(releaseWrong)
			wrongWG.Wait()
			if got := verifyCalls.Load(); got != 1 {
				t.Fatalf("identical wrong burst called VerifyDeviceSecret %d time(s), want 1", got)
			}
			if got401.Load() != deviceMaxFailures || got429.Load() != burst-deviceMaxFailures || gotOther.Load() != 0 {
				t.Fatalf("identical wrong burst: 401=%d 429=%d other=%d, want %d/%d/0",
					got401.Load(), got429.Load(), gotOther.Load(), deviceMaxFailures, burst-deviceMaxFailures)
			}
			if badRetry.Load() != 0 {
				t.Fatalf("identical wrong burst had %d 429s with Retry-After outside [1, %d]", badRetry.Load(), maxRetrySec)
			}
		})
	}

	t.Run("two-replica-cold-valid-burst", func(t *testing.T) {
		var a, b *Server
		if dbbackend.Postgres() {
			a, b = sharedPair(t)
		} else {
			a = newTestServer(t)
			b = replicaOf(t, a)
			a.UseSharedState(a.globalStore)
			b.UseSharedState(a.globalStore)
		}
		userID := a.mustBootstrapUserID(t)
		deviceID, deviceSecret := pairNativeDevice(t, a, userID, "device-2rep-cold")
		b.userMu.Lock()
		b.deviceIndex[deviceID] = userID
		b.userMu.Unlock()
		handlerA, handlerB := a.routes(), b.routes()

		var verifyCalls atomic.Int64
		releaseVerify := make(chan struct{})
		prevVerify := verifyDeviceSecret
		verifyDeviceSecret = func(ctx context.Context, encoded, candidate string) (bool, error) {
			verifyCalls.Add(1)
			<-releaseVerify
			return prevVerify(ctx, encoded, candidate)
		}
		t.Cleanup(func() { verifyDeviceSecret = prevVerify })

		const perReplica = 20
		start := make(chan struct{})
		var wg sync.WaitGroup
		var got200, got429, gotOther atomic.Int64
		for i := range perReplica * 2 {
			wg.Go(func() {
				h := handlerA
				if i%2 == 1 {
					h = handlerB
				}
				req := deviceRequest(deviceID, deviceSecret)
				req.RemoteAddr = "198.51.100.125:4444"
				rec := httptest.NewRecorder()
				<-start
				h.ServeHTTP(rec, req)
				switch rec.Code {
				case http.StatusOK:
					got200.Add(1)
				case http.StatusTooManyRequests:
					got429.Add(1)
				default:
					gotOther.Add(1)
				}
			})
		}
		close(start)
		waitForInflightWaiters(t, a, perReplica-1)
		waitForInflightWaiters(t, b, perReplica-1)
		close(releaseVerify)
		wg.Wait()

		if got200.Load() != perReplica*2 || got429.Load() != 0 || gotOther.Load() != 0 {
			t.Fatalf("two-replica cold valid burst: 200=%d 429=%d other=%d, want %d/0/0",
				got200.Load(), got429.Load(), gotOther.Load(), perReplica*2)
		}
		if got := verifyCalls.Load(); got != 2 {
			t.Fatalf("two-replica cold valid burst called VerifyDeviceSecret %d time(s), want 2 (1 per replica)", got)
		}
	})
}
