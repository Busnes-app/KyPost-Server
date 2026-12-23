//go:build linux

package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// anotherServer is a server on a's database that has just started, on a disk of its own
// with no account's directory: whatever it knows of phones comes from the database.
func anotherServer(t *testing.T, a *Server, db *sql.DB) *Server {
	t.Helper()
	b := replicaOf(t, a)
	if db != nil {
		b.useTenancy(db, staffOrg)
	}
	b.serverBaseURL, b.androidAssetLinks = a.serverBaseURL, a.androidAssetLinks
	a.UseSharedState(a.globalStore)
	b.UseSharedState(b.globalStore)
	if err := os.RemoveAll(b.usersStateDir()); err != nil {
		t.Fatal(err)
	}
	return b
}

func onCatalog(t *testing.T, statement string, args ...any) {
	t.Helper()
	tx, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// unlistAccount puts userID's phones back to before the shared list existed.
func unlistAccount(t *testing.T, s *Server, userID string) {
	t.Helper()
	schema, _, err := dbbackend.SchemaName(s.userStateDir(userID) + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	onCatalog(t, `DROP TRIGGER native_devices_owner ON `+dbbackend.QuoteIdent(schema)+`.native_devices`)
	onCatalog(t, `DELETE FROM kypost_catalog.devices WHERE schema=?`, schema)
	onCatalog(t, `UPDATE kypost_catalog.stores SET path=path WHERE schema=?`, schema)
}

func expectPhone(t *testing.T, s *Server, step string, p phone, code int, reason string) {
	t.Helper()
	if reason == "" && code != http.StatusOK { // an answer without a reason has no JSON code
		for _, path := range []string{"/api/pgp/bootstrap", "/api/client/version"} {
			rec := nativeDeviceRequest(s, http.MethodGet, path, p.id, p.secret, nil)
			if rec.Code != code || strings.Contains(rec.Body.String(), "device_revoked") || strings.Contains(rec.Body.String(), "session_expired") {
				t.Fatalf("%s: %s: %d %s, want %d", step, path, rec.Code, rec.Body, code)
			}
		}
		return
	}
	if got, why := phoneAnswer(t, s, p); got != code || why != reason {
		t.Fatalf("%s: %d %q, want %d %q", step, got, why, code, reason)
	}
}

// A phone signs in on one server and is known to every other at once; ended on one, it is
// refused on the others with its reason. The other server never saw the phone and has no
// account on its disk.
func TestPhoneIsKnownToEveryServer(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, a, db, "alice", orgA)
	feed := suiteFeed(t, idp)
	signedIn, expires, paired := signedInPhone(t, a, idp, "sid-1"), signedInPhone(t, a, idp, "sid-2"), signedInPhone(t, a, idp, "sid-3")
	for i, use := range []struct {
		p       phone
		end     func(*Server)
		code    int
		reason  string
		unknown bool // the row is gone: only the record of the ending is left
	}{
		{signedIn, func(s *Server) { backchannelLogout(t, s, idp, "alice", "sid-1", orgA, "") }, 401, "device_revoked", true},
		{expires, func(s *Server) { backchannelLogout(t, s, idp, "alice", "sid-2", orgA, "sign_in_again") }, 401, "session_expired", true},
		{paired, func(*Server) {
			feed.set(0, listed(orgA, "suspended", orgRow(t, db, orgA).Revision+1))
			if err := a.pollOrgs(t.Context(), time.Now()); err != nil {
				t.Fatal(err)
			}
		}, 403, "org_not_active", false},
	} {
		b := anotherServer(t, a, db)
		expectPhone(t, b, fmt.Sprint("used elsewhere ", i), use.p, 200, "")
		use.end(b)
		expectPhone(t, a, fmt.Sprint("ended elsewhere ", i), use.p, use.code, use.reason)
		c := anotherServer(t, a, db)
		expectPhone(t, c, fmt.Sprint("ended, on a server that never saw it ", i), use.p, use.code, use.reason)
		if use.unknown { // an unfinished list hides no reason either
			unlistAccount(t, a, alice.ID)
			expectPhone(t, c, fmt.Sprint("ended, list unfinished ", i), use.p, use.code, use.reason)
			if left, err := dbbackend.TrackDevices(t.Context(), c.usersStateDir(), true); left != 0 || err != nil {
				t.Fatal(left, err)
			}
		}
	}
}

// Until every account is listed an unknown phone is told to come back and spends no strike.
// One account that cannot be listed holds that up for an hour, not for good.
func TestUnfinishedDeviceListSaysTryAgain(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, a, db, "alice", orgA)
	bob := provisionMember(t, a, db, "bob", orgB)
	if _, err := a.userStore(bob.ID); err != nil {
		t.Fatal(err)
	}
	p := signedInPhone(t, a, idp, "sid-1")
	never := phone{"5e0dd0a5-0000-4000-8000-000000000001", "wrong"}
	b := anotherServer(t, a, db)
	expectPhone(t, b, "unknown phone", never, 401, "")
	unlistAccount(t, a, alice.ID)
	unlistAccount(t, a, bob.ID)
	for range deviceMaxFailures + 2 {
		expectPhone(t, b, "known phone, not listed", p, 503, "")
		expectPhone(t, b, "unknown phone, list unfinished", never, 503, "")
	}
	select {
	case <-b.trackDevices:
	default:
		t.Fatal("nobody was asked to finish the list")
	}
	schema, _, err := dbbackend.SchemaName(a.userStateDir(bob.ID) + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	damaged := dbbackend.QuoteIdent(schema) + `.native_devices`
	onCatalog(t, `ALTER TABLE `+damaged+` RENAME TO damaged`)
	for _, again := range []bool{true, false} {
		if left, err := dbbackend.TrackDevices(t.Context(), b.usersStateDir(), again); left != 1 || err != nil {
			t.Fatal("with one damaged account:", left, err)
		}
	}
	expectPhone(t, b, "listed phone, another account damaged", p, 200, "")
	expectPhone(t, b, "unknown phone, another account damaged", never, 503, "")
	onCatalog(t, `UPDATE kypost_catalog.devices_unlisted SET until=now()-interval '1 minute' WHERE schema=?`, schema)
	expectPhone(t, b, "unknown phone, an hour later", never, 401, "")
	if left, err := dbbackend.TrackDevices(t.Context(), b.usersStateDir(), true); left != 1 || err != nil {
		t.Fatal("no longer tried:", left, err)
	}
	expectPhone(t, b, "unknown phone after another try", never, 401, "")
	onCatalog(t, `ALTER TABLE `+dbbackend.QuoteIdent(schema)+`.damaged RENAME TO native_devices`)
	if left, err := dbbackend.TrackDevices(t.Context(), b.usersStateDir(), true); left != 0 || err != nil {
		t.Fatal("repaired:", left, err)
	}
}

// An unknown phone that costs no strike, because the list is unfinished, is limited by its
// address. A listed phone at the same address is not, one that was ended still hears why, and
// another address has its own limit.
func TestUnlistedPhonesAreLimitedByAddress(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, a, db, "alice", orgA)
	bob := provisionMember(t, a, db, "bob", orgB)
	if _, err := a.userStore(bob.ID); err != nil {
		t.Fatal(err)
	}
	listed, ended := signedInPhone(t, a, idp, "sid-1"), signedInPhone(t, a, idp, "sid-2")
	if err := a.recordRevokedNativeDevice(t.Context(), state.NativeDevice{DeviceID: ended.id, UserID: alice.ID, SecretHash: users.HashDeviceSecret(ended.secret)}); err != nil {
		t.Fatal(err)
	}
	store, err := a.userStore(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.RemoveNativeDevice(ended.id); err != nil || !ok {
		t.Fatal(ok, err)
	}
	unlistAccount(t, a, bob.ID)
	b := anotherServer(t, a, db)
	now := time.Now()
	b.deviceUnlistedLimiter.now = func() time.Time { return now }
	never := phone{"5e0dd0a5-0000-4000-8000-000000000001", "wrong"}
	from := func(p phone, addr string) *http.Request {
		r := deviceRequest(p.id, p.secret)
		r.RemoteAddr = addr + ":1"
		return r
	}
	ask := func(p phone, addr string) time.Duration {
		_, _, _, wait := b.deviceAuthFromRequest(from(p, addr))
		return wait
	}
	for range deviceUnlistedBurst {
		b.deviceUnlistedLimiter.allow(b.limiterAddr(from(never, "203.0.113.7")))
	}
	if wait := ask(never, "203.0.113.7"); wait != deviceUnlistedWait {
		t.Fatalf("over the limit: %v", wait)
	}
	if wait := ask(ended, "203.0.113.7"); wait != retryAfterDeviceRevoked {
		t.Fatalf("an ended phone at the same address: %v", wait)
	}
	if wait := ask(never, "203.0.113.8"); wait != retryAfterKDFBusy {
		t.Fatalf("another address: %v", wait)
	}
	if user, _, ok, wait := b.deviceAuthFromRequest(from(listed, "203.0.113.7")); !ok || user != alice.ID {
		t.Fatalf("a listed phone at the same address: %q %v %v", user, ok, wait)
	}
	now = now.Add(time.Second)
	if wait := ask(never, "203.0.113.7"); wait != retryAfterKDFBusy {
		t.Fatalf("a second later: %v", wait)
	}
}

// A pairing code made by one server is redeemed by another that never saw the account.
func TestPairingCodeIsRedeemedByAnyServer(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, _, db := multiSSOServer(t)
	owner := provisionMember(t, a, db, "pairs", orgA)
	store, err := a.userStore(owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	subscriber, err := store.GetOrCreateSubscriberID()
	if err != nil {
		t.Fatal(err)
	}
	id := &sso.SessionIdentity{Issuer: owner.SSOIssuer, ClientID: a.ssoStore.Load().ClientID, Subject: owner.SSOSub, SessionID: "sid", IssuedAt: time.Now().UTC().Truncate(time.Second)}
	redeem := func(account string) *httptest.ResponseRecorder {
		t.Helper()
		token, _, err := a.mintPairingTokenWithSSO(account, subscriber, pairingPurposeNativeDevice, time.Minute, true, id)
		if err != nil {
			t.Fatal(err)
		}
		b := anotherServer(t, a, db)
		r := httptest.NewRequest(http.MethodPost, "/api/notifications/native/register", strings.NewReader(`{"subscriberId":"`+subscriber+`","pairingToken":"`+token+`","deviceToken":"push","platform":"android"}`))
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, r)
		return w
	}
	if w := redeem(owner.ID); w.Code != http.StatusOK {
		t.Fatalf("pairing on another server: %d %s", w.Code, w.Body)
	}
	other := provisionMember(t, a, db, "someone-else", orgB)
	for _, account := range []string{other.ID, "removed-since"} { // the subscriber still decides
		if w := redeem(account); w.Code != http.StatusUnauthorized {
			t.Fatalf("code naming %s: %d %s", account, w.Code, w.Body)
		}
	}
}

// Two accounts claim one device ID on two servers at once: one gets it, whichever.
func TestOneAccountPerDeviceIDAcrossServers(t *testing.T) {
	a, b := sharedPair(t)
	first, err := a.users.Get(a.mustBootstrapUserID(t))
	if err != nil {
		t.Fatal(err)
	}
	clearMustChangePassword(t, a, first.ID)
	second, err := a.users.Create(t.Context(), "claims-too", "correct-horse-battery", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	for round := range 5 {
		id := fmt.Sprintf("contested-%d", round)
		var codes [2]int
		var wg sync.WaitGroup
		for i, claim := range []struct {
			s *Server
			u users.User
		}{{a, first}, {b, second}} {
			wg.Go(func() {
				_, _, w := registerDeviceID(t, claim.s, claim.u, id, "", fmt.Sprintf("push-%d-%d", round, i), true)
				codes[i] = w.Code
			})
		}
		wg.Wait()
		if codes != [2]int{200, 409} && codes != [2]int{409, 200} {
			t.Fatalf("round %d: %v, want one 200 and one 409", round, codes)
		}
	}
	// While the list is unfinished nobody takes an ID that may be another's.
	unlistAccount(t, a, first.ID)
	unlistAccount(t, a, second.ID)
	if _, _, w := registerDeviceID(t, b, second, "contested-0", "wrong", "push-late", true); w.Code == http.StatusOK {
		t.Fatalf("took an ID while the list was unfinished: %s", w.Body)
	}
}

// A server lists older accounts when it starts, and later ones when a phone asks.
func TestDeviceTrackerFinishesTheList(t *testing.T) {
	dbbackend.RequirePostgres(t)
	a, idp, db := nativeMultiSSOServer(t)
	alice := provisionMember(t, a, db, "alice", orgA)
	p := signedInPhone(t, a, idp, "sid-1")
	b := anotherServer(t, a, db)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	defer func() { cancel(); <-stopped }()
	unlistAccount(t, a, alice.ID)
	go func() { b.StartDeviceTracker(ctx); close(stopped) }()
	for _, when := range []string{"at the start", "after a request"} {
		for until := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if rec := nativeDeviceRequest(b, http.MethodGet, "/api/client/version", p.id, p.secret, nil); rec.Code == http.StatusOK {
				break
			} else if rec.Code != http.StatusServiceUnavailable || time.Now().After(until) {
				t.Fatalf("%s: %d %s", when, rec.Code, rec.Body)
			}
		}
		unlistAccount(t, a, alice.ID)
	}
}
