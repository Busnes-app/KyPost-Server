package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// namedSignIn signs subs[0] in with name, and fails if that or its name takes long: a circle of
// locks ends only when a wait of ten seconds does.
func namedSignIn(t *testing.T, signIn func(name string) *httptest.ResponseRecorder, srv *Server, userID, name string) {
	t.Helper()
	start := time.Now()
	rec := signIn(name)
	took := time.Since(start)
	srv.nameChecks.Wait()
	if rec.Code != http.StatusFound || took > 5*time.Second || time.Since(start) > 8*time.Second {
		t.Fatalf("sign-in: %d after %v, with its name %v", rec.Code, took, time.Since(start))
	}
	if st, err := config.LoadUserSettings(srv.userSettingsPath(userID)); err != nil || st.EffectiveSenderName() != name {
		t.Fatalf("the name is %q, want %q: %v", st.EffectiveSenderName(), name, err)
	}
}

func namedSignInServer(t *testing.T) (srv *Server, userID string, signIn func(name string) *httptest.ResponseRecorder) {
	t.Helper()
	srv, idp, subs := setupFencedNativeSSOServer(t, 1, 0)
	u, err := srv.users.GetBySSOSubIssuer(idp.URL(), subs[0])
	if err != nil {
		t.Fatal(err)
	}
	return srv, u.ID, func(name string) *httptest.ResponseRecorder {
		return runSSOFlowWithClaims(t, srv, idp, map[string]any{"sub": subs[0], "preferred_username": "user00", "name": name, "roles": []string{}})
	}
}

// A sign-in with a new name needs one lock at a time. Here the server may hold a single one,
// and somebody waits for the whole directory while the sign-in holds it.
func TestSignInWithANewNameNeedsOneLock(t *testing.T) {
	srv, userID, signIn := namedSignInServer(t)
	if dbbackend.Postgres() {
		state.FenceSlotsForTest(t, 1)
	}
	waited := make(chan error, 1)
	srv.ssoCallbackAfterResolve = func() {
		go func() {
			_, release, err := srv.ssoLifecycle.LockDirectoryContext(context.Background())
			if err == nil {
				release()
			}
			waited <- err
		}()
		time.Sleep(100 * time.Millisecond)
	}
	// The first sign-in: there are no settings yet, and the name is there at once.
	if _, err := os.Stat(srv.userSettingsPath(userID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the account has settings already:", err)
	}
	namedSignIn(t, signIn, srv, userID, "Ada Lovelace")
	if err := <-waited; err != nil {
		t.Fatal("the other one:", err)
	}
	namedSignIn(t, signIn, srv, userID, "Ada Byron")
	if err := <-waited; err != nil {
		t.Fatal("the other one:", err)
	}
}

// Whoever changes masked addresses holds the settings and waits for the directory. A sign-in of
// the same person holds the directory, so it must not wait for the settings.
func TestSignInDoesNotWaitForTheSettings(t *testing.T) {
	srv, userID, signIn := namedSignInServer(t)
	path := srv.userSettingsPath(userID)
	if err := config.UpdateUserSettings(path, func(*config.UserSettings) error { return nil }); err != nil {
		t.Fatal(err)
	}
	lock := func(held context.Context, wait time.Duration) error {
		_, release, err := srv.ssoLifecycle.LockDirectoryContext(vol.WithLockDeadline(held, time.Now().Add(wait)))
		if err == nil {
			release()
		}
		return err
	}
	waited, holds := make(chan error, 1), make(chan struct{})
	go func() {
		waited <- srv.withMaskedSettings(context.Background(), userID, func(held context.Context, _ *config.UserSettings, _ func() error) error {
			close(holds)
			for end := time.Now().Add(5 * time.Second); lock(held, 30*time.Millisecond) == nil; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					return errors.New("the sign-in never held the directory")
				}
			}
			return lock(held, 20*time.Second)
		})
	}()
	<-holds
	srv.ssoCallbackAfterResolve = func() { time.Sleep(200 * time.Millisecond) } // so that it is met holding it
	namedSignIn(t, signIn, srv, userID, "Ada Lovelace")
	if err := <-waited; err != nil {
		t.Fatal("the change of a masked address:", err)
	}
}

// Whoever holds the settings and changes the ledger does it with one place among the server's
// locks. With a second one, as many people as there are places would wait for each other.
func TestSettingsAndLedgerNeedOneLock(t *testing.T) {
	fx, _ := newOrgFixture(t)
	if dbbackend.Postgres() {
		mountServerDocuments(t, fx.srv)
		state.FenceSlotsForTest(t, 1)
	}
	namePolicyFixture(t, fx.srv, allowTestName)
	step := func(name string, run func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		t.Helper()
		start := time.Now()
		rec := run()
		if took := time.Since(start); rec.Code != http.StatusOK || took > 5*time.Second {
			t.Fatalf("%s: %d %s after %v", name, rec.Code, rec.Body, took)
		}
		return rec
	}
	var masked config.MaskedAddress
	rec := step("create", func() *httptest.ResponseRecorder {
		return fx.call(fx.a, http.MethodPost, "/api/addresses/masked", `{"domain":"example.test"}`, nil)
	})
	if err := json.Unmarshal(rec.Body.Bytes(), &masked); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"paused", "active"} {
		step(to, func() *httptest.ResponseRecorder {
			return fx.call(fx.a, http.MethodPut, "/api/addresses/masked/"+masked.Address, `{"state":"`+to+`"}`, nil)
		})
	}
	start := time.Now()
	id := ""
	if err := fx.srv.withIncomingEncryptionOff(t.Context(), fx.other.ID, func(ctx context.Context) error {
		m, err := fx.srv.ssoLifecycle.CreateNativeMailbox(ctx, fx.srv.stateDir, fx.other.ID, "team-lock@example.test")
		id = m.ID
		return err
	}); err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("an extra mailbox: %v after %v", err, time.Since(start))
	}
	start = time.Now()
	if _, err := fx.srv.ssoLifecycle.CreateNativeMailbox(t.Context(), fx.srv.stateDir, fx.other.ID, "direct-lock@example.test"); err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("an extra mailbox, by a caller that holds nothing: %v after %v", err, time.Since(start))
	}
	if err := fx.srv.withIncomingEncryptionOff(t.Context(), fx.other.ID, func(ctx context.Context) error {
		if _, err := fx.srv.ssoLifecycle.SetNativeMailboxState(ctx, fx.srv.stateDir, id, false); err != nil {
			return err
		}
		_, err := fx.srv.ssoLifecycle.SetNativeMailboxState(ctx, fx.srv.stateDir, id, true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// An older sign-in that is slower than a newer one doesn't put its name back.
func TestOlderSignInKeepsTheNewerName(t *testing.T) {
	srv := newTestServer(t)
	u, err := srv.users.Create(t.Context(), "ada", "pw-ada-testpassword", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []struct {
		name string
		at   int64
	}{{"Ada Byron", 200}, {"Ada Lovelace", 100}} {
		if st, err := srv.recordIdentityName(t.Context(), u.ID, in.name, in.at); err != nil || st.EffectiveSenderName() != "Ada Byron" {
			t.Fatalf("%s: %q %v", in.name, st.EffectiveSenderName(), err)
		}
	}
	if _, err := srv.recordIdentityName(t.Context(), "nobody", "Ada", 300); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("an account that is gone:", err)
	}
	if _, err := os.Stat(srv.userSettingsPath("nobody")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("it has settings now:", err)
	}
}

// The same, with the newer one between the older one's first look and its lock.
func TestOlderSignInAtTheSameTimeKeepsTheNewerName(t *testing.T) {
	srv := newTestServer(t)
	u, err := srv.users.Create(t.Context(), "ada", "pw-ada-testpassword", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	srv.beforeIdentityNameLock = func() {
		srv.beforeIdentityNameLock = nil
		if _, err := srv.recordIdentityName(t.Context(), u.ID, "Ada Byron", 200); err != nil {
			t.Error(err)
		}
	}
	if st, err := srv.recordIdentityName(t.Context(), u.ID, "Ada Lovelace", 100); err != nil || st.EffectiveSenderName() != "Ada Byron" {
		t.Fatalf("%q %v", st.EffectiveSenderName(), err)
	}
}

// directoryIsFree fails unless the whole directory can be locked where a sign-in hands its name
// over: writing the name needs a lock that comes before the directory's.
func directoryIsFree(t *testing.T, srv *Server) (handed *atomic.Int32) {
	t.Helper()
	handed = &atomic.Int32{}
	srv.onIdentityName = func() {
		handed.Add(1)
		_, release, err := srv.ssoLifecycle.LockDirectoryContext(vol.WithLockDeadline(context.Background(), time.Now().Add(time.Second)))
		if err != nil {
			t.Error("the sign-in still holds the directory:", err)
			return
		}
		release()
	}
	return handed
}

func TestDeviceSignOnNeedsOneLock(t *testing.T) {
	srv, userID, _ := namedSignInServer(t)
	if dbbackend.Postgres() {
		state.FenceSlotsForTest(t, 1)
	}
	u, err := srv.users.Get(userID)
	if err != nil {
		t.Fatal(err)
	}
	handed := directoryIsFree(t, srv)
	w, start := httptest.NewRecorder(), time.Now()
	claims := &sso.SSOTokenClaims{Issuer: u.SSOIssuer, Sub: u.SSOSub, PreferredUsername: "user00", Name: "Ada Lovelace", IssuedAt: time.Now().Unix()}
	if _, _, _, _, ok := srv.admitNativeSignOn(t.Context(), w, claims, srv.ssoStore.Load(), proofStamp{}); !ok || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v: %s", ok, time.Since(start), w.Body)
	}
	srv.nameChecks.Wait()
	if st, err := config.LoadUserSettings(srv.userSettingsPath(userID)); err != nil || st.EffectiveSenderName() != "Ada Lovelace" || handed.Load() != 1 {
		t.Fatalf("%q, handed over %d times (%v)", st.EffectiveSenderName(), handed.Load(), err)
	}
}

// Signing in on a phone takes one lock, and shares it with other sign-ins.
func TestPhoneSignInNeedsOneLock(t *testing.T) {
	srv, idp, db := nativeMultiSSOServer(t)
	u := provisionMember(t, srv, db, "alice", orgA)
	if dbbackend.Postgres() {
		mountServerDocuments(t, srv)
		state.FenceSlotsForTest(t, 1)
	}
	claims := hostedClaims(true)
	claims["name"] = "Ada Lovelace"
	handed := directoryIsFree(t, srv)
	signIn := func(when string) {
		t.Helper()
		start := time.Now()
		out, rec := nativeStartAndExchange(t, srv, idp, claims, testKeyringPK(t), "198.51.100.10:1234")
		if rec.Code != http.StatusOK || out.UserID != u.ID || time.Since(start) > 5*time.Second {
			t.Fatalf("%s: %d %s after %v", when, rec.Code, rec.Body, time.Since(start))
		}
		srv.nameChecks.Wait()
	}
	signIn("alone")
	if st, err := config.LoadUserSettings(srv.userSettingsPath(u.ID)); err != nil || st.IdentityClaim != "Ada Lovelace" || handed.Load() != 1 {
		t.Fatalf("%q, handed over %d times (%v)", st.IdentityClaim, handed.Load(), err)
	}
	srv.onIdentityName = nil
	if dbbackend.Postgres() {
		state.FenceSlotsForTest(t, 2)
	}
	_, release, err := srv.ssoLifecycle.LockDirectorySharedContext(t.Context()) // another sign-in
	if err != nil {
		t.Fatal(err)
	}
	signIn("beside another one")
	release()

	// The lock is lost, or the phone hung up, before anything is stored: nothing is.
	verifier, challenge, err := sso.GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	pk := testKeyringPK(t)
	var started nativeStartResult
	rec := nativePostJSON(srv, "/api/auth/native/oidc/start", "198.51.100.10:1234", map[string]any{"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "S256"})
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil || rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body, err)
	}
	idp.SetClaims(claims)
	code, st := idp.Authorize(t, started.AuthorizeURL)
	devices := func() int {
		t.Helper()
		store, err := srv.userStore(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		all, err := store.ListNativeDevicesStrict()
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}
	before := devices()
	ctx, cancel := context.WithCancel(t.Context())
	srv.nativeExchangeBeforeDevicePersist = cancel
	rec = nativePostJSONContext(ctx, srv, "/api/auth/native/oidc/exchange", "198.51.100.10:1234", map[string]any{"code": code, "state": st, "code_verifier": verifier, "keyring_pk": pk, "device_name": "Pixel 9"})
	if rec.Code != http.StatusServiceUnavailable || devices() != before {
		t.Fatalf("without its lock: %d %s, %d phones, %d before", rec.Code, rec.Body, devices(), before)
	}
}

// A wait for a lock that ran out isn't a broken server: come back in a moment.
func TestDocumentStatusOfALockWait(t *testing.T) {
	for _, tc := range []struct {
		err   error
		want  int
		retry bool
	}{{vol.ErrLockWait, 503, true}, {state.ErrFenceWait, 503, true}, {vol.ErrBusy, 503, true}, {vol.ErrTooLarge, 413, false}, {errors.New("disk"), 500, false}} {
		w := httptest.NewRecorder()
		if got := documentStatus(w, fmt.Errorf("saving: %w", tc.err), 500); got != tc.want || (w.Header().Get("Retry-After") != "") != tc.retry {
			t.Errorf("%v: %d %v", tc.err, got, w.Header())
		}
	}
}

// The erasure of a person or an organisation that begins between the sign-in and the write of
// its name leaves no settings, whether the purge has run by then or not.
func TestSignInNameNeverOutlivesTheErasure(t *testing.T) {
	for name, tc := range map[string]struct {
		whole, purge bool
	}{"person, recorded": {}, "person, purged": {purge: true}, "organisation, recorded": {whole: true}, "organisation, purged": {whole: true, purge: true}} {
		t.Run(name, func(t *testing.T) {
			px := newPurgeFixture(t)
			tables := dbbackend.Postgres()
			if tables {
				mountServerDocuments(t, px.srv)
			}
			kept := func() bool {
				if tables {
					return settingsRow(t, px.srv, px.other.ID)
				}
				_, err := os.Stat(px.srv.userSettingsPath(px.other.ID))
				return err == nil
			}
			if kept() {
				t.Fatal("the account has settings already")
			}
			px.srv.beforeIdentityNameLock = func() {
				if tc.whole {
					setOrg(t, px.db, orgA, "deleted", true, `{}`)
					check(px.orgFixture, px.srv.beginPurge(t.Context(), tenancy.PurgeScope{Org: orgA}, time.Now()))
				} else {
					postMemberErasure(t, px, "member-a2", "erase-member-a2")
				}
				if tc.purge {
					check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
				}
			}
			if _, err := px.srv.recordIdentityName(t.Context(), px.other.ID, "Ada", 1); err == nil {
				t.Error("the name was written")
			}
			if kept() {
				t.Error("the erased account has settings")
			}
			if left, err := os.ReadDir(filepath.Dir(px.srv.userSettingsPath(px.other.ID))); tc.purge && !tables && err == nil {
				t.Errorf("the erased account's directory is back: %v", left)
			}
			px.srv.beforeIdentityNameLock = nil
			check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now())) // its last step looks for what is left
			if kept() {
				t.Error("the erased account has settings after the purge")
			}
		})
	}
}
