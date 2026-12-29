package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// eachBorrow runs step with the first borrow failing, then the second, and so on, until a
// run needed fewer. step says how often anything was refused.
func eachBorrow(t *testing.T, step func(n int32, fail func(), failed func() bool) (stopped bool)) {
	t.Helper()
	fail, failed := dbbackend.FailBorrowForTest(t)
	stops := 0
	for n := int32(1); ; n++ {
		if n > 500 {
			t.Fatal("no run without a fault")
		}
		hit := false
		if step(n, func() { fail(n) }, func() bool { hit = failed(); return hit }) {
			stops++
		}
		if !hit {
			if stops == 0 {
				t.Fatal("no fault stopped anything")
			}
			return
		}
	}
}

func TestOnlyARefusalWaitsForItsRepair(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"refused":               {sso.ErrNativeProvisioning, true},
		"not served":            {fmt.Errorf("bind: %w", tenancy.ErrNotServed), true},
		"unavailable":           {errors.Join(sso.ErrNativeProvisioning, sso.ErrNativeUnavailable), false},
		"empty pool":            {fmt.Errorf("%w: %w", sso.ErrNativeProvisioning, dbbackend.ErrPoolWait), false},
		"out of time":           {errors.Join(sso.ErrNativeProvisioning, context.DeadlineExceeded), false},
		"unavailable, unserved": {errors.Join(tenancy.ErrNotServed, sso.ErrNativeUnavailable), false},
	} {
		if got := shouldBackoffRepair(tc.err); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Whatever a pass couldn't read, the next one tries again. That a refusal waits is
// TestRepairPassBackoffScheduleAndRevisionReset.
func TestTemporaryErrorDoesNotDelayTheRepair(t *testing.T) {
	s := newNativeRuntimeServer(t)
	issuer := s.ssoStore.Load().IssuerURL
	eachBorrow(t, func(n int32, fail func(), failed func() bool) bool {
		sub := fmt.Sprintf("pool-sub-%d", n)
		person := scimUser(sub, fmt.Sprintf("pool-%d", n), true)
		person["emails"] = []map[string]any{{"value": fmt.Sprintf("pool-%d@example.test", n), "primary": true}}
		s.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) { // the event itself sets nothing up
			return nil, errors.New("dns temp")
		})
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "ev-"+sub, 1, person))
		s.nativeDomains.SetLookupForTest(func(context.Context, string) ([]string, error) {
			d, err := s.nativeDomains.Read()
			return []string{d.RecordValue()}, err
		})
		ready := func() bool {
			u, err := s.users.GetBySSOSubIssuer(issuer, sub)
			return err == nil && u.NativeMailboxSource != ""
		}
		if ready() {
			t.Fatal("set up before the pass")
		}
		fail()
		s.repairPass(t.Context(), issuer)
		hit, first := failed(), ready()
		if raw, waits := s.repairBackoff.Load(repairBackoffKey(issuer, sub)); waits {
			t.Fatalf("borrow %d: waits like a refusal: %+v", n, raw)
		}
		if !hit && !first {
			t.Fatal("no fault and no mailbox")
		}
		s.repairPass(t.Context(), issuer)
		if !ready() {
			t.Fatalf("borrow %d: the next pass didn't finish it", n)
		}
		return !first
	})
}

func TestCalendarSenderDuringATemporaryError(t *testing.T) {
	const extra = "sales@example.test"
	setup := func(t *testing.T) (*Server, func() (string, *itipRefusal), string, string) {
		s := newNativeRuntimeServer(t)
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "sender-create", 1, runtimeDirectoryUser(true)))
		u := must1(s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one"))
		m := must1(s.ssoLifecycle.CreateNativeMailbox(t.Context(), s.stateDir, u.ID, extra))
		must1(mailmsg.SaveDomainRelay(t.Context(), filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"),
			mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"}))
		primary, _, err := s.nativeMailAssignment(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s, func() (string, *itipRefusal) { return s.nativeITIPMailbox(t.Context(), u.ID, primary, extra) }, u.ID, m.ID
	}
	t.Run("refused", func(t *testing.T) {
		s, ask, user, box := setup(t)
		if got, f := ask(); f != nil || got != box {
			t.Fatalf("%q %+v", got, f)
		}
		must1(s.users.Deactivate(user))
		if _, f := ask(); f == nil || f.code != "bad_from" {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("temporary", func(t *testing.T) {
		_, ask, _, box := setup(t)
		eachBorrow(t, func(n int32, fail func(), failed func() bool) bool {
			fail()
			got, f := ask()
			failed()
			if f != nil && f != errUnavailable || f == nil && got != box {
				t.Fatalf("borrow %d: %q %+v", n, got, f)
			}
			if again, f := ask(); f != nil || again != box {
				t.Fatalf("borrow %d, asked again: %q %+v", n, again, f)
			}
			return f != nil
		})
	})
}

// An edit that can't check an old redirect now is answered "try again" and changes nothing:
// saved without the redirect's authority, the rule would stay but forward no more.
func TestTemporaryErrorKeepsARedirectsAuthority(t *testing.T) {
	dbbackend.RequirePostgres(t) // the fault is in its pool
	const origin, address = "https://mail.example.test", "target@outside.test"
	s := newNativeRuntimeServer(t)
	s.serverBaseURL = origin
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "redirect-create", 1, runtimeDirectoryUser(true)))
	u := must1(s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one"))
	dir := filepath.Join(s.stateDir, "receiving")
	holding := must1(ingress.Open(dir, ingress.ReceivingLimits))
	defer holding.Close()
	db := must1(dbbackend.Open(filepath.Join(dir, "ingress.db"), dbbackend.Options{}))
	defer db.Close()
	s.forwardConfirmation = &forwardingConfirmation{key: [32]byte{11}, from: "confirm@mail.example.test",
		send: func(context.Context, string, string, string, []byte) error { return nil }}
	var destination string
	if err := s.withForwardingAuthority(t.Context(), u.ID, address, func(ctx context.Context, stamp string) error {
		c, err := holding.RequestForwardConfirmation(ctx, u.ID, "", address, stamp, make([]byte, 32))
		if err != nil {
			return err
		}
		destination = c.DestinationID
		challenge, err := holding.ForwardChallenge(ctx, c.Token)
		if err != nil {
			return err
		}
		return holding.ConfirmForwardDestination(ctx, c.Token, challenge, stamp)
	}); err != nil {
		t.Fatal(err)
	}
	token, csrf := mintSessionForTest(s, u.ID)
	s.sessMu.Lock()
	sess := s.sessions[token]
	sess.SSOKySignOn, sess.SSO = true, sso.SessionIdentity{Issuer: "https://idp.example", Subject: u.SSOSub}
	s.sessions[token] = sess
	s.sessMu.Unlock()
	revision := 0
	send := func(arm func(), method, target, actions string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"name":"Receipts","enabled":true,"match":{"op":"allof","conditions":[{"field":"subject","comparator":"contains","value":"receipt"}]},"actions":[%s],"forwardConsent":{"revision":%d,"version":1}}`, actions, revision)
		digest := sha256.Sum256([]byte(method + "\x00" + target + "\x00application/json\x00" + body))
		grant := ssoStepUp{Session: sessionHash(token), Action: hex.EncodeToString(digest[:]), Expires: time.Now().Add(time.Minute), Verified: true, Started: true, Proof: testProof(s, u.ID)}
		if err := s.putStepUp("redirect-proof", grant); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, origin+target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set(stepUpHeader, "redirect-proof")
		r.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		w := httptest.NewRecorder()
		arm()
		s.routes().ServeHTTP(w, r)
		return w
	}
	grants := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM forward_redirect_grants WHERE owner=?`, u.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if w := send(func() {}, "POST", "/api/rules", `{"type":"redirect","value":"`+destination+`"}`); w.Code != http.StatusOK || grants() != 1 {
		t.Fatalf("%d %s, %d grants", w.Code, w.Body, grants())
	}
	revision++
	// Another rule of theirs, saved again and again.
	const stop = `{"type":"stop"}`
	var rule rulePayload
	if w := send(func() {}, "POST", "/api/rules", stop); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rule) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	revision++
	edit := func(arm func()) *httptest.ResponseRecorder { return send(arm, "PUT", "/api/rules/"+rule.ID, stop) }
	eachBorrow(t, func(n int32, fail func(), failed func() bool) bool {
		w := edit(fail)
		hit := failed()
		if grants() != 1 {
			t.Fatalf("borrow %d: %d %s took the redirect's authority", n, w.Code, w.Body)
		}
		if w.Code == http.StatusOK {
			revision++
			return false
		}
		if !hit {
			t.Fatalf("no fault: %d %s", w.Code, w.Body)
		}
		if again := edit(func() {}); again.Code != http.StatusOK || grants() != 1 {
			t.Fatalf("borrow %d, sent again: %d %s", n, again.Code, again.Body)
		}
		revision++
		return true
	})
	// The address is known to be refused: the old rule stays inert, the edit goes through.
	if err := holding.RemoveForwardDestination(t.Context(), u.ID, destination); err != nil {
		t.Fatal(err)
	}
	if w := edit(func() {}); w.Code != http.StatusOK || grants() != 0 {
		t.Fatalf("refused: %d %s, %d grants", w.Code, w.Body, grants())
	}
}

func TestRepairErrorTextNamesNobody(t *testing.T) {
	const id = "0b6e7c1e-3f0a-4c55-9d2e-6a1f2b3c4d5e"
	err := fmt.Errorf("%w: mailbox/mbx-%s, users/%s/x, sub-7, a@example.test", vol.ErrLockWait, id, id)
	if got, want := repairErrorText(err, "sub-7"), vol.ErrLockWait.Error()+": mailbox/[id], users/[id]/x, "; !strings.HasPrefix(got, want) ||
		strings.Contains(got, "sub-7") || strings.Contains(got, "a@example.test") {
		t.Fatal(got)
	}
}
