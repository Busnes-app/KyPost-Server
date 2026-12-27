package api

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// race runs one completion on each replica at once and counts successes.
func race(complete func(srv *Server) bool, a, b *Server) int {
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, srv := range []*Server{a, b} {
		wg.Go(func() {
			<-start
			if complete(srv) {
				wins.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(wins.Load())
}

// AC5: one-time authority issued on A is completed exactly once across A and B.
func TestOneTimeAuthorityIsSpentOnceAcrossReplicas(t *testing.T) {
	a, b := sharedPair(t)
	now := time.Now()
	for round := range 5 {
		// An MFA challenge's TOTP step, and an approved push's finish.
		ch, err := a.mfaChallenges.CreateProven("user-1", 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := b.mfaChallenges.Get(ch.ID); err != nil || got.UserID != "user-1" {
			t.Fatalf("B cannot see A's challenge: %+v %v", got, err)
		}
		if n := race(func(srv *Server) bool { return srv.mfaChallenges.ConsumeTOTPStep(ch.ID, 42) == nil }, a, b); n != 1 {
			t.Fatalf("round %d: TOTP step consumed %d times", round, n)
		}
		push, _ := a.mfaChallenges.CreateProven("user-1", 1, nil)
		if _, err := b.mfaChallenges.ResolvePushWithMatch(push.ID, "dev", true, push.MatchDigits); err != nil {
			t.Fatal(err)
		}
		if n := race(func(srv *Server) bool {
			_, err := srv.mfaChallenges.ConsumePushApproval(push.ID, push.FinishSecret)
			return err == nil
		}, a, b); n != 1 {
			t.Fatalf("round %d: push approval finished %d times", round, n)
		}

		// A verified SSO step-up grant.
		id := "rea_step" + string(rune('a'+round))
		if err := a.putStepUp(id, ssoStepUp{Session: sessionHash("tok"), Action: "act", Created: now, Expires: now.Add(time.Minute), Started: true, Verified: true}); err != nil {
			t.Fatal(err)
		}
		if n := race(func(srv *Server) bool {
			return srv.editStepUp(id, func(c *ssoStepUp, found bool) (rowEdit, bool) {
				if found && c.Verified && c.Session == sessionHash("tok") {
					return rowDrop, true
				}
				return rowKeep, false
			})
		}, a, b); n != 1 {
			t.Fatalf("round %d: step-up spent %d times", round, n)
		}

		// An SSO sign-in state.
		st := "state-" + string(rune('a'+round))
		a.ssoStates.issue(st, "iph_test", now)
		if n := race(func(srv *Server) bool { return srv.ssoStates.taken(st, time.Now()) }, a, b); n != 1 {
			t.Fatalf("round %d: SSO state taken %d times", round, n)
		}

		// A single-use pairing nonce.
		nonce := "nonce-" + string(rune('a'+round))
		if n := race(func(srv *Server) bool { return srv.singleUse.consume("pair:"+nonce, time.Minute) }, a, b); n != 1 {
			t.Fatalf("round %d: nonce redeemed %d times", round, n)
		}

		// A pending device approval.
		dev := "device-" + string(rune('a'+round))
		a.pairingMu.Lock()
		err = a.pendingPut(pendingDevice{OwnerID: "user-1", Device: state.NativeDevice{DeviceID: dev}, ExpiresAt: now.Add(time.Minute)})
		a.pairingMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if n := race(func(srv *Server) bool {
			srv.pairingMu.Lock()
			defer srv.pairingMu.Unlock()
			at := time.Now().UTC()
			return srv.pendingEdit(dev, at, func(v *pendingDevice, found bool) (rowEdit, bool) {
				if !found || v.ApprovedID != "" || v.approving(at) {
					return rowKeep, false
				}
				v.ApprovingUntil = at.Add(pendingApproveClaimTTL)
				return rowWrite, true
			})
		}, a, b); n != 1 {
			t.Fatalf("round %d: pending device claimed %d times", round, n)
		}

		// A mail export grant.
		token := "export-" + string(rune('a'+round))
		if err := a.putExportGrant(token, exportGrant{User: "user-1", Session: sessionHash("tok"), Format: "eml-zip", Expires: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if n := race(func(srv *Server) bool {
			g, refusal := srv.claimExportGrant(token, "user-1", true, sessionHash("tok"), true, false)
			if refusal == "" {
				srv.endExport(g.User)
			}
			return refusal == ""
		}, a, b); n != 1 {
			t.Fatalf("round %d: export grant downloaded %d times", round, n)
		}
	}
}

// Sign-ins begun at A and finished at B stop counting against their address at A once its cap
// binds; the ones still open go on counting, and a finished one is never redeemable again.
func TestSignInsFinishedElsewhereFreeTheirAddress(t *testing.T) {
	a, b := sharedPair(t)
	a.ssoStates.perClient = 3
	now := time.Now()
	begin := func(step, id string, at time.Time, want error) {
		t.Helper()
		if err := a.ssoStates.issue(id, "office", at); !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", step, err, want)
		}
	}
	for _, id := range []string{"one", "two", "three"} {
		begin("under the cap", id, now, nil)
	}
	begin("three open", "four", now, errSSOAddressBusy)
	if !b.ssoStates.taken("one", now) || !b.ssoStates.taken("two", now) {
		t.Fatal("B could not finish A's sign-ins")
	}
	begin("asked a moment ago", "four", now.Add(900*time.Millisecond), errSSOAddressBusy)
	rows := a.ssoStates.shared
	a.ssoStates.shared = &recordingRows{} // can't be asked
	begin("the database doesn't answer", "four", now.Add(time.Second), errSSOAddressBusy)
	a.ssoStates.shared = rows
	begin("two finished at B", "four", now.Add(2*time.Second), nil)
	begin("two finished at B", "five", now.Add(2*time.Second), nil)
	begin("three open again", "six", now.Add(4*time.Second), errSSOAddressBusy)
	for id, open := range map[string]bool{"one": false, "two": false, "three": true, "four": true, "five": true} {
		if a.ssoStates.taken(id, now) != open {
			t.Fatalf("%s: redeemable is not %v", id, open)
		}
	}
	if n := len(a.ssoStates.at) + len(a.ssoStates.counts); n != 0 {
		t.Fatalf("%d entries left", n)
	}
}
