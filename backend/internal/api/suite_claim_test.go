package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/suitepair"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// suiteSends are the two sends a suite app repeats until it has an answer, each with its claim.
func suiteSends(t *testing.T) map[string]func(*testing.T) (post func() *httptest.ResponseRecorder, f *kycalFixture, claim string) {
	t.Helper()
	return map[string]func(*testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string){
		"sealed invitation": func(t *testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string) {
			f := newSealedFixture(t)
			mail := sealedMail("CCCCCCCCCCCCCCCCCCCCCC")
			body := f.sealedReq(t, mail, sealedICS, nil)
			return func() *httptest.ResponseRecorder { return postSealed(t, f.srv, body) }, f.kycalFixture, mail.MessageID
		},
		"alert": func(t *testing.T) (func() *httptest.ResponseRecorder, *kycalFixture, string) {
			f := newPulseFixture(t)
			return func() *httptest.ResponseRecorder {
				return pulseSend(t, f.srv, pulseSecret, kypulseEventAlert, "ev-claim", alertBody(nil))
			}, f.kycalFixture, state.KyPulseClaim(f.userID, "ev-claim")
		},
	}
}

// The claim is stored and its answer is lost: the message goes out in the same request, once.
func TestSuiteSendWhoseClaimBroughtNoAnswer(t *testing.T) {
	dbbackend.RequirePostgres(t)
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			after, cut := dbbackend.CutAfterForTest(t)
			post, f, _ := setup(t)
			after("INSERT INTO calendar_sealed_sends", 0)
			if rec := post(); rec.Code != http.StatusAccepted || answerCode(rec) != "sent" || cut() != 1 {
				t.Fatalf("%d %s, %d answers lost", rec.Code, rec.Body, cut())
			}
			select {
			case <-f.delivered:
			case <-time.After(smtpWaitTime):
				t.Fatal("nothing delivered")
			}
			if rec := post(); rec.Code != http.StatusOK || answerCode(rec) != "duplicate" {
				t.Fatalf("retry: %d %s", rec.Code, rec.Body)
			}
			noDelivery(t, f, "retry")
		})
	}
}

// "duplicate" says sent. An earlier claim that never ended says nothing: through an IMAP account
// the message may have gone out, so it is not sent again, and the caller is told so.
func TestSuiteSendWithAnUnendedClaim(t *testing.T) {
	for name, setup := range suiteSends(t) {
		t.Run(name, func(t *testing.T) {
			post, f, claim := setup(t)
			if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), state.SealedSend{MessageID: claim, UserID: f.userID, Job: "earlier", ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != nil || !fresh {
				t.Fatal(fresh, err)
			}
			for range 2 { // the second is a replay for the signature guard too
				if rec := post(); rec.Code != http.StatusConflict || answerCode(rec) != "not_confirmed" {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
			}
			noDelivery(t, f, "an unended claim")
		})
	}
}

// A KyPulse alert's claim ends after a day without touching its outbox job.
func TestKyPulseClaimIsSwept(t *testing.T) {
	f := newPulseFixture(t)
	f.srv.SetKyPulse(suitepair.New(KyPulsePeer, nil, pulseSecret, nil))
	r := state.SealedSend{MessageID: state.KyPulseClaim(f.userID, "ev"), UserID: f.userID, Mailbox: f.userID, Job: "11111111-1111-4111-8111-111111111111", ExpiresAt: 100}
	if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	f.srv.sweepSealedSends(context.Background(), time.Unix(100, 0))
	if _, fresh, err := f.srv.globalStore.ClaimSealedSend(context.Background(), r); err != nil || !fresh {
		t.Fatal("expired claim kept", fresh, err)
	}
}
