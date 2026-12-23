//go:build linux

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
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

// A KyPulse alert's claim ends after a day, but not while its message may still be delivered.
func TestKyPulseClaimLastsAsLongAsItsJob(t *testing.T) {
	s, u, _ := maskedFixture(t)
	ctx := t.Context()
	key, err := cryptutil.LoadOrCreateKey(filepath.Join(config.SecretDir(), "native-relay.key"))
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := s.nativeMailAssignment(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	box, err := mailbox.OpenExisting(filepath.Join(s.userStateDir(u.ID), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	const job, generation = "11111111-1111-4111-8111-111111111111", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	message := mailbox.OutboundJob{From: a.Address, RelayGeneration: generation, DirectoryRevision: 1, Deliveries: []mailbox.OutboundDelivery{{
		Recipients: []string{"ops@x.test"}, Raw: []byte("From: " + a.Address + "\r\nTo: ops@x.test\r\nSubject: s\r\n\r\nb\r\n")}}}
	if err := box.QueueOutbound(ctx, key, job, message); err != nil {
		t.Fatal(err)
	}
	r := state.SealedSend{MessageID: state.KyPulseClaim(u.ID, "ev"), UserID: u.ID, Mailbox: u.ID, Job: job, ExpiresAt: 100}
	if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, r); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	now := time.Unix(100, 0)
	kept := func(want bool) {
		t.Helper()
		s.sweepSealedSends(ctx, now)
		now = now.Add(kypulseClaimFor)
		if rows, err := s.globalStore.ExpiredSealedSends(ctx, now.Unix(), 10); err != nil || (len(rows) == 1) != want {
			t.Fatalf("claims %+v (%v), want one: %v", rows, err, want)
		}
	}
	// Before that: the sweep read an expired claim whose job isn't in the outbox, or failed for
	// good. A retry takes it up and renews it, so the sweep can't free the ID any more.
	const failed = "22222222-2222-4222-8222-222222222222"
	if err := box.QueueOutbound(ctx, key, failed, message); err != nil {
		t.Fatal(err)
	}
	_, claimed, err := box.ClaimOutbound(ctx, key, failed, 0, generation)
	if err == nil {
		err = box.CompleteOutbound(ctx, key, failed, 0, claimed, &textproto.Error{Code: 550})
	}
	if err != nil {
		t.Fatal(err)
	}
	for id, old := range map[string]string{"none": "33333333-3333-4333-8333-333333333333", "failed": failed} {
		old := state.SealedSend{MessageID: state.KyPulseClaim(u.ID, id), UserID: u.ID, Mailbox: u.ID, Job: old, ExpiresAt: 50}
		if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, old); err != nil || !fresh {
			t.Fatal(fresh, err)
		}
		retry := old
		retry.Job, retry.ExpiresAt = "44444444-4444-4444-8444-444444444444", 1<<40
		want := map[string]string{"none": old.Job, "failed": retry.Job}[id]
		if got, f := s.claimSend(ctx, retry); f != nil || got != want {
			t.Fatalf("%s: job %q %+v, want %q", id, got, f, want)
		}
		if err := s.globalStore.ForgetSealedSend(ctx, old); err != nil {
			t.Fatal(err)
		}
		if _, fresh, err := s.globalStore.ClaimSealedSend(ctx, state.SealedSend{MessageID: old.MessageID, UserID: u.ID, Mailbox: u.ID, Job: "third", ExpiresAt: 1 << 40}); err != nil || fresh {
			t.Fatal(id, "the event ID was free again", fresh, err)
		}
	}
	kept(true) // queued
	_, claim, err := box.ClaimOutbound(ctx, key, job, 0, generation)
	if err != nil {
		t.Fatal(err)
	}
	kept(true) // being sent
	if err := box.CompleteOutbound(ctx, key, job, 0, claim, nil); err != nil {
		t.Fatal(err)
	}
	kept(false)
}
