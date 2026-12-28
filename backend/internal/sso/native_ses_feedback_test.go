package sso

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// An accepted relay send records the relay's message ID against the sending
// account, only when SES feedback is on and the relay returned an ID.
func TestNativeOutboundRecordsSESMessageID(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		feedback bool
		id       string
		want     bool
	}{
		{"recorded", true, "0107018c2f6a7b8c-ses-message-000000", true},
		{"feedback off", false, "0107018c2f6a7b8c-ses-message-000000", false},
		{"no id", true, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, u, job := outboundFixture(t)
			store, err := state.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if tc.feedback {
				sender.Feedback = store
			}
			mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { return tc.id, nil })
			t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
			if result, err := sender.Send(ctx, u.ID, "11111111-1111-4111-8111-111111111111", job); err != nil || !result.Accepted {
				t.Fatalf("send: %+v %v", result, err)
			}
			got, _, err := store.SESMessageAccount(ctx, "0107018c2f6a7b8c-ses-message-000000")
			if err != nil || (got == u.ID) != tc.want || !tc.want && got != "" {
				t.Fatalf("mapped to %q (%v), want recorded=%v", got, err, tc.want)
			}
		})
	}
}

// With feedback on, the relay path stamps the cell's configuration set and
// drops any X-SES-* header the sender wrote, so SES feedback for the message
// goes to this cell's topic only (owner D4).
func TestNativeOutboundStampsSESConfigSet(t *testing.T) {
	sender, u, job := outboundFixture(t)
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sender.Feedback, sender.SESConfigSet = store, "kypost-cell-a"
	job.Deliveries[0].Raw = append([]byte("X-SES-CONFIGURATION-SET: other-cell\r\n"), job.Deliveries[0].Raw...)
	var got []byte
	mailmsg.SetRelayTransportForTest(func(_ string, _ []string, raw []byte) (string, error) { got = raw; return "", nil })
	t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
	if _, err := sender.Send(context.Background(), u.ID, "33333333-3333-4333-8333-333333333333", job); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, []byte("X-SES-CONFIGURATION-SET: kypost-cell-a\r\n")) || bytes.Contains(got, []byte("other-cell")) {
		t.Fatalf("relay got %q", got)
	}
}

// A queued job retried after SES feedback paused the account stays queued
// (held) and sends after the lift; one whose recipient was suppressed since
// admission is quarantined and never sent.
func TestNativeOutboundRetryRechecksSESFeedback(t *testing.T) {
	ctx := context.Background()
	const id = "22222222-2222-4222-8222-222222222222"
	setup := func(t *testing.T) (NativeOutbound, string, *state.Store, *int) {
		sender, u, job := outboundFixture(t)
		store, err := state.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sender.Feedback = store
		sends := new(int)
		mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { *sends++; return "", nil })
		t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
		if err := sender.Queue(ctx, u.ID, id, job); err != nil {
			t.Fatal(err)
		}
		return sender, u.ID, store, sends
	}
	t.Run("paused holds until lifted", func(t *testing.T) {
		sender, user, store, sends := setup(t)
		now := time.Now().Unix()
		_ = store.RecordSESMessage(ctx, "m", user, "", 50, now)
		for i, a := range []string{"x@example.org", "y@example.org"} { // two complainants (owner D4)
			if _, err := store.RecordSESEvent(ctx, "n:"+a, user, "m", state.SESComplaint, a, now+int64(i)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := sender.Submit(ctx, user, id, 0); !errors.Is(err, ErrNativeOutboundHeld) || *sends != 0 {
			t.Fatalf("paused retry: %v, %d sends", err, *sends)
		}
		if err := store.LiftSendPause(ctx, user, "staff", now+1); err != nil {
			t.Fatal(err)
		}
		if _, err := sender.Submit(ctx, user, id, 0); err != nil || *sends != 1 {
			t.Fatalf("after lift: %v, %d sends", err, *sends)
		}
	})
	t.Run("suppressed quarantines", func(t *testing.T) {
		sender, user, store, sends := setup(t)
		if _, err := store.RecordSESEvent(ctx, "n:0", user, "", state.SESHard, "recipient@example.test", time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		if err := sender.Recover(ctx, user, id); !errors.Is(err, ErrNativeOutboundSuppressed) || *sends != 0 {
			t.Fatalf("suppressed retry: %v, %d sends", err, *sends)
		}
		statuses, _, err := sender.Status(ctx, user, id)
		if err != nil || len(statuses) != 1 || statuses[0].State == "queued" || statuses[0].State == "accepted" {
			t.Fatalf("job not quarantined: %+v %v", statuses, err)
		}
	})
}

// flakyFeedback fails the first fails RecordDomainMessage calls.
type flakyFeedback struct {
	*state.Store
	fails int
}

func (f *flakyFeedback) RecordDomainMessage(ctx context.Context, messageID, userID, orgID, domain string, recipients int, now int64) error {
	if f.fails > 0 {
		f.fails--
		return errors.New("transient")
	}
	return f.Store.RecordDomainMessage(ctx, messageID, userID, orgID, domain, recipients, now)
}

// A transient failure to map an accepted message is retried, so its feedback still maps.
func TestNativeOutboundRetriesSESMessageRecord(t *testing.T) {
	ctx := context.Background()
	saved := sesRecordRetries
	sesRecordRetries = []time.Duration{0, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { sesRecordRetries = saved })
	sender, u, job := outboundFixture(t)
	store, err := state.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sender.Feedback = &flakyFeedback{Store: store, fails: 2}
	mailmsg.SetRelayTransportForTest(func(string, []string, []byte) (string, error) { return "0107-ses-retried-000000", nil })
	t.Cleanup(func() { mailmsg.SetRelayTransportForTest(nil) })
	if _, err := sender.Send(ctx, u.ID, "33333333-3333-4333-8333-333333333333", job); err != nil {
		t.Fatal(err)
	}
	if got, _, err := store.SESMessageAccount(ctx, "0107-ses-retried-000000"); err != nil || got != u.ID {
		t.Fatalf("mapping after two transient failures: %q %v", got, err)
	}
}
