package sso

import (
	"context"
	"testing"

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
			got, err := store.SESMessageAccount(ctx, "0107018c2f6a7b8c-ses-message-000000")
			if err != nil || (got == u.ID) != tc.want || !tc.want && got != "" {
				t.Fatalf("mapped to %q (%v), want recorded=%v", got, err, tc.want)
			}
		})
	}
}
