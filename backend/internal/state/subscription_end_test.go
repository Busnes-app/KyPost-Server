package state

import (
	"slices"
	"testing"
	"time"
)

// A hosted browser subscription ends 30 days after its sign-in; one from before sign-ins
// were stored ends on a fixed day. Self-hosted ones have no end.
func TestHostedPushSubscriptionEnds(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := subscriptionsWithoutSignInEnd.Add(-time.Hour)
	add := func(endpoint string, signIn time.Time) {
		t.Helper()
		sub := NotificationSubscription{Endpoint: endpoint}
		if !signIn.IsZero() {
			sub.SSOIssuer, sub.SSOClientID, sub.SSOSubject, sub.SSOSID, sub.SSOIssuedAt = "https://id", "kypost", "alice", "sid", signIn.Unix()
		}
		if err := s.UpsertNotificationSubscription(sub); err != nil {
			t.Fatal(err)
		}
	}
	live := func(hosted bool, at time.Time, want ...string) {
		t.Helper()
		subs, err := s.LiveNotificationSubscriptions(hosted, at)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, sub := range subs {
			got = append(got, sub.Endpoint)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("live %q, want %q", got, want)
		}
	}
	add("no-sign-in", time.Time{})
	add("day-29", now.Add(-29*24*time.Hour))
	add("day-30", now.Add(-HostedNativeDeviceHardTTL))
	live(false, now.Add(1000*24*time.Hour), "no-sign-in", "day-29", "day-30")
	live(true, now, "no-sign-in", "day-29")
	live(false, now, "no-sign-in", "day-29") // the ended one is gone, not hidden
	// A visit renews it with the present sign-in, all of it.
	add("no-sign-in", now)
	live(true, subscriptionsWithoutSignInEnd.Add(2*24*time.Hour), "no-sign-in")
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 || subs[0].SSOIssuer != "https://id" || subs[0].SSOClientID != "kypost" || subs[0].SSOSubject != "alice" || subs[0].SSOSID != "sid" || subs[0].SSOIssuedAt != now.Unix() {
		t.Fatalf("stored sign-in: %+v %v", subs, err)
	}
}
