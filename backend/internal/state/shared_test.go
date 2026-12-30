package state_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// openScope inserts an active user-state scope as mailbox.PrepareShared does
// and opens it as the runtime role.
func openScope(t *testing.T, e *sharedv2test.Env, org, id string) *state.Store {
	t.Helper()
	if _, err := e.Super.Exec(context.Background(), `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
 VALUES ($1, $2, 'user', 'active', 0)`, org, id); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenShared(context.Background(), org, id)
	if err != nil {
		t.Fatalf("OpenShared(%s, %s): %v", org, id, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Meta, processed, decisions, deferrals and pull notifications on the shared
// tables, each scope seeing only its own rows.
func TestSharedStateCore(t *testing.T) {
	e := sharedv2test.Setup(t)
	a, b := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgA", "userB")

	must(t, a.SetCheckpoint("42"))
	if cp, err := a.Checkpoint(); err != nil || cp != "42" {
		t.Fatalf("Checkpoint = %q, %v", cp, err)
	}
	must(t, a.RecordPollTick(state.PollTick{Fetched: 3, CheckpointHeld: true}))
	if tick, ok, held, err := a.LastPollTick(); err != nil || !ok || tick.Fetched != 3 || held == "" {
		t.Fatalf("LastPollTick = %+v, %v, %q, %v", tick, ok, held, err)
	}
	sub, err := a.GetOrCreateSubscriberID()
	must(t, err)
	if again, _ := a.GetOrCreateSubscriberID(); again != sub || a.SubscriberID() != sub {
		t.Fatal("subscriber ID not stable")
	}
	if prev, err := a.RotateSubscriberID(); err != nil || prev != sub || a.SubscriberID() == sub {
		t.Fatalf("RotateSubscriberID = %q, %v", prev, err)
	}
	must(t, a.SetNativeDeliveryMode("pull"))
	if a.NativeDeliveryMode() != state.DeliveryModePull || b.NativeDeliveryMode() != state.DeliveryModePush {
		t.Fatal("delivery mode not per scope")
	}
	if changed, err := a.SetAICreditsExhausted(""); err != nil || !changed {
		t.Fatalf("SetAICreditsExhausted = %v, %v", changed, err)
	}
	if out, _ := a.AICreditsExhausted(); !out {
		t.Fatal("AI credits flag not stored")
	}
	if n, err := a.SetServerUpdateNotified("1.2"); err != nil || !n {
		t.Fatalf("SetServerUpdateNotified = %v, %v", n, err)
	}
	if n, _ := a.SetServerUpdateNotified("1.2"); n {
		t.Fatal("same version notified twice")
	}
	// Hot keys are typed columns of the scope row; the rest are scope_meta rows.
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.scopes WHERE scope_id = 'userA' AND checkpoint = '42'
 AND native_delivery_mode = 'pull' AND subscriber_id <> ''`); n != 1 {
		t.Fatal("typed meta keys are not scope columns")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.scope_meta WHERE scope_id = 'userA' AND key IN ('checkpoint', 'subscriber_id')`); n != 0 {
		t.Fatal("a typed key leaked into scope_meta")
	}
	if cp, _ := b.Checkpoint(); cp != "" || b.SubscriberID() != "" {
		t.Fatal("scope B sees scope A's meta")
	}
	must(t, e.Super.QueryRow(context.Background(), `UPDATE kypost_user_state.scopes SET mail_source = 'imap' WHERE scope_id = 'userA' RETURNING 1`).Scan(new(int)))
	if a.BindMailSource("imap") != nil || !errors.Is(b.BindMailSource("imap"), state.ErrMailSource) {
		t.Fatal("BindMailSource does not read the scope's mail_source")
	}

	must(t, a.MarkProcessed("m1"))
	must(t, a.RecordProcessedDecision(state.Decision{MessageID: "m2", Status: "failed", Subject: "s2"}))
	must(t, a.AddDecision(state.Decision{MessageID: "m3", Status: "applied", Subject: "s3"}))
	must(t, a.RecordReplacementDecision("m4", state.Decision{MessageID: "m5", Status: "applied"}))
	for _, id := range []string{"m1", "m2", "m4", "m5"} {
		if seen, err := a.Seen(id); err != nil || !seen {
			t.Fatalf("Seen(%s) = %v, %v", id, seen, err)
		}
	}
	if seen, _ := b.Seen("m1"); seen {
		t.Fatal("scope B sees scope A's processed set")
	}
	ds, err := a.DecisionsStrict(0)
	must(t, err)
	if len(ds) != 3 || ds[0].MessageID != "m5" || ds[2].MessageID != "m2" {
		t.Fatalf("DecisionsStrict = %+v", ds)
	}
	if ds, _ := a.DecisionsStrict(1); len(ds) != 1 {
		t.Fatal("DecisionsStrict ignores its limit")
	}
	if n := e.Int(t, `SELECT next_decision_id FROM kypost_user_state.scopes WHERE scope_id = 'userA'`); n != 4 {
		t.Fatalf("next_decision_id = %d, want 4", n)
	}
	if n, err := a.FailedDecisionsSince(time.Now().Add(-time.Hour)); err != nil || n != 1 {
		t.Fatalf("FailedDecisionsSince = %d, %v", n, err)
	}
	if ok, _ := a.HasDecisionWithStatus("m3", "applied"); !ok {
		t.Fatal("HasDecisionWithStatus missed m3")
	}
	must(t, a.RedactDecisionSubjects("m3"))
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE scope_id = 'userA' AND subject <> ''`); n != 1 {
		t.Fatalf("%d decisions keep a subject, want 1", n)
	}
	if ds, _ := b.DecisionsStrict(0); len(ds) != 0 {
		t.Fatal("scope B sees scope A's decisions")
	}

	for i := 1; i <= 3; i++ {
		if n, err := a.RecordDeferral("d1"); err != nil || n != i {
			t.Fatalf("RecordDeferral #%d = %d, %v", i, n, err)
		}
	}
	if n, _, err := a.DeferralStats(); err != nil || n != 1 {
		t.Fatalf("DeferralStats = %d, %v", n, err)
	}
	must(t, a.ClearDeferral("d1"))
	if n, err := a.DeferralAttempts("d1"); err != nil || n != 0 {
		t.Fatalf("DeferralAttempts after clear = %d, %v", n, err)
	}
	must(t, a.ResetUIDNamespace("7"))
	if seen, _ := a.Seen("m1"); seen {
		t.Fatal("ResetUIDNamespace kept the processed set")
	}

	for i := range 102 {
		must(t, a.EnqueuePullNotification(state.PullNotification{Title: "t", Data: map[string]string{"messageId": fmt.Sprint(i), "subject": "x"}}))
	}
	must(t, a.EnqueuePullNotification(state.PullNotification{Title: "only", DeviceIDs: []string{"dev1"}}))
	got, cursor, err := a.PullNotificationsAfterStrict("dev2", 0)
	if err != nil || cursor != 103 || len(got) != 99 || got[0].Seq != 4 {
		t.Fatalf("PullNotificationsAfterStrict(dev2) = %+v, cursor %d, %v", got, cursor, err)
	}
	if got, _, _ := a.PullNotificationsAfterStrict("dev1", 102); len(got) != 1 || got[0].Title != "only" {
		t.Fatalf("addressed notification = %+v", got)
	}
	must(t, a.RedactPullNotifications("50", "New message", ""))
	if got, _, _ := a.PullNotificationsAfterStrict("dev2", 50); got[0].Title != "New message" || got[0].Data["subject"] != "" {
		t.Fatalf("redacted notification = %+v", got[0])
	}
	if got, cursor, _ := b.PullNotificationsAfterStrict("dev2", 0); len(got) != 0 || cursor != 0 {
		t.Fatal("scope B sees scope A's pull queue")
	}
}

// A repeat of a pending notification (Since set) is queued once per device and
// message, however often it comes; an earlier notification of the same message
// is not its entry (a woken snooze notifies again), and one the cap already
// trimmed is not added back at the cost of a newer one.
func TestSharedPullRepeatsAreIdempotent(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := openScope(t, e, "orgA", "userA")
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	put := func(id, mailbox, created string, since time.Time, devices ...string) {
		t.Helper()
		data := map[string]string{"messageId": id}
		if mailbox != "" {
			data["mailbox"] = mailbox
		}
		must(t, s.EnqueuePullNotification(state.PullNotification{Data: data, CreatedAt: created, Since: since, DeviceIDs: devices}))
	}
	count := func(device, id, mailbox string) (n int) {
		t.Helper()
		got, _, err := s.PullNotificationsAfterStrict(device, 0)
		must(t, err)
		for _, g := range got {
			if g.Data["messageId"] == id && g.Data["mailbox"] == mailbox {
				n++
			}
		}
		return n
	}
	since := time.Now().Add(-time.Hour)
	put("m1", "", ago(50*time.Minute), time.Time{}, "a")
	for range 5 {
		put("m1", "", "", since, "a", "b") // b was never queued: once, then nothing
	}
	put("m1", "work", "", since, "a") // another mailbox's message
	if a, b, w := count("a", "m1", ""), count("b", "m1", ""), count("a", "m1", "work"); a != 1 || b != 1 || w != 1 {
		t.Fatalf("m1 queued %d times for a, %d for b, %d for the other mailbox; want one each", a, b, w)
	}
	_, cursor, _ := s.PullNotificationsAfterStrict("a", 0)
	if cursor != 3 {
		t.Fatalf("cursor %d after 3 entries: a repeat that adds nothing moved it", cursor)
	}
	put("m1", "", "", time.Time{}, "a") // a woken snooze is a new notification
	if n := count("a", "m1", ""); n != 2 {
		t.Fatalf("a new notification of a queued message: %d entries, want 2", n)
	}
	put("m1", "", "", time.Now().Add(time.Hour), "a") // and only entries since it was made count
	if n := count("a", "m1", ""); n != 3 {
		t.Fatalf("an older notification's entry was taken for the repeat's own: %d entries, want 3", n)
	}

	// A deleted message's entry is blank (sys_forget_messages): no phone gets it, a repeat
	// does not queue it anew, and the phones' place in the queue stays right.
	put("m3", "", "", time.Time{}, "a")
	_, before, _ := s.PullNotificationsAfterStrict("a", 0)
	if _, err := e.Super.Exec(context.Background(), `UPDATE kypost_user_state.pull_notifications SET title = '', body = '', data = '' WHERE message_ref = 'm3'`); err != nil {
		t.Fatal(err)
	}
	put("m3", "", "", since, "a")
	if got, after, err := s.PullNotificationsAfterStrict("a", before-1); err != nil || len(got) != 0 || after != before {
		t.Fatalf("a deleted message's notification: %+v, cursor %d (was %d), %v", got, after, before, err)
	}

	put("m2", "", ago(30*time.Minute), time.Time{}, "a")
	for i := range 100 {
		put(fmt.Sprintf("new%d", i), "", ago(20*time.Minute), time.Time{}, "a")
	}
	put("m2", "", "", time.Now().Add(-31*time.Minute), "a")
	if n, first := count("a", "m2", ""), count("a", "new0", ""); n != 0 || first != 1 {
		t.Fatalf("a repeat of a trimmed notification: %d entries for it, %d for the oldest undelivered one; want 0 and 1", n, first)
	}
}

// Web push subscriptions and native devices, with sealed auth and limits.
func TestSharedStateDevices(t *testing.T) {
	e := sharedv2test.Setup(t)
	a, b := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgA", "userB")

	must(t, a.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push/1", Auth: "old"}))
	must(t, a.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push/1", Auth: "secret", P256DH: "k", SSOIssuer: "i", SSOClientID: "c", SSOSubject: "s", SSOSID: "sid", SSOIssuedAt: 7, SessionMark: "m"}))
	if held, err := a.HoldsNotificationSubscription("https://push/1"); err != nil || !held {
		t.Fatalf("held = %v, %v", held, err)
	}
	if held, err := b.HoldsNotificationSubscription("https://push/1"); err != nil || held {
		t.Fatalf("scope B holds scope A's subscription: %v, %v", held, err)
	}
	subs, err := a.ListNotificationSubscriptionsStrict()
	if err != nil || len(subs) != 1 || subs[0].Auth != "secret" || subs[0].SSOIssuer != "i" || subs[0].SSOClientID != "c" || subs[0].SSOSubject != "s" || subs[0].SSOSID != "sid" || subs[0].SSOIssuedAt != 7 || subs[0].SessionMark != "m" {
		t.Fatalf("subscriptions = %+v, %v", subs, err)
	}
	// Ending what was read spares what a later sign-in stored under the same endpoint.
	must(t, a.EndNotificationSubscriptions(func(read state.NotificationSubscription) bool {
		read.SSOSID, read.SSOIssuedAt = "later", 8
		must(t, a.UpsertNotificationSubscription(read))
		return true
	}))
	if subs, err := a.ListNotificationSubscriptionsStrict(); err != nil || len(subs) != 1 || subs[0].SSOSID != "later" {
		t.Fatalf("subscriptions = %+v, %v; want the later sign-in's", subs, err)
	}
	must(t, a.EndNotificationSubscriptions(func(state.NotificationSubscription) bool { return true }))
	if subs, _ := a.ListNotificationSubscriptionsStrict(); len(subs) != 0 {
		t.Fatalf("subscriptions = %+v, want none", subs)
	}
	must(t, a.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push/1", Auth: "secret", P256DH: "k"}))
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.notifications WHERE auth LIKE 'kpps1:%'`); n != 1 {
		t.Fatal("subscription auth not sealed at rest")
	}
	for i := 2; i <= state.MaxNotificationSubscriptions; i++ {
		must(t, a.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: fmt.Sprint("https://push/", i)}))
	}
	if err := a.UpsertNotificationSubscription(state.NotificationSubscription{Endpoint: "https://push/x"}); !errors.Is(err, state.ErrRegistrationLimit) {
		t.Fatalf("subscription over the limit: %v", err)
	}
	if ok, err := a.RemoveNotificationSubscription("https://push/1"); err != nil || !ok {
		t.Fatalf("RemoveNotificationSubscription = %v, %v", ok, err)
	}
	if subs, _ := b.ListNotificationSubscriptionsStrict(); len(subs) != 0 {
		t.Fatal("scope B sees scope A's subscriptions")
	}

	dev := state.NativeDevice{DeviceID: "dev1", Platform: "Android", PushToken: "tok", Auth: "a1", SecretHash: "h1"}
	must(t, a.UpsertNativeDevice(dev))
	got, ok, err := a.GetNativeDevice("dev1")
	if err != nil || !ok || got.Platform != "android" || got.Auth != "a1" || got.RegisteredAt == "" {
		t.Fatalf("GetNativeDevice = %+v, %v, %v", got, ok, err)
	}
	for hash, want := range map[string]bool{"h1": true, "other": false} {
		if held, err := a.HoldsNativeDevice("dev1", hash); err != nil || held != want {
			t.Fatalf("holds dev1 with %s = %v, %v", hash, held, err)
		}
	}
	// A re-registration with the same push token adopts the existing ID.
	must(t, a.UpsertNativeDevice(state.NativeDevice{Platform: "android", PushToken: "tok", SecretHash: "h2"}))
	if list, _ := a.ListNativeDevicesStrict(); len(list) != 1 || list[0].DeviceID != "dev1" || list[0].SecretHash != "h2" {
		t.Fatalf("token merge = %+v", list)
	}
	if _, err := a.SetNativeDeviceEnrollmentKey("dev1", "pk", "now", []int{2}); err != nil {
		t.Fatal(err)
	}
	enr := state.DeviceEnrollment{Version: 2, Generation: 5, Fingerprint: "fp"}
	must(t, a.RecordNativeDeviceDelivery("dev1", enr))
	if ok, err := a.ConfirmNativeDeviceEnrollment("dev1", enr); err != nil || !ok {
		t.Fatalf("ConfirmNativeDeviceEnrollment = %v, %v", ok, err)
	}
	if got, _, _ := a.GetNativeDevice("dev1"); !got.EncryptionEnrolled || got.EnrolledGeneration != 5 || got.EnrollmentPublicKey != "pk" {
		t.Fatalf("enrollment = %+v", got)
	}
	// A plain upsert keeps the enrollment it may not set.
	must(t, a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "dev1", Platform: "android", SecretHash: "h2"}))
	if got, _, _ := a.GetNativeDevice("dev1"); !got.EncryptionEnrolled {
		t.Fatal("upsert dropped the enrollment")
	}
	if n, err := a.ClearDeviceEnrollments(); err != nil || n != 1 {
		t.Fatalf("ClearDeviceEnrollments = %d, %v", n, err)
	}
	if ok, _ := a.SetNativeDeviceMFAApprover("dev1", true); !ok {
		t.Fatal("SetNativeDeviceMFAApprover missed")
	}
	if ok, err := a.SetNativeDevicePush("dev1", "h2", "fcm", "tok2", "p", "a2"); err != nil || !ok {
		t.Fatalf("SetNativeDevicePush = %v, %v", ok, err)
	}
	if ok, _ := a.SetNativeDevicePush("dev1", "wrong", "fcm", "tok3", "p", ""); ok {
		t.Fatal("SetNativeDevicePush ignored the secret hash")
	}
	must(t, a.WithNativeSendDevice(context.Background(), "dev1", func(d state.NativeDevice) error {
		if d.Auth != "a2" || !d.MFAApprover {
			return fmt.Errorf("send device = %+v", d)
		}
		return nil
	}))
	if err := b.WithNativeSendDevice(context.Background(), "dev1", func(state.NativeDevice) error { return nil }); !errors.Is(err, state.ErrNativeSendDevice) {
		t.Fatalf("scope B sent through scope A's device: %v", err)
	}
	sendFenceIsDeviceOnly(t, a)
	// device_id is unique across the cell.
	if err := b.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "dev1", Platform: "ios"}); err == nil {
		t.Fatal("scope B took scope A's device ID")
	}

	// Full: an expired sign-in keeps its place until the caller has recorded and removed it.
	now := time.Now().Unix()
	for i := 2; i <= state.MaxNativeDevices; i++ {
		d := state.NativeDevice{DeviceID: fmt.Sprint("dev", i), Platform: "ios"}
		if i == 2 {
			d.SSOIssuer, d.ExpiresAt, d.HardExpiresAt = "https://id", now-10, now+100
		}
		must(t, a.UpsertNativeDeviceByID(d))
	}
	if err := a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "devNew", Platform: "ios"}); !errors.Is(err, state.ErrRegistrationLimit) {
		t.Fatalf("beside an expired sign-in: %v", err)
	}
	if ok, err := a.RemoveNativeDevice("dev2"); err != nil || !ok {
		t.Fatalf("RemoveNativeDevice = %v, %v", ok, err)
	}
	must(t, a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "devNew", Platform: "ios"}))
	if err := a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "devOver", Platform: "ios"}); !errors.Is(err, state.ErrRegistrationLimit) {
		t.Fatalf("device over the limit: %v", err)
	}
	must(t, a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "dev3", Platform: "ios", SecretHash: "h3"}))
	for _, step := range []struct {
		hash string
		left bool
	}{{"other", true}, {"h3", false}} {
		if removed, err := a.RemoveNativeDeviceWithSecret("dev3", step.hash); err != nil || removed == step.left {
			t.Fatalf("removing dev3 with %s: %v, %v", step.hash, removed, err)
		}
		if _, ok, err := a.GetNativeDevice("dev3"); err != nil || ok != step.left {
			t.Fatalf("dev3 after removing it with %s: %v, %v", step.hash, ok, err)
		}
	}
	if ok, err := a.RemoveNativeDevice("devNew"); err != nil || !ok {
		t.Fatalf("RemoveNativeDevice = %v, %v", ok, err)
	}
	if list, _ := b.ListNativeDevicesStrict(); len(list) != 0 {
		t.Fatal("scope B sees scope A's devices")
	}
}

// Sorter, snoozes, out-of-office claims and the chunked cleanup.
func TestSharedStateSorterSnoozesCleanup(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b, other := openScope(t, e, "orgA", "userA"), openScope(t, e, "orgA", "userB"), openScope(t, e, "orgB", "userC")

	check := state.SorterCheck("s", "subj")
	must(t, a.RecordSorterPrediction("m1", check, "mdl", []float32{1, 2}, "Work"))
	// The same message IDs in another mailbox of the organisation and in another organisation.
	must(t, b.RecordSorterPrediction("m1", check, "mdl", []float32{1, 2}, "B"))
	must(t, b.RecordSorterPrediction("m2", check, "mdl", []float32{1, 2}, "B"))
	must(t, other.RecordSorterPrediction("m1", check, "mdl", []float32{1, 2}, "C"))
	must(t, other.RecordSorterPrediction("m3", check, "mdl", []float32{1, 2}, "C"))
	ids := []string{"m1", "m2", "m3", "unknown"}
	for _, c := range []struct {
		s    *state.Store
		want map[string]string
	}{{a, map[string]string{"m1": "Work"}}, {b, map[string]string{"m1": "B", "m2": "B"}}, {other, map[string]string{"m1": "C", "m3": "C"}}} {
		if got, err := c.s.SorterPredictions(ids); err != nil || !maps.Equal(got, c.want) {
			t.Fatalf("SorterPredictions = %v, %v, want %v", got, err, c.want)
		}
	}
	if changed, err := a.RecordSorterCorrection("m1", check, "Home"); err != nil || !changed {
		t.Fatalf("RecordSorterCorrection = %v, %v", changed, err)
	}
	if gen, _ := a.SorterGeneration(); gen != "1" {
		t.Fatalf("sorter generation = %q", gen)
	}
	if ex, err := a.SorterCorrectionsStrict("mdl"); err != nil || len(ex) != 1 || ex[0].Label != "Home" || len(ex[0].Vec) != 2 {
		t.Fatalf("SorterCorrectionsStrict = %+v, %v", ex, err)
	}
	if n := e.Int(t, `SELECT next_correction_rowid FROM kypost_user_state.scopes WHERE scope_id = 'userA'`); n != 2 {
		t.Fatalf("next_correction_rowid = %d", n)
	}
	if ex, _ := b.SorterCorrectionsStrict("mdl"); len(ex) != 0 {
		t.Fatal("scope B sees scope A's corrections")
	}

	must(t, a.Snooze("s1", 100))
	must(t, a.Snooze("s2", 1<<40))
	if due, err := a.DueSnoozes(200); err != nil || len(due) != 1 || due[0].MessageID != "s1" {
		t.Fatalf("DueSnoozes = %+v, %v", due, err)
	}
	must(t, a.MarkWoken("s1", "inbox1", time.Now().Unix()))
	if w, _ := a.Woken(); len(w) != 1 || w[0].InboxID != "inbox1" {
		t.Fatalf("Woken = %+v", w)
	}
	must(t, a.DropSnooze("s2"))
	if l, _ := a.ListSnoozes(); len(l) != 0 {
		t.Fatalf("ListSnoozes = %+v", l)
	}

	now := time.Now().Unix()
	if ok, err := a.ClaimOutOfOfficeReply(ctx, "k1", "x@example.org", "p1", now); err != nil || !ok {
		t.Fatalf("first OOO claim = %v, %v", ok, err)
	}
	if ok, _ := a.ClaimOutOfOfficeReply(ctx, "k2", "x@example.org", "p1", now); ok {
		t.Fatal("second OOO reply to the same sender in one period")
	}
	if ok, _ := b.ClaimOutOfOfficeReply(ctx, "k1", "x@example.org", "p1", now); !ok {
		t.Fatal("scope B's claim blocked by scope A's")
	}

	// Cleanup deletes old rows in chunks, only its own.
	old := time.Now().AddDate(0, 0, -40).Unix()
	for _, scope := range []string{"userA", "userB"} {
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.processed (org_id, scope_id, message_id, seen_at)
 SELECT 'orgA', $1, 'old' || g, $2 FROM generate_series(1, 2500) AS g`, scope, old); err != nil {
			t.Fatal(err)
		}
	}
	must(t, a.MarkProcessed("fresh"))
	must(t, a.Cleanup(30))
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.processed WHERE scope_id = 'userA'`); n != 1 {
		t.Fatalf("%d processed rows left in A, want 1", n)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.processed WHERE scope_id = 'userB'`); n != 2500 {
		t.Fatalf("A's cleanup touched B: %d rows", n)
	}
	if a.LastCleanup() == "" {
		t.Fatal("LastCleanup not recorded")
	}
	if w, _ := a.Woken(); len(w) != 1 {
		t.Fatal("cleanup pruned a recent woken pin")
	}
}

// Negative: a scope store reaches no root-only table, OpenShared admits only
// an active scope of the named org, and a lost lease writes nothing.
func TestSharedStateFailsClosed(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a := openScope(t, e, "orgA", "userA")
	for name, err := range map[string]error{
		"PutSession": a.PutSession(ctx, "h", "userA", "", "{}", time.Now().Add(time.Hour).UnixMilli(), state.SessionFence{}),
		"SetSetting": a.SetSetting("k", "v"),
		"TakeLease":  func() error { _, err := a.TakeLease(ctx, "k", "h", time.Minute); return err }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "shared_v2") {
			t.Errorf("%s on a scope store: %v", name, err)
		}
	}
	// A scope has no directory: what would derive a fence pool or sweep files
	// from one fails closed, naming the scope, even run from inside STATE_DIR.
	t.Chdir(os.Getenv("STATE_DIR"))
	for name, err := range map[string]error{
		"HoldFences":      func() error { _, _, err := a.HoldFences(ctx, []state.Fence{{Name: "fence:sso-lifecycle"}}); return err }(),
		"SealAllPushAuth": a.SealAllPushAuth(ctx),
	} {
		if err == nil || !strings.Contains(err.Error(), "shared_v2") || !strings.Contains(err.Error(), "orgA/userA") {
			t.Errorf("%s on a scope store: %v", name, err)
		}
	}
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at)
 VALUES ('orgA', 'pending1', 'user', 'pending', 0)`); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"orgA", "missing"}, {"orgA", "pending1"}, {"orgB", "userA"}} {
		if _, err := state.OpenShared(ctx, c[0], c[1]); !errors.Is(err, state.ErrScopeNotActive) {
			t.Errorf("OpenShared(%s, %s) = %v", c[0], c[1], err)
		}
	}

	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_state.replay_ids (id, attempt, expires_at) VALUES ('claim', 'mine', 9e15)`); err != nil {
		t.Fatal(err)
	}
	must(t, a.RecordProcessedDecisionUnder(&state.Lease{Key: "claim", Holder: "mine", Window: time.Minute}, state.Decision{MessageID: "m1"}))
	err := a.RecordProcessedDecisionUnder(&state.Lease{Key: "claim", Holder: "other", Window: time.Minute}, state.Decision{MessageID: "m2"})
	if !errors.Is(err, state.ErrLeaseLost) {
		t.Fatalf("write under a lost lease: %v", err)
	}
	if seen, _ := a.Seen("m2"); seen {
		t.Fatal("a lost lease still retired the message")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE scope_id = 'userA'`); n != 1 {
		t.Fatalf("%d decisions, want 1", n)
	}

	// The runtime role cannot touch another scope's rows even by naming them.
	err = dbbackend.ScopedTx(ctx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: "orgA", EntityID: "userA"}, dbbackend.TxOptions{},
		func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.processed (org_id, scope_id, message_id, seen_at) VALUES ('orgA', 'userB', 'x', 0)`)
			return err
		})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("insert into another scope: %v", err)
	}
}

const week = 604800

// Spec §7.1 PR 3 gate: a decision expires at its own 24-hour cutoff to the
// second, inside the weekly partition that straddles it; wholly expired weeks
// are dropped; decisions_default rows with no usable time, or one ahead of
// the clock, expire by inserted_at. Negative: the runtime role can do none of it directly, and no
// caller can move the cutoff later.
func TestDecisionsExact24HourCutoffAcrossWeeklyPartition(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a := openScope(t, e, "orgA", "userA")
	b := openScope(t, e, "orgB", "userB")

	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	cutoff := now.Unix() - 86400
	if cutoff%week == 0 { // keep cutoff-1 and cutoff in one week
		now, cutoff = now.Add(-2*time.Second), cutoff-2
	}
	if _, _, err := state.ExpireSharedDecisions(ctx, now); err != nil {
		t.Fatal(err)
	}
	straddle := fmt.Sprint("decisions_w", cutoff/week)
	if n := e.Int(t, `SELECT count(*) FROM pg_catalog.pg_inherits WHERE inhparent = 'kypost_user_state.decisions'::regclass
 AND inhrelid::regclass::text IN ($1, $2)`, "kypost_user_state."+straddle, fmt.Sprint("kypost_user_state.decisions_w", now.Unix()/week+4)); n != 2 {
		t.Fatalf("rotation did not create the straddling week and four ahead (%d of 2)", n)
	}
	// A wholly expired week, as a pre-existing partition.
	gone := cutoff/week - 2
	if _, err := e.Super.Exec(ctx, fmt.Sprintf(`SET ROLE kypost_owner; CREATE TABLE kypost_user_state.decisions_w%d
 PARTITION OF kypost_user_state.decisions FOR VALUES FROM (%d) TO (%d); RESET ROLE`, gone, gone*week, (gone+1)*week)); err != nil {
		t.Fatal(err)
	}
	at := func(s *state.Store, id string, unix int64) {
		t.Helper()
		must(t, s.AddDecision(state.Decision{MessageID: id, Status: "applied", AtUTC: time.Unix(unix, 0).UTC().Format(time.RFC3339)}))
	}
	at(a, "before", cutoff-1)
	at(a, "exact", cutoff)
	at(a, "after", cutoff+1)
	at(a, "recent", now.Unix()-3600)
	at(b, "otherBefore", cutoff-1)
	at(a, "oldWeek", gone*week+5)
	must(t, a.AddDecision(state.Decision{MessageID: "undated", AtUTC: "not a time"}))
	must(t, a.AddDecision(state.Decision{MessageID: "undatedOld", AtUTC: "not a time"}))
	at(a, "ahead", now.Unix()+100*week)
	at(a, "aheadOld", now.Unix()+100*week)
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.decisions SET inserted_at = $1 WHERE message_id IN ('undatedOld', 'aheadOld')`, cutoff-1); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE message_id IN ('before', 'exact', 'after')
 AND tableoid = $1::regclass`, "kypost_user_state."+straddle); n != 3 {
		t.Fatal("the cutoff rows are not in the straddling weekly partition")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions_default WHERE message_id LIKE 'undated%' AND at_unix = 0`); n != 2 {
		t.Fatal("undated decisions did not land in decisions_default")
	}

	// Negative: no direct partition DDL, default-partition or partition access
	// for the runtime role.
	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	must(t, err)
	defer conn.Close(ctx)
	for _, q := range []string{
		`DROP TABLE kypost_user_state.` + straddle,
		`CREATE TABLE kypost_user_state.decisions_w1 PARTITION OF kypost_user_state.decisions FOR VALUES FROM (604800) TO (1209600)`,
		`DELETE FROM kypost_user_state.decisions_default`,
		`SELECT count(*) FROM kypost_user_state.` + straddle,
	} {
		if _, err := conn.Exec(ctx, q); err == nil {
			t.Errorf("runtime role ran %q", q)
		}
	}
	deleted, _, err := state.ExpireSharedDecisions(ctx, now)
	must(t, err)
	var left []string
	rows, err := e.Super.Query(ctx, `SELECT message_id FROM kypost_user_state.decisions ORDER BY message_id`)
	must(t, err)
	left, err = pgx.CollectRows(rows, pgx.RowTo[string])
	must(t, err)
	if got := strings.Join(left, ","); got != "after,ahead,exact,recent,undated" || deleted != 4 {
		t.Fatalf("left = %s (deleted %d), want after,ahead,exact,recent,undated (4)", got, deleted)
	}
	if n := e.Int(t, `SELECT count(*) FROM pg_catalog.pg_class WHERE relname = $1`, fmt.Sprint("decisions_w", gone)); n != 0 {
		t.Fatal("the wholly expired week was not dropped")
	}
	if ds, _ := a.DecisionsStrict(0); len(ds) != 5 {
		t.Fatalf("scope A reads %d decisions, want 5", len(ds))
	}

	// Negative: a later now cannot expire a row before its 24 hours (the
	// database clock bounds it; the cutoff rows are past that by now).
	if _, _, err := state.ExpireSharedDecisions(ctx, now.AddDate(0, 3, 0)); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_user_state.decisions WHERE message_id IN ('recent', 'undated')`); n != 2 {
		t.Fatal("a future now expired rows inside their 24 hours")
	}
}

// A slow action under the send fence holds off changes to its device only:
// another registration, a scope write and a second send from the same device
// proceed, and re-pairing or removing the device waits until the action returns.
func sendFenceIsDeviceOnly(t *testing.T, a *state.Store) {
	t.Helper()
	ctx := context.Background()
	must(t, a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "slow", Platform: "ios", SecretHash: "hs"}))
	started, release, sent := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var finished atomic.Bool
	go func() {
		sent <- a.WithNativeSendDevice(ctx, "slow", func(state.NativeDevice) error {
			close(started)
			<-release
			finished.Store(true)
			return nil
		})
	}()
	<-started
	within := func(what string, f func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s during a slow send: %v", what, err)
			}
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatalf("%s waited for a slow send on another device", what)
		}
	}
	within("registering another device", func() error {
		return a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "other", Platform: "ios"})
	})
	within("a scope write", func() error { return a.SetCheckpoint("42") })
	within("a second send from the device", func() error {
		return a.WithNativeSendDevice(ctx, "slow", func(state.NativeDevice) error { return nil })
	})
	// Re-pairing (an update) and removal of the fenced device both wait.
	changes := []func() error{
		func() error {
			return a.UpsertNativeDeviceByID(state.NativeDevice{DeviceID: "slow", Platform: "ios", SecretHash: "hs2"})
		},
		func() error { _, err := a.RemoveNativeDevice("slow"); return err },
	}
	waited := make(chan error, len(changes))
	for _, change := range changes {
		go func() {
			err := change()
			if err == nil && !finished.Load() {
				err = errors.New("the device changed while its send was in its fence")
			}
			waited <- err
		}()
	}
	select {
	case err := <-waited:
		close(release)
		t.Fatalf("a change to the device did not wait for the send fence: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	must(t, <-sent)
	for range changes {
		must(t, <-waited)
	}
	if _, err := a.RemoveNativeDevice("slow"); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.RemoveNativeDevice("other"); err != nil || !ok {
		t.Fatalf("RemoveNativeDevice(other) = %v, %v", ok, err)
	}
}

// Part B (spec §3.2 item 3): a decision and its pending notification commit
// together under the writer's claim; every later write needs that claim, so a
// sender that lost it (paused past its lease, the row claimed again) writes
// nothing; a settle keeps the destinations still open for a retry, or deletes
// the row when none is left; a lost message lease writes neither; a nil
// notification writes none.
func TestSharedPendingNotifications(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a := openScope(t, e, "orgA", "userA")
	pending := func() int64 {
		return e.Int(t, `SELECT count(*) FROM kypost_user_state.pending_notifications WHERE scope_id = 'userA'`)
	}
	leaseLeft := func() int64 {
		return e.Int(t, `SELECT lease_until - floor(date_part('epoch', now()))::bigint FROM kypost_user_state.pending_notifications WHERE message_id = 'm1'`)
	}
	n := &state.PendingNotification{MessageID: "m1", Sender: "s@x.test", Subject: "Hi", Label: "Primary", Keywords: []string{"k"}}
	must(t, a.RecordProcessedDecisionNotifying(nil, state.Decision{MessageID: "m1", Status: "applied"}, n))
	if seen, err := a.Seen("m1"); err != nil || !seen || pending() != 1 || n.Claim == "" || n.Attempts != 1 {
		t.Fatalf("decision and notification not written together: seen %v, %v, %d pending, %+v", seen, err, pending(), n)
	}
	if lease := leaseLeft(); lease < 290 || lease > 300 {
		t.Fatalf("lease %d s, want about %d", lease, int(state.NotificationLease/time.Second))
	}
	// No content is stored: a resend reads it from the message.
	if n := e.Int(t, `SELECT count(*) FROM information_schema.columns WHERE table_schema = 'kypost_user_state' AND table_name = 'pending_notifications' AND column_name IN ('sender', 'subject')`); n != 0 {
		t.Fatal("a pending notification stores sender or subject")
	}
	// Already pending (someone else's): kept, and this writer holds no claim.
	again := &state.PendingNotification{MessageID: "m1"}
	must(t, a.AddDecisionNotifying(nil, state.Decision{MessageID: "m1", Status: "applied"}, again))
	if again.Claim != "" || pending() != 1 {
		t.Fatalf("a second writer claimed a pending notification: %+v", again)
	}
	// Still leased to its sender: nothing to claim, but the pass is not clean.
	if got, err := a.ClaimPendingNotifications(10); err != nil || len(got) != 0 {
		t.Fatalf("claimed a leased notification: %+v, %v", got, err)
	}
	if held, err := a.PendingNotificationsHeld(); err != nil || !held {
		t.Fatalf("leased notification not held: %v, %v", held, err)
	}
	if held, err := a.HoldPendingNotification(n); err != nil || !held {
		t.Fatalf("the sender lost its own claim: %v, %v", held, err)
	}
	// One web destination still open, the native channel done: kept for the retry.
	if held, err := a.SettlePendingNotification(n, []string{"w1"}, []string{}, time.Minute); err != nil || !held || pending() != 1 {
		t.Fatalf("settle with a destination open: %v, %v, %d pending", held, err, pending())
	}
	if lease := leaseLeft(); lease < 50 || lease > 60 {
		t.Fatalf("retry after %d s, want about 60", lease)
	}
	expire := func() {
		t.Helper()
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.pending_notifications SET lease_until = 0`); err != nil {
			t.Fatal(err)
		}
	}
	expire()
	got, err := a.ClaimPendingNotifications(10)
	if err != nil || len(got) != 1 || got[0].MessageID != "m1" || got[0].Label != "Primary" || !slices.Equal(got[0].Keywords, []string{"k"}) ||
		got[0].Attempts != 2 || !slices.Equal(got[0].OpenWeb, []string{"w1"}) || got[0].OpenNative == nil || len(got[0].OpenNative) != 0 ||
		got[0].Claim == "" || got[0].Claim == n.Claim || got[0].Age < 0 || got[0].Age > time.Minute {
		t.Fatalf("claim after the retry pause: %+v, %v", got, err)
	}
	if again, err := a.ClaimPendingNotifications(10); err != nil || len(again) != 0 {
		t.Fatalf("a claim renews the lease: %+v, %v", again, err)
	}
	// The first sender paused past its lease: its claim is gone, it writes nothing.
	if held, err := a.HoldPendingNotification(n); err != nil || held {
		t.Fatalf("a lost claim still holds: %v, %v", held, err)
	}
	if held, err := a.SettlePendingNotification(n, []string{}, []string{}, 0); err != nil || held || pending() != 1 {
		t.Fatalf("a lost claim settled the new holder's notification: %v, %v, %d pending", held, err, pending())
	}
	// The new holder could not list the native devices: every one stays open (NULL).
	if held, err := a.SettlePendingNotification(&got[0], []string{}, nil, time.Minute); err != nil || !held {
		t.Fatal(held, err)
	}
	// Nor can a lost claim reopen destinations the holder has settled.
	if held, err := a.SettlePendingNotification(n, []string{"w1"}, []string{"d1"}, 0); err != nil || held {
		t.Fatalf("a lost claim rewrote the open destinations: %v, %v", held, err)
	}
	expire()
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_user_state.pending_notifications SET created_at = created_at - 7200`); err != nil {
		t.Fatal(err)
	}
	third, err := a.ClaimPendingNotifications(10)
	if err != nil || len(third) != 1 || third[0].OpenNative != nil || third[0].OpenWeb == nil || len(third[0].OpenWeb) != 0 ||
		third[0].Attempts != 3 || third[0].Age < 2*time.Hour {
		t.Fatalf("claim with every native device open: %+v, %v", third, err)
	}
	if held, err := a.SettlePendingNotification(&third[0], []string{}, []string{}, 0); err != nil || !held {
		t.Fatal(held, err)
	}
	if held, err := a.PendingNotificationsHeld(); err != nil || held || pending() != 0 {
		t.Fatalf("settled notification still pending: %v, %v", held, err)
	}

	// A lost lease writes neither the decision nor the notification.
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_state.replay_ids (id, attempt, expires_at) VALUES ('claim', 'mine', 9e15)`); err != nil {
		t.Fatal(err)
	}
	err = a.RecordProcessedDecisionNotifying(&state.Lease{Key: "claim", Holder: "other", Window: time.Minute}, state.Decision{MessageID: "m2"},
		&state.PendingNotification{MessageID: "m2"})
	if !errors.Is(err, state.ErrLeaseLost) || pending() != 0 {
		t.Fatalf("lost lease: %v, %d pending", err, pending())
	}
	// No notification to send: no row.
	must(t, a.AddDecisionNotifying(nil, state.Decision{MessageID: "m3", Status: "failed"}, nil))
	if pending() != 0 {
		t.Fatal("a nil notification left a row")
	}
}

// Creating a week's partition beside a writer that holds its scope's row, as every decision
// write does, waits for it instead of deadlocking with it.
func TestDecisionRotationWaitsForAWriter(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := t.Context()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := e.Super.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, created_at) VALUES ('orgA', 'u1', 'user', 'active', 0)`)
	ck(err)
	tx, err := e.Super.Begin(ctx)
	ck(err)
	_, err = tx.Exec(ctx, `UPDATE kypost_user_state.scopes SET next_decision_id = next_decision_id + 1 WHERE scope_id = 'u1'`)
	ck(err)
	rotated := make(chan error, 1)
	go func() { _, _, err := state.ExpireSharedDecisions(ctx, time.Now()); rotated <- err }()
	time.Sleep(300 * time.Millisecond)
	_, err = tx.Exec(ctx, `INSERT INTO kypost_user_state.decisions (org_id, scope_id, id, at_unix) VALUES ('orgA', 'u1', 1, $1)`, time.Now().Unix())
	ck(err)
	ck(tx.Commit(ctx))
	ck(<-rotated)
}
