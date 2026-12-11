package processor

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// A change notice queued with the change survives a mailbox that refuses it,
// is retried on the next tick, arrives once, and leaves the queue.
func TestSettingNoticeSurvivesDeliveryFailure(t *testing.T) {
	f := newDeferFixture(t)
	f.p.configDir = t.TempDir()
	path := f.p.userSettingsPath(f.uc.id)
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.QueueNotice("email signatures")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pending := func() int {
		st, err := config.LoadUserSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		return len(st.PendingNotices)
	}
	f.appendFailures = 1
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 0 || pending() != 1 {
		t.Fatalf("after a failed delivery: %d appended, %d pending; want 0 and 1", len(f.appended), pending())
	}
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 1 || !strings.Contains(string(f.appended[0]), "Subject: Your email signatures changed") || pending() != 0 {
		t.Fatalf("after the retry: %d appended, %d pending; want 1 and 0", len(f.appended), pending())
	}
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 1 {
		t.Fatalf("a delivered notice was sent again: %d", len(f.appended))
	}
}

// A burst of changes to one setting coalesces to one pending notice so another
// setting kind's notice is never evicted before delivery.
func TestSettingNoticeBurstCoalescesAndPreservesOtherKind(t *testing.T) {
	f := newDeferFixture(t)
	f.p.configDir = t.TempDir()
	path := f.p.userSettingsPath(f.uc.id)
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.QueueNotice("out-of-office reply")
		for range config.MaxPendingNotices + 5 {
			st.QueueNotice("email signatures")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 2 {
		t.Fatalf("appended = %d, want 2 (one per setting kind)", len(f.appended))
	}
	joined := string(f.appended[0]) + "\n" + string(f.appended[1])
	if !strings.Contains(joined, "Subject: Your out-of-office reply changed") || !strings.Contains(joined, "Subject: Your email signatures changed") {
		t.Fatalf("missing expected subjects in %q", joined)
	}
	st, err := config.LoadUserSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.PendingNotices) != 0 {
		t.Fatalf("pending = %d, want 0", len(st.PendingNotices))
	}
}

// An undeliverable notice past settingNoticeLife (7 days) logs a structured
// error record when it expires instead of dropping silently; if the mailbox
// succeeds when ticked, an overdue notice is still delivered.
func TestSettingNoticeExpiryIsLogged(t *testing.T) {
	t.Setenv("KY_LOG_LEVEL", "info")
	f := newDeferFixture(t)
	f.p.configDir = t.TempDir()
	var logBuf bytes.Buffer
	l, err := logging.NewWithOutput(&logBuf)
	if err != nil {
		t.Fatal(err)
	}
	f.p.log = l
	path := f.p.userSettingsPath(f.uc.id)
	expiredAt := time.Now().Add(-settingNoticeLife - time.Hour).Unix()
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.PendingNotices = []config.PendingNotice{{ID: "notice-expired-1", What: "email signatures", At: expiredAt}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	f.appendFailures = 1
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 0 {
		t.Fatalf("appended = %d, want 0 on delivery failure", len(f.appended))
	}
	st, err := config.LoadUserSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.PendingNotices) != 0 {
		t.Fatalf("expired notice stayed pending: %+v", st.PendingNotices)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["message"] == "setting change notice expired undelivered" {
			found = true
			if rec["level"] != "ERROR" || rec["user_id"] != f.uc.id || rec["target"] != "email signatures" ||
				rec["id"] != "notice-expired-1" || rec["reason"] != "expired" || rec["result"] != "undelivered" ||
				rec["dropped_fields"] != nil {
				t.Fatalf("unexpected expiry log record: %v", rec)
			}
		}
	}
	if !found {
		t.Fatalf("expected expiry error log line, got:\n%s", logBuf.String())
	}

	// If the mailbox recovers after settingNoticeLife, delivery still succeeds.
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.PendingNotices = []config.PendingNotice{{ID: "notice-recovered-1", What: "out-of-office reply", At: expiredAt}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.p.deliverSettingNotices(t.Context(), f.uc)
	if len(f.appended) != 1 || !strings.Contains(string(f.appended[0]), "Subject: Your out-of-office reply changed") {
		t.Fatalf("recovered mailbox should deliver overdue notice: appended=%d", len(f.appended))
	}
}
