package processor

import (
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
