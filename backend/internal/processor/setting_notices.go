package processor

import (
	"context"
	"slices"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// settingNoticeLife is how long an undeliverable change notice is retried
// before it expires with a structured error log entry.
const settingNoticeLife = 7 * 24 * time.Hour

// deliverSettingNotices puts the change notices queued with a signature or
// out-of-office change (config.UserSettings.QueueNotice, coalesced to one
// pending notice per setting kind keeping the newest change time) into the
// user's own inbox. A notice leaves the queue once appended; if the mailbox
// remains unavailable or refuses it past settingNoticeLife (7 days), it is
// removed only after logging a structured error so no notice is dropped
// silently. waiting reports that one is left.
func (p *Poller) deliverSettingNotices(ctx context.Context, uc userCtx) (waiting bool) {
	if uc.noPendingNotices {
		return false
	}
	path := p.userSettingsPath(uc.id)
	st, err := config.LoadUserSettings(path)
	if err != nil || len(st.PendingNotices) == 0 {
		return err != nil
	}
	appender, ok := uc.mail.(interface {
		AppendInbox(context.Context, []byte) error
	})
	own := ownAddressOf(p, uc.id)
	var done []string
	for _, n := range st.PendingNotices {
		expired := time.Since(time.Unix(n.At, 0)) > settingNoticeLife
		if ok && own != "" {
			raw := mailmsg.Message{
				From:    brand.Name() + " <" + own + ">",
				To:      []string{own},
				Subject: "Your " + n.What + " changed",
				Body: "Your " + n.What + " in " + brand.Name() + " changed at " + time.Unix(n.At, 0).UTC().Format("2 Jan 2006 15:04 UTC") + ".\r\n\r\n" +
					"If you didn't do this, check it in Settings, change it back, and sign out of your other sessions.\r\n",
			}.Build()
			actx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := appender.AppendInbox(actx, raw)
			cancel()
			if err == nil {
				p.log.Info("setting change notice delivered", "user_id", uc.id, "target", n.What)
				done = append(done, n.ID)
				continue
			}
		}
		if expired {
			p.log.Error("setting change notice expired undelivered",
				"user_id", uc.id, "target", n.What, "id", n.ID, "reason", "expired", "result", "undelivered")
			done = append(done, n.ID)
			continue
		}
		if !ok || own == "" {
			p.log.Info("setting change notice waits for the mailbox", "user_id", uc.id, "target", n.What)
		} else {
			p.log.Error("setting change notice not delivered; will retry", "user_id", uc.id, "target", n.What)
		}
	}
	if len(done) == 0 {
		return true
	}
	if err := config.UpdateUserSettings(path, func(st *config.UserSettings) error {
		st.PendingNotices = slices.DeleteFunc(st.PendingNotices, func(n config.PendingNotice) bool { return slices.Contains(done, n.ID) })
		return nil
	}); err != nil {
		p.log.Error("pending setting change notices not removed", "user_id", uc.id)
		return true
	}
	return len(done) < len(st.PendingNotices)
}
