package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Signatures and the out-of-office reply put the user's words into mail that
// other people receive, so changing either is confirmed like any other
// sensitive action, and the user is told in their own inbox when it happens.

// withSettingStepUp confirms the caller (confirmActor) before next runs.
// Register inside withAuth(withActionDigest...(...)). The credential travels as
// authSecret and is removed from the body before next decodes it. free, when
// set, lets a request through unconfirmed.
func (s *Server) withSettingStepUp(free func(userID string, body []byte) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body) // bounded by withActionDigest
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(raw, &fields) != nil || fields == nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var secret string
		if v, ok := fields["authSecret"]; ok {
			if json.Unmarshal(v, &secret) != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			delete(fields, "authSecret")
		}
		body, _ := json.Marshal(fields)
		ac, _ := authFromContext(r)
		if (free == nil || !free(ac.UserID, body)) && !s.confirmActor(w, r, ac.UserID, secret) {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next(w, r)
	}
}

// noticeSettingChanged tells the user in their own inbox that what, a setting
// that goes out in their name, changed. Best effort: the change has already
// been saved, so a failure is logged and nothing more.
func (s *Server) noticeSettingChanged(ctx context.Context, userID, what string) {
	addrs := s.accountAddresses(userID)
	client, err := s.userMailClient(userID)
	appender, ok := client.(interface {
		AppendInbox(context.Context, []byte) error
	})
	if err != nil || !ok || len(addrs) == 0 {
		s.logger.Info("setting change notice not possible for this mailbox", "user_id", userID, "setting", what)
		return
	}
	own := addrs[0]
	raw := mailmsg.Message{
		From:    brand.Name() + " <" + own + ">",
		To:      []string{own},
		Subject: "Your " + what + " changed",
		Body: "Your " + what + " in " + brand.Name() + " changed at " + time.Now().UTC().Format("2 Jan 2006 15:04 UTC") + ".\r\n\r\n" +
			"If you didn't do this, check it in Settings, change it back, and sign out of your other sessions.\r\n",
	}.Build()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := appender.AppendInbox(ctx, raw); err != nil {
		s.logger.Error("setting change notice not delivered", "user_id", userID, "setting", what)
		return
	}
	s.logger.Info("setting change notice delivered", "user_id", userID, "setting", what)
}
