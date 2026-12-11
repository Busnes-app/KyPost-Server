package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
)

// Signatures and the out-of-office reply put the user's words into mail that
// other people receive, so changing either is confirmed like any other
// sensitive action, and the user is told in their own inbox when it happens:
// the notice is queued in the settings write (config.UserSettings.QueueNotice,
// coalesced to one pending notice per setting kind keeping the newest change
// time) and the poller delivers it, retrying for up to 7 days and logging an
// error if it expires undelivered (processor/setting_notices.go).

// settingConfirmKey carries, to a handler registered with later set, the
// confirmation it runs itself.
type settingConfirmKey struct{}

// withSettingStepUp confirms the caller (confirmActor) before next runs.
// Register inside withAuth(withActionDigest...(...)). The credential travels as
// authSecret and is removed from the body before next decodes it. With later
// set, next decides under the settings lock whether the change needs
// confirming, and calls the func in the request context (settingConfirmKey)
// when it does.
func (s *Server) withSettingStepUp(later bool, next http.HandlerFunc) http.HandlerFunc {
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
		confirm := func() bool { return s.confirmActor(w, r, ac.UserID, secret) }
		if later {
			r = r.WithContext(context.WithValue(r.Context(), settingConfirmKey{}, confirm))
		} else if !confirm() {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next(w, r)
	}
}
