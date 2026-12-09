package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

func mailboxReason(t *testing.T, s *Server, userID string) (string, []string) {
	t.Helper()
	w := requestAs(s, userID, http.MethodGet, "/api/pgp/bootstrap")
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap: %d %s", w.Code, w.Body.String())
	}
	var body struct {
		Mailbox string   `json:"mailbox"`
		IDs     []string `json:"suggestedUserIDs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Mailbox, body.IDs
}

func TestBootstrapMailboxReason(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		s := newNativeRuntimeServer(t)
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "mb-ready", 1, adminRuntimeUser(false)))
		u, _ := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
		if got, ids := mailboxReason(t, s, u.ID); got != "ready" || len(ids) != 1 {
			t.Fatalf("mailbox = %q ids %v", got, ids)
		}
	})
	t.Run("administrator", func(t *testing.T) {
		s := newNativeRuntimeServer(t)
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "mb-admin", 1, adminRuntimeUser(true)))
		u, _ := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
		if got, ids := mailboxReason(t, s, u.ID); got != "administrator" || len(ids) != 0 {
			t.Fatalf("mailbox = %q ids %v", got, ids)
		}
	})
	t.Run("pending", func(t *testing.T) {
		s := newNativeRuntimeServer(t)
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "mb-pending", 1, adminRuntimeUser(false)))
		u, _ := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
		// The directory still says user, the store says admin: refused until reconciled.
		if _, err := s.users.SetRole(u.ID, users.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		if _, got := s.suggestedKeyUserIDsWhy(u.ID); got != "pending" {
			t.Fatalf("mailbox = %q", got)
		}
	})
	t.Run("unavailable", func(t *testing.T) {
		s := newNativeRuntimeServer(t)
		directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "mb-off", 1, adminRuntimeUser(false)))
		u, _ := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
		s.nativeMail = false
		if _, got := s.suggestedKeyUserIDsWhy(u.ID); got != "unavailable" {
			t.Fatalf("mailbox = %q", got)
		}
	})
	t.Run("none", func(t *testing.T) {
		s, u := newTestServerWithUser(t)
		if got, ids := mailboxReason(t, s, u.ID); got != "none" || len(ids) != 0 {
			t.Fatalf("mailbox = %q ids %v", got, ids)
		}
	})
	t.Run("a local administrator with IMAP keeps its suggested ID on a native deployment", func(t *testing.T) {
		s, u := newTestServerWithUser(t)
		if _, err := s.users.SetRole(u.ID, users.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		s.nativeMail = true
		writeUnreachableSMTPIMAPConfig(t, s, u.ID, "a@example.com")
		if ids, why := s.suggestedKeyUserIDsWhy(u.ID); why != "ready" || len(ids) != 1 || ids[0] != "a@example.com" {
			t.Fatalf("reason = %q ids %v", why, ids)
		}
	})
	t.Run("unavailable on an unreadable IMAP config", func(t *testing.T) {
		s, u := newTestServerWithUser(t)
		writeUnreachableSMTPIMAPConfig(t, s, u.ID, "a@example.com")
		s.imapConfigKeyPath = s.imapConfigKeyPath + ".missing"
		if _, why := s.suggestedKeyUserIDsWhy(u.ID); why != "unavailable" {
			t.Fatalf("reason = %q", why)
		}
	})
}
