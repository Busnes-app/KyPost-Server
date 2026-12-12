package api

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// adminAndMember comes from server_mail_defaults_test.go (Task 3).

// doJSONAs sends body as asUser, adding the step-up credential of
// newTestServerWithUser's account (the admin of adminAndMember).
func doJSONAs(t *testing.T, srv *Server, asUser, method, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	fields := map[string]any{"adminAuthSecret": authSecretFor(srv, "session-tester-testpassword")}
	maps.Copy(fields, body)
	_ = json.NewEncoder(&buf).Encode(fields)
	req := httptest.NewRequest(method, path, &buf)
	authRequestAs(srv, req, asUser)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	return rec
}

func TestAdminAssignsManagedIMAPConfig(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	rec := doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "member@example.test", "password": "s3cret", "managed": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, exists, err := mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath)
	if err != nil || !exists || !stored.Managed || stored.Password != "s3cret" || stored.Port != 993 {
		t.Fatalf("stored=%+v exists=%v err=%v", stored, exists, err)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if _, leaked := body["password"]; leaked {
		t.Fatal("password echoed to admin")
	}
}

func TestAdminBlankPasswordKeepsStored(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "keep-me", "managed": true,
	})
	rec := doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "", "managed": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, _, _ := mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath)
	if stored.Password != "keep-me" || stored.Managed {
		t.Fatalf("stored=%+v", stored)
	}
}

func TestAdminCannotRepointStoredCredential(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "orig-pw", "smtpHost": "smtp.example.test",
	})

	// Different host, blank password -> refused, stored destination and
	// password untouched.
	rec := doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.evil.test", "username": "m", "password": "",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("different host: status=%d, want 400", rec.Code)
	}
	stored, _, _ := mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath)
	if stored.Host != "imap.example.test" || stored.Password != "orig-pw" {
		t.Fatalf("stored mutated: %+v", stored)
	}

	// Different smtpHost, blank password -> refused, stored untouched.
	rec = doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "", "smtpHost": "smtp.evil.test",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("different smtpHost: status=%d, want 400", rec.Code)
	}
	stored, _, _ = mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath)
	if stored.SMTPHost != "smtp.example.test" || stored.Password != "orig-pw" {
		t.Fatalf("stored mutated: %+v", stored)
	}

	// Same destination, managed toggled, blank password -> allowed, password
	// retained. The convenience the lock flip depends on must still work.
	rec = doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "", "smtpHost": "smtp.example.test", "managed": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("same destination: status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, _, _ = mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath)
	if stored.Password != "orig-pw" || !stored.Managed {
		t.Fatalf("stored=%+v", stored)
	}

}

func TestAdminIMAPConfigRequiresPasswordOnFirstWrite(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	rec := doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", rec.Code)
	}
}

func TestAdminIMAPConfigUnknownUser404(t *testing.T) {
	srv, admin, _ := adminAndMember(t)
	rec := doJSONAs(t, srv, admin.ID, http.MethodGet, "/api/users/nope/imap-config", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", rec.Code)
	}
}

func TestMemberCannotUseAdminIMAPRoute(t *testing.T) {
	srv, _, member := adminAndMember(t)
	rec := doJSONAs(t, srv, member.ID, http.MethodGet, "/api/users/"+member.ID+"/imap-config", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}
}

func TestAdminUnlockLetsUserEditAgain(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "p", "managed": true,
	})
	if rec := doJSONAs(t, srv, member.ID, http.MethodPost, "/api/imap/config", map[string]any{"host": "other.test", "username": "m", "password": "p"}); rec.Code != http.StatusForbidden {
		t.Fatalf("locked: status=%d", rec.Code)
	}
	doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "managed": false,
	})
	if rec := doJSONAs(t, srv, member.ID, http.MethodPost, "/api/imap/config", map[string]any{"host": "other.test", "username": "m", "password": "p"}); rec.Code != http.StatusOK {
		t.Fatalf("unlocked: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminDeletesIMAPConfig(t *testing.T) {
	srv, admin, member := adminAndMember(t)
	doJSONAs(t, srv, admin.ID, http.MethodPut, "/api/users/"+member.ID+"/imap-config", map[string]any{
		"host": "imap.example.test", "username": "m", "password": "p", "managed": true,
	})
	if rec := doJSONAs(t, srv, admin.ID, http.MethodDelete, "/api/users/"+member.ID+"/imap-config", nil); rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	if _, exists, _ := mailmsg.ReadIMAPConfigPayload(srv.userIMAPConfigPath(member.ID), srv.imapConfigKeyPath); exists {
		t.Fatal("config still present")
	}
}
