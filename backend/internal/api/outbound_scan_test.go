package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
)

func TestOutboundScanPausesWithoutSES(t *testing.T) {
	s, admin, member := adminAndMember(t)
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:1/checkv2")
	if s.sesVerifier != nil {
		t.Fatal("fixture enabled SES")
	}
	sns := httptest.NewRequest(http.MethodPost, "/api/ses/sns", bytes.NewBufferString(`{}`))
	snsResponse := httptest.NewRecorder()
	s.routes().ServeHTTP(snsResponse, sns)
	if snsResponse.Code != http.StatusNotFound {
		t.Fatalf("scanning must not open SNS ingestion: %d", snsResponse.Code)
	}
	if err := s.globalStore.RecordSpamStrike(context.Background(), member.ID, "blocked", 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/api/admin/send-pauses", nil)
	authRequestAs(s, get, admin.ID)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	for _, stepUp := range []bool{false, true} {
		body := map[string]any{}
		if stepUp {
			body["adminAuthSecret"] = authSecretFor(s, "session-tester-testpassword")
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/users/"+member.ID+"/send-pause/lift", bytes.NewReader(raw))
		authRequestAs(s, req, admin.ID)
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		want := http.StatusForbidden
		if stepUp {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Fatalf("lift stepUp=%t: %d %s", stepUp, rec.Code, rec.Body.String())
		}
	}
	if err := s.globalStore.SendRefusal(context.Background(), member.ID, "", nil, time.Now().Unix()); err != nil {
		t.Fatal("lift did not clear pause", err)
	}
}

// Links only: the server refuses files for outside recipients before it would
// encrypt them, and /api/me tells the composer the rule.
func TestMailSendRefusesOutsideFiles(t *testing.T) {
	srv := newTestServer(t)
	userID := srv.mustBootstrapUserID(t)
	writeUnreachableSMTPIMAPConfig(t, srv, userID, "alice@example.com")
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:1/checkv2")
	file := []map[string]string{{"name": "a.pdf", "mimeType": "application/pdf", "dataBase64": "cGRm"}}
	for _, encrypt := range []bool{false, true} {
		rec := doJSONAuth(srv, srv.withAuth(srv.handleMailSend), http.MethodPost, "/api/mail/send",
			map[string]any{"to": "bob@example.com", "subject": "hi", "body": "hello", "attachments": file, "encrypt": encrypt}, userID)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "share them with Drive") {
			t.Fatalf("encrypt=%t: %d %s", encrypt, rec.Code, rec.Body.String())
		}
	}
	rec := doJSONAuth(srv, srv.withAuth(srv.handleMailSend), http.MethodPost, "/api/mail/send",
		map[string]any{"to": "bob@example.com", "subject": "hi", "body": "hello"}, userID)
	if rec.Code == http.StatusUnprocessableEntity {
		t.Fatalf("body-only mail refused: %s", rec.Body.String())
	}
	me := doJSONAuth(srv, srv.handleMe, http.MethodGet, "/api/me", nil, userID)
	if !strings.Contains(me.Body.String(), `"outboundFiles"`) {
		t.Fatalf("me lacks the file rule: %s", me.Body.String())
	}
	t.Setenv("KYPOST_OUTBOUND_SCAN", "")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "")
	if strings.Contains(doJSONAuth(srv, srv.handleMe, http.MethodGet, "/api/me", nil, userID).Body.String(), "outboundFiles") && !config.HostedBuild {
		t.Fatal("self-hosted default exposes the rule")
	}
}
