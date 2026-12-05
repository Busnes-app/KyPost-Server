package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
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
// encrypt them, and /api/me tells the composer the rule. External IMAP/SMTP
// accounts are outside the native policy and keep their attachments.
func TestMailSendRefusesOutsideFiles(t *testing.T) {
	t.Setenv("KYPOST_OUTBOUND_SCAN", "true")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "http://127.0.0.1:1/checkv2")
	s := newNativeRuntimeServer(t)
	directoryStatus(t, postDirectory(t, s, testSyncKey, "user.created", "files-create", 1, runtimeDirectoryUser(true)))
	u, err := s.users.GetBySSOSubIssuer("https://idp.example", "native-runtime-one")
	if err != nil || u.NativeMailboxSource == "" {
		t.Fatalf("native user: %+v %v", u, err)
	}
	send := func(srv *Server, userID string, payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/api/mail/send", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		authRequestAs(srv, r, userID)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, r)
		return rec
	}
	file := []map[string]string{{"name": "a.pdf", "mimeType": "application/pdf", "dataBase64": "cGRm"}}
	for _, encrypt := range []bool{false, true} {
		rec := send(s, u.ID, map[string]any{"to": "bob@outside.test", "subject": "hi", "body": "hello", "attachments": file, "encrypt": encrypt})
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "share them with Drive") {
			t.Fatalf("encrypt=%t: %d %s", encrypt, rec.Code, rec.Body.String())
		}
	}
	// A relay on a closed port: with the scanner down SMTP is never reached.
	if _, err := mailmsg.SaveDomainRelay(context.Background(), filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	// The scanner is down: body-only mail is queued, and says so as a success so it isn't resent.
	if rec := send(s, u.ID, map[string]any{"to": "bob@outside.test", "subject": "hi", "body": "hello"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"queued":true`) {
		t.Fatalf("body-only mail while the scanner is down: %d %s", rec.Code, rec.Body.String())
	}
	// A KyCalendar invitation held by the outage is accepted, not reported as a relay failure.
	s.SetKyCalendar(kycalendar.New(&url.URL{Scheme: "https", Host: "cal.example.com"}, kycalSecret, http.DefaultTransport))
	on := true
	if err := config.UpdateUserSettings(s.userSettingsPath(u.ID), func(st *config.UserSettings) error { st.KyCalendar = &on; return nil }); err != nil {
		t.Fatal(err)
	}
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:q1@example.test\r\nSUMMARY:Plan\r\nORGANIZER:mailto:one@example.test\r\nATTENDEE:mailto:bob@outside.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	itip := signedSend(t, s, kycalSecret, kycalendar.EventSend, "ev-queued", map[string]any{"sub": "native-runtime-one", "issuer": "https://idp.example",
		"from": "one@example.test", "recipients": []string{"bob@outside.test"}, "method": "REQUEST", "ics": ics})
	if itip.Code != http.StatusAccepted || answerCode(itip) != "sent" {
		t.Fatalf("invitation while the scanner is down: %d %s", itip.Code, itip.Body.String())
	}
	me := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	authRequestAs(s, me, u.ID)
	meRec := httptest.NewRecorder()
	s.routes().ServeHTTP(meRec, me)
	if !strings.Contains(meRec.Body.String(), `"outboundFiles"`) {
		t.Fatalf("me lacks the file rule: %s", meRec.Body.String())
	}

	external := newTestServer(t)
	userID := external.mustBootstrapUserID(t)
	writeUnreachableSMTPIMAPConfig(t, external, userID, "alice@example.com")
	rec := doJSONAuth(external, external.withAuth(external.handleMailSend), http.MethodPost, "/api/mail/send",
		map[string]any{"to": "bob@example.com", "subject": "hi", "body": "hello", "attachments": file}, userID)
	if rec.Code == http.StatusUnprocessableEntity {
		t.Fatalf("external account lost attachments: %s", rec.Body.String())
	}
	if strings.Contains(doJSONAuth(external, external.handleMe, http.MethodGet, "/api/me", nil, userID).Body.String(), "outboundFiles") {
		t.Fatal("external account got the native file rule")
	}
	t.Setenv("KYPOST_OUTBOUND_SCAN", "")
	t.Setenv("KYPOST_OUTBOUND_RSPAMD_URL", "")
	if strings.Contains(doJSONAuth(external, external.handleMe, http.MethodGet, "/api/me", nil, userID).Body.String(), "outboundFiles") && !config.HostedBuild {
		t.Fatal("self-hosted default exposes the rule")
	}
}
