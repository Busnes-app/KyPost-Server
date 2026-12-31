package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"

	"github.com/jhillyerd/enmime/v2"
)

// allowLoopbackSMTP lets account sends reach a loopback test server past
// netguard.
func allowLoopbackSMTP(t *testing.T) {
	previous := mailmsg.AccountDial
	mailmsg.AccountDial = (&net.Dialer{}).DialContext
	t.Cleanup(func() { mailmsg.AccountDial = previous })
}

// captureSMTPDelivery accepts one loopback SMTP session and hands back DATA.
// ponytail: a sibling of the reply-threading test's capture; merge them once
// both stacks land.
func captureSMTPDelivery(t *testing.T) (string, int, <-chan string) {
	t.Helper()
	allowLoopbackSMTP(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 ready\r\n"))
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				got <- data.String()
				_, _ = conn.Write([]byte("250 queued\r\n"))
			case inData:
				data.WriteString(line)
			case strings.HasPrefix(line, "QUIT"):
				_, _ = conn.Write([]byte("221 bye\r\n"))
				return
			case line == "DATA\r\n":
				inData = true
				_, _ = conn.Write([]byte("354 go\r\n"))
			default:
				_, _ = conn.Write([]byte("250 ok\r\n"))
			}
		}
	}()
	return "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, got
}

func TestMailSendCalendarReply(t *testing.T) {
	previous := mailmsg.AllowInsecureSMTP
	mailmsg.AllowInsecureSMTP = true // Test-only loopback SMTP transport.
	t.Cleanup(func() { mailmsg.AllowInsecureSMTP = previous })

	const ics = "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REPLY\nBEGIN:VEVENT\nUID:e1@x.test\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\nEND:VEVENT\nEND:VCALENDAR\n"
	send := func(t *testing.T, payload map[string]any) (*httptest.ResponseRecorder, <-chan string) {
		srv := newTestServer(t)
		srv.imapConfigKeyPath = filepath.Join(t.TempDir(), "imap-config.key")
		userID := srv.mustBootstrapUserID(t)
		host, port, got := captureSMTPDelivery(t)
		if err := writeIMAPConfigPayload(srv.userIMAPConfigPath(userID), srv.imapConfigKeyPath, imapConfigPayload{
			Host: "127.0.0.1", Port: 1, Username: "alice@example.com", Password: "pw", Mailbox: "INBOX", SMTPHost: host, SMTPPort: port,
		}); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(payload)
		return doJSONAuthRaw(srv, body, userID), got
	}

	rec, got := send(t, map[string]any{"to": "organizer@x.test", "subject": "Accepted", "body": "Accepted", "calendarReply": map[string]string{"ics": ics}})
	var ack struct {
		CalendarReply *bool `json:"calendarReply"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &ack) != nil || ack.CalendarReply == nil || !*ack.CalendarReply {
		t.Fatalf("status %d, want 200 with calendarReply:true: %s", rec.Code, rec.Body.String())
	}
	var raw string
	select {
	case raw = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing delivered")
	}
	if !strings.Contains(raw, "Content-Type: multipart/alternative;") || !strings.Contains(raw, "Content-Type: text/calendar; method=REPLY; charset=UTF-8") {
		t.Fatalf("delivered message lacks the iTIP part:\n%s", raw)
	}

	// An ordinary send says nothing about calendar replies.
	plain, plainGot := send(t, map[string]any{"to": "organizer@x.test", "body": "b"})
	<-plainGot
	if plain.Code != http.StatusOK || strings.Contains(plain.Body.String(), "calendarReply") {
		t.Fatalf("plain send: %d %s", plain.Code, plain.Body.String())
	}

	for name, payload := range map[string]map[string]any{
		"not a reply":  {"to": "organizer@x.test", "body": "b", "calendarReply": map[string]string{"ics": strings.Replace(ics, "METHOD:REPLY", "METHOD:REQUEST", 1)}},
		"with encrypt": {"to": "organizer@x.test", "body": "b", "encrypt": true, "calendarReply": map[string]string{"ics": ics}},
	} {
		rec, got := send(t, payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, want 400: %s", name, rec.Code, rec.Body.String())
		}
		select {
		case raw := <-got:
			t.Fatalf("%s: a refused reply was delivered:\n%s", name, raw)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func doJSONAuthRaw(srv *Server, body []byte, userID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/mail/send", strings.NewReader(string(body)))
	authRequestAs(srv, req, userID)
	rec := httptest.NewRecorder()
	srv.withAuth(srv.handleMailSend)(rec, req)
	return rec
}

// Drafts ignore calendarReply, so an empty or invalid one must not stop the
// draft from being saved.
func TestDraftSaveIgnoresCalendarReply(t *testing.T) {
	srv := newTestServer(t)
	userID := srv.mustBootstrapUserID(t)
	fake := &fakeMailClient{}
	req := httptest.NewRequest(http.MethodPost, "/api/mail/draft", strings.NewReader(`{"to":"a@example.com","subject":"s","body":"b","calendarReply":{"ics":""}}`))
	req = req.WithContext(context.WithValue(req.Context(), authContextKey{}, AuthContext{UserID: userID}))
	rec := httptest.NewRecorder()
	srv.serveDraftSave(rec, req, fake)
	if rec.Code != http.StatusOK || len(fake.savedDrafts) != 1 {
		t.Fatalf("status %d, %d drafts saved, want 200 and 1: %s", rec.Code, len(fake.savedDrafts), rec.Body.String())
	}
}

// On a hosted server a calendar reply is an answer to the organizer and nothing
// else: no other recipient, no files, and the server's own words around it.
func TestHostedCalendarReplyIsOnlyAnAnswer(t *testing.T) {
	fx, _ := newOrgFixture(t)
	_, err := mailmsg.SaveDomainRelay(t.Context(), filepath.Join(fx.srv.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"})
	check(fx, err)
	from, _, err := fx.srv.nativeMailAssignment(t.Context(), fx.a.ID)
	check(fx, err)
	const organizer = "organizer@outside.test" // one on this server gets no readable mail
	box := fx.openMailbox(fx.a)
	reply := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:e1@x.test\r\nDESCRIPTION:Something else\r\nX-NOTE:Something else\r\nORGANIZER;CN=Something else:mailto:" + organizer + "\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:" + from.Address + "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	send := func(change map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		payload := map[string]any{"to": strings.ToUpper(organizer), "from": from.Address, "subject": "Accepted: Team lunch", "body": "Something <b>else</b>", "mode": "html",
			"calendarReply": map[string]string{"ics": reply}}
		for k, v := range change {
			payload[k] = v
		}
		body, _ := json.Marshal(payload)
		return fx.call(fx.a, http.MethodPost, "/api/mail/send", string(body), nil)
	}
	for name, change := range map[string]map[string]any{
		"someone else":     {"to": "visible@outside.test"},
		"two recipients":   {"to": organizer + ", visible@outside.test"},
		"a cc":             {"cc": "visible@outside.test"},
		"a bcc":            {"bcc": "visible@outside.test"},
		"a file":           {"attachments": []map[string]string{{"name": "a.txt", "mimeType": "text/plain", "dataBase64": "YQ=="}}},
		"for someone else": {"calendarReply": map[string]string{"ics": strings.Replace(reply, "ACCEPTED:mailto:"+from.Address, "ACCEPTED:mailto:"+organizer, 1)}},
		"for an outsider":  {"calendarReply": map[string]string{"ics": strings.Replace(reply, "ACCEPTED:mailto:"+from.Address, "ACCEPTED:mailto:visible@outside.test", 1)}},
		"from the default": {"from": "", "calendarReply": map[string]string{"ics": strings.Replace(reply, "ACCEPTED:mailto:"+from.Address, "ACCEPTED:mailto:visible@outside.test", 1)}},
		"without an event": {"calendarReply": map[string]string{"ics": "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:e1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"}},
	} {
		if w := send(change); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "calendar reply") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if queued, err := box.PendingOutbound(t.Context(), 10); err != nil || len(queued) != 0 {
		t.Fatalf("a refused reply was queued: %v %v", queued, err)
	}
	// A grant before the first payment opens ordinary mail, not an answer.
	external := func(state string, date time.Time) {
		_, err := fx.srv.tenancy.Exec(`UPDATE orgs SET external_send = ?, external_send_since = ? WHERE id = ?`, state, date.Unix(), fx.a.OrgID)
		check(fx, err)
	}
	external("granted", time.Now().Add(time.Hour))
	if w := send(nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "external_send_blocked") || !strings.Contains(w.Body.String(), "Calendar mail can't be sent outside Krotri yet") {
		t.Errorf("an answer under a grant: %d %s", w.Code, w.Body)
	}
	if queued, err := box.PendingOutbound(t.Context(), 10); err != nil || len(queued) != 0 {
		t.Fatalf("it was queued: %v %v", queued, err)
	}
	if w := send(map[string]any{"calendarReply": nil}); !strings.Contains(w.Body.String(), "outboxId") {
		t.Errorf("ordinary mail under a grant: %d %s", w.Code, w.Body)
	}
	external("plan", time.Now().Add(-8*24*time.Hour))
	// The relay isn't reachable here; the queued message is what would go out.
	w := send(nil)
	var queued struct{ OutboxID string }
	if err := json.Unmarshal(w.Body.Bytes(), &queued); err != nil || queued.OutboxID == "" {
		t.Fatalf("answer: %d %s", w.Code, w.Body)
	}
	key, err := cryptutil.LoadKey(filepath.Join(config.SecretDir(), "native-relay.key"))
	check(fx, err)
	job, _, _, err := box.ReadOutbound(t.Context(), key, queued.OutboxID)
	check(fx, err)
	if len(job.Deliveries) != 1 || len(job.Deliveries[0].Recipients) != 1 || !strings.EqualFold(job.Deliveries[0].Recipients[0], organizer) {
		t.Fatalf("answer goes to %+v", job.Deliveries)
	}
	raw := job.Deliveries[0].Raw
	mail, err := enmime.ReadEnvelope(bytes.NewReader(raw))
	check(fx, err)
	calendar := mail.Root.DepthMatchFirst(func(p *enmime.Part) bool { return p.ContentType == "text/calendar" })
	if calendar == nil || !bytes.Contains(calendar.Content, []byte("UID:e1@x.test\r\n")) || !bytes.Contains(calendar.Content, []byte("PARTSTAT=ACCEPTED")) || bytes.Contains(calendar.Content, []byte("Something")) {
		t.Fatalf("calendar part: %+v", calendar)
	}
	if got := strings.TrimSpace(mail.Text); mail.GetHeader("Subject") != "Accepted: Team lunch" || got != from.Address+" has accepted this invitation." || strings.Contains(string(raw), "text/html") || !strings.Contains(string(raw), "text/calendar; method=REPLY") {
		t.Fatalf("answer goes out as %q %q:\n%s", mail.GetHeader("Subject"), got, raw)
	}
}
