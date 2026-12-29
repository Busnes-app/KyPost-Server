package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
)

// busyMailClient is a mailbox without memory for any message. It answers as the native one
// does, and notes how each read was marked.
type busyMailClient struct {
	*fakeMailClient
	kinds []string
}

func (c *busyMailClient) read(ctx context.Context) error {
	c.kinds = append(c.kinds, mailbox.OpeningKind(ctx))
	return imapadapter.ErrOpenBusy
}

func (c *busyMailClient) GetMessageBodies(ctx context.Context, _ string, uids []int) (map[int]imapadapter.MessageContent, error) {
	err := c.read(ctx)
	if c.kinds[len(c.kinds)-1] != "listing" {
		return nil, err
	}
	out := map[int]imapadapter.MessageContent{}
	for _, uid := range uids {
		out[uid] = imapadapter.MessageContent{Unavailable: true}
	}
	return out, nil
}

func (c *busyMailClient) FetchRawMessage(ctx context.Context, _ string, _ int) ([]byte, error) {
	return nil, c.read(ctx)
}

func (c *busyMailClient) ListAttachments(ctx context.Context, _ string, _ int) ([]imapadapter.AttachmentInfo, error) {
	return nil, c.read(ctx)
}

func (c *busyMailClient) GetAttachment(ctx context.Context, _ string, _, _ int) (imapadapter.AttachmentInfo, []byte, error) {
	return imapadapter.AttachmentInfo{}, nil, c.read(ctx)
}

// only reports whether something was read, and every read was marked as kind.
func (c *busyMailClient) only(kind string) bool {
	for _, k := range c.kinds {
		if k != kind {
			return false
		}
	}
	return len(c.kinds) > 0
}

// Every route that opens a whole message says "try again shortly" when a large one finds no
// memory: never that the message is missing, broken or empty.
func TestRoutesAnswerABusyOpening(t *testing.T) {
	message := []imapadapter.Overview{{MessageID: "5", UID: 5, Sender: "a@example.com", Subject: "large"}}
	install := func(srv *Server, userID string, fake *fakeMailClient) *busyMailClient {
		busy := &busyMailClient{fakeMailClient: fake}
		srv.userMu.Lock()
		srv.userMail[userID] = &serverMailEntry{client: busy, updatedAt: "test"}
		srv.userMu.Unlock()
		return busy
	}
	check := func(name string, rec *httptest.ResponseRecorder, busy *busyMailClient) {
		t.Helper()
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != openRetryAfter || !strings.Contains(rec.Body.String(), "try again shortly") {
			t.Errorf("%s: %d, Retry-After %q, %s", name, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
		if !busy.only("opening") {
			t.Errorf("%s read messages marked %q", name, busy.kinds)
		}
	}

	srv, fake, userID := setupRulesRunTest(t, message, nil)
	store, err := srv.userRulesStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(rules.Rule{
		Name: "text", Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "body", Comparator: "contains", Value: "secret"}}},
		Actions: []rules.Action{{Type: "archive"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{
		{"GET", "/api/mail/body?messageId=5"},
		{"GET", "/api/mail/pgp-payload?messageId=5"},
		{"GET", "/api/mail/attachments?messageId=5"},
		{"GET", "/api/mail/attachment?messageId=5&index=0"},
		{"POST", "/api/rules/run", `{}`},
	} {
		busy := install(srv, userID, fake)
		check(r[1], requestBodyAs(srv, userID, r[0], r[1], r[2]), busy)
	}
	if len(fake.inboxActions) != 0 {
		t.Errorf("a rule acted on a message nobody read: %q", fake.inboxActions)
	}

	drive := newDriveFixture(t)
	for _, path := range []string{"/api/kydrive/save-attachment", "/api/kydrive/view-attachment"} {
		busy := install(drive.srv, drive.ann.ID, drive.fake)
		check(path, requestBodyAs(drive.srv, drive.ann.ID, "POST", path, `{"messageId":"5","index":0}`), busy)
	}
	calendar := newKyCalFixture(t)
	busy := install(calendar.srv, calendar.userID, calendar.fake)
	check("rsvp", requestBodyAs(calendar.srv, calendar.userID, "POST", "/api/calendar/rsvp", `{"messageId":"5","index":1,"partstat":"ACCEPTED"}`), busy)

	busy = &busyMailClient{fakeMailClient: &fakeMailClient{olderOverviews: message}}
	if _, err := readForAgent(t.Context(), busy, "INBOX", 5, 1000); !errors.Is(err, imapadapter.ErrOpenBusy) || !busy.only("opening") {
		t.Errorf("an agent: %v, marked %q", err, busy.kinds)
	}
}

// A list doesn't wait for memory: the message stays in it, marked as not readable now.
func TestListShowsAMessageWithoutMemory(t *testing.T) {
	srv := newTestServer(t)
	users, err := srv.users.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, withBodies := range []bool{false, true} {
		busy := &busyMailClient{fakeMailClient: &fakeMailClient{overviews: inboxTestOverviews(1)}}
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, t.Context(), users[0].ID, busy, testInboxCache(t), config.Default(), "", 10, 0, true, withBodies, true)
		emails := allEmails(decodeInboxResponse(t, rec))
		if rec.Code != http.StatusOK || len(emails) != 1 || !busy.only("listing") {
			t.Fatalf("texts %v: %d, %d messages, marked %q", withBodies, rec.Code, len(emails), busy.kinds)
		}
		if withBodies && !emails[0].BodyUnavailable {
			t.Errorf("the message has no text and no sign of it: %+v", emails[0])
		}
	}

	// The same for a text the cache is too small for: the answer isn't final.
	busy := &busyMailClient{fakeMailClient: &fakeMailClient{}}
	rows := []mailcache.Entry{{UID: 5, BodyLarge: true}}
	if _, complete, err := srv.fillLarge(t.Context(), users[0].ID, busy, "INBOX", rows, maxInboxTexts); err != nil || complete || rows[0].Body != "" || !busy.only("listing") {
		t.Errorf("a large text without memory: complete %v, %v, marked %q", complete, err, busy.kinds)
	}
}
