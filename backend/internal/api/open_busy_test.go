package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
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

func (c *busyMailClient) FetchHeaderFields(ctx context.Context, _ string, _ []int, _ ...string) (map[int][]string, error) {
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
	if _, err := store.Upsert(rules.Rule{
		Name: "header", Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "header", Header: "X-Kind", Comparator: "contains", Value: "secret"}}},
		Actions: []rules.Action{{Type: "archive"}},
	}); err != nil {
		t.Fatal(err)
	}
	snoozes, err := srv.userStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	if err := snoozes.Snooze("<five@example.com>", 1); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{
		{"POST", "/api/rules/run", `{}`}, // now its headers first
		{"GET", "/api/inbox/conversations"},
		{"GET", "/api/snoozes"},
		{"POST", "/api/mail/send", `{"to":"bob@example.com","body":"b","replyToMessageId":"5"}`},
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
	ref, err := kycalendar.OpenFlags(calendar.srv.userStateDir(calendar.userID)).Put(kycalendar.Flag{Folder: "INBOX", Message: "5"})
	if err != nil {
		t.Fatal(err)
	}
	busy = install(calendar.srv, calendar.userID, calendar.fake)
	check("a task's message", requestBodyAs(calendar.srv, calendar.userID, "GET", "/api/mail/flags/"+ref, ""), busy)

	busy = &busyMailClient{fakeMailClient: &fakeMailClient{olderOverviews: message}}
	if _, err := readForAgent(t.Context(), busy, "INBOX", 5, 1000); !errors.Is(err, imapadapter.ErrOpenBusy) || !busy.only("opening") {
		t.Errorf("an agent: %v, marked %q", err, busy.kinds)
	}
}

type busyArchive struct {
	*mailbox.Client
	kinds *[]string
}

func (c busyArchive) GetRawMessage(ctx context.Context, _ string, _ int) ([]byte, error) {
	*c.kinds = append(*c.kinds, mailbox.OpeningKind(ctx))
	return nil, imapadapter.ErrOpenBusy
}

// The same for encrypting old messages again.
func TestArchiveReencryptAnswersABusyOpening(t *testing.T) {
	var kinds []string
	s, u, store, v4Pub := v6ReencryptServer(t, "busy@example.invalid", func(c *mailbox.Client) imapadapter.Client {
		return busyArchive{c, &kinds}
	})
	raw := buildPGPMIMEMsgForTest([]string{"From: b@example.invalid", "To: busy@example.invalid", "Subject: old"},
		encryptArmoredForTest(t, false, []string{v4Pub}, []byte("Content-Type: text/plain\r\n\r\nhello")))
	if _, err := store.Append(t.Context(), "INBOX", bytes.NewReader(raw), false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"candidates?limit=25", "raw?folder=INBOX&messageId=1"} {
		kinds = nil
		rec := requestBodyAs(s, u.ID, "GET", "/api/mail/pgp-reencrypt/"+path, "")
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != openRetryAfter || len(kinds) != 1 || kinds[0] != "opening" {
			t.Errorf("%s: %d %s, marked %q", path, rec.Code, rec.Body, kinds)
		}
	}
}

// Applying rules to the inbox keeps nothing of a message once it is judged: only the largest
// is in memory, not all of them.
func TestRulesRunJudgesOneMessageAtATime(t *testing.T) {
	srv, fake, userID := setupRulesRunTest(t, inboxTestOverviews(3), nil)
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
	client := &oneAtATime{fakeMailClient: fake}
	nativeState, err := state.NewNative(filepath.Join(t.TempDir(), "native-state"), client.MailSourceIdentity())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nativeState.Close() })
	srv.userMu.Lock()
	srv.userMail[userID] = &serverMailEntry{client: client, updatedAt: "test"}
	srv.userStores[userID] = nativeState
	srv.userMu.Unlock()
	rec := requestBodyAs(srv, userID, "POST", "/api/rules/run", `{}`)
	if rec.Code != http.StatusOK || client.read != 3 || len(fake.inboxActions) != 2 {
		t.Fatalf("%d %s, %d read, %q", rec.Code, rec.Body, client.read, fake.inboxActions)
	}
}

// oneAtATime reads as the native client does; every message but the second has the word.
type oneAtATime struct {
	*fakeMailClient
	read int
}

func (c *oneAtATime) MailSourceIdentity() string { return "native:" + strings.Repeat("ab", 32) }

func (c *oneAtATime) MessageReferenceGeneration() string { return "test" }

func (c *oneAtATime) GetMessageBodies(context.Context, string, []int) (map[int]imapadapter.MessageContent, error) {
	return nil, errors.New("all of them together")
}

func (c *oneAtATime) EachMessageBody(_ context.Context, _ string, uids []int, fn func(int, imapadapter.MessageContent) bool) error {
	for _, uid := range uids {
		c.read++
		content := imapadapter.MessageContent{Body: "the secret word"}
		if c.read == 2 {
			content.Body = "another"
		}
		if !fn(uid, content) {
			break
		}
	}
	return nil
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

// busyFor is a mailbox without memory for the headers of one message.
type busyFor struct {
	*fakeMailClient
	uid int
}

func (c busyFor) FetchHeaderFields(ctx context.Context, folder string, uids []int, fields ...string) (map[int][]string, error) {
	if slices.Contains(uids, c.uid) {
		return nil, imapadapter.ErrOpenBusy
	}
	return c.fakeMailClient.FetchHeaderFields(ctx, folder, uids, fields...)
}

// Snoozing several messages is all or nothing while the server is busy: the caller repeats the
// request as it was.
func TestBusySnoozeMovesNothing(t *testing.T) {
	srv, fake, userID := setupRulesRunTest(t, inboxTestOverviews(2), nil)
	fake.headerLines = map[int][]string{1: {"Message-ID: <one@example.com>"}, 2: {"Message-ID: <two@example.com>"}}
	snoozes, err := srv.userStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"action":"snooze","messageIds":["1","2"],"wakeAt":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
	for _, busy := range []int{2, 0} {
		srv.userMu.Lock()
		srv.userMail[userID] = &serverMailEntry{client: busyFor{fake, busy}, updatedAt: "test"}
		srv.userMu.Unlock()
		rec := requestBodyAs(srv, userID, "POST", "/api/inbox/actions", body)
		rows, err := snoozes.ListSnoozes()
		if err != nil {
			t.Fatal(err)
		}
		if busy != 0 && (rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != openRetryAfter || len(rows) != 0 || len(fake.inboxActions) != 0) {
			t.Fatalf("busy: %d %s, %v, %q", rec.Code, rec.Body, rows, fake.inboxActions)
		}
		if busy == 0 && (rec.Code != http.StatusOK || len(rows) != 2 || len(fake.inboxActions) != 2) {
			t.Fatalf("repeated: %d %s, %v, %q", rec.Code, rec.Body, rows, fake.inboxActions)
		}
	}
}

// A task isn't made without the subject that a later try would find.
func TestBusyFlagMakesNoTask(t *testing.T) {
	f := newKyCalFixture(t)
	f.srv.serverBaseURL = "https://mail.example.com"
	posted := 0
	cal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posted++
		_, _ = w.Write([]byte(`{"outcome":"created"}`))
	}))
	defer cal.Close()
	base, err := url.Parse(cal.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetKyCalendar(kycalendar.New(base, kycalSecret, cal.Client().Transport))
	for _, busy := range []int{5, 0} {
		f.fake.inboxActions = nil
		f.srv.userMail[f.userID].client = busyFor{f.fake, busy}
		rec := requestBodyAs(f.srv, f.userID, "POST", "/api/inbox/actions", `{"action":"flag","messageIds":["5"],"mailbox":"INBOX"}`)
		want, posts := `"5":"failed"`, 0
		if busy == 0 {
			want, posts = `"5":"created"`, 1
		}
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) || posted != posts || len(f.fake.inboxActions) != 1 {
			t.Fatalf("busy %d: %d %s, %d posted, %q", busy, rec.Code, rec.Body, posted, f.fake.inboxActions)
		}
	}
}

// headersInTurn reads headers as the native client does.
type headersInTurn struct {
	*fakeMailClient
}

func (c headersInTurn) FetchHeaderFields(context.Context, string, []int, ...string) (map[int][]string, error) {
	return nil, errors.New("all of them together")
}

func (c headersInTurn) EachHeader(_ context.Context, _ string, uids []int, fn func(int, []string), _ ...string) error {
	for _, uid := range uids {
		if lines, ok := c.headerLines[uid]; ok {
			fn(uid, slices.Clone(lines))
		}
	}
	return nil
}

// A rules run keeps only so much header of one message and of all. What it leaves out is
// unknown to a rule, not absent, and counted.
func TestRulesRunKeepsBoundedHeaders(t *testing.T) {
	const each = maxRuleHeader - 1024
	fits := maxRuleHeaders / each
	n := fits + 3
	srv, fake, userID := setupRulesRunTest(t, inboxTestOverviews(n), nil)
	fake.headerLines = map[int][]string{}
	for i, ov := range fake.overviews {
		size := each
		if i == 0 {
			size = maxRuleHeader
		}
		fake.headerLines[ov.UID] = []string{"X-Kind: " + strings.Repeat("k", size)}
	}
	store, err := srv.userRulesStore(userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert(rules.Rule{
		Name: "no such header", Enabled: true,
		Match:   rules.MatchGroup{Op: "allof", Conditions: []rules.Condition{{Field: "header", Header: "X-Kind", Comparator: "contains", Value: "other", Negate: true}}},
		Actions: []rules.Action{{Type: "archive"}},
	}); err != nil {
		t.Fatal(err)
	}
	srv.userMu.Lock()
	srv.userMail[userID] = &serverMailEntry{client: headersInTurn{fake}, updatedAt: "test"}
	srv.userMu.Unlock()
	rec := requestBodyAs(srv, userID, "POST", "/api/rules/run", `{}`)
	var got rulesRunResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	left := n - got.Matched
	if got.Scanned != n || got.Applied != got.Matched || left < 3 || left > 4 || got.Unjudged != left {
		t.Fatalf("%d messages, %d fit: %+v", n, fits, got)
	}
}

// An agent's thread finds a reply by every message it names, also the first of very many.
func TestMCPThreadReadsAllReferences(t *testing.T) {
	w := newMCPWorld(t)
	original := w.deliver(t, plainMail)
	w.deliver(t, "From: friend@outside.test\nTo: one@example.test\nSubject: Re: Plan for Friday\nMessage-ID: <late@outside.test>\nReferences: <plan-1@outside.test>\n"+
		strings.Repeat(" <another.message.of.a.long.conversation@outside.test>\n", 1500)+"Content-Type: text/plain\n\nStill on.\n")
	_, tok := seedAgentToken(t, w.srv, w.user.ID, state.AgentScopeRead, time.Now())
	var thread threadOut
	if msg := callTool(t, agent(t, w.srv, tok, nil), "read_thread", map[string]any{"message_id": original}, &thread); msg != "" {
		t.Fatal(msg)
	}
	if len(thread.Messages) != 2 || !strings.Contains(thread.Messages[1].SenderControlled.Body, "Still on.") {
		t.Errorf("%d messages, want the original and its reply", len(thread.Messages))
	}
}

// busyRaw has memory for a message's parsed content, but not for its stored bytes right after.
type busyRaw struct{ *fakeMailClient }

func (busyRaw) FetchRawMessage(context.Context, string, int) ([]byte, error) {
	return nil, imapadapter.ErrOpenBusy
}

// A second read that finds no memory is "try again shortly" too: not a message without a
// signed part, and not an encrypted one.
func TestRoutesAnswerABusySecondRead(t *testing.T) {
	signed, userID, _ := signedOnlyFixture(t)
	drive, _ := officeFixture(t)
	for _, c := range []struct {
		srv                        *Server
		userID, method, path, body string
	}{
		{signed, userID, "GET", "/api/mail/pgp-payload?mailbox=INBOX&messageId=5", ""},
		{drive.srv, drive.ann.ID, "POST", "/api/kydrive/view-attachment", `{"messageId":"5","index":0}`},
		{drive.srv, drive.ann.ID, "POST", "/api/kydrive/save-attachment", `{"messageId":"5","index":0,"edit":true}`},
	} {
		c.srv.userMu.Lock()
		entry := c.srv.userMail[c.userID]
		fake := entry.client.(*fakeMailClient)
		entry.client = busyRaw{fake}
		c.srv.userMu.Unlock()
		rec := requestBodyAs(c.srv, c.userID, c.method, c.path, c.body)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != openRetryAfter || !strings.Contains(rec.Body.String(), "try again shortly") {
			t.Errorf("%s: %d, Retry-After %q, %s", c.path, rec.Code, rec.Header().Get("Retry-After"), rec.Body)
		}
		c.srv.userMu.Lock()
		entry.client = fake
		c.srv.userMu.Unlock()
	}
}

// The same for a list that reads headers in turn: nothing of the page is left out or mixed up.
func TestConversationsReadHeadersInTurn(t *testing.T) {
	fake := &fakeMailClient{overviews: inboxTestOverviews(3), headerLines: map[int][]string{1: {"Message-ID: <a@x>"}, 3: {"In-Reply-To: <a@x>"}}}
	members, err := listThreadMembers(t.Context(), headersInTurn{fake}, 0, "INBOX", 10)
	if err != nil || len(members) != 3 {
		t.Fatalf("%d members, %v", len(members), err)
	}
	for i, m := range members {
		uid := fake.overviews[i].UID
		if m.ov.UID != uid || m.known != (uid != 2) || (m.own != "") != (uid == 1) || (len(m.parents) == 1) != (uid == 3) {
			t.Errorf("%d: %+v", uid, m)
		}
	}
}
