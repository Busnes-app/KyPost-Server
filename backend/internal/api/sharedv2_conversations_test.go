package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// headersOnly hides a client's stored threading ids, so a listing reads
// header lines as it does on today's layout.
type headersOnly struct{ imapadapter.Client }

// sharedThreadClient prepares one shared mailbox "m" with object storage
// (so it keeps tokens) and returns its store and client.
func sharedThreadClient(t *testing.T) (*mailbox.Store, *mailbox.Client) {
	t.Helper()
	ctx := context.Background()
	// Multi mode stores nothing without the seal every mailbox-writing process
	// installs; these accounts have no key, so it stores the bytes as they are.
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	o, _ := objecttest.NewFake(t, false, "c1")
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return o, mailbox.BodyScope{Cell: "c1", Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
	owner := mailbox.Owner{Issuer: "https://id.example", Subject: "sub-m", Mailbox: "m"}
	limits := mailbox.NativeLimits(1 << 30)
	if _, err := mailbox.PrepareShared(ctx, "orgA", owner, limits, true); err != nil {
		t.Fatal(err)
	}
	s, err := mailbox.OpenShared(ctx, "orgA", owner, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func addThreadMsg(t *testing.T, s *mailbox.Store, folder, headers string) {
	t.Helper()
	raw := "From: a@example.org\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n" + headers + "\r\n\r\nbody\r\n"
	if _, err := s.Append(context.Background(), folder, bytes.NewReader([]byte(raw)), false); err != nil {
		t.Fatal(err)
	}
}

// groupsOf lists folders through one request's version and groups them, as
// handleInboxConversations does, in a stable order.
func groupsOf(t *testing.T, client imapadapter.Client, folders ...string) [][]int {
	t.Helper()
	ctx := context.Background()
	ver, err := threadVersion(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	var members []threadMember
	for _, f := range folders {
		more, err := listThreadMembers(ctx, client, ver, f, 50)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, more...)
	}
	return sortedGroups(groupFor(t, members))
}

func sortedGroups(groups [][]threadMember) [][]int {
	out := groupedUIDs(groups)
	for _, g := range out {
		slices.Sort(g)
	}
	slices.SortFunc(out, func(a, b []int) int { return a[0] - b[0] })
	return out
}

// A shared mailbox whose rows mix current tokens, an older version and
// version 0 groups exactly as its header lines do.
func TestThreadIDsGroupLikeHeaders(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s, c := sharedThreadClient(t)
	add := func(headers string) { addThreadMsg(t, s, "INBOX", headers) }
	add("Subject: Plan\r\nMessage-ID: <a@Example.test>")
	add("Subject: Re: Plan\r\nMessage-ID: <b@x.test>\r\nIn-Reply-To: <a@example.TEST>")
	add("Subject: Lunch\r\nMessage-ID: <l@x.test>")
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	add("Subject: Re: Re: Plan\r\nMessage-ID: <c@x.test>\r\nReferences: <a@example.test> <b@X.TEST>")
	add("Subject: Re: Lunch\r\nIn-Reply-To: <l@x.test>")
	add("Subject: Invoice\r\nMessage-ID: <i@x.test>")
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET thread_key_ver = 0, thread_own = NULL, thread_refs = NULL WHERE mailbox_id = 'm' AND id IN (1, 5)`); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(DISTINCT thread_key_ver) FROM kypost_mail.messages WHERE mailbox_id = 'm'`); n != 3 {
		t.Fatalf("%d token versions, want 3 (0, 1 and 2)", n)
	}
	tokens, headers := groupsOf(t, c, "INBOX"), groupsOf(t, headersOnly{c}, "INBOX")
	if !slices.EqualFunc(tokens, headers, slices.Equal) || !slices.EqualFunc(headers, [][]int{{1, 2, 4}, {3, 5}, {6}}, slices.Equal) {
		t.Fatalf("token groups %v, header groups %v", tokens, headers)
	}
}

// todayMembers recomputes members' ids as grouping did before tokens:
// messageIDToken over the header lines, every id kept, nothing lowercased.
func todayMembers(t *testing.T, c imapadapter.Client, members []threadMember) []threadMember {
	t.Helper()
	var uids []int
	for _, m := range members {
		uids = append(uids, m.ov.UID)
	}
	lines, err := c.FetchHeaderFields(context.Background(), "INBOX", uids, threadHeaderFields...)
	if err != nil {
		t.Fatal(err)
	}
	out := slices.Clone(members)
	for i := range out {
		h := imapadapter.HeaderMap(lines[out[i].ov.UID])
		out[i].own = ""
		if ids := messageIDToken.FindAllString(strings.Join(h["Message-Id"], " "), 1); len(ids) == 1 {
			out[i].own = ids[0]
		}
		out[i].parents = messageIDToken.FindAllString(strings.Join(append(slices.Clone(h["In-Reply-To"]), h["References"]...), " "), -1)
	}
	return out
}

// Tokens and header lines group as today's grouping did for References that
// are folded, commented, malformed, past 64 ids (the newest end and the root
// kept) or past 64 KiB, and for ids without "@" or of non-ASCII characters
// under the 512-byte bound.
func TestThreadIDsGroupLikeToday(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s, c := sharedThreadClient(t)
	var many, huge strings.Builder
	for i := range 70 {
		fmt.Fprintf(&many, "<other%d@x.test> ", i)
	}
	for i := 0; huge.Len() < 70<<10; i++ {
		fmt.Fprintf(&huge, "<filler%d@x.test>\r\n ", i)
	}
	for _, h := range []string{
		"Subject: folded 1\r\nMessage-ID: <f1@x.test>",                                             // 1
		"Subject: folded 2\r\nMessage-ID: <f2@x.test>\r\nReferences: <f0@x.test>\r\n\t<f1@x.test>", // 2
		"Subject: commented 1\r\nMessage-ID: <c1@x.test>",                                          // 3
		"Subject: commented 2\r\nReferences: (re <c1@x.test>) <cz@x.test>",                         // 4
		"Subject: malformed 1\r\nMessage-ID: <m1@x.test>",                                          // 5
		"Subject: malformed 2\r\nReferences: <junk <m1@x.test> trailing> <<>> <a b@x.test>",        // 6
		"Subject: no at 1\r\nMessage-ID: <local-part-only>",                                        // 7
		"Subject: no at 2\r\nIn-Reply-To: <local-part-only>",                                       // 8
		"Subject: deep 1\r\nMessage-ID: <deep@x.test>",                                             // 9
		"Subject: deep 2\r\nReferences: <root@x.test> " + many.String() + "<deep@x.test>",          // 10
		"Subject: root 1\r\nMessage-ID: <root@x.test>",                                             // 11
		"Subject: long 1\r\nMessage-ID: <long@x.test>",                                             // 12
		"Subject: long 2\r\nReferences: " + huge.String() + "<long@x.test>",                        // 13
		"Subject: alone\r\nMessage-ID: <alone@x.test>\r\nReferences: <nobody@x.test>",              // 14
		"Subject: wide 1\r\nMessage-ID: <" + strings.Repeat("é", 200) + "@bücher.test>",            // 15
		"Subject: wide 2\r\nIn-Reply-To: <" + strings.Repeat("é", 200) + "@bücher.test>",           // 16
	} {
		addThreadMsg(t, s, "INBOX", h)
	}
	want := [][]int{{1, 2}, {3, 4}, {5, 6}, {7, 8}, {9, 10, 11}, {12, 13}, {14}, {15, 16}}
	members, err := listThreadMembers(ctx, headersOnly{c}, -1, "INBOX", 50)
	if err != nil {
		t.Fatal(err)
	}
	today := sortedGroups(groupFor(t, todayMembers(t, c, members)))
	tokens, headers := groupsOf(t, c, "INBOX"), groupsOf(t, headersOnly{c}, "INBOX")
	for name, got := range map[string][][]int{"today": today, "tokens": tokens, "headers": headers} {
		if !slices.EqualFunc(got, want, slices.Equal) {
			t.Fatalf("%s groups %v, want %v", name, got, want)
		}
	}
}

// One request lists INBOX and Sent at one version: a rotation between the
// two listings does not split a conversation across them.
func TestThreadListingPinsOneVersion(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s, c := sharedThreadClient(t)
	addThreadMsg(t, s, "Sent", "Subject: Plan\r\nMessage-ID: <sent@x.test>")
	addThreadMsg(t, s, "INBOX", "Subject: Plan 2\r\nMessage-ID: <in@x.test>\r\nIn-Reply-To: <sent@x.test>")
	ver, err := threadVersion(ctx, c)
	if err != nil || ver != 1 {
		t.Fatalf("version %d, %v", ver, err)
	}
	inbox, err := listThreadMembers(ctx, c, ver, "INBOX", 50)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	sent, err := listThreadMembers(ctx, c, ver, "Sent", 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := sortedGroups(groupFor(t, append(inbox, sent...))); len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("split across a rotation: %v", got)
	}
	// The shared layout lists an absent folder as empty, not as an error.
	if absent, err := listThreadMembers(ctx, c, ver, "Sent Items", 50); err != nil || len(absent) != 0 {
		t.Fatalf("absent folder: %v, %v", absent, err)
	}
}

// tokenSource is a mail client keeping threading ids: its Sent folder is
// absent (lists empty) unless sentErr, which its ids then fail with, as a
// body that will not read does.
type tokenSource struct {
	*fakeMailClient
	sentErr error
}

func (f tokenSource) ListOverviews(ctx context.Context, folder string, limit int) ([]imapadapter.Overview, error) {
	if folder == "Sent" && f.sentErr == nil {
		return []imapadapter.Overview{}, nil
	}
	return f.fakeMailClient.ListOverviews(ctx, folder, limit)
}

func (tokenSource) ThreadVersion(context.Context) (int, error) { return 1, nil }

func (f tokenSource) ThreadIDs(_ context.Context, _ int, folder string, _ []int) (map[int]mailbox.ThreadIDs, error) {
	if folder == "Sent" && f.sentErr != nil {
		return nil, f.sentErr
	}
	return map[int]mailbox.ThreadIDs{}, nil
}

// sentFails is an IMAP-style client whose Sent folder will not list.
type sentFails struct{ *fakeMailClient }

func (f sentFails) ListOverviews(ctx context.Context, folder string, limit int) ([]imapadapter.Overview, error) {
	if folder == "Sent" {
		return nil, errors.New("NO [NONEXISTENT] Unknown Mailbox")
	}
	return f.fakeMailClient.ListOverviews(ctx, folder, limit)
}

// On the shared layout a storage error in a Sent folder fails the request,
// and an absent Sent folder does not; elsewhere a Sent folder that will not
// list is skipped, as before.
func TestConversationsSentFolderErrors(t *testing.T) {
	for name, c := range map[string]struct {
		client func(*fakeMailClient) imapadapter.Client
		want   int
	}{
		"shared storage error": {func(f *fakeMailClient) imapadapter.Client {
			return tokenSource{f, errors.New("mailbox body unavailable: connection reset")}
		}, http.StatusBadGateway},
		"shared absent Sent":      {func(f *fakeMailClient) imapadapter.Client { return tokenSource{fakeMailClient: f} }, http.StatusOK},
		"IMAP Sent will not list": {func(f *fakeMailClient) imapadapter.Client { return sentFails{f} }, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeMailClient{overviews: []imapadapter.Overview{{UID: 1, MessageID: "1", Subject: "Plan", AtUTC: threadDay0.Format(time.RFC3339)}},
				headerLines: map[int][]string{1: {"Message-ID: <a@x>"}}}
			srv, userID := mailBodyServer(t, fake)
			srv.userMu.Lock()
			srv.userMail[userID].client = c.client(fake)
			srv.userMu.Unlock()
			req := httptest.NewRequest(http.MethodGet, "/api/inbox/conversations", nil)
			authRequestAs(srv, req, userID)
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, c.want, rec.Body.String())
			}
		})
	}
}
