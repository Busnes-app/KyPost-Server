package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
)

// Every way an app asks for the list, against messages the cache is too small for. None may
// come out empty without a sign: the preview and the text, or bodyUnavailable and the text
// from GET /api/mail/body.
func TestInboxWithLargeTexts(t *testing.T) {
	srv := newTestServer(t)
	userID := clientProtectedUser(t, srv).ID
	large := func(uid int) string { return fmt.Sprintf("large %d\n", uid) + strings.Repeat("x", mailcache.MaxText) }
	newFake := func() *fakeMailClient {
		fake := &fakeMailClient{overviews: inboxTestOverviews(4), bodies: map[int]string{1: "small", 2: large(2), 3: large(3), 4: ""}}
		fake.bodyPGPEncrypted = map[int]bool{4: true}
		fake.bodyPGPEncryptedPayload = map[int]string{4: "-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----"}
		return fake
	}
	list := func(t *testing.T, fake *fakeMailClient, cache *mailcache.Store, limit int, cursorSync, withBodies, withPreview bool) map[string]inboxEmail {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", limit, 0, cursorSync, withBodies, withPreview)
		out := map[string]inboxEmail{}
		for _, e := range allEmails(decodeInboxResponse(t, rec)) {
			out[e.MessageID] = e
		}
		if len(out) != 4 {
			t.Fatalf("%d messages: %.200s", len(out), rec.Body.String())
		}
		if out["1"].BodyUnavailable || out["4"].BodyUnavailable || out["4"].Preview != "" || !out["4"].PGPEncrypted {
			t.Fatalf("the small or the encrypted message changed: %+v %+v", out["1"], out["4"])
		}
		return out
	}

	t.Run("web and Android: previews, no texts", func(t *testing.T) {
		fake, cache := newFake(), testInboxCache(t)
		for round := range 3 {
			got := list(t, fake, cache, maxInboxLimit, true, false, true)
			for _, id := range []string{"2", "3"} {
				if e := got[id]; !strings.HasPrefix(e.Preview, "large "+id+" xx") || e.Body != "" || e.BodyUnavailable {
					t.Fatalf("round %d, message %s: preview %.20q, text %d bytes, unavailable %v", round, id, e.Preview, len(e.Body), e.BodyUnavailable)
				}
			}
			if got["1"].Preview != "small" {
				t.Fatalf("small preview %q", got["1"].Preview)
			}
		}
		if fake.bodiesCalls != 1 {
			t.Fatalf("%d reads of texts for three lists, want 1", fake.bodiesCalls)
		}
	})
	for _, cursorSync := range []bool{true, false} {
		t.Run(fmt.Sprintf("texts and previews, cursor %v", cursorSync), func(t *testing.T) {
			fake, cache := newFake(), testInboxCache(t)
			list(t, fake, cache, 4, true, false, true) // warms the window
			for range 2 {
				got := list(t, fake, cache, 4, cursorSync, true, true)
				for uid := 2; uid <= 3; uid++ {
					id := fmt.Sprint(uid)
					if e := got[id]; e.Body != large(uid) || e.BodyUnavailable || !strings.HasPrefix(e.Preview, "large "+id) {
						t.Fatalf("message %s: text %d bytes, unavailable %v, preview %.20q", id, len(e.Body), e.BodyUnavailable, e.Preview)
					}
				}
				if !slices.Equal(fake.lastBodyUIDs, []int{3, 2}) {
					t.Fatalf("read %v, want the two marked ones, newest first", fake.lastBodyUIDs)
				}
			}
		})
		t.Run(fmt.Sprintf("texts only, cursor %v", cursorSync), func(t *testing.T) {
			fake, cache := newFake(), testInboxCache(t)
			list(t, fake, cache, 4, true, false, true)
			got := list(t, fake, cache, 4, cursorSync, true, false)
			for _, id := range []string{"2", "3"} {
				if e := got[id]; e.Body != "" || !e.BodyUnavailable || e.BodyLost || e.Preview != "" {
					t.Fatalf("message %s: text %d bytes, unavailable %v, preview %.20q", id, len(e.Body), e.BodyUnavailable, e.Preview)
				}
			}
			if got["1"].Body != "small" || fake.bodiesCalls != 1 {
				t.Fatalf("small text %q, %d reads", got["1"].Body, fake.bodiesCalls)
			}
		})
	}
	// The first list has the texts in hand, so it sends them whoever asks.
	t.Run("texts only, first list", func(t *testing.T) {
		fake := newFake()
		if got := list(t, fake, testInboxCache(t), maxInboxLimit, true, true, false); got["2"].Body != large(2) || got["3"].BodyUnavailable {
			t.Fatal("the first list left a text out that it had read")
		}
	})
}

// The texts of one answer stay within maxInboxTexts, the newest messages first, whether they
// come from the first read or are read again.
func TestInboxAnswerIsLimited(t *testing.T) {
	srv := newTestServer(t)
	users, _ := srv.users.List()
	const messages, size = 20, 1 << 20
	fake := &fakeMailClient{overviews: inboxTestOverviews(messages), bodies: map[int]string{}}
	for uid := 1; uid <= messages; uid++ {
		fake.bodies[uid] = strings.Repeat("x", size)
	}
	fake.bodies[messages] = strings.Repeat("x", maxInboxTexts+1) // fits into no answer
	cache := testInboxCache(t)
	for round := range 6 {
		if round == 3 {
			cache = testInboxCache(t)
		}
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), users[0].ID, fake, cache, config.Default(), "", messages, 0, round < 3, true, true)
		if rec.Body.Len() > maxInboxTexts+1<<20 {
			t.Fatalf("round %d: an answer of %d bytes", round, rec.Body.Len())
		}
		rows := allEmails(decodeInboxResponse(t, rec))
		if len(rows) != messages {
			t.Fatalf("round %d: %d messages", round, len(rows))
		}
		for _, e := range rows {
			var uid int
			fmt.Sscan(e.MessageID, &uid)
			want := uid < messages && uid >= messages-maxInboxTexts/size
			if (e.Body != "") != want || e.BodyUnavailable == want || e.Preview == "" {
				t.Errorf("round %d, message %d: text %d bytes, unavailable %v, preview %d bytes", round, uid, len(e.Body), e.BodyUnavailable, len(e.Preview))
			}
		}
	}
}

// What a list could not read of a large text keeps the answer from being repeated as
// unchanged, and the message stays marked.
func TestLargeTextThatCannotBeReadNow(t *testing.T) {
	fake := &fakeMailClient{bodyUnavailable: map[int]bool{1: true}}
	rows := []mailcache.Entry{{UID: 1, BodyLarge: true, PGPClassified: true}}
	_, complete, err := newTestServer(t).fillLarge(t.Context(), "", fake, "", rows, maxInboxTexts)
	if err != nil || complete || rows[0].Body != "" || !rows[0].BodyLarge {
		t.Fatalf("complete %v, %v, row %+v", complete, err, rows[0])
	}
}

// Texts that fit into no answer are read in vain only a few times for one list.
func TestFillLargePassesOverAFew(t *testing.T) {
	srv := newTestServer(t)
	for _, large := range []int{maxPassedTexts, maxPassedTexts + 1} {
		fake := &fakeMailClient{bodies: map[int]string{1: "short"}}
		rows := []mailcache.Entry{{UID: 1, BodyLarge: true}}
		tooLarge := strings.Repeat("x", maxInboxTexts+1)
		for uid := 2; uid < 2+large; uid++ {
			fake.bodies[uid] = tooLarge
			rows = append(rows, mailcache.Entry{UID: uid, BodyLarge: true})
		}
		_, complete, err := srv.fillLarge(context.Background(), "", fake, "INBOX", rows, maxInboxTexts)
		if err != nil || !complete {
			t.Fatalf("%v %v", complete, err)
		}
		if got, want := rows[0].Body != "", large == maxPassedTexts; got != want {
			t.Errorf("behind %d texts that fit into no answer: read %v, want %v", large, got, want)
		}
	}
}

// Long lists of recipients leave less room for texts: the whole answer is limited, and every
// row still names its recipients in full, since the page answers and shows from it.
func TestInboxAnswerWithLongRecipientsIsLimited(t *testing.T) {
	srv := newTestServer(t)
	users, _ := srv.users.List()
	const messages = 100
	recipients := func(uid int) string {
		return strings.Repeat(fmt.Sprintf("person%d@example.com, ", uid), 100<<10/22) + "last@example.com"
	}
	fake := &fakeMailClient{overviews: inboxTestOverviews(messages), bodies: map[int]string{}}
	for i := range fake.overviews {
		uid := fake.overviews[i].UID
		fake.overviews[i].SentTo = recipients(uid)
		fake.bodies[uid] = strings.Repeat("x", 200<<10)
	}
	for _, cursorSync := range []bool{true, false} {
		cache := testInboxCache(t)
		for round := range 3 {
			rec := httptest.NewRecorder()
			srv.serveInbox(rec, context.Background(), users[0].ID, fake, cache, config.Default(), "", messages, 0, cursorSync, true, true)
			if rec.Body.Len() > 16<<20 {
				t.Errorf("cursor %v, round %d: an answer of %d bytes", cursorSync, round, rec.Body.Len())
			}
			texts := 0
			for _, e := range allEmails(decodeInboxResponse(t, rec)) {
				var uid int
				fmt.Sscan(e.MessageID, &uid)
				if e.SentTo != recipients(uid) {
					t.Fatalf("cursor %v, round %d, message %d: recipients of %d bytes", cursorSync, round, uid, len(e.SentTo))
				}
				if e.Body != "" {
					texts++
				} else if !e.BodyUnavailable {
					t.Errorf("cursor %v, round %d, message %d: no text and no mark", cursorSync, round, uid)
				}
			}
			if texts == 0 || texts == messages {
				t.Errorf("cursor %v, round %d: %d texts", cursorSync, round, texts)
			}
		}
	}
}

// A folder whose lists of recipients alone are larger than the cache may be is still read
// only once.
func TestFolderWithLongRecipientsIsReadOnce(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	const messages = 250
	long := strings.Repeat("someone@example.com, ", 84<<10/21)
	fake := &fakeMailClient{overviews: inboxTestOverviews(messages), bodies: map[int]string{}}
	for i := range fake.overviews {
		fake.overviews[i].SentTo = long
		fake.bodies[fake.overviews[i].UID] = "text"
	}
	cache := testInboxCache(t)
	for round := range 3 {
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", maxInboxLimit, 0, true, false, true)
		rows := allEmails(decodeInboxResponse(t, rec))
		if len(rows) != messages {
			t.Fatalf("round %d: %d messages", round, len(rows))
		}
		for _, e := range rows {
			if e.SentTo != long || e.Preview != "text" {
				t.Fatalf("round %d, message %s: recipients of %d bytes, preview %q", round, e.MessageID, len(e.SentTo), e.Preview)
			}
		}
	}
	if fake.bodiesCalls != 1 {
		t.Fatalf("%d reads of texts for three lists, want 1", fake.bodiesCalls)
	}
}

// endingClient reads only a few texts at a time, like a mailbox whose texts pass the byte
// budget of one read.
type endingClient struct {
	*fakeMailClient
	texts int
}

func (c *endingClient) EachMessageBody(ctx context.Context, mailbox string, uids []int, fn func(int, imapadapter.MessageContent) bool) error {
	contents, err := c.GetMessageBodies(ctx, mailbox, uids[:min(len(uids), c.texts)])
	for _, uid := range uids {
		if content, ok := contents[uid]; ok && !fn(uid, content) {
			break
		}
	}
	return err
}

// A row the read did not get to says so, and the next list reads on.
func TestListSaysWhichTextsItDidNotGetTo(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	for _, cursorSync := range []bool{true, false} {
		fake := &endingClient{&fakeMailClient{overviews: inboxTestOverviews(5), bodies: map[int]string{1: "b", 2: "b", 3: "b", 4: "b", 5: "b"}}, 2}
		cache := testInboxCache(t)
		for round, want := range []int{2, 4, 5, 5} {
			rec := httptest.NewRecorder()
			srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", 5, 0, cursorSync, true, false)
			rows := allEmails(decodeInboxResponse(t, rec))
			if len(rows) != 5 {
				t.Fatalf("%d messages", len(rows))
			}
			for _, e := range rows {
				var uid int
				fmt.Sscan(e.MessageID, &uid)
				if there := uid > 5-want; (e.Body == "b") != there || e.BodyUnavailable == there {
					t.Errorf("cursor %v, round %d, message %d: text %q, unavailable %v", cursorSync, round, uid, e.Body, e.BodyUnavailable)
				}
			}
		}
		if fake.bodiesCalls != 3 {
			t.Errorf("cursor %v: %d reads, want 3", cursorSync, fake.bodiesCalls)
		}
	}
}

// A number under which an outside server has another message now, encrypted or signed, with the
// same sender and time: the list says what it read, and shows nothing of the message before.
func TestLargeTextWhoseNumberNamesAnotherMessage(t *testing.T) {
	srv := newTestServer(t)
	userID := clientProtectedUser(t, srv).ID
	large := strings.Repeat("before ", 100<<10)
	for name, next := range map[string]func(*fakeMailClient){
		"encrypted": func(f *fakeMailClient) { f.bodies[2] = ""; f.bodyPGPEncryptedPayload = map[int]string{2: "armor"} },
		"signed":    func(f *fakeMailClient) { f.bodies[2] = "after"; f.bodyPGPSignaturePayload = map[int]string{2: "armor"} },
		"no text":   func(f *fakeMailClient) { f.bodies[2] = "" },
		"too large": func(f *fakeMailClient) { f.bodyTooLarge = map[int]bool{2: true} },
		"also large": func(f *fakeMailClient) {
			f.bodies[2] = "after " + strings.Repeat("x", maxInboxTexts) // for no list
		},
	} {
		for _, cursorSync := range []bool{true, false} {
			fake := &fakeMailClient{overviews: inboxTestOverviews(3), bodies: map[int]string{1: "b", 2: large, 3: "b"}}
			cache := testInboxCache(t)
			list := func(withBodies bool) inboxEmail {
				t.Helper()
				rec := httptest.NewRecorder()
				srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", 3, 0, cursorSync, withBodies, true)
				e, _ := findByMessageID(decodeInboxResponse(t, rec), "2")
				return e
			}
			if e := list(true); e.Body != large {
				t.Fatalf("%s: text of %d bytes at first", name, len(e.Body))
			}
			next(fake)
			for round := range 3 {
				e := list(true)
				if strings.Contains(e.Body+e.Preview, "before") {
					t.Errorf("%s, cursor %v, round %d: shows the message before", name, cursorSync, round)
				}
				if e.PGPEncrypted != (name == "encrypted") || e.PGPSigned != (name == "signed") || (e.Body == "after") != (name == "signed") || e.BodyUnavailable != (name == "too large" || name == "also large") {
					e.Body = e.Body[:min(len(e.Body), 20)]
					t.Errorf("%s, cursor %v, round %d: %+v", name, cursorSync, round, e)
				}
			}
			if e := list(false); strings.Contains(e.Preview, "before") || e.PGPEncrypted != (name == "encrypted") ||
				strings.HasPrefix(e.Preview, "after") != (name == "signed" || name == "also large") {
				t.Errorf("%s, cursor %v, without texts: %+v", name, cursorSync, e)
			}
		}
	}
}

// A message whose text no list can have says so instead of looking empty.
func TestListSaysWhichMessagesHaveNoReadableText(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	fake := &fakeMailClient{overviews: inboxTestOverviews(4), bodies: map[int]string{1: "b", 4: ""},
		bodyTooLarge: map[int]bool{2: true}, bodyParseError: map[int]bool{3: true}}
	for _, cursorSync := range []bool{true, false} {
		cache := testInboxCache(t)
		for range 2 {
			rec := httptest.NewRecorder()
			srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", 4, 0, cursorSync, true, false)
			for _, e := range allEmails(decodeInboxResponse(t, rec)) {
				if want := e.MessageID == "2" || e.MessageID == "3"; e.BodyUnavailable != want {
					t.Errorf("cursor %v, message %s: unavailable %v", cursorSync, e.MessageID, e.BodyUnavailable)
				}
			}
		}
	}
}

// A message that can't be parsed is read once for all lists, also where no texts are kept and
// after its flags changed. Every list says that it has no text.
func TestUnparsableMessageIsReadOnce(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	for _, c := range []struct {
		mailbox string
		omit    bool
	}{{"", false}, {"Sent", false}, {"", true}} {
		for _, cursorSync := range []bool{true, false} {
			fake := &fakeMailClient{overviews: inboxTestOverviews(3), bodies: map[int]string{1: "a", 3: "c"}, bodyParseError: map[int]bool{2: true}}
			cache := testInboxCache(t)
			if c.omit {
				if err := cache.OmitBodies(); err != nil {
					t.Fatal(err)
				}
			}
			reads := 0
			list := func(withBodies, withPreview bool) inboxEmail {
				t.Helper()
				fake.lastBodyUIDs = nil
				rec := httptest.NewRecorder()
				srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), c.mailbox, 3, 0, cursorSync, withBodies, withPreview)
				if slices.Contains(fake.lastBodyUIDs, 2) {
					reads++
				}
				rows := allEmails(decodeInboxResponse(t, rec))
				i := slices.IndexFunc(rows, func(e inboxEmail) bool { return e.MessageID == "2" })
				if len(rows) != 3 || i < 0 {
					t.Fatalf("%+v, cursor %v: %d messages", c, cursorSync, len(rows))
				}
				return rows[i]
			}
			for round := range 4 {
				if round == 2 {
					fake.overviews[1].Status = "read"
				}
				for _, ask := range [][2]bool{{false, true}, {true, false}, {true, true}} {
					if e := list(ask[0], ask[1]); !e.BodyUnavailable || e.Body != "" || e.Preview != "" {
						t.Errorf("%+v, cursor %v, round %d, texts and previews %v: %+v", c, cursorSync, round, ask, e)
					}
				}
			}
			if reads != 1 {
				t.Errorf("%+v, cursor %v: read %d times, want 1", c, cursorSync, reads)
			}

			// Lost content may come back with a restore, so it is asked for again.
			fake.bodyLost = map[int]bool{2: true}
			cache = testInboxCache(t)
			reads = 0
			for range 2 {
				if e := list(true, false); !e.BodyUnavailable || !e.BodyLost {
					t.Errorf("%+v, cursor %v, lost: %+v", c, cursorSync, e)
				}
			}
			if reads != 2 {
				t.Errorf("%+v, cursor %v: lost content read %d times, want 2", c, cursorSync, reads)
			}
		}
	}
}

// Keywords alone larger than the cache may be: the folder is still read only once, and a
// label at their end still decides the tab.
func TestFolderWithLongKeywordsIsReadOnce(t *testing.T) {
	srv := newTestServer(t)
	userID := testUserID(t, srv)
	const messages = 250
	label := collectAllowedKeywords(srv.userLabels(userID))[0]
	fake := &fakeMailClient{overviews: inboxTestOverviews(messages), bodies: map[int]string{}}
	for i := range fake.overviews {
		fake.overviews[i].Keywords = []string{strings.Repeat("k", 70<<10), label}
		fake.bodies[fake.overviews[i].UID] = "text"
	}
	cache := testInboxCache(t)
	for range 3 {
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), userID, fake, cache, config.Default(), "", messages, 0, true, false, true)
		for _, e := range allEmails(decodeInboxResponse(t, rec)) {
			if len(e.Keywords) != 2 || len(e.Keywords[0]) != 70<<10 || e.Label != label {
				t.Fatalf("message %s: keywords cut, tab %q", e.MessageID, e.Label)
			}
		}
	}
	if fake.bodiesCalls != 1 {
		t.Fatalf("%d reads of texts for three lists, want 1", fake.bodiesCalls)
	}
}
