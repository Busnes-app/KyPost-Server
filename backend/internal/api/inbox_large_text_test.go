package api

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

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
	for round := range 3 {
		rec := httptest.NewRecorder()
		srv.serveInbox(rec, context.Background(), users[0].ID, fake, cache, config.Default(), "", maxInboxLimit, 0, true, true, true)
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
	complete, err := fillLarge(t.Context(), fake, "", rows, maxInboxTexts)
	if err != nil || complete || rows[0].Body != "" || !rows[0].BodyLarge {
		t.Fatalf("complete %v, %v, row %+v", complete, err, rows[0])
	}
}

// Texts that fit into no answer are read in vain only a few times for one list.
func TestFillLargePassesOverAFew(t *testing.T) {
	for _, large := range []int{maxPassedTexts, maxPassedTexts + 1} {
		fake := &fakeMailClient{bodies: map[int]string{1: "short"}}
		rows := []mailcache.Entry{{UID: 1, BodyLarge: true}}
		tooLarge := strings.Repeat("x", maxInboxTexts+1)
		for uid := 2; uid < 2+large; uid++ {
			fake.bodies[uid] = tooLarge
			rows = append(rows, mailcache.Entry{UID: uid, BodyLarge: true})
		}
		complete, err := fillLarge(context.Background(), fake, "INBOX", rows, maxInboxTexts)
		if err != nil || !complete {
			t.Fatalf("%v %v", complete, err)
		}
		if got, want := rows[0].Body != "", large == maxPassedTexts; got != want {
			t.Errorf("behind %d texts that fit into no answer: read %v, want %v", large, got, want)
		}
	}
}
