package mailbox_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// A page of bodies is read together on the shared layout, and each message still answers for
// itself: held by its row or in the bucket, too large, gone, in another folder or asked twice.
func TestSharedPageReadsEachMessage(t *testing.T) {
	sharedv2test.Setup(t)
	cell := objecttest.Cell()
	objects, _ := objecttest.NewFake(t, true, cell)
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return objects, mailbox.BodyScope{Cell: cell, Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
	s, other := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	ctx := t.Context()
	filler := strings.Repeat(strings.Repeat("x", 62)+"\r\n", mailbox.ObjectThreshold>>6)
	var uids []int
	for i := range 12 { // every third in the bucket
		body := fmt.Sprintf("needle%d.", i)
		if i%3 == 0 {
			body += "\r\n" + filler
		}
		uids = append(uids, int(importMsg(t, s, fmt.Sprint("d", i), "s", body)))
		importMsg(t, other, fmt.Sprint("d", i), "s", "somebody else's")
	}
	draft, err := s.Append(ctx, "Drafts", strings.NewReader(string(msg("draft", "draft"))), true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	page := func(tooLarge func(i int) bool) {
		t.Helper()
		ask := slices.Concat(uids, []int{int(draft), 1 << 30}, uids[:2])
		got, err := c.GetMessageBodies(ctx, "INBOX", ask)
		if err != nil || len(got) != len(uids) {
			t.Fatalf("%d of %d messages: %v", len(got), len(uids), err)
		}
		for i, uid := range uids {
			m := got[uid]
			if m.TooLarge != tooLarge(i) || !m.TooLarge && (!strings.HasPrefix(m.Body, fmt.Sprintf("needle%d.", i)) || !slices.Equal(m.DeliveredTo, []string{"b@example.org"})) {
				t.Errorf("message %d: too large %v, delivered to %v, body %.20q", i, m.TooLarge, m.DeliveredTo, m.Body)
			}
		}
	}
	page(func(int) bool { return false })

	was := mailmsg.MaxInboundMessageBytes
	mailmsg.MaxInboundMessageBytes = 64 << 10
	defer func() { mailmsg.MaxInboundMessageBytes = was }()
	page(func(i int) bool { return i%3 == 0 })
}

// Bodies that together pass what one read may hold come in several.
func TestSharedPageOfLargeRows(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	line := strings.Repeat("x", 62) + "\r\n"
	var uids []int
	for i := range 5 {
		uids = append(uids, int(importMsg(t, s, fmt.Sprint("d", i), "s", fmt.Sprintf("needle%d.\r\n", i)+strings.Repeat(line, 3<<20>>6))))
	}
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.GetMessageBodies(t.Context(), "INBOX", uids)
	if err != nil || len(got) != len(uids) {
		t.Fatalf("%d of %d messages: %v", len(got), len(uids), err)
	}
	for i, uid := range uids {
		if !strings.HasPrefix(got[uid].Body, fmt.Sprintf("needle%d.", i)) {
			t.Errorf("message %d: body %.20q", i, got[uid].Body)
		}
	}
}

// A caller that takes the messages one by one gets each once, in its order, and ends the
// read when it has enough.
func TestEachMessageBodyEndsWhenAsked(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	var uids []int
	for i := range 6 {
		uids = append(uids, int(importMsg(t, s, fmt.Sprint("d", i), "s", fmt.Sprintf("needle%d.", i))))
	}
	slices.Reverse(uids)
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	for _, stop := range []int{1, 5, 99} {
		var got []int
		if err := c.EachMessageBody(t.Context(), "INBOX", slices.Concat(uids, uids[:2]), func(uid int, m imapadapter.MessageContent) bool {
			if !strings.HasPrefix(m.Body, "needle") {
				t.Errorf("message %d: %q", uid, m.Body)
			}
			got = append(got, uid)
			return len(got) < stop
		}); err != nil {
			t.Fatal(err)
		}
		if want := uids[:min(stop, len(uids))]; !slices.Equal(got, want) {
			t.Fatalf("stopping after %d: got %v, want %v", stop, got, want)
		}
	}
}

// Reading ahead never answers with a message that left the folder well before its turn.
func TestSharedPageReadsOnlyAFewAhead(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	var ids []int64
	for i := range 6 {
		ids = append(ids, importMsg(t, s, fmt.Sprint("d", i), "s", fmt.Sprintf("needle%d.", i)))
	}
	read := mailbox.ReadAhead(s, t.Context(), "INBOX", ids)
	if _, err := read(0); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(t.Context(), "INBOX", ids[4], "Trash"); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(ids); i++ {
		raw, err := read(i)
		if i == 4 {
			if !errors.Is(err, mailbox.ErrNotFound) {
				t.Errorf("a message moved before its turn: %d bytes, %v", len(raw), err)
			}
		} else if err != nil || !strings.Contains(string(raw), fmt.Sprintf("needle%d.", i)) {
			t.Errorf("message %d: %v", i, err)
		}
	}
}

// A body that grew after its size was read does not come with others that no longer fit
// beside it, and every message is still answered.
func TestSharedPageFitsWhatTheRowsHold(t *testing.T) {
	e := sharedv2test.Setup(t)
	cell := objecttest.Cell()
	objects, _ := objecttest.NewFake(t, true, cell)
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return objects, mailbox.BodyScope{Cell: cell, Org: "0d6c8d5e-5f4e-4c1a-9a43-6f2b1c0e7a01"}, nil
	})
	t.Cleanup(func() { mailbox.SetObjectBodies(nil) })
	s := sharedStore(t, "mbxA")
	filler := strings.Repeat(strings.Repeat("x", 62)+"\r\n", 3<<20>>6)
	var ids []int64
	for i := range 4 {
		ids = append(ids, importMsg(t, s, fmt.Sprint("d", i), "s", fmt.Sprintf("needle%d.\r\n", i)+filler))
	}
	if _, err := e.Super.Exec(t.Context(), `UPDATE kypost_mail.messages SET size_bytes = 100 WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	read := mailbox.ReadAhead(s, t.Context(), "INBOX", ids)
	if _, err := read(0); err != nil {
		t.Fatal(err)
	}
	// Each is larger than its size said, so it waits for its turn.
	if err := s.Move(t.Context(), "INBOX", ids[1], "Trash"); err != nil {
		t.Fatal(err)
	}
	if _, err := read(1); !errors.Is(err, mailbox.ErrNotFound) {
		t.Errorf("the second message was read before its turn: %v", err)
	}
	if raw, err := read(2); err != nil || !strings.Contains(string(raw), "needle2.") {
		t.Errorf("the third message: %v", err)
	}
	if raw, err := read(3); err != nil || !strings.Contains(string(raw), "needle3.") {
		t.Errorf("the fourth message: %v", err)
	}
}

// Bodies in their rows that were replaced by larger ones since their sizes were read stay in the
// database until each is read alone.
func TestSharedRowsThatGrewAreReadAlone(t *testing.T) {
	e := sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	var ids, sizes []int64
	for i := range 8 {
		body := fmt.Sprintf("needle%d.", i)
		ids, sizes = append(ids, importMsg(t, s, fmt.Sprint("d", i), "s", body)), append(sizes, int64(len(msg("s", body))))
	}
	read := mailbox.ReadAhead(s, t.Context(), "INBOX", ids)
	if _, err := read(0); err != nil { // the sizes of all, and the first four
		t.Fatal(err)
	}
	filler := strings.Repeat(strings.Repeat("x", 62)+"\r\n", 3<<20>>6)
	for i := 4; i < 8; i++ {
		body := fmt.Sprintf("needle%d.", i)
		sum := sha256.Sum256(msg("s", body))
		if _, err := c.ReplaceRawMessageCAS(t.Context(), "INBOX", int(ids[i]), hex.EncodeToString(sum[:]), msg("s", body+"\r\n"+filler)); err != nil {
			t.Fatal(err)
		}
	}
	var org string
	if err := e.Super.QueryRow(t.Context(), `SELECT org_id::text FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' LIMIT 1`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	var sent, rows int
	if err := e.Super.QueryRow(t.Context(), `SELECT count(raw), count(*) FROM (`+mailbox.BodiesCounted+`) AS b (id, copy_id, size_bytes, raw, object, size, sha256)`,
		1<<30, 1<<30, org, "mbxA", "INBOX", ids[2:], sizes[2:]).Scan(&sent, &rows); err != nil {
		t.Fatal(err)
	}
	if sent != 2 || rows != 6 {
		t.Errorf("%d of %d bodies left the database, want the 2 that did not grow of 6", sent, rows)
	}
	for i := 1; i < 8; i++ {
		if i == 5 {
			if err := s.Move(t.Context(), "INBOX", ids[6], "Trash"); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := read(i)
		if i == 6 {
			if !errors.Is(err, mailbox.ErrNotFound) {
				t.Errorf("a grown message was read before its turn: %d bytes, %v", len(raw), err)
			}
		} else if err != nil || !strings.Contains(string(raw), fmt.Sprintf("needle%d.", i)) {
			t.Errorf("message %d: %v", i, err)
		}
	}
}

// A search reads a message that grew since it was listed alone, and finds every message.
func TestSharedSearchReadsAGrownMessageAlone(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 3 {
		ids = append(ids, importMsg(t, s, fmt.Sprint("d", i), "s", "needle"))
	}
	sum := sha256.Sum256(msg("s", "needle"))
	large := msg("s", strings.Repeat(strings.Repeat("x", 62)+"\r\n", 3<<20>>6)+"needle")
	var fetches [][]int64
	defer mailbox.OnSearchFetchForTest(func(fetch []int64) {
		if fetches = append(fetches, slices.Clone(fetch)); len(fetches) == 1 {
			if _, err := c.ReplaceRawMessageCAS(t.Context(), "INBOX", int(ids[1]), hex.EncodeToString(sum[:]), large); err != nil {
				t.Error(err)
			}
		}
	})()
	found, err := c.SearchMessages(t.Context(), "INBOX", "body", "needle", 10, 0)
	if err != nil || len(found) != 3 {
		t.Fatalf("%d found: %v", len(found), err)
	}
	if want := [][]int64{{ids[2], ids[1], ids[0]}, {ids[1]}, {ids[0]}}; !slices.EqualFunc(fetches, want, slices.Equal) {
		t.Errorf("read %v, want %v", fetches, want)
	}
}
