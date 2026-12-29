package mailbox_test

import (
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
	// Two of 3 MiB were read together; the third waits for its turn.
	if err := s.Move(t.Context(), "INBOX", ids[2], "Trash"); err != nil {
		t.Fatal(err)
	}
	if raw, err := read(1); err != nil || !strings.Contains(string(raw), "needle1.") {
		t.Errorf("the second message: %v", err)
	}
	if _, err := read(2); !errors.Is(err, mailbox.ErrNotFound) {
		t.Errorf("the third message was read before its turn: %v", err)
	}
	if raw, err := read(3); err != nil || !strings.Contains(string(raw), "needle3.") {
		t.Errorf("the fourth message: %v", err)
	}
}
