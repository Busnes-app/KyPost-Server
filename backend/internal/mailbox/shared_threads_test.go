package mailbox_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/mail"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

func threadMsg(id, parent, subject string) []byte {
	h := "From: a@example.org\r\nTo: b@example.org\r\nSubject: " + subject + "\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n"
	if id != "" {
		h += "Message-ID: " + id + "\r\n"
	}
	if parent != "" {
		h += "In-Reply-To: " + parent + "\r\nReferences: <root@Example.TEST> " + parent + "\r\n"
	}
	return []byte(h + "\r\nbody\r\n")
}

func appendThread(t *testing.T, s *mailbox.Store, raw []byte) int64 {
	t.Helper()
	id, err := s.Append(context.Background(), "INBOX", bytes.NewReader(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// threadEdges is who replies to whom among ids: i -> j when one of i's
// parents is j's own id. Tokens and canonical ids must give the same edges.
func threadEdges(ids map[int]mailbox.ThreadIDs) map[[2]int]bool {
	edges := map[[2]int]bool{}
	for i, a := range ids {
		for j, b := range ids {
			if b.Own != "" && slices.Contains(a.Parents, b.Own) {
				edges[[2]int{i, j}] = true
			}
		}
	}
	return edges
}

// headerEdges is threadEdges from each raw message's headers, as a store
// with no tokens (or the IMAP path) finds them.
func headerEdges(t *testing.T, raws map[int][]byte) map[[2]int]bool {
	t.Helper()
	ids := map[int]mailbox.ThreadIDs{}
	for id, raw := range raws {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		own, parents := mailmsg.ThreadIDs(m.Header.Get("Message-Id"), m.Header.Get("In-Reply-To"), m.Header.Get("References"))
		ids[id] = mailbox.ThreadIDs{Own: own, Parents: parents}
	}
	return threadEdges(ids)
}

func threadIDs(t *testing.T, c *mailbox.Client, uids ...int64) map[int]mailbox.ThreadIDs {
	t.Helper()
	var u []int
	for _, id := range uids {
		u = append(u, int(id))
	}
	got, err := c.ThreadIDs(context.Background(), "INBOX", u)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// An append writes keyed tokens at the active version, never the ids
// themselves, and a listing answers from them without reading a body. A
// listing that mixes current, older and version-0 rows links the same
// messages that header parsing does; expunge clears a row's tokens.
func TestSharedThreadTokens(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	c := client(t, s)
	raws := map[int][]byte{}
	add := func(raw []byte) int64 {
		id := appendThread(t, s, raw)
		raws[int(id)] = raw
		return id
	}
	root := add(threadMsg("<root@example.test>", "", "plan"))
	reply := add(threadMsg("<r1@x.test>", "<root@EXAMPLE.test>", "Re: plan"))
	other := add(threadMsg("<o@x.test>", "", "other"))
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND thread_key_ver = 1
 AND length(thread_own) = 16 AND thread_refs IS NOT NULL AND position('example' in encode(thread_own, 'escape')) = 0`); n != 3 {
		t.Fatalf("%d rows with version-1 tokens, want 3", n)
	}
	if n := e.Int(t, `SELECT cardinality(thread_refs) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1`, reply); n != 1 {
		t.Fatalf("reply keeps %d parents, want 1 (the same id twice)", n)
	}
	if n := e.Int(t, `SELECT cardinality(thread_refs) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1`, other); n != 0 {
		t.Fatalf("a message with no parents keeps %d, want an empty array", n)
	}

	// Current tokens answer with the bodies gone.
	if _, err := e.Super.Exec(ctx, `DELETE FROM kypost_mail.message_bodies WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	ids := threadIDs(t, c, root, reply, other)
	if len(ids) != 3 || !slices.Equal(ids[int(reply)].Parents, []string{ids[int(root)].Own}) {
		t.Fatalf("token ids %+v", ids)
	}
	for id, raw := range raws {
		if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw) VALUES ($1, 'mbxA', $2, $3)`, org, id, raw); err != nil {
			t.Fatal(err)
		}
	}

	// Mixed versions: rotate (every row is now older), add a row at the new
	// version, and wipe one row back to version 0.
	if ver, err := s.RotateThreadKeyShared(ctx); err != nil || ver != 2 {
		t.Fatalf("rotate = %d, %v", ver, err)
	}
	late := add(threadMsg("<late@x.test>", "<r1@X.TEST>", "Re: Re: plan"))
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET thread_key_ver = 0, thread_own = NULL, thread_refs = NULL WHERE mailbox_id = 'mbxA' AND id = $1`, root); err != nil {
		t.Fatal(err)
	}
	if v := e.Int(t, `SELECT thread_key_ver FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1`, late); v != 2 {
		t.Fatalf("an append after the rotation wrote version %d, want 2", v)
	}
	ids = threadIDs(t, c, root, reply, other, late)
	if got, want := threadEdges(ids), headerEdges(t, raws); len(ids) != 4 || !mapsEqual(got, want) || len(want) != 3 {
		t.Fatalf("mixed-version edges %v, header edges %v", got, want)
	}

	// An unknown row (active version, no parents array) is left out.
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET thread_own = NULL, thread_refs = NULL WHERE mailbox_id = 'mbxA' AND id = $1`, late); err != nil {
		t.Fatal(err)
	}
	if ids = threadIDs(t, c, late); len(ids) != 0 {
		t.Fatalf("an unknown row is listed: %+v", ids)
	}

	if err := s.Delete(ctx, "INBOX", reply); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND thread_own IS NULL AND thread_refs IS NULL`, reply); n != 1 {
		t.Fatal("expunge kept the tokens")
	}
}

func mapsEqual(a, b map[[2]int]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// A replaced body's tokens follow its new headers.
func TestSharedThreadTokensFollowReplacedBody(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	c := client(t, s)
	old := threadMsg("<a@x.test>", "", "s")
	id := appendThread(t, s, old)
	parent := appendThread(t, s, threadMsg("<p@x.test>", "", "p"))
	sum := sha256.Sum256(old)
	if _, err := c.ReplaceRawMessageCAS(ctx, "INBOX", int(id), hex.EncodeToString(sum[:]), threadMsg("<a@x.test>", "<p@x.test>", "s")); err != nil {
		t.Fatal(err)
	}
	ids := threadIDs(t, c, id, parent)
	if !slices.Contains(ids[int(id)].Parents, ids[int(parent)].Own) {
		t.Fatalf("replaced body's tokens did not follow it: %+v", ids)
	}
	if v := e.Int(t, `SELECT thread_key_ver FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1`, id); v != 1 {
		t.Fatalf("replaced row at version %d", v)
	}
}

// Without an org data key rows stay at version 0 with no tokens; a listing
// reads their headers, and the backfill marks the mailbox done.
func TestSharedThreadTokensWithoutKey(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	c := client(t, s)
	raws := map[int][]byte{}
	for _, raw := range [][]byte{threadMsg("<root@example.test>", "", "a"), threadMsg("<r@x.test>", "<root@example.test>", "Re: a")} {
		raws[int(appendThread(t, s, raw))] = raw
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND thread_key_ver = 0 AND thread_own IS NULL AND thread_refs IS NULL`); n != 2 {
		t.Fatalf("%d keyless rows at version 0, want 2", n)
	}
	var uids []int
	for id := range raws {
		uids = append(uids, id)
	}
	ids, err := c.ThreadIDs(ctx, "INBOX", uids)
	if err != nil || !mapsEqual(threadEdges(ids), headerEdges(t, raws)) || len(threadEdges(ids)) != 1 {
		t.Fatalf("keyless ids %+v, %v", ids, err)
	}
	if _, err := s.BackfillThreadsShared(ctx); err != nil {
		t.Fatal(err)
	}
	if v := e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); v != 1 {
		t.Fatalf("keyless mailbox done at %d, want 1", v)
	}
}

// The backfill rewrites older rows to the active version and marks the
// mailbox done, so #19 stops listing it. Neither it nor a rotation wakes
// mailbox_dirty. #19 pages on (org, mailbox).
func TestSharedThreadBackfill(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	mailbox.SetThreadBackfillBatchForTest(t, 1)
	a, b := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	for _, s := range []*mailbox.Store{a, b} {
		appendThread(t, s, threadMsg("<root@example.test>", "", "a"))
		appendThread(t, s, threadMsg("<r@x.test>", "<root@example.test>", "Re: a"))
		appendThread(t, s, threadMsg("", "", "no ids"))
	}
	refs := func(mbx ...string) []mailbox.MailboxRef {
		var out []mailbox.MailboxRef
		for _, m := range mbx {
			out = append(out, mailbox.MailboxRef{Org: org, Mailbox: m})
		}
		return out
	}
	due := func(after mailbox.MailboxRef, limit int) []mailbox.MailboxRef {
		t.Helper()
		got, err := mailbox.ThreadBackfillDueShared(ctx, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	// New mailboxes start due once (done 0, active 1); a pass marks them.
	if got := due(mailbox.MailboxRef{}, 1); !slices.Equal(got, refs("mbxA")) {
		t.Fatalf("first page %v", got)
	}
	if got := due(refs("mbxA")[0], 1); !slices.Equal(got, refs("mbxB")) {
		t.Fatalf("second page %v", got)
	}
	if got := due(refs("mbxB")[0], 1); len(got) != 0 {
		t.Fatalf("after the last %v", got)
	}
	for _, s := range []*mailbox.Store{a, b} {
		if n, err := s.BackfillThreadsShared(ctx); err != nil || n != 0 {
			t.Fatalf("backfill of current rows = %d, %v", n, err)
		}
	}
	if got := due(mailbox.MailboxRef{}, 10); len(got) != 0 {
		t.Fatalf("done mailboxes still due: %v", got)
	}

	before := dirty(t, e, "mbxA")
	beforeIDs := threadIDs(t, client(t, a), 1, 2, 3)
	if _, err := a.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	if got := due(mailbox.MailboxRef{}, 10); !slices.Equal(got, refs("mbxA")) {
		t.Fatalf("rotated mailbox not due: %v", got)
	}
	if n, err := a.BackfillThreadsShared(ctx); err != nil || n != 3 {
		t.Fatalf("backfill = %d, %v; want 3 rows", n, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND thread_key_ver = 2 AND thread_refs IS NOT NULL`); n != 3 {
		t.Fatalf("%d rows at version 2, want 3", n)
	}
	if v := e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); v != 2 {
		t.Fatalf("done at %d, want 2", v)
	}
	if got := due(mailbox.MailboxRef{}, 10); len(got) != 0 {
		t.Fatalf("backfilled mailbox still due: %v", got)
	}
	if after := dirty(t, e, "mbxA"); after != before {
		t.Fatalf("rotation or backfill woke mailbox_dirty: %d -> %d", before, after)
	}
	afterIDs := threadIDs(t, client(t, a), 1, 2, 3)
	if !mapsEqual(threadEdges(afterIDs), threadEdges(beforeIDs)) || afterIDs[1].Own == beforeIDs[1].Own {
		t.Fatalf("rotation kept the tokens or changed the links: %+v -> %+v", beforeIDs, afterIDs)
	}
}

// A writer that read the old version before a rotation (an append, or a body
// replacement) cannot land after the backfill marked the mailbox done: the
// rotation waits for it, so the backfill sees its row.
func TestSharedThreadRotationWaitsForWriters(t *testing.T) {
	root := threadMsg("<root@example.test>", "", "a")
	reply := threadMsg("<r@x.test>", "<root@example.test>", "Re: a")
	for name, w := range map[string]struct {
		row   int64 // the row the writer leaves holding reply
		write func(context.Context, *mailbox.Store) error
	}{
		"append": {2, func(ctx context.Context, s *mailbox.Store) error {
			_, err := s.Append(ctx, "INBOX", bytes.NewReader(reply), false)
			return err
		}},
		"replace": {1, func(ctx context.Context, s *mailbox.Store) error {
			sum := sha256.Sum256(root)
			c, err := mailbox.NewClient(s, "b@example.org")
			if err == nil {
				_, err = c.ReplaceRawMessageCAS(ctx, "INBOX", 1, hex.EncodeToString(sum[:]), reply)
			}
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := sharedv2test.Setup(t)
			ctx := context.Background()
			mailbox.FakeObjectBodiesForTest(t)
			s := sharedStore(t, "mbxA")
			appendThread(t, s, root)
			read, release := mailbox.PauseThreadVersionForTest(t)
			defer release()
			wrote := make(chan error, 1)
			go func() { wrote <- w.write(ctx, s) }()
			<-read
			rotated := make(chan error, 1)
			go func() {
				_, err := s.RotateThreadKeyShared(ctx)
				if err == nil {
					_, err = s.BackfillThreadsShared(ctx)
				}
				rotated <- err
			}()
			select {
			case err := <-rotated:
				t.Fatalf("rotation and backfill finished while a writer held the old version: %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			release()
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
			if err := <-rotated; err != nil {
				t.Fatal(err)
			}
			if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages AS m JOIN kypost_mail.mailboxes AS b USING (org_id, mailbox_id)
 WHERE m.mailbox_id = 'mbxA' AND m.body_state > 0 AND m.thread_key_ver < b.thread_ver_done`); n != 0 {
				t.Fatalf("%d rows below a mailbox marked done", n)
			}
			if v := e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); v != 2 {
				t.Fatalf("done at %d, want 2", v)
			}
			// The row's tokens are its current bytes', as a fresh copy's are:
			// no write keyed the old body at the new version.
			fresh := appendThread(t, s, reply)
			ids := threadIDs(t, client(t, s), w.row, fresh)
			if len(ids) != 2 || ids[int(w.row)].Own != ids[int(fresh)].Own || !slices.Equal(ids[int(w.row)].Parents, ids[int(fresh)].Parents) {
				t.Fatalf("row %d tokens %+v, a fresh copy's %+v", w.row, ids[int(w.row)], ids[int(fresh)])
			}
		})
	}
}
