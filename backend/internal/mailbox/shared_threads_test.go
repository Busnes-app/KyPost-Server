package mailbox_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
	ctx := context.Background()
	ver, err := c.ThreadVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.ThreadIDs(ctx, ver, "INBOX", u)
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
	ids, err := c.ThreadIDs(ctx, 1, "INBOX", uids)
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
		if n, err := s.BackfillThreadsShared(ctx); err != nil || n.Rewritten != 0 {
			t.Fatalf("backfill of current rows = %+v, %v", n, err)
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
	if n, err := a.BackfillThreadsShared(ctx); err != nil || n.Rewritten != 3 {
		t.Fatalf("backfill = %+v, %v; want 3 rows", n, err)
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

// bigThreadMsg is threadMsg with a body large enough to go to an object.
func bigThreadMsg(id string) []byte {
	return append(threadMsg(id, "", "big"), bytes.Repeat([]byte("padding\r\n"), 300)...)
}

// The backfill decides an unreadable body by certainty. A body confirmed
// lost (no inline row, the bucket answering not-found, or an object failing
// its digest) leaves the row unknown at the new version and is reported
// once; an object that will not open is storage trouble: that row keeps its
// version and the mailbox stays due, while every other row is rewritten. A
// row whose body pointer changed after the read is not taken for a loss.
func TestSharedThreadBackfillLostBodies(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	o, bucket := mailbox.FakeObjectBucketForTest(t)
	mailbox.SetObjectThreshold(1024)
	t.Cleanup(func() { mailbox.SetObjectThreshold(0) })
	s := sharedStore(t, "mbxA")
	appendThread(t, s, threadMsg("<a@x.test>", "", "inline"))      // 1: fine
	appendThread(t, s, threadMsg("<b@x.test>", "<a@x.test>", "x")) // 2: inline row lost
	appendThread(t, s, bigThreadMsg("<c@x.test>"))                 // 3: object deleted
	appendThread(t, s, bigThreadMsg("<d@x.test>"))                 // 4: object replaced by another body
	appendThread(t, s, bigThreadMsg("<e@x.test>"))                 // 5: object will not open
	appendThread(t, s, bigThreadMsg("<f@x.test>"))                 // 6: fine
	key := func(id int64) string {
		t.Helper()
		k, err := s.BodyKeyForTest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if _, err := e.Super.Exec(ctx, `DELETE FROM kypost_mail.message_bodies WHERE mailbox_id = 'mbxA' AND message_id = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := bucket.Delete(ctx, key(3), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Write(ctx, key(4), bigThreadMsg("<other@x.test>"), 0); err != nil {
		t.Fatal(err)
	}
	rc, _, err := bucket.Get(ctx, key(5), "")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) {
		t.Helper()
		if _, err := bucket.Put(ctx, key(5), bytes.NewReader(b), int64(len(b))); err != nil {
			t.Fatal(err)
		}
	}
	put(bytes.Repeat([]byte{0x7f}, len(sealed)))
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	// Before the backfill every row is stale: a listing leaves the lost ones
	// out, and fails on the object that will not open.
	if ids := threadIDs(t, client(t, s), 1, 2, 3, 4, 6); len(ids) != 2 || ids[1].Own == "" || ids[6].Own == "" {
		t.Fatalf("listing of stale rows %+v", ids)
	}
	if _, err := client(t, s).ThreadIDs(ctx, 2, "INBOX", []int{1, 5, 6}); err == nil {
		t.Fatal("listing hid storage trouble")
	}
	state := func() string {
		t.Helper()
		var out string
		if err := e.Super.QueryRow(ctx, `SELECT string_agg(id || ':' || thread_key_ver || ':' || CASE WHEN thread_refs IS NULL THEN 'unknown' ELSE 'ids' END, ' ' ORDER BY id)
 FROM kypost_mail.messages WHERE mailbox_id = 'mbxA'`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	done := func() int64 {
		return e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`)
	}

	res, err := s.BackfillThreadsShared(ctx)
	if err == nil || !strings.Contains(err.Error(), "message 5") {
		t.Fatalf("storage trouble not returned: %v", err)
	}
	want := []mailbox.LostBody{{ID: 2, Reason: "missing"}, {ID: 3, Reason: "missing"}, {ID: 4, Reason: "corrupt"}}
	if res.Rewritten != 5 || !slices.Equal(res.Lost, want) {
		t.Fatalf("first pass %+v", res)
	}
	if got := state(); got != "1:2:ids 2:2:unknown 3:2:unknown 4:2:unknown 5:1:ids 6:2:ids" {
		t.Fatalf("rows after the first pass: %s", got)
	}
	if d := done(); d == 2 {
		t.Fatalf("marked done at %d with a row left to retry", d)
	}

	// The object opens again: the retry rewrites it alone, reports nothing
	// twice and marks the mailbox.
	put(sealed)
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 1 || len(res.Lost) != 0 {
		t.Fatalf("retry %+v, %v", res, err)
	}
	if got, d := state(), done(); got != "1:2:ids 2:2:unknown 3:2:unknown 4:2:unknown 5:2:ids 6:2:ids" || d != 2 {
		t.Fatalf("rows after the retry: %s, done %d", got, d)
	}
	// The listing reads the lost rows as messages without ids.
	if ids := threadIDs(t, client(t, s), 1, 2, 3, 4, 5, 6); len(ids) != 3 || ids[1].Own == "" || ids[5].Own == "" || ids[6].Own == "" {
		t.Fatalf("listing %+v", ids)
	}

	// A row that names another object by the time the loss would be written
	// keeps its version; the next pass reads the new key.
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	mailbox.ThreadBackfillHookForTest(t, func(id int64) {
		if id == 3 {
			if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.bodies SET object = object || '-moved' WHERE mailbox_id = 'mbxA' AND message_id = 3`); err != nil {
				t.Error(err)
			}
		}
	})
	res, err = s.BackfillThreadsShared(ctx)
	if err != nil || !slices.Equal(res.Lost, []mailbox.LostBody{{ID: 2, Reason: "missing"}, {ID: 4, Reason: "corrupt"}}) {
		t.Fatalf("pass with a moved pointer %+v, %v", res, err)
	}
	if got, d := state(), done(); !strings.Contains(got, " 3:2:unknown ") || d != 2 {
		t.Fatalf("moved row marked: %s, done %d", got, d)
	}
	mailbox.ThreadBackfillHookForTest(t, nil)
	if res, err := s.BackfillThreadsShared(ctx); err != nil || !slices.Equal(res.Lost, []mailbox.LostBody{{ID: 3, Reason: "missing"}}) || done() != 3 {
		t.Fatalf("pass after the move %+v, %v, done %d", res, err, done())
	}
}

// A backfill stopped part way (a cancelled context) leaves the mailbox due
// with its rest unwritten; the next pass finishes it.
func TestSharedThreadBackfillInterrupted(t *testing.T) {
	e := sharedv2test.Setup(t)
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	for _, id := range []string{"<a@x.test>", "<b@x.test>", "<c@x.test>"} {
		appendThread(t, s, threadMsg(id, "", "x"))
	}
	if _, err := s.RotateThreadKeyShared(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	mailbox.ThreadBackfillHookForTest(t, func(id int64) {
		if id == 2 {
			cancel()
		}
	})
	if _, err := s.BackfillThreadsShared(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted pass: %v", err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND thread_key_ver = 2`); n != 1 {
		t.Fatalf("%d rows rewritten before the cancel, want 1", n)
	}
	if got, err := mailbox.ThreadBackfillDueShared(context.Background(), mailbox.MailboxRef{}, 10); err != nil || len(got) != 1 {
		t.Fatalf("interrupted mailbox not due: %v, %v", got, err)
	}
	mailbox.ThreadBackfillHookForTest(t, nil)
	if res, err := s.BackfillThreadsShared(context.Background()); err != nil || res.Rewritten != 2 {
		t.Fatalf("resumed pass %+v, %v", res, err)
	}
	if d := e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`); d != 2 {
		t.Fatalf("done at %d, want 2", d)
	}
}

// Two rotations overlap a backfill. One for the newer version finishing
// first leaves the older one nothing to write; one for the older version
// finishing first never marks the mailbox, which stays due until a pass at
// the active version. Either way every row ends with its body's tokens.
func TestSharedThreadOverlappingRotations(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	root, reply := threadMsg("<root@example.test>", "", "a"), threadMsg("<r@x.test>", "<root@example.test>", "Re: a")
	appendThread(t, s, root)
	appendThread(t, s, reply)
	done := func() int64 {
		return e.Int(t, `SELECT thread_ver_done FROM kypost_mail.mailboxes WHERE mailbox_id = 'mbxA'`)
	}
	// paused starts a backfill that stops after reading its first row.
	paused := func() (resume func() (mailbox.ThreadBackfill, error)) {
		read, release, out := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		var first atomic.Bool // the first caller pauses; the others pass (sync.Once would make them wait)
		mailbox.ThreadBackfillHookForTest(t, func(int64) {
			if first.CompareAndSwap(false, true) {
				close(read)
				<-release
			}
		})
		var res mailbox.ThreadBackfill
		go func() {
			var err error
			res, err = s.BackfillThreadsShared(ctx)
			out <- err
		}()
		<-read
		return func() (mailbox.ThreadBackfill, error) {
			close(release)
			err := <-out
			return res, err
		}
	}
	rotate := func() {
		t.Helper()
		if _, err := s.RotateThreadKeyShared(ctx); err != nil {
			t.Fatal(err)
		}
	}

	rotate() // 2
	older := paused()
	rotate() // 3
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 2 || done() != 3 {
		t.Fatalf("newer pass %+v, %v, done %d", res, err, done())
	}
	if res, err := older(); err != nil || res.Rewritten != 0 || done() != 3 {
		t.Fatalf("older pass after the newer %+v, %v, done %d", res, err, done())
	}

	rotate() // 4
	older = paused()
	rotate() // 5
	if res, err := older(); err != nil || res.Rewritten != 2 || done() != 3 {
		t.Fatalf("older pass first %+v, %v, done %d", res, err, done())
	}
	if got, err := mailbox.ThreadBackfillDueShared(ctx, mailbox.MailboxRef{}, 10); err != nil || len(got) != 1 {
		t.Fatalf("mailbox not due after an older pass: %v, %v", got, err)
	}
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 2 || done() != 5 {
		t.Fatalf("active pass %+v, %v, done %d", res, err, done())
	}
	fresh := []int64{appendThread(t, s, root), appendThread(t, s, reply)}
	ids := threadIDs(t, client(t, s), 1, 2, fresh[0], fresh[1])
	for i, f := range fresh {
		if got, want := ids[i+1], ids[int(f)]; got.Own != want.Own || !slices.Equal(got.Parents, want.Parents) {
			t.Fatalf("row %d tokens %+v, a fresh copy's %+v", i+1, got, want)
		}
	}
}

// #19 called directly by the runtime role spans orgs, returns only the pair
// and never more than 1,000 rows, whatever limit it is asked for.
func TestSharedThreadBackfillDueIsCapped(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status,
 message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
 SELECT CASE WHEN i % 2 = 0 THEN 'orgX' ELSE 'orgY' END, 'cap' || i, 'https://id.example', 'sub-cap' || i, 'active', 1, 1, 1, 'n', 'r', 0
 FROM generate_series(1, 1005) AS i`); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `SELECT * FROM kypost_mail.sys_thread_backfill_mailboxes('', '', 2147483647)`)
	if err != nil {
		t.Fatal(err)
	}
	n, orgs := 0, map[string]bool{}
	for rows.Next() {
		v, err := rows.Values()
		if err != nil {
			t.Fatal(err)
		}
		if len(v) != 2 {
			t.Fatalf("row %v: want (org, mailbox) only", v)
		}
		orgs[v[0].(string)] = true
		n++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != 1000 || len(orgs) != 2 {
		t.Fatalf("%d rows over %d orgs, want 1,000 over 2", n, len(orgs))
	}
	if got, err := mailbox.ThreadBackfillDueShared(ctx, mailbox.MailboxRef{}, -1); err != nil || len(got) != 0 {
		t.Fatalf("negative limit: %d rows, %v", len(got), err)
	}
}

// A stale row whose body does not parse as mail is left out of a listing,
// between two good rows, and the backfill marks it unknown without calling it
// lost.
func TestSharedThreadUnparseableStaleRow(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	appendThread(t, s, threadMsg("<a@x.test>", "", "a"))
	appendThread(t, s, threadMsg("<b@x.test>", "<a@x.test>", "b"))
	appendThread(t, s, threadMsg("<c@x.test>", "<a@x.test>", "c"))
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.message_bodies SET raw = 'not a header line' WHERE mailbox_id = 'mbxA' AND message_id = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	ids := threadIDs(t, client(t, s), 1, 2, 3)
	if _, ok := ids[2]; ok || len(ids) != 2 || !slices.Contains(ids[3].Parents, ids[1].Own) {
		t.Fatalf("listing %+v", ids)
	}
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 3 || len(res.Lost) != 0 {
		t.Fatalf("backfill %+v, %v", res, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = 2 AND thread_key_ver = 2 AND thread_refs IS NULL`); n != 1 {
		t.Fatal("unparseable row not unknown at the new version")
	}
}

// A loss is reported only once its write commits: a commit refused once
// reports nothing, and the retry reports it exactly once.
func TestSharedThreadLossReportedAfterCommit(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	appendThread(t, s, threadMsg("<a@x.test>", "", "a"))
	var part string
	if err := e.Super.QueryRow(ctx, `SELECT tableoid::regclass::text FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = 1`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	// A deferred constraint trigger on the row's partition refuses the first
	// commit that marks it unknown (a sequence, so the refusal itself is not
	// rolled back with it).
	if _, err := e.Super.Exec(ctx, `CREATE SEQUENCE public.refuse_once;
CREATE FUNCTION public.refuse_once() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    IF pg_catalog.nextval('public.refuse_once') = 1 THEN
        RAISE EXCEPTION 'commit refused once';
    END IF;
    RETURN NULL;
END
$fn$;
CREATE CONSTRAINT TRIGGER refuse_once AFTER UPDATE ON `+part+` DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (NEW.thread_refs IS NULL AND NEW.body_state > 0) EXECUTE FUNCTION public.refuse_once();
DELETE FROM kypost_mail.message_bodies WHERE mailbox_id = 'mbxA' AND message_id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateThreadKeyShared(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := s.BackfillThreadsShared(ctx)
	if err == nil || !strings.Contains(err.Error(), "commit refused once") || res.Rewritten != 0 || len(res.Lost) != 0 {
		t.Fatalf("refused commit: %+v, %v", res, err)
	}
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 1 || !slices.Equal(res.Lost, []mailbox.LostBody{{ID: 1, Reason: "missing"}}) {
		t.Fatalf("retry: %+v, %v", res, err)
	}
	if res, err := s.BackfillThreadsShared(ctx); err != nil || res.Rewritten != 0 || len(res.Lost) != 0 {
		t.Fatalf("pass after the retry: %+v, %v", res, err)
	}
}

// On the shared layout too a body lost for good holds up its mailbox for an hour, not for
// ever: the poller then steps over it, and sys_missing_bodies lists the mailbox until the
// body is back.
func TestSharedLostBody(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	o, bucket := mailbox.FakeObjectBucketForTest(t)
	mailbox.SetObjectThreshold(1024)
	t.Cleanup(func() { mailbox.SetObjectThreshold(0) })
	s := sharedStore(t, "mbxA")
	for _, id := range []string{"<a@x.test>", "<b@x.test>", "<c@x.test>"} {
		appendThread(t, s, bigThreadMsg(id))
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET seen = false WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	key, err := s.BodyKeyForTest(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bucket.Delete(ctx, key, ""); err != nil {
		t.Fatal(err)
	}
	c := client(t, s)
	polls := 0
	for {
		polls++
		mail, next, err := c.ListUnreadInbox(ctx, "1")
		if err == nil {
			if len(mail) != 2 || !mail[0].Lost || mail[1].Lost || next != "3" {
				t.Fatalf("handed over %+v, checkpoint %s", mail, next)
			}
			break
		}
		if polls == 10 {
			t.Fatalf("still held up after %d polls: %v", polls, err)
		}
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.bodies SET missing_since = missing_since - 600 WHERE missing_tries > 0`); err != nil {
			t.Fatal(err)
		}
	}
	if polls != 7 {
		t.Errorf("lost after %d polls ten minutes apart, want 7", polls)
	}
	// Many more lost ones and one readable, the oldest: the next loss still takes an hour.
	for i := range 40 {
		appendThread(t, s, bigThreadMsg(fmt.Sprintf("<m%d@x.test>", i)))
	}
	for id := int64(3); id <= 42; id++ {
		k, err := s.BodyKeyForTest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bucket.Delete(ctx, k, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET seen = false WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	for polls = 1; ; polls++ {
		if _, _, err := c.ListUnreadInbox(ctx, "41"); err == nil {
			break
		} else if polls == 10 {
			t.Fatalf("still held up among many lost bodies: %v", err)
		}
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.bodies SET missing_since = missing_since - 600 WHERE missing_tries > 0`); err != nil {
			t.Fatal(err)
		}
	}
	if polls != 7 {
		t.Errorf("lost after %d polls among many lost bodies, want 7", polls)
	}
	if _, err := e.Super.Exec(ctx, `DELETE FROM kypost_mail.bodies WHERE mailbox_id = 'mbxA' AND message_id > 2`); err != nil {
		t.Fatal(err)
	}
	missing := func() int {
		t.Helper()
		m, err := mailbox.MissingBodiesShared(ctx, mailbox.MailboxRef{}, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(m)
	}
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.mailbox_dirty SET settled_seq = dirty_seq`); err != nil {
		t.Fatal(err)
	}
	due := func() int {
		t.Helper()
		d, err := mailbox.UnsettledMailboxesShared(ctx, mailbox.DirtyMailbox{}, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(d)
	}
	if n, _, err := s.LostBodies(ctx); err != nil || n != 1 || missing() != 1 || due() != 0 {
		t.Fatalf("%d lost bodies, %d mailboxes listed, %d due: %v", n, missing(), due(), err)
	}
	if _, err := o.Write(ctx, key, bigThreadMsg("<b@x.test>"), 0); err != nil {
		t.Fatal(err)
	}
	// Back: the poller passes the mailbox again, to encrypt what it stepped over.
	if n, _, err := s.LostBodies(ctx); err != nil || n != 0 || missing() != 0 || due() != 1 {
		t.Fatalf("%d lost bodies, %d mailboxes listed, %d due after the restore: %v", n, missing(), due(), err)
	}
}

// TestReplacedBodyKeepsItsOwnCount on the shared layout.
func TestSharedReplacedBodyKeepsItsOwnCount(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	mailbox.FakeObjectBucketForTest(t)
	mailbox.SetObjectThreshold(1024)
	t.Cleanup(func() { mailbox.SetObjectThreshold(0) })
	s := sharedStore(t, "mbxA")
	for _, id := range []string{"<a@x.test>", "<b@x.test>", "<c@x.test>", "<d@x.test>"} {
		appendThread(t, s, bigThreadMsg(id))
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.Super.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, tries := range []int64{0, 3} {
		exec(`UPDATE kypost_mail.bodies SET missing_since = 1, missing_tries = 2 WHERE mailbox_id = 'mbxA' AND message_id = 2`)
		if err := s.ReplacedDuringLossCheckForTest(ctx, func() {
			exec(`WITH other AS (DELETE FROM kypost_mail.bodies WHERE mailbox_id = 'mbxA' AND message_id = (SELECT max(message_id) FROM kypost_mail.bodies WHERE mailbox_id = 'mbxA')
 RETURNING object, size, sha256) UPDATE kypost_mail.bodies AS b SET object = o.object, size = o.size, sha256 = o.sha256, missing_since = $1, missing_tries = $1
 FROM other AS o WHERE b.mailbox_id = 'mbxA' AND b.message_id = 2`, tries)
		}); err != nil {
			t.Fatal(err)
		}
		if n := e.Int(t, `SELECT missing_tries FROM kypost_mail.bodies WHERE mailbox_id = 'mbxA' AND message_id = 2`); n != tries {
			t.Errorf("a body with %d failed reads in its place: %d", tries, n)
		}
	}
}
