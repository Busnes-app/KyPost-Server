package mailbox_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

// unsettled is every unsettled mailbox with the sequence to settle it at.
func unsettled(t *testing.T) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	var after mailbox.DirtyMailbox
	for {
		page, err := mailbox.UnsettledMailboxesShared(context.Background(), after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range page {
			out[d.Mailbox] = d.Seq
		}
		if len(page) < 2 {
			return out
		}
		after = page[len(page)-1]
	}
}

func settle(t *testing.T, mbx string, seq int64) {
	t.Helper()
	if err := mailbox.SettleDirtyShared(context.Background(), mailbox.DirtyMailbox{MailboxRef: mailbox.MailboxRef{Org: org, Mailbox: mbx}, Seq: seq}); err != nil {
		t.Fatal(err)
	}
}

// Part B (spec §3.2): a mailbox stays due from its write until a clean pass
// that began after the write settles it. Nothing is kept outside the table,
// so a late commit is found by a fresh listing after a restart; a write
// during a pass keeps the mailbox due; a slower worker never undoes a newer
// settle; a settle never passes dirty_seq; and dirty_seq always lands above
// settled_seq, whatever order sequence numbers were drawn in.
func TestSharedSettleUnsettled(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	a, b := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	importMsg(t, a, "a1", "hi", "x")
	importMsg(t, b, "b1", "hi", "x")
	got := unsettled(t)
	if len(got) != 2 {
		t.Fatalf("unsettled after two writes: %v", got)
	}
	settle(t, "mbxA", got["mbxA"])
	settle(t, "mbxB", got["mbxB"])
	if got := unsettled(t); len(got) != 0 {
		t.Fatalf("still unsettled after clean passes: %v", got)
	}

	// Late commit: A's write draws its sequence first and commits last.
	tx, err := e.Super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET labels = labels WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	var lateSeq int64
	if err := tx.QueryRow(ctx, `SELECT dirty_seq FROM kypost_mail.mailbox_dirty WHERE mailbox_id = 'mbxA'`).Scan(&lateSeq); err != nil {
		t.Fatal(err)
	}
	importMsg(t, b, "b2", "hi", "x")
	got = unsettled(t)
	if _, ok := got["mbxA"]; ok || got["mbxB"] <= lateSeq {
		t.Fatalf("before the late commit: %v (A drew %d)", got, lateSeq)
	}
	settle(t, "mbxB", got["mbxB"])
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// A restarted poller holds nothing; its first listing finds A below B's
	// settled sequence.
	if got := unsettled(t); len(got) != 1 || got["mbxA"] != lateSeq {
		t.Fatalf("after the late commit: %v, want mbxA at %d", got, lateSeq)
	}

	// Write during a pass: the pass read seq1, a write lands, the settle at
	// seq1 leaves A due at the write's sequence.
	seq1 := unsettled(t)["mbxA"]
	importMsg(t, a, "a2", "hi", "x")
	settle(t, "mbxA", seq1)
	seq2, ok := unsettled(t)["mbxA"]
	if !ok || seq2 <= seq1 {
		t.Fatalf("write during the pass lost: %v", unsettled(t))
	}

	// Two workers: the newer settles first, the slower one's older settle
	// changes nothing; a settle above dirty_seq stops at it.
	settle(t, "mbxA", seq2)
	settle(t, "mbxA", seq1)
	if s := e.Int(t, `SELECT settled_seq FROM kypost_mail.mailbox_dirty WHERE mailbox_id = 'mbxA'`); s != seq2 {
		t.Fatalf("settled_seq %d after a slower worker, want %d", s, seq2)
	}
	settle(t, "mbxA", seq2+1000)
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.mailbox_dirty WHERE mailbox_id = 'mbxA' AND settled_seq = dirty_seq`); n != 1 {
		t.Fatal("a settle passed dirty_seq")
	}

	// A write always lands above settled_seq, even one whose sequence was
	// drawn below it.
	if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.mailbox_dirty SET dirty_seq = 1000000000000, settled_seq = 1000000000000 WHERE mailbox_id = 'mbxA'`); err != nil {
		t.Fatal(err)
	}
	importMsg(t, a, "a3", "hi", "x")
	if got := unsettled(t); got["mbxA"] != 1000000000001 {
		t.Fatalf("write below settled_seq not due: %v", got)
	}
}

// #20 called directly by the runtime role spans orgs, returns only the pair
// and the sequence, and never more than 1,000 rows whatever it is asked.
func TestSharedUnsettledIsCapped(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status,
 message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
 SELECT CASE WHEN i % 2 = 0 THEN 'orgX' ELSE 'orgY' END, 'cap' || i, 'https://id.example', 'sub-cap' || i, 'active', 1, 1, 1, 'n', 'r', 0
 FROM generate_series(1, 1005) AS i;
 INSERT INTO kypost_mail.mailbox_dirty (org_id, mailbox_id) SELECT org_id, mailbox_id FROM kypost_mail.mailboxes WHERE mailbox_id LIKE 'cap%'`); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, e.RoleURL("kypost"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `SELECT * FROM kypost_mail.sys_unsettled_mailboxes(0, '', '', 2147483647)`)
	if err != nil {
		t.Fatal(err)
	}
	n, orgs := 0, map[string]bool{}
	for rows.Next() {
		v, err := rows.Values()
		if err != nil {
			t.Fatal(err)
		}
		if len(v) != 3 {
			t.Fatalf("row %v: want (org, mailbox, seq) only", v)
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
}
