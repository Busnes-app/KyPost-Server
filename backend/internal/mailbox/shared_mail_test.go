package mailbox_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
)

func client(t *testing.T, s *mailbox.Store) *mailbox.Client {
	t.Helper()
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Shared reads expose only granted, live mail; a junk report moves it and
// its undo moves it back, fenced by generation.
func TestSharedReadsAndJunk(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	granted := importMsg(t, s, "d1", "one", "body one")
	importMsg(t, s, "d2", "two", "body two")
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, 'mbxA', 'm1', $2)`, org, granted)
	list, err := s.ListShared(ctx, "m1", "INBOX", 0, 10)
	if err != nil || len(list) != 1 || list[0].ID != granted {
		t.Fatalf("ListShared = %+v, %v", list, err)
	}
	if folders, err := s.SharedFolders(ctx, "m1"); err != nil || !slices.Equal(folders, []string{"INBOX"}) {
		t.Fatalf("SharedFolders = %v, %v", folders, err)
	}
	if raw, err := s.RawShared(ctx, "m1", "INBOX", granted); err != nil || !strings.Contains(string(raw), "body one") {
		t.Fatalf("RawShared = %v", err)
	}
	if _, err := s.RawShared(ctx, "m2", "INBOX", granted); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("RawShared for an ungranted member: %v", err)
	}
	rev, err := s.SharedJunkRevision(ctx, "m1", "INBOX", granted)
	if err != nil || rev == 0 {
		t.Fatalf("SharedJunkRevision = %d, %v", rev, err)
	}
	if cid, err := s.ReportCopy(ctx, granted); err != nil || cid != "" {
		t.Fatalf("ReportCopy = %q, %v", cid, err)
	}
	j := mailbox.JunkChange{Message: granted, Actor: "a", Nonce: "n", Intent: "i", Generation: 1, LastActive: 1, MoveFolder: true}
	if r, err := s.ApplyJunk(ctx, j); err != nil || r != "done" {
		t.Fatalf("ApplyJunk = %q, %v", r, err)
	}
	if folders, _ := s.SharedFolders(ctx, "m1"); !slices.Equal(folders, []string{"Junk"}) {
		t.Fatalf("after a junk report the grant is in %v", folders)
	}
	j.Undo, j.Generation = true, 2
	if r, err := s.ApplyJunk(ctx, j); err != nil || r != "done" {
		t.Fatalf("undo = %q, %v", r, err)
	}
	j.Undo, j.Generation = false, 1
	if r, err := s.ApplyJunk(ctx, j); err != nil || r != "canceled" {
		t.Fatalf("a report behind the undo's fence = %q, %v", r, err)
	}
	if folders, _ := s.SharedFolders(ctx, "m1"); !slices.Equal(folders, []string{"INBOX"}) {
		t.Fatalf("after the undo the grant is in %v", folders)
	}
	usageMatches(t, e, "mbxA")
}

// Import verdicts, export and the re-encryption cursor and CAS replace.
func TestSharedVerdictsExportAndReencrypt(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	c := client(t, s)
	a := importMsg(t, s, "d1", "one", "body one")
	b := importMsg(t, s, "d2", "two", "body two")
	asRuntime(t, "mbxA", `INSERT INTO kypost_mail.import_verdicts (org_id, mailbox_id, message_id, label, detail) VALUES ($1, 'mbxA', $2, 'spam', 'x')`, org, a)
	if v, ok, err := c.ImportVerdict(ctx, a); err != nil || !ok || v.Label != "spam" || v.Folder != "INBOX" {
		t.Fatalf("ImportVerdict = %+v, %v, %v", v, ok, err)
	}
	if filed, err := c.FiledImportVerdicts(ctx); err != nil || len(filed) != 0 {
		t.Fatalf("an unread INBOX verdict was filed: %+v, %v", filed, err)
	}
	if err := s.SetSeenForTest(ctx, "INBOX", a, true); err != nil {
		t.Fatal(err)
	}
	if filed, err := c.FiledImportVerdicts(ctx); err != nil || len(filed) != 1 {
		t.Fatalf("FiledImportVerdicts = %+v, %v", filed, err)
	}
	if err := c.ClearImportVerdict(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.ImportVerdict(ctx, a); err != nil || ok {
		t.Fatalf("cleared verdict still there: %v", err)
	}

	if n, err := c.ExportCount(ctx, []string{"INBOX"}); err != nil || n != 2 {
		t.Fatalf("ExportCount = %d, %v", n, err)
	}
	for folder, want := range map[string]map[string]int{"": {"INBOX": 1}, "INBOX": {"INBOX": 1}, "Work": {}} {
		if left, err := c.ExportLeft(ctx, folder, a); err != nil || !maps.Equal(left, want) {
			t.Fatalf("ExportLeft %q = %v, %v", folder, left, err)
		}
	}
	var exported []mailbox.ExportMessage
	if err := c.Export(ctx, []string{"INBOX"}, func(m mailbox.ExportMessage) error { exported = append(exported, m); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(exported) != 2 || exported[0].ID != a || exported[0].Sender != "a@example.org" || exported[0].At.IsZero() || !strings.Contains(string(exported[1].Raw), "body two") {
		t.Fatalf("Export = %+v", exported)
	}

	if ids, err := c.ListFolderMessageUIDs(ctx, "INBOX", int(a), 10); err != nil || !slices.Equal(ids, []int{int(b)}) {
		t.Fatalf("ListFolderMessageUIDs = %v, %v", ids, err)
	}
	if refs, err := c.MessagesAfter(ctx, 0, 10); err != nil || len(refs) != 2 || refs[1].ID != b {
		t.Fatalf("MessagesAfter = %+v, %v", refs, err)
	}
	old, err := s.Raw(ctx, "INBOX", b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(old)
	replaced := msg("sealed", "ciphertext now, and longer than before")
	if _, err := c.ReplaceRawMessageCAS(ctx, "INBOX", int(b), strings.Repeat("0", 64), replaced); err == nil {
		t.Fatal("CAS mismatch accepted")
	}
	if uid, err := c.ReplaceRawMessageCAS(ctx, "INBOX", int(b), hex.EncodeToString(sum[:]), replaced); err != nil || uid != int(b) {
		t.Fatalf("ReplaceRawMessageCAS = %d, %v", uid, err)
	}
	if raw, err := s.Raw(ctx, "INBOX", b); err != nil || string(raw) != string(replaced) {
		t.Fatalf("Raw after replace = %q, %v", raw, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND subject = 'sealed'`, b); n != 1 {
		t.Fatal("the subject did not follow the new bytes")
	}
	exportedDigest(t, c, b, old)
	usageMatches(t, e, "mbxA")
}

// exportedDigest: an export names the digest of the message as it came, whatever replaced its bytes.
func exportedDigest(t *testing.T, c *mailbox.Client, id int64, original []byte) {
	t.Helper()
	sum := sha256.Sum256(original)
	found := false
	if err := c.ExportAfter(context.Background(), "", id-1, func(m mailbox.ExportMessage) error {
		if m.ID == id {
			found = true
			if m.Digest != hex.EncodeToString(sum[:]) {
				t.Errorf("message %d is exported with digest %q", id, m.Digest)
			}
		}
		return nil
	}); err != nil || !found {
		t.Fatalf("export of %d: found %v, %v", id, found, err)
	}
}

// Incoming encryption: prepare, replace (source expunged, retry recovered
// by the receipt), then an action on the replacement.
func TestSharedIncomingEncryption(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	c := client(t, s)
	id := importMsg(t, s, "d1", "plain", "plain body")
	source, err := c.PrepareIncoming(ctx, int(id), false)
	if err != nil || !strings.Contains(string(source.Raw), "plain body") {
		t.Fatalf("PrepareIncoming = %v", err)
	}
	marker := strings.Repeat("ab", 32)
	encrypted := []byte("X-KyPost-Incoming: " + marker + "\r\n" + pgpMessage)
	replacement, err := c.ReplaceIncoming(ctx, source, marker, encrypted)
	if err != nil || replacement <= int(id) {
		t.Fatalf("ReplaceIncoming = %d, %v", replacement, err)
	}
	if again, err := c.ReplaceIncoming(ctx, source, marker, encrypted); err != nil || again != replacement {
		t.Fatalf("retry = %d, %v", again, err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND body_state = 0
 AND sender = '' AND subject = '' AND expunged_at > 0`, id); n != 1 {
		t.Fatal("the source was not expunged")
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND is_pgp AND folder = 'INBOX'`, replacement); n != 1 {
		t.Fatal("the replacement is not a PGP INBOX message")
	}
	exportedDigest(t, c, int64(replacement), source.Raw)
	if err := c.ApplyIncomingAction(ctx, source, replacement, marker, encrypted, "read", ""); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyIncomingAction(ctx, source, replacement, marker, encrypted, "move", "Archive"); err != nil {
		t.Fatal(err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA' AND id = $1 AND folder = 'Archive' AND seen`, replacement); n != 1 {
		t.Fatal("the action did not apply")
	}
	if err := c.ApplyIncomingAction(ctx, source, replacement, marker, encrypted, "move", "Archive"); err != nil {
		t.Fatalf("a repeated action is not idempotent: %v", err)
	}
	usageMatches(t, e, "mbxA")
}

// The body sweep deletes an expunged object once BodyRetention has passed,
// then its tombstone; the message row goes with the retirement.
func TestSharedSweepDeletesObjectThenTombstone(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	keys := mailbox.FakeObjectBodiesForTest(t)
	s := sharedStore(t, "mbxA")
	id, err := s.Import(ctx, receipt("d1"), strings.NewReader(string(mailbox.LargeRaw("bigbody"))))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys("mbxA")) != 1 || e.Int(t, `SELECT count(*) FROM kypost_mail.bodies WHERE mailbox_id = 'mbxA'`) != 1 {
		t.Fatal("the large message has no object body")
	}
	if err := s.Delete(ctx, "INBOX", id); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepBodies(ctx, new(1000)); err != nil || n != 0 || len(keys("mbxA")) != 1 {
		t.Fatalf("a fresh tombstone was swept: %d, %v", n, err)
	}
	// The row and the object wait for BodyRetention; a minute later both are due.
	due := int64(mailbox.BodyRetention.Seconds())
	for _, x := range []struct{ back, want int64 }{{due - 60, 0}, {120, 1}} {
		for _, q := range []string{
			`UPDATE kypost_mail.body_tombstones SET at = at - $1 WHERE mailbox_id = 'mbxA'`,
			`UPDATE kypost_mail.messages SET expunged_at = expunged_at - $1 WHERE mailbox_id = 'mbxA'`,
		} {
			if _, err := e.Super.Exec(ctx, q, x.back); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.SweepBodies(ctx, new(1000)); err != nil || int64(n) != x.want {
			t.Fatalf("SweepBodies = %d, %v; want %d", n, err, x.want)
		}
		if n := e.Int(t, `SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA'`); len(keys("mbxA")) != 1-int(x.want) || int64(n) != 1-x.want {
			t.Fatalf("%d objects and %d rows after %d deletions", len(keys("mbxA")), n, x.want)
		}
	}
	// A mark past its time whose object is gone already goes too.
	if _, err := e.Super.Exec(ctx, `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, 'mbxA', 'gone', 1)`, org); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepBodies(ctx, new(1000)); err != nil || n != 0 {
		t.Fatalf("SweepBodies = %d, %v", n, err)
	}
	if n := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.body_tombstones) + (SELECT count(*) FROM kypost_mail.body_orphans)
 + (SELECT count(*) FROM kypost_mail.messages WHERE mailbox_id = 'mbxA')`); n != 0 {
		t.Fatalf("%d tombstone, orphan or message rows survive", n)
	}
	usageMatches(t, e, "mbxA")
}

// ReadUsageShared reads the counters; ConvergeLimitsShared moves the limits
// only for the bound owner, and the store then opens only with them.
func TestSharedUsageAndLimits(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxA")
	importMsg(t, s, "d1", "one", "body")
	u, err := mailbox.ReadUsageShared(ctx, org, "mbxA")
	if err != nil || u.Records != 1 || u.Bytes <= 0 {
		t.Fatalf("ReadUsageShared = %+v, %v", u, err)
	}
	if _, err := mailbox.ReadUsageShared(ctx, org, "missing"); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("usage of a missing mailbox: %v", err)
	}
	next := mailbox.NativeLimits(1 << 29)
	other := owner("mbxA")
	other.Subject = "someone-else"
	if _, err := mailbox.ConvergeLimitsShared(ctx, org, other, next); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("converged for another owner: %v", err)
	}
	if wrote, err := mailbox.ConvergeLimitsShared(ctx, org, owner("mbxA"), next); err != nil || !wrote {
		t.Fatalf("ConvergeLimitsShared = %v, %v", wrote, err)
	}
	if wrote, err := mailbox.ConvergeLimitsShared(ctx, org, owner("mbxA"), next); err != nil || wrote {
		t.Fatalf("a second converge wrote: %v, %v", wrote, err)
	}
	if _, err := mailbox.OpenShared(ctx, org, owner("mbxA"), limits); !errors.Is(err, mailbox.ErrPreparation) {
		t.Fatalf("opened with the old limits: %v", err)
	}
	n, err := mailbox.OpenShared(ctx, org, owner("mbxA"), next)
	if err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
}

// A resent new-mail notification reads what it shows from the message, and is
// due only while the message is unread in INBOX (KyPost database redesign
// Part B): read, moved or deleted mail is not notified again.
func TestSharedNotifyMessage(t *testing.T) {
	sharedv2test.Setup(t)
	ctx := context.Background()
	s := sharedStore(t, "mbxN")
	c, err := mailbox.NewClient(s, "b@example.org")
	if err != nil {
		t.Fatal(err)
	}
	read := importMsg(t, s, "n1", "read", "x")
	moved := importMsg(t, s, "n2", "moved", "x")
	gone := importMsg(t, s, "n3", "gone", "x")
	due := importMsg(t, s, "n4", "due now", "x")
	if err := s.Update(ctx, "INBOX", read, true, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, "INBOX", moved, "Archive"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "INBOX", gone); err != nil {
		t.Fatal(err)
	}
	m, ok, err := c.NotifyMessage(ctx, strconv.FormatInt(due, 10))
	if err != nil || !ok || m.Subject != "due now" || !strings.Contains(m.Sender, "a@example.org") || m.ID != strconv.FormatInt(due, 10) {
		t.Fatalf("unread INBOX message: %+v, %v, %v", m, ok, err)
	}
	for name, id := range map[string]string{"read": strconv.FormatInt(read, 10), "moved": strconv.FormatInt(moved, 10),
		"deleted": strconv.FormatInt(gone, 10), "unknown": "999999", "not a native ID": "x"} {
		if m, ok, err := c.NotifyMessage(ctx, id); err != nil || ok {
			t.Errorf("%s message still due: %+v, %v", name, m, err)
		}
	}
}

// After a hand-over the former owner reads the sealed mail that was there, but no plaintext,
// draft or Sent copy, nothing of another mailbox, and nothing once their grants are dropped.
func TestSharedHandOverGrants(t *testing.T) {
	e := sharedv2test.Setup(t)
	ctx := context.Background()
	s, other := sharedStore(t, "mbxA"), sharedStore(t, "mbxB")
	sealed := importMsg(t, s, "g1", "...", "x")
	importMsg(t, s, "g2", "plain", "x")
	gone := importMsg(t, s, "g3", "...", "x")
	importMsg(t, other, "g1", "...", "x")
	for i, folder := range []string{"Drafts", "Sent"} {
		id := importMsg(t, s, "own"+strconv.Itoa(i), "...", "x")
		if _, err := e.Super.Exec(ctx, `UPDATE kypost_mail.messages SET folder = $1 WHERE mailbox_id = 'mbxA' AND id = $2`, folder, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete(ctx, "INBOX", gone); err != nil {
		t.Fatal(err)
	}
	for range 2 { // it is repeated until all of the hand-over is done
		if err := s.GrantReads(ctx, "former", "..."); err != nil {
			t.Fatal(err)
		}
	}
	if list, err := s.ListShared(ctx, "former", "INBOX", 0, 10); err != nil || len(list) != 1 || list[0].ID != sealed {
		t.Fatalf("the former owner reads %+v, %v", list, err)
	}
	count := func(s *mailbox.Store, member string, want int) {
		t.Helper()
		if n, err := s.ReadGrants(ctx, member); err != nil || n != want {
			t.Errorf("%s has %d grants, %v; want %d", member, n, err, want)
		}
	}
	count(s, "former", 1)
	count(other, "former", 0)
	if err := s.GrantReads(ctx, "another", "..."); err != nil {
		t.Fatal(err)
	}
	if err := s.DropReads(ctx, "former"); err != nil {
		t.Fatal(err)
	}
	count(s, "former", 0)
	count(s, "another", 1)
}

// Large bodies in the rows need memory too, whoever reads them, and a grant that ends while
// its reader waits for it is worth nothing.
func TestSharedLayoutOpeningsHaveMemory(t *testing.T) {
	sharedv2test.Setup(t)
	s := sharedStore(t, "mbxA")
	size := 2 << 20
	id := importMsg(t, s, "d1", "large", strings.Repeat("large text\r\n", size/12))
	grant := func() {
		asRuntime(t, "mbxA", `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, 'mbxA', 'm1', $2)`, org, id)
	}
	grant()
	c := client(t, s)
	for name, read := range map[string]func(context.Context) (int, error){
		"one": func(ctx context.Context) (int, error) {
			raw, err := c.FetchRawMessage(ctx, "INBOX", int(id))
			return len(raw), err
		},
		"page": func(ctx context.Context) (int, error) {
			got, err := c.GetMessageBodies(ctx, "INBOX", []int{int(id)})
			return len(got[int(id)].Body), err
		},
		"granted": func(ctx context.Context) (int, error) {
			raw, err := s.RawShared(ctx, "m1", "INBOX", id)
			return len(raw), err
		},
	} {
		ctx, done := mailbox.Opening(t.Context())
		if n, err := read(ctx); err != nil || n < size-100 || mailbox.OpeningHolds(ctx) < int64(size) {
			t.Errorf("%s: %d bytes with %d held, %v", name, n, mailbox.OpeningHolds(ctx), err)
		}
		done()
	}
	mailbox.WhileOpeningWaits(t, func() {
		asRuntime(t, "mbxA", `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = 'mbxA'`, org)
	})
	ctx, done := mailbox.Opening(t.Context())
	defer done()
	if raw, err := s.RawShared(ctx, "m1", "INBOX", id); len(raw) != 0 || !errors.Is(err, mailbox.ErrNotFound) {
		t.Errorf("after the grant ended: %d bytes, %v", len(raw), err)
	}
	done()

	ctx, done = mailbox.Opening(t.Context())
	defer done()
	old, err := c.GetRawMessage(ctx, "INBOX", int(id))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(old)
	replace := func(ctx context.Context) error {
		_, err := c.ReplaceRawMessageCAS(ctx, "INBOX", int(id), hex.EncodeToString(sum[:]), old)
		return err
	}
	small, end := mailbox.Opening(t.Context())
	defer end()
	if err := replace(small); !errors.Is(err, imapadapter.ErrOpenBusy) {
		t.Errorf("a replacement without memory: %v", err)
	}
	if err := replace(ctx); err != nil {
		t.Errorf("a replacement: %v", err)
	}
}
