package mailbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// messageRowWriters is every function in this package that inserts a message
// row, and why it cannot store an account's own copy readable. A new writer
// fails TestOwnCopyWritersAreSealed until it is listed here with its reason, so
// a future route cannot store an own copy around the seal.
var messageRowWriters = map[string]string{
	"append":                 "seals receipts and imports (sealIncoming) and Sent/Drafts own copies (sealOwnCopy) before the row",
	"appendSharedTx":         "append's PostgreSQL half: append sealed the bytes first",
	"fileOutboundSent":       "FileOutboundSent on the SQLite layout: seals the job's Sent copy (sealOwnCopy) on every filing attempt",
	"fileOutboundSentShared": "FileOutboundSent on the shared PostgreSQL layout, sealed the same way",
	"fileCopyNotice":         "the notice about a copy that was given up: recipients and date, never the message, in INBOX only",
	"fileCopyNoticeShared":   "fileCopyNotice on the shared PostgreSQL layout",
	"ReturnOutbound":         "a returned message's Drafts copy, sealed before (prepareCopy), and a notice with recipients and date, never the message",
	"returnOutboundShared":   "ReturnOutbound on the shared PostgreSQL layout",
	"ReplaceIncoming":        "stores the ciphertext the incoming-encryption job made, in INBOX only",
	"replaceIncomingShared":  "ReplaceIncoming's PostgreSQL half",
	"insertMessageShared":    "the PostgreSQL insert helper itself; every caller is listed here",
}

// sharedMessagesInsert is the PostgreSQL layout's message insert, built from
// parts: a shared-schema name is not written out outside the shared layout.
var sharedMessagesInsert = "INSERT INTO kypost_" + "mail" + ".messages"

func TestOwnCopyWritersAreSealed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			writes := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					v := strings.Join(strings.Fields(x.Value), " ")
					writes = writes || strings.Contains(v, "INSERT INTO messages") || strings.Contains(v, sharedMessagesInsert)
				case *ast.SelectorExpr:
					writes = writes || x.Sel.Name == "insertMessageShared" || x.Sel.Name == "appendSharedTx"
				}
				return true
			})
			if !writes {
				continue
			}
			found[fn.Name.Name] = true
			if _, ok := messageRowWriters[fn.Name.Name]; !ok {
				t.Errorf("%s (%s) writes a message row: seal an own copy there (sealOwnCopy) and list it in messageRowWriters with the reason", fn.Name.Name, name)
			}
		}
	}
	for name := range messageRowWriters {
		if !found[name] {
			t.Errorf("messageRowWriters lists %s, which writes no message row any more", name)
		}
	}
}

func attachmentMessage(t *testing.T, names []string, sizes []int) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("From: a@example.test\r\nTo: b@example.test\r\nSubject: Quarterly files\r\nMessage-ID: <q@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n")
	b.WriteString("--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe files are attached.\r\n")
	for i, name := range names {
		data := make([]byte, sizes[i])
		_, _ = rand.Read(data)
		enc := base64.StdEncoding.EncodeToString(data)
		b.WriteString("--outer\r\nContent-Type: application/octet-stream; name=\"" + name + "\"\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		for j := 0; j < len(enc); j += 76 {
			b.WriteString(enc[j:min(j+76, len(enc))] + "\r\n")
		}
	}
	b.WriteString("--outer--\r\n")
	return b.Bytes()
}

// Large files are left out of the copy, largest first, each named by a note;
// the text and the smaller files stay, and the copy still parses.
func TestFitOwnCopyLeavesOutLargestFilesFirst(t *testing.T) {
	raw := attachmentMessage(t, []string{"small.txt", "video.mp4", "report.pdf"}, []int{1 << 10, 9 << 20, 6 << 20})
	limit := int64(12 << 20)
	fitted, dropped := fitOwnCopy(raw, limit)
	if sealGrowth(len(fitted)) > limit {
		t.Fatalf("fitted copy of %d bytes still too large", len(fitted))
	}
	if len(dropped) != 1 || !strings.HasPrefix(dropped[0], "video.mp4 (9 MB)") {
		t.Fatalf("dropped %q, want only the largest file, named with its size", dropped)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(fitted))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Subject") != "Quarterly files" || msg.Header.Get("Message-Id") != "<q@example.test>" {
		t.Fatal("headers changed")
	}
	body := string(fitted)
	for _, want := range []string{"The files are attached.", `filename="report.pdf"`, `filename="small.txt"`, "video.mp4 (9 MB) was sent, but isn't kept in this copy."} {
		if !strings.Contains(body, want) {
			t.Errorf("fitted copy lacks %q", want)
		}
	}
	if strings.Contains(body, `filename="video.mp4"`) {
		t.Error("the largest file is still in the copy")
	}
	// A copy that fits is left byte for byte.
	small := attachmentMessage(t, []string{"a.txt"}, []int{10})
	if got, d := fitOwnCopy(small, limit); !bytes.Equal(got, small) || d != nil {
		t.Fatal("a copy that fits was changed")
	}
}

// When even the text is too large, a note replaces the body and the routing
// headers stay: there is always a copy.
func TestFitOwnCopyKeepsHeadersWhenNothingFits(t *testing.T) {
	raw := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Long\r\nMessage-ID: <l@example.test>\r\nIn-Reply-To: <p@example.test>\r\n\r\n" + strings.Repeat("x", 3<<20))
	fitted, dropped := fitOwnCopy(raw, 1<<20)
	if sealGrowth(len(fitted)) > 1<<20 || len(dropped) == 0 {
		t.Fatalf("not fitted: %d bytes, dropped %q", len(fitted), dropped)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(fitted))
	if err != nil || msg.Header.Get("In-Reply-To") != "<p@example.test>" || msg.Header.Get("Subject") != "Long" {
		t.Fatalf("routing headers lost: %v", err)
	}
	if !strings.Contains(string(fitted), "too large to keep in this copy") {
		t.Fatal("no note")
	}
}

// With a real seal installed, the outbox files the Sent copy sealed: neither the
// row nor its subject column holds the plaintext, the threading headers stay
// outside, and a retry stores nothing more.
func TestFileOutboundSentSealsTheCopy(t *testing.T) {
	key, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	remove := InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		sealed, err := pgpmail.EncryptStoredMIME(raw, string(key))
		return sealed, nil, func() {}, err
	})
	defer remove()
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	job := outboxTestJob()
	job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Secret plans\r\nMessage-ID: <s@example.test>\r\n\r\nThe plan is on.\r\n")
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	sent, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
	must(t, err)
	var raw []byte
	var subject string
	must(t, s.db.QueryRow("SELECT raw, subject FROM messages WHERE id=?", sent).Scan(&raw, &subject))
	if bytes.Contains(raw, []byte("Secret plans")) || bytes.Contains(raw, []byte("The plan is on.")) || subject == "Secret plans" {
		t.Fatal("the Sent copy is stored readable")
	}
	if !bytes.Contains(raw, []byte("multipart/encrypted")) || !bytes.Contains(raw, []byte("Message-ID: <s@example.test>")) {
		t.Fatal("the Sent copy is not sealed PGP/MIME with its threading headers outside")
	}
	again, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
	if err != nil || again != sent {
		t.Fatalf("retry: %d %v", again, err)
	}
}

// An own copy appended to Sent or Drafts is sealed; one appended elsewhere is not
// an own copy and is left alone.
func TestAppendSealsOwnCopies(t *testing.T) {
	key, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	remove := InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if !IsOwnCopy(ctx) {
			return raw, nil, func() {}, nil
		}
		sealed, err := pgpmail.EncryptStoredMIME(raw, string(key))
		return sealed, nil, func() {}, err
	})
	defer remove()
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	plain := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Draft secret\r\n\r\nUnsent words.\r\n")
	for _, folder := range []string{"Sent", "Drafts"} {
		id, err := s.Append(ctx, folder, bytes.NewReader(plain), folder == "Drafts")
		must(t, err)
		var raw []byte
		var subject string
		must(t, s.db.QueryRow("SELECT raw, subject FROM messages WHERE id=?", id).Scan(&raw, &subject))
		if bytes.Contains(raw, []byte("Unsent words.")) || subject == "Draft secret" {
			t.Fatalf("%s copy stored readable", folder)
		}
	}
}

func installRealSeal(t *testing.T) {
	t.Helper()
	key, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if pgpBody(raw) {
			return raw, nil, func() {}, nil
		}
		sealed, err := pgpmail.EncryptStoredMIME(raw, string(key))
		return sealed, nil, func() {}, err
	}))
}

// padTo pads raw's body with a base64 attachment until raw is n bytes.
func padTo(t *testing.T, n int) []byte {
	t.Helper()
	size := n * 7 / 10
	raw := attachmentMessage(t, []string{"big.bin"}, []int{size})
	for len(raw) > n {
		size -= len(raw) - n
		raw = attachmentMessage(t, []string{"big.bin"}, []int{size})
	}
	return raw
}

// Whether a copy is sealed is decided before anything is left out: a copy the
// seal leaves as it is (no key), or one already encrypted (PGP/MIME, as a client
// stores it), stays byte for byte just below the limit. Inline PGP is sealed
// again, so it is the one that may lose a file to fit.
func TestSealOwnCopyDecidesBeforeLeavingOut(t *testing.T) {
	const limit = 12 << 20 // over largeSealBytes, where the size decides before sealing
	near := padTo(t, limit-4096)
	if OwnCopyFits(len(near), limit) {
		t.Fatal("test setup: the copy should need fitting once sealed")
	}
	s := &Store{owner: testOwner}

	t.Run("no key", func(t *testing.T) {
		t.Cleanup(InstallSeal(func(_ context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
			return raw, nil, func() {}, nil
		}))
		sealed, out, release, dropped, err := s.sealOwnCopy(context.Background(), near, limit)
		release()
		if err != nil || sealed || !bytes.Equal(out, near) || dropped != nil {
			t.Fatalf("sealed %v, changed %v, dropped %q, %v", sealed, !bytes.Equal(out, near), dropped, err)
		}
	})
	installRealSeal(t)
	pgpMIME := func(body []byte) []byte {
		return append([]byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc\"\r\n\r\n--enc\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--enc\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\n"), append(body, "\r\n-----END PGP MESSAGE-----\r\n--enc--\r\n"...)...)
	}
	for name, raw := range map[string][]byte{
		"PGP/MIME":         pgpMIME(bytes.Repeat([]byte("QUJD\r\n"), (limit-4096)/6)),
		"client-encrypted": pgpMIME(bytes.Repeat([]byte("REVG\r\n"), (limit-8192)/6)),
	} {
		t.Run(name, func(t *testing.T) {
			sealed, out, release, dropped, err := s.sealOwnCopy(context.Background(), raw, limit)
			release()
			if err != nil || sealed || !bytes.Equal(out, raw) || dropped != nil {
				t.Fatalf("sealed %v, changed %v, dropped %q, %v", sealed, !bytes.Equal(out, raw), dropped, err)
			}
		})
	}
	t.Run("inline PGP", func(t *testing.T) {
		inline := bytes.Replace(near, []byte("The files are attached."), []byte("-----BEGIN PGP MESSAGE-----\r\nhQEMA\r\n-----END PGP MESSAGE-----"), 1)
		sealed, out, release, _, err := s.sealOwnCopy(context.Background(), inline, limit)
		release()
		if err != nil || !sealed || int64(len(out)) > limit {
			t.Fatalf("inline PGP: sealed %v, %d bytes, %v", sealed, len(out), err)
		}
	})
}

// A signed or encrypted block is never entered: it is kept whole or replaced
// whole by a note, with the signed text kept above it as plain text.
func TestFitOwnCopyKeepsSignedBlocksWhole(t *testing.T) {
	data := make([]byte, 600<<10)
	_, _ = rand.Read(data)
	enc := base64.StdEncoding.EncodeToString(data)
	signed := "--sig\r\nContent-Type: multipart/mixed; boundary=\"in\"\r\n\r\n--in\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSigned words stay readable.\r\n--in\r\nContent-Type: application/octet-stream; name=\"inner.bin\"\r\nContent-Disposition: attachment; filename=\"inner.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + enc + "\r\n--in--\r\n--sig\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nsig\r\n-----END PGP SIGNATURE-----\r\n--sig--\r\n"
	raw := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Signed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n--outer\r\nContent-Type: multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n" + signed + "--outer--\r\n")
	fitted, dropped := fitOwnCopy(raw, 600<<10)
	if len(dropped) != 1 || !strings.Contains(dropped[0], "signed message") {
		t.Fatalf("dropped %q, want the whole signed block", dropped)
	}
	body := string(fitted)
	if strings.Contains(body, "multipart/signed") || strings.Contains(body, "PGP SIGNATURE") || strings.Contains(body, "inner.bin\"\r\nContent-Disposition") {
		t.Fatal("part of the signed block was kept")
	}
	if !strings.Contains(body, "Signed words stay readable.") || !strings.Contains(body, "isn't kept in this copy") {
		t.Fatal("the signed text or the note is missing")
	}

	// The whole message signed: its text and a note, never a part of it.
	whole := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Signed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"sig\"\r\n\r\n" + signed)
	fitted, dropped = fitOwnCopy(whole, 600<<10)
	if len(dropped) == 0 || !strings.Contains(string(fitted), "Signed words stay readable.") || strings.Contains(string(fitted), "multipart/signed") {
		t.Fatalf("whole signed message: dropped %q", dropped)
	}
	if _, err := mail.ReadMessage(bytes.NewReader(fitted)); err != nil {
		t.Fatal(err)
	}
}

// The outbox holds the sealed upper bound for a Sent copy and gives the rest
// back when it files the copy; with only the plain size free it still queues,
// and the filed copy fits what is free, so the mailbox never goes over.
func TestOutboxReservesTheSealedCopy(t *testing.T) {
	installRealSeal(t)
	ctx := context.Background()
	usage := func(s *Store) int64 {
		var used int64
		must(t, s.db.QueryRow("SELECT payload_bytes FROM usage WHERE id=1").Scan(&used))
		return used
	}
	file := func(s *Store, sent []byte) int64 {
		job := outboxTestJob()
		job.Sent = sent
		must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
		_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
		must(t, err)
		must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
		id, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
		must(t, err)
		return id
	}
	sent := attachmentMessage(t, []string{"plan.pdf"}, []int{200 << 10})

	roomy := openTest(t, filepath.Join(t.TempDir(), "roomy"), testOwner, testLimits)
	job := outboxTestJob()
	job.Sent = sent
	must(t, roomy.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	var held int64
	must(t, roomy.db.QueryRow("SELECT sent_bytes FROM outbox").Scan(&held))
	if held != min(sealGrowth(len(sent)), testLimits.MessageBytes) {
		t.Fatalf("held %d for a %d-byte copy, want the sealed bound %d", held, len(sent), sealGrowth(len(sent)))
	}
	var queuedCipher int64
	must(t, roomy.db.QueryRow("SELECT length(ciphertext) FROM outbox").Scan(&queuedCipher))
	_, claim, err := roomy.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, roomy.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	before := usage(roomy)
	id, err := roomy.FileOutboundSent(ctx, outboxMaster, outboxTestID)
	must(t, err)
	var stored int64
	must(t, roomy.db.QueryRow("SELECT length(raw) FROM messages WHERE id=?", id).Scan(&stored))
	if after := usage(roomy); after > before || stored > held {
		t.Fatalf("filing took usage from %d to %d (copy %d, held %d)", before, after, stored, held)
	}

	// Only the plain copy fits: it still queues, and the sealed copy fits what is free.
	cipher := queuedCipher
	tight := testLimits
	tight.MessageBytes = 512 << 10
	tight.PayloadBytes = max(cipher+int64(len(sent))+(8<<10), tight.MessageBytes)
	small := openTest(t, filepath.Join(t.TempDir(), "tight"), testOwner, tight)
	id = file(small, sent)
	if used := usage(small); used > tight.PayloadBytes {
		t.Fatalf("filing took the mailbox over its quota: %d > %d", used, tight.PayloadBytes)
	}
	var raw []byte
	must(t, small.db.QueryRow("SELECT raw FROM messages WHERE id=?", id).Scan(&raw))
	if !bytes.Contains(raw, []byte("multipart/encrypted")) {
		t.Fatal("the filed copy is not sealed")
	}
}

// A copy that cannot be sealed is retried with growing pauses and ends after a
// week: the job keeps only its receipt, the retries stop, and the account finds
// a notice with the recipients and date, no subject.
func TestUnsealableCopyEndsAfterAWeek(t *testing.T) {
	t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if IsOwnCopy(ctx) {
			return nil, nil, nil, ErrOwnCopyUnsealable
		}
		return raw, nil, func() {}, nil
	}))
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	job := outboxTestJob()
	job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Secret plans\r\nDate: Tue, 22 Dec 2026 10:00:00 +0000\r\n\r\nThe plan is on.\r\n")
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrOwnCopyUnsealable) {
		t.Fatalf("first filing: %v", err)
	}
	if ownCopyDue(s.namespace, outboxTestID) {
		t.Fatal("no pause after a failed seal")
	}
	_, err = s.db.Exec("UPDATE outbox SET created_at=created_at-8*86400")
	must(t, err)
	ownCopyRetries.Delete(s.namespace + "/" + outboxTestID)
	// A notice that cannot be written ends nothing: the copy stays for the next try.
	SetPoolCheck(func(context.Context, Owner, int64) error { return errors.New("pool unavailable") })
	t.Cleanup(func() { SetPoolCheck(nil) })
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); err == nil || errors.Is(err, ErrOwnCopyNotKept) {
		t.Fatalf("ended without its notice: %v", err)
	}
	SetPoolCheck(nil)
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrOwnCopyNotKept) {
		t.Fatalf("after a week: %v", err)
	}
	kept, _, _, err := s.ReadOutbound(ctx, outboxMaster, outboxTestID)
	if err == nil && len(kept.Sent) != 0 {
		t.Fatal("the copy is still held in the outbox")
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("still retried: %v %v", pending, err)
	}
	inbox, err := s.List(ctx, "INBOX", 0, 10)
	must(t, err)
	if len(inbox) != 1 {
		t.Fatalf("%d Inbox messages, want the notice", len(inbox))
	}
	notice := noticeText(t, s, inbox[0].ID)
	for _, want := range []string{"visible@outside.test", "Tue, 22 Dec 2026", "was sent", "your own copy of it is gone", "can't be recovered", "Your encryption key couldn't be used for seven days", "restore or update your key"} {
		if !strings.Contains(notice, want) {
			t.Errorf("the notice does not say %q: %s", want, notice)
		}
	}
	if strings.Contains(notice, "Secret plans") || strings.Contains(notice, "The plan is on.") {
		t.Fatalf("the notice repeats the message: %s", notice)
	}
}

// noticeText is the decoded text of an Inbox notice, headers in front.
func noticeText(t *testing.T, s *Store, id int64) string {
	t.Helper()
	raw, err := s.Raw(context.Background(), "INBOX", id)
	must(t, err)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	must(t, err)
	text, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	must(t, err)
	return msg.Header.Get("From") + " " + msg.Header.Get("Subject") + "\n" + string(text)
}

// A key restored within the seven days saves the copy: the next attempt files it
// sealed, once, and there is no notice. That holds up to the last attempt, even
// one that comes after the seven days.
func TestCopyIsFiledOnceTheKeyIsBack(t *testing.T) {
	key, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	must(t, err)
	for name, age := range map[string]int{"day two": 2, "past the last day": 8} {
		t.Run(name, func(t *testing.T) {
			usable := false
			t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
				if !usable {
					return nil, nil, nil, ErrOwnCopyUnsealable
				}
				sealed, err := pgpmail.EncryptStoredMIME(raw, string(key))
				return sealed, nil, func() {}, err
			}))
			ctx := context.Background()
			s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
			job := outboxTestJob()
			job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Secret plans\r\n\r\nThe plan is on.\r\n")
			must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
			_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
			must(t, err)
			must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
			if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrOwnCopyUnsealable) {
				t.Fatalf("first filing: %v", err)
			}
			if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 1 {
				t.Fatalf("not scheduled for a retry: %v %v", pending, err)
			}
			usable = true
			_, err = s.db.Exec("UPDATE outbox SET created_at=created_at-?", age*86400)
			must(t, err)
			// The pause passes.
			ownCopyRetries.Store(s.namespace+"/"+outboxTestID, ownCopyRetry{next: time.Now().Add(-time.Second), wait: time.Minute})
			sent, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID)
			must(t, err)
			raw, err := s.Raw(ctx, "Sent", sent)
			must(t, err)
			if !bytes.Contains(raw, []byte("multipart/encrypted")) || bytes.Contains(raw, []byte("The plan is on.")) {
				t.Fatal("the copy filed after the key came back is not sealed")
			}
			if inbox, err := s.List(ctx, "INBOX", 0, 10); err != nil || len(inbox) != 0 {
				t.Fatalf("a notice for a copy that was kept: %v %v", inbox, err)
			}
			if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
				t.Fatalf("still retried: %v %v", pending, err)
			}
		})
	}
}

// With incoming encryption off, a file import into Sent or Drafts is still the
// account's own copy: sealed, raw bytes and subject column alike, and the same
// import again is still a duplicate.
func TestImportIntoSentOrDraftsSealedWhatever(t *testing.T) {
	key, err := os.ReadFile("../../../testdata/openpgp-v6/v4.pub.asc")
	if err != nil {
		t.Fatal(err)
	}
	// The policy is off: only an own copy is sealed (processor.IncomingSeal).
	t.Cleanup(InstallSeal(func(ctx context.Context, _ Owner, raw []byte) ([]byte, []string, func(), error) {
		if !IsOwnCopy(ctx) {
			return raw, nil, func() {}, nil
		}
		sealed, err := pgpmail.EncryptStoredMIME(raw, string(key))
		return sealed, nil, func() {}, err
	}))
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	plain := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Imported secret\r\nDate: Tue, 01 Sep 2026 10:00:00 +0000\r\n\r\nImported words.\r\n")
	for _, folder := range []string{"Sent", "Drafts"} {
		must(t, c.ImportMessage(ctx, folder, plain, ImportMeta{}))
		if err := c.ImportMessage(ctx, folder, plain, ImportMeta{}); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("%s re-import: %v", folder, err)
		}
		var raw []byte
		var subject string
		must(t, s.db.QueryRow("SELECT raw, subject FROM messages WHERE folder=?", folder).Scan(&raw, &subject))
		if bytes.Contains(raw, []byte("Imported words.")) || bytes.Contains(raw, []byte("Imported secret")) || subject == "Imported secret" {
			t.Fatalf("%s import stored readable", folder)
		}
	}
	// Elsewhere the policy decides: an Archive import stays as received.
	must(t, c.ImportMessage(ctx, "Archive", plain, ImportMeta{}))
}

// A copy that has no room, even for a note, ends like one without a key, and
// filing never takes more than was held while the org's pool is full.
func TestOwnCopyWithoutRoomStaysInThePoolAndEnds(t *testing.T) {
	installRealSeal(t)
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	full := true
	var plainOnly int64
	SetPoolCheck(func(_ context.Context, _ Owner, add int64) error {
		if full && add > plainOnly {
			return ErrPoolFull
		}
		return nil
	})
	t.Cleanup(func() { SetPoolCheck(nil) })
	job := outboxTestJob()
	job.Sent = []byte("From: alice@example.test\r\nTo: visible@outside.test\r\nSubject: Short\r\n\r\nHi.\r\n")
	_, sealed, err := s.sealOutbound(outboxMaster, outboxTestID, job)
	must(t, err)
	plainOnly = int64(len(sealed)+len(job.Sent)) + 64 // the plain copy fits, its sealed bound does not
	must(t, s.QueueOutbound(ctx, outboxMaster, outboxTestID, job))
	_, claim, err := s.ClaimOutbound(ctx, outboxMaster, outboxTestID, 0, outboxGeneration)
	must(t, err)
	must(t, s.CompleteOutbound(ctx, outboxMaster, outboxTestID, 0, claim, nil))
	plainOnly = 0
	before := outboxUsage(t, s)
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrSealTooLarge) {
		t.Fatalf("filed past a full pool: %v", err)
	}
	if after := outboxUsage(t, s); after != before {
		t.Fatalf("a refused filing changed usage: %d -> %d", before, after)
	}
	_, err = s.db.Exec("UPDATE outbox SET created_at=created_at-8*86400")
	must(t, err)
	ownCopyRetries.Delete(s.namespace + "/" + outboxTestID)
	plainOnly = 4 << 10 // room for the notice, still none for the copy
	if _, err := s.FileOutboundSent(ctx, outboxMaster, outboxTestID); !errors.Is(err, ErrOwnCopyNotKept) {
		t.Fatalf("a copy without room does not end: %v", err)
	}
	if inbox, err := s.List(ctx, "INBOX", 0, 10); err == nil && len(inbox) == 1 {
		if notice := noticeText(t, s, inbox[0].ID); !strings.Contains(notice, "There was no room for the encrypted copy") || strings.Contains(notice, "encryption key") {
			t.Fatalf("the notice gives the wrong reason: %s", notice)
		}
	} else {
		t.Fatalf("no notice: %v %v", inbox, err)
	}
	if pending, err := s.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("still retried: %v %v", pending, err)
	}
}
