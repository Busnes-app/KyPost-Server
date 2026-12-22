package mailbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// messageRowWriters is every function in this package that inserts a message
// row, and why it cannot store an account's own copy readable. A new writer
// fails TestOwnCopyWritersAreSealed until it is listed here with its reason, so
// a future route cannot store an own copy around the seal.
var messageRowWriters = map[string]string{
	"append":                 "seals receipts and imports (sealIncoming) and Sent/Drafts own copies (sealOwnCopy) before the row",
	"appendSharedTx":         "append's PostgreSQL half: append sealed the bytes first",
	"FileOutboundSent":       "seals the job's Sent copy (sealOwnCopy) on every filing attempt",
	"fileOutboundSentShared": "FileOutboundSent's PostgreSQL half, sealed the same way",
	"ReplaceIncoming":        "stores the ciphertext the incoming-encryption job made, in INBOX only",
	"replaceIncomingShared":  "ReplaceIncoming's PostgreSQL half",
	"insertMessageShared":    "the PostgreSQL insert helper itself; every caller is listed here",
}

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
					writes = writes || strings.Contains(v, "INSERT INTO messages") || strings.Contains(v, "INSERT INTO kypost_mail.messages")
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
