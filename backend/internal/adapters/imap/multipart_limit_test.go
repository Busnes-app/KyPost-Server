package imap

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// multiparts is a message with n multiparts, each in the one before, and a text in the last.
func multiparts(n int) []byte {
	var b strings.Builder
	b.WriteString("From: a@x.test\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n")
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, "--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n", i, i+1)
	}
	fmt.Fprintf(&b, "--b%d\r\nContent-Type: text/plain\r\n\r\nthe text\r\n", n)
	return []byte(b.String())
}

// parses are the ways a message is parsed.
var parses = map[string]func([]byte) (ParsedContent, error){
	"raw":     ParseRawContent,
	"stored":  ParseStoredContent,
	"large":   ParseLargeStoredContent,
	"bounded": func(raw []byte) (ParsedContent, error) { return ParseRawContentBounded(raw, 4<<20, 1<<20, 5000) },
}

// nestedMultiparts is how many multiparts in each other are read.
const nestedMultiparts = 16

func TestAMessageNestsLimitedMultiparts(t *testing.T) {
	head, rest, _ := strings.Cut(string(multiparts(nestedMultiparts)), "\r\n\r\n")
	refused := map[string]string{
		"nested":     string(multiparts(nestedMultiparts + 1)),
		"far nested": string(multiparts(200)),
		"other type": strings.ReplaceAll(string(multiparts(200)), "multipart/mixed; boundary=b", "application/x; boundary=b"),
		"again":      head + "\r\n\r\n" + strings.Repeat(rest, 100), // the same boundaries, from the start
	}
	inner := string(multiparts(200))
	refused["folded"] = strings.ReplaceAll(inner, "multipart/mixed; boundary=", "multipart/mixed;\r\n\t charset=x;\r\n boundary=")
	refused["repeated"] = strings.ReplaceAll(inner, "\r\n\r\n--b", "\r\nContent-Type: text/plain\r\n\r\n--b") // the first one counts
	refused["prefixes"] = "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=" + strings.Repeat("p", 60) + "\r\n\r\n"
	for i := 60; i > 1; i-- {
		refused["prefixes"] += "--" + strings.Repeat("p", i) + "\r\nContent-Type: multipart/mixed; boundary=" + strings.Repeat("p", i-1) + "\r\n\r\n"
	}
	padding := strings.Repeat("a line of text\r\n", 100_000) // over 1 MiB
	refused["padded"] = inner + padding
	refused["padded first"] = strings.Replace(inner, "--b1\r\n", padding+"--b1\r\n", 1)
	// Over the limit only in a header whose errors enmime ignores.
	refused["disposition"] = strings.Replace(string(multiparts(nestedMultiparts)), "Content-Type: text/plain", "Content-Type: text/plain\r\nContent-Disposition: attachment; boundary=x", 1)
	// The root decides whether there are parts at all.
	refused["other type"] = strings.Replace(refused["other type"], "application/x", "multipart/mixed", 1)

	// Side by side, as some programs send each attachment, there may be many.
	start := "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nthe text\r\n"
	beside := start
	for i := range 1000 {
		beside += fmt.Sprintf("--a\r\nContent-Type: multipart/appledouble; boundary=c%d\r\nContent-Disposition: attachment; boundary=d\r\n\r\n--c%d\r\n\r\n\r\n--c%d--\r\n", i, i, i)
	}
	same := strings.Repeat("--a\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n\r\n\r\n--c--\r\n", 1000)
	accepted := map[string]string{
		"nested":        string(multiparts(nestedMultiparts)),
		"beside":        beside + "--a--\r\n",
		"same boundary": start + same + "--a--\r\n",
		"repeated":      strings.ReplaceAll(inner, "Content-Type: multipart/", "Content-Type: text/plain\r\nContent-Type: multipart/"),
	}

	for name, parse := range parses {
		for shape, raw := range accepted {
			if p, err := parse([]byte(raw)); err != nil || !strings.Contains(p.Text, "the text") {
				t.Errorf("%s, %s at the limit: text %q, %v", name, shape, p.Text, err)
			}
		}
		for shape, raw := range refused {
			done := make(chan error, 1)
			go func() { _, err := parse([]byte(raw)); done <- err }()
			select {
			case err := <-done:
				if !errors.Is(err, ErrMalformedMIME) {
					t.Errorf("%s, %s over the limit: %v", name, shape, err)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s, %s is still being parsed", name, shape)
			}
		}
	}
}

// A message over the limit is marked unreadable in a page read from another mail server, where
// new mail is looked for too; the rest of the page is read.
func TestFetchedMessageNestsLimitedMultiparts(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}})
	server.mu.Lock()
	server.commandHook = func(tag, command string) (string, bool) {
		if strings.HasPrefix(command, "UID SEARCH") {
			found := " 1 2"
			if strings.Contains(command, "LARGER") {
				found = ""
			}
			return "* SEARCH" + found + "\r\n" + tag + " OK done\r\n", true
		}
		if !strings.HasPrefix(command, "UID FETCH ") {
			return "", false
		}
		var out strings.Builder
		for uid, raw := range map[int]string{1: string(multiparts(200)), 2: string(multiparts(3))} {
			if strings.HasSuffix(command, " ALL") {
				fmt.Fprintf(&out, `* %d FETCH (UID %d FLAGS () INTERNALDATE "02-Oct-2026 12:00:00 +0000" RFC822.SIZE 300 ENVELOPE ("Fri, 2 Oct 2026 12:00:00 +0000" "s" (("O" NIL "o" "x.test")) NIL NIL NIL NIL NIL NIL "<i@x.test>"))`+"\r\n", uid, uid)
			} else {
				fmt.Fprintf(&out, "* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n", uid, uid, len(raw), raw)
			}
		}
		return out.String() + tag + " OK done\r\n", true
	}
	server.mu.Unlock()
	client := server.client("INBOX")
	done := make(chan map[int]MessageContent, 1)
	go func() {
		got, err := client.GetMessageBodies(t.Context(), "INBOX", []int{2, 1})
		if err != nil {
			t.Error(err)
		}
		done <- got
	}()
	select {
	case got := <-done:
		if !reflect.DeepEqual(got[1], MessageContent{ParseError: true}) || got[2].ParseError || !strings.Contains(got[2].Body, "the text") {
			t.Errorf("got %+v", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still being parsed")
	}
	unread, checkpoint, err := client.ListUnreadInbox(t.Context(), "0")
	if err != nil || len(unread) != 2 || !strings.HasSuffix(checkpoint, "2") {
		t.Fatalf("unread %+v, checkpoint %q, %v", unread, checkpoint, err)
	}
	for _, m := range unread {
		if m.ParseError != (m.ID == "1") || m.Subject != "s" || (m.Body == "") != m.ParseError {
			t.Errorf("unread %+v", m)
		}
	}
}

// Every enmime parse goes through readParts, and every other reader of parts has its own limit.
func TestEveryParseIsLimited(t *testing.T) {
	const enmime = "github.com/jhillyerd/enmime/v2"
	// The declarations that may read parts themselves, and how often each does. Every one of
	// these reads needs a limit on how deep it goes.
	limited := map[string]map[string]int{
		enmime: {
			"internal/adapters/imap/raw_content.go readParts": 2,
			"third_party/go-imap/message.go ReadEnvelope":     1, // a default, client.go replaces it
		},
		"mime/multipart": {
			"internal/calpart/find.go part":                              1,
			"internal/directfeedback/report.go Parse":                    1,
			"internal/mailbox/owncopy.go blockText":                      1,
			"internal/mailbox/owncopy.go parsePart":                      1,
			"internal/mailmsg/forward_feedback.go ForwardFeedback":       1,
			"internal/outboundscan/ciphertext.go OnlyCiphertext":         1,
			"internal/outboundscan/scan.go walk":                         1,
			"internal/pgpmail/pgpmailtest/pgpmailtest.go parseMultipart": 1,
			"internal/pgpmail/reencrypt.go PGPMIMEParts":                 1,
		},
	}
	reads := map[string][]string{
		enmime:           {"NewParser", "Parser", "ReadEnvelope", "ReadParts"},
		"mime/multipart": {"NewReader"},
	}
	root := filepath.Join("..", "..", "..")
	found := map[string]map[string]int{enmime: {}, "mime/multipart": {}}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		packages := map[string]string{} // by the name the file uses
		for _, spec := range file.Imports {
			imported, _ := strconv.Unquote(spec.Path.Value)
			if reads[imported] == nil {
				continue
			}
			local := map[string]string{enmime: "enmime", "mime/multipart": "multipart"}[imported]
			if spec.Name != nil {
				local = spec.Name.Name
			}
			if local == "." {
				t.Errorf("%s imports %s without a name", name, imported)
			}
			packages[local] = imported
		}
		check := func(declared string, node ast.Node) {
			place := name + " " + declared
			ast.Inspect(node, func(n ast.Node) bool {
				use, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if from, ok := use.X.(*ast.Ident); ok && slices.Contains(reads[packages[from.Name]], use.Sel.Name) {
					imported := packages[from.Name]
					found[imported][place]++
					if limited[imported][place] == 0 {
						t.Errorf("%s uses %s.%s: parse mail with ParseRawContent or ReadParts", place, from.Name, use.Sel.Name)
					}
				}
				return true
			})
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				check(decl.Name.Name, decl)
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					declared := ""
					if value, ok := spec.(*ast.ValueSpec); ok {
						declared = value.Names[0].Name
					}
					check(declared, spec)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for imported, places := range limited {
		for place, want := range places {
			if got := found[imported][place]; got != want {
				t.Errorf("%s reads parts with %s %d times, the list says %d: a new read needs its own limit", place, imported, got, want)
			}
		}
	}
}
