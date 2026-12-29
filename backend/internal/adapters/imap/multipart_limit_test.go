package imap

import (
	"errors"
	"fmt"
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
	"bounded": func(raw []byte) (ParsedContent, error) { return ParseRawContentBounded(raw, 1<<20, 1<<20, 1000) },
}

func TestAMessageHoldsLimitedMultiparts(t *testing.T) {
	head, rest, _ := strings.Cut(string(multiparts(maxMultiparts)), "\r\n\r\n")
	refused := map[string]string{
		"nested":     string(multiparts(maxMultiparts + 1)),
		"far nested": string(multiparts(200)),
		"other type": strings.ReplaceAll(string(multiparts(200)), "multipart/mixed; boundary=b", "application/x; boundary=b"),
		"again":      head + "\r\n\r\n" + strings.Repeat(rest, 100), // the same boundaries, from the start
	}
	// The root decides whether there are parts at all.
	refused["other type"] = strings.Replace(refused["other type"], "application/x", "multipart/mixed", 1)
	beside := "From: a@x.test\r\nContent-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nthe text\r\n"
	for i := 1; i < maxMultiparts; i++ {
		beside += fmt.Sprintf("--a\r\nContent-Type: multipart/mixed; boundary=c%d\r\n\r\n--c%d\r\n\r\n\r\n--c%d--\r\n", i, i, i)
	}
	refused["beside"] = beside + "--a\r\nContent-Type: multipart/mixed; boundary=d\r\n\r\n--d\r\n\r\n\r\n--d--\r\n--a--\r\n"
	accepted := map[string]string{"nested": string(multiparts(maxMultiparts)), "beside": beside + "--a--\r\n"}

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

// A message over the limit is left out of a page read from another mail server; the rest of
// the page is read.
func TestFetchedMessageHoldsLimitedMultiparts(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}})
	server.mu.Lock()
	server.commandHook = func(tag, command string) (string, bool) {
		if strings.HasPrefix(command, "UID SEARCH") {
			return "* SEARCH\r\n" + tag + " OK done\r\n", true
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
		if _, ok := got[1]; ok || !strings.Contains(got[2].Body, "the text") {
			t.Errorf("got %+v", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still being parsed")
	}
}
