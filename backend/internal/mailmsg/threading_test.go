package mailmsg

import (
	"fmt"
	"strings"
	"testing"
)

func TestReplyThreading(t *testing.T) {
	irt, refs := ReplyThreading("<b@x.test>", "<root@x.test> <a@x.test>", "")
	if irt != "<b@x.test>" || strings.Join(refs, " ") != "<root@x.test> <a@x.test> <b@x.test>" {
		t.Fatalf("chain: %q %v", irt, refs)
	}
	// No References: fall back to a single In-Reply-To parent.
	if _, refs = ReplyThreading("<b@x.test>", "", "<a@x.test>"); strings.Join(refs, " ") != "<a@x.test> <b@x.test>" {
		t.Fatalf("in-reply-to fallback: %v", refs)
	}
	// Nothing well formed to reply to: no threading at all.
	for _, id := range []string{"", "not-an-id", "<a@x.test> <b@x.test>", "<no-at-sign>"} {
		if irt, refs := ReplyThreading(id, "<r@x.test>", ""); irt != "" || refs != nil {
			t.Fatalf("Message-ID %q threaded: %q %v", id, irt, refs)
		}
	}
}

// Header text comes from a sender-controlled message. Only msg-ids survive,
// so a CR/LF or a forged header in the original cannot reach the reply.
func TestMessageIDsDropInjection(t *testing.T) {
	got := MessageIDs("<a@x.test>\r\nBcc: victim@x.test\r\n (comment) <b@x.test>junk<c d@x.test>")
	if strings.Join(got, "|") != "<a@x.test>|<b@x.test>" {
		t.Fatalf("got %q", got)
	}
}

func TestBuildWritesThreadingHeadersSafely(t *testing.T) {
	refs := []string{}
	for i := 0; i < 30; i++ {
		refs = append(refs, fmt.Sprintf("<r%d@x.test>", i))
	}
	raw := string(Message{
		From: "a@x.test", To: []string{"b@x.test"}, Subject: "Re: s", Body: "b",
		InReplyTo:  "<r29@x.test>\r\nBcc: victim@x.test",
		References: refs,
	}.Build())
	if strings.Contains(raw, "victim") {
		t.Fatalf("injected header reached the message:\n%s", raw)
	}
	if !strings.Contains(raw, "In-Reply-To: <r29@x.test>\r\n") {
		t.Fatalf("In-Reply-To missing:\n%s", raw)
	}
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	refLine := head[strings.Index(head, "References: "):]
	if n := strings.Count(refLine, "@x.test>"); n < maxReferences || !strings.Contains(refLine, "<r0@x.test>") || strings.Contains(refLine, "<r1@x.test>") {
		t.Fatalf("References not capped to root + newest: %d ids\n%s", n, refLine)
	}
	for _, line := range strings.Split(head, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("header line over 998 octets: %d", len(line))
		}
	}
	if plain := string(Message{From: "a@x.test", To: []string{"b@x.test"}, Body: "b"}.Build()); strings.Contains(plain, "In-Reply-To") || strings.Contains(plain, "References") {
		t.Fatal("threading headers on a message that is not a reply")
	}
}

// A long References chain keeps its root and its newest ids; the scan must not
// stop early and drop the newest end.
func TestReplyThreadingLongChainKeepsNewest(t *testing.T) {
	refs := make([]string, 100)
	for i := range refs {
		refs[i] = fmt.Sprintf("<r%d@x.test>", i)
	}
	_, got := ReplyThreading("<orig@x.test>", strings.Join(refs, " "), "")
	want := append(append([]string{"<r0@x.test>"}, refs[82:]...), "<orig@x.test>")
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// ThreadIDs: the first Message-ID, parents from In-Reply-To then References,
// domains lowercased, duplicates and garbage dropped, and every bound held.
func TestThreadIDs(t *testing.T) {
	own, parents := ThreadIDs("(c) <Root.Local@EXAMPLE.Test> <second@x.test>", "<P@X.TEST>", "<root.local@example.test> junk <no-at> <p@x.test>\r\n <q@y.test>")
	if own != "<Root.Local@example.test>" || strings.Join(parents, " ") != "<P@x.test> <root.local@example.test> <no-at> <p@x.test> <q@y.test>" {
		t.Fatalf("got %q %q", own, parents)
	}
	if own, parents := ThreadIDs("", "", ""); own != "" || parents != nil {
		t.Fatalf("empty: %q %q", own, parents)
	}
	var many strings.Builder
	for i := range 100 {
		fmt.Fprintf(&many, "<r%d@x.test> ", i)
	}
	// Past the cap: In-Reply-To, the root, then the newest References.
	if _, parents := ThreadIDs("<a@x.test>", "<irt@x.test>", many.String()); len(parents) != maxThreadRefs ||
		parents[0] != "<irt@x.test>" || parents[1] != "<r0@x.test>" || parents[2] != "<r38@x.test>" || parents[63] != "<r99@x.test>" {
		t.Fatalf("%d parents: %q", len(parents), parents)
	}
	// An id without "@" is an id, as conversation grouping has always read it.
	if own, parents := ThreadIDs("<Local-1>", "<local-0>", ""); own != "<Local-1>" || strings.Join(parents, " ") != "<local-0>" {
		t.Fatalf("ids without @: %q %q", own, parents)
	}
	// References longer than the budget keep their root and their newest end.
	var huge strings.Builder
	huge.WriteString("<root@x.test> ")
	for i := 0; huge.Len() < 2*maxThreadHeaderBytes; i++ {
		fmt.Fprintf(&huge, "<filler%d@x.test>\r\n ", i)
	}
	huge.WriteString("<parent@x.test>")
	if _, parents := ThreadIDs("<a@x.test>", "", huge.String()); len(parents) != maxThreadRefs ||
		parents[0] != "<root@x.test>" || parents[63] != "<parent@x.test>" {
		t.Fatalf("long References: %d parents, %q ... %q", len(parents), parents[0], parents[len(parents)-1])
	}
	// Past 64 KiB of header text nothing more is read from Message-ID or
	// In-Reply-To.
	long := strings.Repeat("x", maxThreadHeaderBytes-3) + "<late@x.test>"
	if own, _ := ThreadIDs(long, "", ""); own != "" {
		t.Fatalf("read past the bound: %q", own)
	}
	if _, parents := ThreadIDs(strings.Repeat("x", maxThreadHeaderBytes), "<p@x.test>", ""); parents != nil {
		t.Fatalf("parents read past the bound: %q", parents)
	}
	// One id over 512 bytes is not a msg-id.
	if own, _ := ThreadIDs("<"+strings.Repeat("a", 505)+"@x.test>", "", ""); own != "" {
		t.Fatalf("oversized id kept: %q", own)
	}
	// The bound is in bytes, whatever the characters: 300 two-byte letters
	// match the pattern's 510 but are 600 bytes.
	if own, parents := ThreadIDs("<"+strings.Repeat("é", 300)+"@x.test>", "<"+strings.Repeat("é", 250)+"@x.test>", ""); own != "" || len(parents) != 1 || len(parents[0]) != 509 {
		t.Fatalf("multi-byte bound: %q %q", own, parents)
	}
	// Only ASCII letters are lowercased: other bytes, valid or not, stay as sent
	// (strings.ToLower would turn each invalid byte into three).
	if own, _ := ThreadIDs("<Ä@Ä.TEST\xff>", "", ""); own != "<Ä@Ä.test\xff>" {
		t.Fatalf("non-ASCII domain: %q", own)
	}
	if own, _ := ThreadIDs("<a@"+strings.Repeat("\xff", 505)+">", "", ""); len(own) != 509 {
		t.Fatalf("invalid bytes grew: %d bytes", len(own))
	}
}
