package imap

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Texts are read a page at a time, in the order asked for, and no further than the caller
// wants: what it holds is its own choice.
func TestEachMessageBodyReadsAPageAtATime(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}})
	var pages []string
	server.mu.Lock()
	server.commandHook = func(tag, command string) (string, bool) {
		ok := tag + " OK done\r\n"
		if strings.HasPrefix(command, "UID SEARCH") {
			return "* SEARCH 5\r\n" + ok, true // 5 is too large
		}
		set, isFetch := strings.CutPrefix(command, "UID FETCH ")
		if !isFetch {
			return "", false
		}
		set, what, _ := strings.Cut(set, " ")
		var out strings.Builder
		for _, id := range strings.Split(set, ",") {
			switch what {
			case "ALL":
				fmt.Fprintf(&out, `* %s FETCH (UID %s FLAGS () INTERNALDATE "02-Oct-2026 12:00:00 +0000" RFC822.SIZE 300 ENVELOPE ("Fri, 2 Oct 2026 12:00:00 +0000" "s" (("O" NIL "o" "x.test")) NIL NIL NIL NIL NIL NIL "<i@x.test>"))`+"\r\n", id, id)
			case "BODY.PEEK[]":
				raw := "From: o@x.test\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\ntext " + id
				fmt.Fprintf(&out, "* %s FETCH (UID %s BODY[] {%d}\r\n%s)\r\n", id, id, len(raw), raw)
			}
		}
		if what == "BODY.PEEK[]" {
			pages = append(pages, set)
		}
		return out.String() + ok, true
	}
	server.mu.Unlock()
	client := server.client("INBOX")
	read := func(limit int) (got []int) {
		t.Helper()
		pages = nil
		if err := client.EachMessageBody(t.Context(), "INBOX", []int{9, 8, 7, 6, 5, 4, 3, 2, 1}, func(uid int, c MessageContent) bool {
			if want := fmt.Sprintf("text %d", uid); c.TooLarge != (uid == 5) || (uid != 5 && c.Body != want) {
				t.Errorf("message %d: %+v", uid, c)
			}
			got = append(got, uid)
			return len(got) < limit
		}); err != nil {
			t.Fatal(err)
		}
		for _, page := range pages {
			if n := strings.Count(page, ",") + 1; n > unreadFetchPageSize {
				t.Errorf("%d messages in one read", n)
			}
		}
		return got
	}
	if got := read(100); !slices.Equal(got, []int{9, 8, 7, 6, 5, 4, 3, 2, 1}) || len(pages) != 3 {
		t.Fatalf("read %v in %q", got, pages)
	}
	if got := read(5); !slices.Equal(got, []int{9, 8, 7, 6, 5}) || len(pages) != 2 {
		t.Fatalf("read %v in %q, want no third page", got, pages)
	}
}
