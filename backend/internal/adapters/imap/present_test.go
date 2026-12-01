package imap

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// One UID SEARCH over exactly the asked UIDs; a UID the server names that was
// not asked for is dropped.
func TestPresentUIDsSearchesTheAskedSet(t *testing.T) {
	quietRetries(t, 0)
	server := newFakeIMAPServer(t, "/", true, []fakeFolder{{name: "INBOX"}})
	server.mu.Lock()
	server.commandHook = func(tag, command string) (string, bool) {
		if strings.HasPrefix(command, "UID SEARCH") {
			return "* SEARCH 5 9 12\r\n" + tag + " OK done\r\n", true
		}
		return "", false
	}
	server.mu.Unlock()
	client := server.client("INBOX")

	got, err := client.PresentUIDs(context.Background(), "INBOX", []int{9, 5, 7})
	if err != nil {
		t.Fatalf("PresentUIDs: %v", err)
	}
	if !slices.Equal(got, []int{5, 9}) {
		t.Fatalf("present = %v, want [5 9]", got)
	}
	var searches []string
	for _, c := range server.commandsMatching("UID") {
		if strings.HasPrefix(c, "UID SEARCH") {
			searches = append(searches, c)
		}
		if strings.HasPrefix(c, "UID FETCH") {
			t.Fatalf("presence must not fetch: %q", c)
		}
	}
	if len(searches) != 1 || searches[0] != "UID SEARCH UID 9,5,7" {
		t.Fatalf("searches = %q, want one over the asked set", searches)
	}
	if got, err := client.PresentUIDs(context.Background(), "INBOX", nil); err != nil || len(got) != 0 {
		t.Fatalf("empty ask = %v %v", got, err)
	}
}
