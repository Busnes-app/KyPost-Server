package mailbox

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// One process searches four mailboxes' texts at once, two of them of one account. The next one
// waits, then answers that the server is busy; a search of senders and subjects needs no place.
func TestTextSearchesAreBounded(t *testing.T) {
	ctx := t.Context()
	wait := searchWait
	searchWait = 50 * time.Millisecond
	t.Cleanup(func() { searchWait = wait })
	client := func(subject, mailbox string) *Client {
		s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), Owner{Issuer: testOwner.Issuer, Subject: subject, Mailbox: mailbox}, testLimits)
		importClient(t, s, "one", testRaw)
		c, err := NewClient(s, "alice@example.test")
		must(t, err)
		return c
	}
	hold := func(c *Client) func() {
		t.Helper()
		done, err := c.store.bodySearch(ctx)
		must(t, err)
		return done
	}
	search := func(c *Client, field string) error {
		_, err := c.SearchMessages(ctx, "", field, "absent-term", 10, 0)
		return err
	}
	alice, extra, bob, carol := client("alice", "a1"), client("alice", "a2"), client("bob", "b1"), client("carol", "c1")

	first, second := hold(alice), hold(extra)
	if err := search(alice, "body"); !errors.Is(err, imapadapter.ErrSearchBusy) {
		t.Fatalf("third search of one account: %v", err)
	}
	third, fourth := hold(bob), hold(bob)
	for _, field := range []string{"body", "all", ""} {
		if err := search(carol, field); !errors.Is(err, imapadapter.ErrSearchBusy) {
			t.Fatalf("fifth search, field %q: %v", field, err)
		}
	}
	for _, field := range []string{"subject", "sender", "from"} {
		must(t, search(carol, field))
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := carol.store.bodySearch(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("a request that ended: %v", err)
	}

	// A place given back goes to who waits, and access is asked only then.
	searchWait = time.Minute
	carol.admit = func(context.Context, *Prepared) error {
		if len(bodySearches) != 4 || accountSearches[Owner{Issuer: testOwner.Issuer, Subject: "carol"}] == nil {
			t.Error("access was asked before the search had its place")
		}
		return ErrOwner
	}
	answer := make(chan error)
	go func() { answer <- search(carol, "body") }()
	select {
	case err := <-answer:
		t.Fatalf("a search went on without a place: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	first()
	if err := <-answer; !errors.Is(err, ErrOwner) {
		t.Fatalf("a search whose access ended while it waited: %v", err)
	}
	second()
	third()
	fourth()
	if len(bodySearches) != 0 || len(accountSearches) != 0 {
		t.Fatalf("%d places and %d accounts are left over", len(bodySearches), len(accountSearches))
	}
}

// One message larger than a search batch is read at a time in the whole process.
func TestLargeMessagesAreSearchedOneAtATime(t *testing.T) {
	limit := searchTime
	t.Cleanup(func() { searchTime = limit })
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	text := strings.Repeat(strings.Repeat("long ", 12)+"\r\n", searchBatchBytes/60)
	importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+text+"needle\r\n"))
	small := importClient(t, s, "small", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: small\r\n\r\nneedle\r\n"))

	largeSearches <- struct{}{} // another search reads a large message
	searchTime = 200 * time.Millisecond
	found, err := c.SearchMessages(t.Context(), "", "body", "needle", 10, 0)
	if !errors.Is(err, imapadapter.ErrIncomplete) || len(found) != 1 || found[0].UID != small {
		t.Fatalf("beside another large message: %d found, %v", len(found), err)
	}
	<-largeSearches

	searchTime = time.Minute
	for _, n := range []int{1, 2, 10} { // 2: the large message fills the page
		found, err = c.SearchMessages(t.Context(), "", "body", "needle", n, 0)
		must(t, err)
		if len(found) != min(n, 2) || len(largeSearches) != 0 || len(bodySearches) != 0 {
			t.Fatalf("limit %d: %d found, %d large and %d searches held", n, len(found), len(largeSearches), len(bodySearches))
		}
	}
}
