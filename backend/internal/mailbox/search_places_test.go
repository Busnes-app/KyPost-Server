package mailbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inbucket/html2text"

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
		done, _, err := c.store.bodySearch(ctx)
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
	if _, _, err := carol.store.bodySearch(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("a request that ended: %v", err)
	}

	// A place given back goes to who waits, and access is asked only then.
	searchWait = time.Minute
	carol.admit = func(ctx context.Context, _ *Prepared) error {
		if !LiveAccess(ctx) {
			t.Error("access after a wait was not asked live")
		}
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

// searchBytesHeld says whether a search holds or awaits a part of searchBytes.
func searchBytesHeld() bool {
	if searchBytes.TryAcquire(searchBytesMax) {
		searchBytes.Release(searchBytesMax)
		return false
	}
	return true
}

// All searches of the process together hold at most searchBytesMax of mail: a message larger than
// a batch waits for the batches of others, and one larger than that is read with nothing beside it.
func TestSearchesShareTheirMemory(t *testing.T) {
	limit := searchTime
	t.Cleanup(func() { searchTime, searchFetched = limit, nil })
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	large := func(size int) []byte {
		return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n" + strings.Repeat(strings.Repeat("long ", 12)+"\r\n", size/60) + "needle\r\n")
	}
	importClient(t, s, "largest", large(searchBytesMax))
	importClient(t, s, "large", large(searchBatchBytes))
	small := importClient(t, s, "small", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: small\r\n\r\nneedle\r\n"))

	must(t, searchBytes.Acquire(t.Context(), searchBytesMax-searchBatchBytes)) // the batches of three others
	searchTime = 200 * time.Millisecond
	found, err := c.SearchMessages(t.Context(), "", "body", "needle", 10, 0)
	if !errors.Is(err, imapadapter.ErrIncomplete) || len(found) != 1 || found[0].UID != small {
		t.Fatalf("beside three other searches: %d found, %v", len(found), err)
	}
	searchBytes.Release(searchBytesMax - searchBatchBytes)

	searchTime = time.Minute
	alone := 0
	searchFetched = func([]int64) {
		if searchBytes.TryAcquire(1) {
			searchBytes.Release(1)
		} else {
			alone++
		}
	}
	for _, n := range []int{1, 2, 3, 10} { // 2 and 3: a large message fills the page
		found, err = c.SearchMessages(t.Context(), "", "body", "needle", n, 0)
		must(t, err)
		if len(found) != min(n, 3) || searchBytesHeld() || len(bodySearches) != 0 {
			t.Fatalf("limit %d: %d found, memory held %v, %d searches held", n, len(found), searchBytesHeld(), len(bodySearches))
		}
	}
	if alone != 2 { // in the searches for 3 and 10
		t.Fatalf("the largest message was read alone %d times", alone)
	}
}

// Access that ends while a search waits for memory ends the search, also with something found.
func TestSearchAsksForAccessAfterItsWait(t *testing.T) {
	t.Cleanup(func() { searchFetched = nil })
	s, c := newTestClient(t)
	for i := range 2 {
		importClient(t, s, fmt.Sprint(i), []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\n\r\nneedle\r\n"))
	}
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	fetched := 0
	searchFetched = func([]int64) {
		if fetched++; fetched > 1 {
			return
		}
		go func() { // the next in line, for all of it
			must(t, searchBytes.Acquire(context.Background(), searchBytesMax))
			ended.Store(true)
			searchBytes.Release(1)
			for searchBytes.TryAcquire(1) { // until the search is in line for its next text
				searchBytes.Release(1)
				time.Sleep(time.Millisecond)
			}
			searchBytes.Release(searchBytesMax - 1)
		}()
		for searchBytes.TryAcquire(1) {
			searchBytes.Release(1)
			time.Sleep(time.Millisecond)
		}
	}
	found, err := c.SearchMessages(t.Context(), "", "body", "needle", 10, 0)
	if !errors.Is(err, ErrOwner) || len(found) != 0 || fetched != 1 {
		t.Fatalf("%d found after %d fetches, %v", len(found), fetched, err)
	}
	if searchBytesHeld() || len(bodySearches) != 0 {
		t.Fatal("the search kept its memory or its place")
	}
}

// Access that ends while the last text is being read ends the search too: with everything looked
// at, with enough found, and with its time over.
func TestSearchAsksForAccessBeforeItAnswers(t *testing.T) {
	limit := searchTime
	t.Cleanup(func() { searchTime, searchFetched = limit, nil })
	s, c := newTestClient(t)
	for i := range 2 {
		importClient(t, s, fmt.Sprint(i), []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: needle\r\n\r\nneedle\r\n"))
	}
	var ended atomic.Bool
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if ended.Load() && LiveAccess(ctx) {
			return ErrOwner
		}
		return nil
	}
	for name, search := range map[string]struct {
		limit int
		late  bool
	}{"all": {limit: 10}, "enough": {limit: 1}, "late": {limit: 10, late: true}} {
		for _, still := range []bool{true, false} {
			ended.Store(false)
			searchTime = limit
			if search.late {
				searchTime = 100 * time.Millisecond
			}
			searchFetched = func([]int64) {
				ended.Store(!still)
				if search.late {
					time.Sleep(2 * searchTime)
				}
			}
			found, err := c.SearchMessages(t.Context(), "", "body", "needle", search.limit, 0)
			if still && (errors.Is(err, imapadapter.ErrIncomplete) != search.late || err != nil && !search.late) {
				t.Fatalf("%s, with access: %d found, %v", name, len(found), err)
			}
			if !still && (!errors.Is(err, ErrOwner) || found != nil) {
				t.Fatalf("%s, without access: %d found, %v", name, len(found), err)
			}
		}
	}
}

// A message replaced by a larger one while a search runs is read alone, with all the memory
// searches share, and the search still answers for every message.
func TestSearchReadsAGrownMessageAlone(t *testing.T) {
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	body := func(text string) []byte {
		return []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\n\r\n" + text + "needle\r\n")
	}
	small, grown := body(""), body(strings.Repeat(strings.Repeat("long ", 12)+"\r\n", searchBytesMax/60))
	sum := sha256.Sum256(small)
	for _, objects := range []bool{false, true} {
		for which := range 3 {
			t.Run(fmt.Sprintf("objects %v, message %d", objects, which), func(t *testing.T) {
				if objects {
					watchedBodies(t).watchFree()
				}
				t.Cleanup(func() { searchFetched = nil })
				s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
				c, err := NewClient(s, "alice@example.test")
				must(t, err)
				var ids []int
				for i := range 3 {
					ids = append(ids, importClient(t, s, fmt.Sprint(i), small))
				}
				first, alone := true, 0
				searchFetched = func(fetch []int64) {
					if first {
						first = false
						_, err := c.ReplaceRawMessageCAS(t.Context(), "INBOX", ids[which], hex.EncodeToString(sum[:]), grown)
						must(t, err)
						return
					}
					if searchBytes.TryAcquire(1) {
						searchBytes.Release(1)
						return
					}
					if alone++; len(fetch) != 1 || fetch[0] != int64(ids[which]) {
						t.Errorf("%v read with all of the memory", fetch)
					}
				}
				found, err := c.SearchMessages(t.Context(), "", "body", "needle", 10, 0)
				if err != nil || len(found) != 3 || alone != 1 || searchBytesHeld() {
					t.Fatalf("%d found, read alone %d times, memory held %v: %v", len(found), alone, searchBytesHeld(), err)
				}
			})
		}
	}
}

// A search whose browser went away, whose request ran out of time, or that used up its own time
// gives back every place it holds or waits for, and the next search gets them at once.
func TestEndedSearchGivesItsPlacesBack(t *testing.T) {
	limit, wait := searchTime, searchWait
	searchWait = 50 * time.Millisecond
	t.Cleanup(func() { searchTime, searchWait, searchFetched = limit, wait, nil })
	limits := Limits{MessageBytes: 12 << 20, PayloadBytes: 40 << 20, Records: 100}
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, limits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	text := strings.Repeat(strings.Repeat("long ", 12)+"\r\n", searchBatchBytes/60)
	importClient(t, s, "large", []byte("From: a@outside.test\r\nTo: alice@example.test\r\nSubject: large\r\n\r\n"+text+"needle\r\n"))

	browser := func(ctx context.Context) (context.Context, func()) { return context.WithCancel(ctx) }
	request := func(ctx context.Context) (context.Context, func()) {
		ctx, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		return ctx, func() { <-ctx.Done(); stop() }
	}
	for _, e := range []struct {
		name  string
		time  time.Duration
		begin func(context.Context) (context.Context, func())
		want  error
	}{
		{"the browser went away", time.Minute, browser, context.Canceled},
		{"the request timed out", time.Minute, request, context.DeadlineExceeded},
		{"the search used up its time", 500 * time.Millisecond, func(ctx context.Context) (context.Context, func()) {
			return ctx, func() { time.Sleep(600 * time.Millisecond) }
		}, imapadapter.ErrIncomplete},
	} {
		for _, waits := range []bool{false, true} { // for memory that others hold
			t.Run(fmt.Sprintf("%s, waits %v", e.name, waits), func(t *testing.T) {
				searchTime = e.time
				ctx, end := e.begin(t.Context())
				if waits {
					must(t, searchBytes.Acquire(t.Context(), searchBytesMax))
				} else {
					searchFetched = func([]int64) {
						if !searchBytesHeld() || len(bodySearches) != 1 || len(accountSearches) != 1 {
							t.Errorf("reading with memory held %v, %d server and %d account places", searchBytesHeld(), len(bodySearches), len(accountSearches))
						}
						end()
					}
				}
				answer := make(chan error, 1)
				go func() {
					_, err := c.SearchMessages(ctx, "", "body", "needle", 10, 0)
					answer <- err
				}()
				if waits {
					for len(bodySearches) == 0 {
						time.Sleep(time.Millisecond)
					}
					end()
				}
				if err := <-answer; !errors.Is(err, e.want) {
					t.Errorf("answered %v", err)
				}
				if waits {
					searchBytes.Release(searchBytesMax)
				}
				if searchBytesHeld() || len(bodySearches) != 0 || len(accountSearches) != 0 {
					t.Fatalf("memory held %v, %d server and %d account places are left over", searchBytesHeld(), len(bodySearches), len(accountSearches))
				}
				searchTime, searchFetched = time.Minute, nil
				if found, err := c.SearchMessages(t.Context(), "", "body", "needle", 10, 0); err != nil || len(found) != 1 {
					t.Fatalf("the next search: %d found, %v", len(found), err)
				}
			})
		}
	}
}

// A large message that has only HTML is searched in its HTML: with its text version it would be
// over the size limit, and that failed the whole search.
func TestSearchReadsLargeHTML(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, Limits{MessageBytes: 24 << 20, PayloadBytes: 60 << 20, Records: 100})
	html := func(end string, size int) []byte {
		line := "<p>" + strings.Repeat("some text ", 6) + "</p>\r\n"
		return []byte("From: a@example.test\r\nTo: alice@example.test\r\nSubject: large\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
			strings.Repeat(line, size/len(line)) + "<p>" + end + "</p>\r\n")
	}
	importClient(t, s, "small", html("findable, small", 1<<10))
	importClient(t, s, "middle", html("findable, middle", 2<<20))
	importClient(t, s, "large", html("findable, large", 20<<20))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	got, err := c.SearchMessages(t.Context(), "", "body", "findable", 10, 0)
	must(t, err)
	if len(got) != 3 {
		t.Fatalf("found %d of 3", len(got))
	}
}

// What a reader sees of a large HTML message is found although no text version is made of it.
func TestSearchReadsWhatALargePageShows(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, Limits{MessageBytes: 24 << 20, PayloadBytes: 60 << 20, Records: 100})
	line := "<p>" + strings.Repeat("some text ", 6) + "</p>\r\n"
	importClient(t, s, "large", []byte("From: a@example.test\r\nTo: alice@example.test\r\nSubject: large\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"+
		strings.Repeat(line, 3<<20/len(line))+"<p>Research &amp; Development</p>\r\n"))
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	for query, want := range map[string]int{"research & development": 1, "research and development": 0} {
		got, err := c.SearchMessages(t.Context(), "", "body", query, 10, 0)
		must(t, err)
		if len(got) != want {
			t.Errorf("%q: found %d, want %d", query, len(got), want)
		}
	}
}

func TestPageShows(t *testing.T) {
	far := strings.Repeat("filler ", 3*pageShowsBatch/7)
	for _, c := range []struct {
		page, query string
		want        bool
	}{
		{"<p>research &amp; development</p>", "research & development", true},
		{"<p>Gr\u00fc&szlig;e</p>", "gr\u00fc\u00dfe", true},
		{"<p>one\r\n   two</p>", "one two", true},
		{"<p>one&nbsp;two</p>", "one two", true},
		{"in<b>voi</b>ce", "invoice", true},
		{"<td>one</td><td>two</td>", "onetwo", false},
		{"<td>one</td><td>two</td>", "one two", true},
		{"<style>needle</style><script>needle</script>text", "needle", false},
		{"<style>x</style>needle", "needle", true},
		{"<!-- needle -->", "needle", false},
		{`<a href="https://example.test/?a=1&amp;b=2">x</a>`, "?a=1&b=2", true},
		{`<img src="needle" alt="A &quot;red&quot; car">`, `a "red" car`, true},
		{`see <a href="http://example.test/">Link</a> now`, "see link ( http://example.test/ ) now", true},
		{`see <a href="http://example.test/">Link</a> now`, "see link now", true},
		{`<a href="http://example.test/">Link</a>.`, "link ( http://example.test/ ).", true},
		{`<a href="mailto:a@example.test">Write</a>`, "write ( a@example.test )", true},
		{`(<a href="http://example.test/">http://example.test/</a>)`, "(http://example.test/)", true},
		{`<a href="http://example.test/"><img src="x" alt="Logo"></a>`, "logo ( http://example.test/ )", true},
		{`<a href="http://one.test/">One</a> <a href="http://two.test/">Two</a>`, "one ( http://two.test/ )", false},
		{`<a name="top">Top</a> <a href="http://one.test/">One`, "top one ( http://one.test/ )", true},
		{far + "need<i>le</i>" + far, "needle", true},
		{far + "need<i>le</i>", "needle", true},
		{far, "needle", false},
		{"needl", "needle", false},
	} {
		if got := PageShows(c.page, c.query); got != c.want {
			t.Errorf("%.60q shows %q: %v", c.page, c.query, got)
		}
	}
	// The same phrase in a text version of the page.
	page := `<p>Read <a href="http://example.test/a">the <b>terms</b></a> and <a href="http://example.test/b"><img src="x" alt="Our logo"></a> first</p>`
	text, err := html2text.FromString(page)
	must(t, err)
	for _, query := range []string{"terms", "( http://example.test/a ) and our logo ( http://example.test/b ) first"} {
		if !strings.Contains(strings.ToLower(text), query) || !PageShows(page, query) {
			t.Errorf("%q: not found in the page, or not in its text version %q", query, text)
		}
	}
	// Every place a match can have around the end of a part.
	for at := pageShowsBatch - 20; at < pageShowsBatch+40; at++ {
		if !PageShows(strings.Repeat("x", at)+"needle"+strings.Repeat("y", 100), "needle") {
			t.Errorf("not found at %d", at)
		}
	}
}
