package mailbox

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// lossMailbox is a mailbox of n unread messages, all with their body in the bucket.
func lossMailbox(t *testing.T, n int) (*watchedBucket, *Store, *Client, []int) {
	t.Helper()
	b := watchedBodies(t)
	b.watchFree()
	s := openTest(t, filepath.Join(t.TempDir(), "mailbox"), testOwner, testLimits)
	c, err := NewClient(s, "alice@example.test")
	must(t, err)
	var ids []int
	for i := range n {
		ids = append(ids, appendLoss(t, s, i))
	}
	return b, s, c, ids
}

func appendLoss(t *testing.T, s *Store, i int) int {
	t.Helper()
	id, err := s.Append(context.Background(), "INBOX", strings.NewReader(fmt.Sprintf("From: a%d@outside.test\r\nTo: alice@example.test\r\nSubject: s\r\nX-Mark: m\r\n\r\nneedle%d %s", i, i, strings.Repeat("filler ", 1500))), false)
	must(t, err)
	_, err = s.db.Exec("UPDATE messages SET seen=0")
	must(t, err)
	return int(id)
}

// passes polls after checkpoint every step until the poller gets past it, at most n times,
// and returns how many polls that took (0: never) and what it was handed.
func passes(t *testing.T, s *Store, c *Client, checkpoint string, step time.Duration, n int) (int, []bool) {
	t.Helper()
	for i := range n {
		mail, next, err := c.ListUnreadInbox(context.Background(), checkpoint)
		if err == nil {
			var lost []bool
			for _, m := range mail {
				if m.Lost != m.ParseError {
					t.Errorf("message %s: lost %v, parse error %v", m.ID, m.Lost, m.ParseError)
				}
				lost = append(lost, m.Lost)
			}
			return i + 1, lost
		}
		if !errors.Is(err, errUnavailable) || next != checkpoint {
			t.Fatalf("poll %d: checkpoint %s: %v", i, next, err)
		}
		_, err = s.db.Exec("UPDATE bodies SET missing_since=missing_since-? WHERE missing_tries>0", int64(step/time.Second))
		must(t, err)
	}
	return 0, nil
}

func (b *watchedBucket) swap(path string, body []byte) (old []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old = b.objects[path]
	if body == nil {
		delete(b.objects, path)
	} else {
		b.objects[path] = body
	}
	return old
}

// One body gone or damaged for good holds up its mailbox for an hour, not for ever, and
// everything else about it is said, never guessed.
func TestLostBody(t *testing.T) {
	ctx := context.Background()
	for name, damage := range map[string][]byte{"missing": nil, "damaged": []byte("\x01not what was stored")} {
		t.Run(name, func(t *testing.T) {
			b, s, c, ids := lossMailbox(t, 3)
			path := objectPath(t, s, ids[1])
			old := b.swap(path, damage)
			before := fmt.Sprint(ids[0])

			// Polling often counts once a step.
			if n, _ := passes(t, s, c, before, 0, 20); n != 0 {
				t.Fatalf("lost after %d polls within ten minutes", n)
			}
			_, err := s.db.Exec("UPDATE bodies SET missing_since=0,missing_tries=0")
			must(t, err)
			if n, lost := passes(t, s, c, before, lostStep, 20); n != lostTries || fmt.Sprint(lost) != "[true false]" {
				t.Fatalf("past the lost body after %d polls, handed %v; want %d polls (an hour) and both messages", n, lost, lostTries)
			}

			if got, err := c.GetMessageBodies(ctx, "INBOX", ids); err != nil || !got[ids[1]].Lost || !got[ids[1]].Unavailable || got[ids[2]].Unavailable {
				t.Errorf("page: %+v: %v", got[ids[1]], err)
			}
			if got, err := c.FetchHeaderFields(ctx, "INBOX", ids, "X-Mark"); err != nil || len(got) != 2 {
				t.Errorf("headers: %v: %v", got, err)
			}
			if run, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 50, SearchPoint{}); err != nil || len(run.Found) != 2 || len(run.Lost) != 1 || run.Next != nil {
				t.Errorf("search: %+v: %v", run, err)
			}
			if _, err := c.GetRawMessage(ctx, "INBOX", ids[1]); !errors.Is(err, imapadapter.ErrBodyLost) {
				t.Errorf("raw read of a lost body: %v", err)
			}
			if n, waiting, err := s.LostBodies(ctx); err != nil || n != 1 || waiting != 0 {
				t.Errorf("%d lost bodies, %d waiting: %v", n, waiting, err)
			}

			// A message expunged while the check runs is not counted any more.
			var kept storedBody
			must(t, s.db.QueryRow("SELECT object,size,sha256 FROM bodies WHERE message_id=?", ids[1]).Scan(&kept.object, &kept.size, &kept.sum))
			b.onGet = func() { _, _ = s.db.Exec("DELETE FROM bodies WHERE message_id=?", ids[1]) }
			if n, waiting, err := s.LostBodies(ctx); err != nil || n != 0 || waiting != 0 {
				t.Errorf("%d lost bodies, %d waiting after the expunge: %v", n, waiting, err)
			}
			b.onGet = nil
			_, err = s.db.Exec("INSERT INTO bodies(message_id,object,size,sha256,missing_since,missing_tries) VALUES(?,?,?,?,1,?)", ids[1], kept.object, kept.size, kept.sum, lostTries)
			must(t, err)

			// Brought back, it is shown at once and no longer counted.
			b.swap(path, old)
			if got, err := c.GetMessageBodies(ctx, "INBOX", ids); err != nil || !strings.Contains(got[ids[1]].Body, "needle1") || got[ids[1]].Lost {
				t.Errorf("restored: %+v: %v", got[ids[1]], err)
			}
			if n, waiting, err := s.LostBodies(ctx); err != nil || n != 0 || waiting != 0 {
				t.Errorf("%d lost bodies, %d waiting after the restore: %v", n, waiting, err)
			}
			var tries int
			must(t, s.db.QueryRow("SELECT max(missing_tries) FROM bodies").Scan(&tries))
			if tries != 0 {
				t.Errorf("a restored body keeps %d failed reads", tries)
			}
		})
	}
}

// A failed read is counted only with a live access check, and a recorded loss needs none.
func TestLossIsCountedWithLiveAccess(t *testing.T) {
	ctx := context.Background()
	b, s, c, ids := lossMailbox(t, 3)
	b.swap(objectPath(t, s, ids[1]), nil)
	refuse, live := true, 0
	c.admit = func(ctx context.Context, _ *Prepared) error {
		if LiveAccess(ctx) {
			if live++; refuse {
				return errors.New("no longer admitted")
			}
		}
		return nil
	}
	read := map[string]func() error{
		"page":    func() error { _, err := c.GetMessageBodies(ctx, "INBOX", ids); return err },
		"poll":    func() error { _, _, err := c.ListUnreadInbox(ctx, fmt.Sprint(ids[0])); return err },
		"headers": func() error { _, err := c.FetchHeaderFields(ctx, "INBOX", ids, "X-Mark"); return err },
		"search":  func() error { _, err := c.SearchFrom(ctx, "INBOX", "body", "needle", 50, SearchPoint{}); return err },
		"raw":     func() error { _, err := c.GetRawMessage(ctx, "INBOX", ids[1]); return err },
	}
	tries := func() (n int) {
		t.Helper()
		must(t, s.db.QueryRow("SELECT max(missing_tries) FROM bodies").Scan(&n))
		return n
	}
	for name, step := range read {
		checks := 1
		if name == "search" {
			checks = 2 // it asks once more before it answers
		}
		refuse, live = true, 0
		_ = step() // the missing body is an error for some
		if n := tries(); live != checks || n != 0 {
			t.Errorf("%s: %d live checks, %d tries counted without access", name, live, n)
		}
		refuse = false
		_ = step()
		if n := tries(); live != 2*checks || n != 1 {
			t.Errorf("%s: %d live checks, %d tries counted with access", name, live, n)
		}
		_, err := s.db.Exec("UPDATE bodies SET missing_since=0,missing_tries=0")
		must(t, err)
	}
	_, err := s.db.Exec("UPDATE bodies SET missing_since=1,missing_tries=? WHERE message_id=?", lostTries, ids[1])
	must(t, err)
	live = 0
	if got, err := c.GetMessageBodies(ctx, "INBOX", ids); err != nil || !got[ids[1]].Lost || live != 0 {
		t.Errorf("a recorded loss: %+v, %d live checks: %v", got[ids[1]], live, err)
	}
}

// What only looks like a loss is never one, however long it lasts. Where the bucket says
// "missing", LostBodies names it as waiting.
func TestOutageAndWrongPrefixLoseNothing(t *testing.T) {
	never := func(t *testing.T, s *Store, c *Client, checkpoint string, wantWaiting int) {
		t.Helper()
		if n, _ := passes(t, s, c, checkpoint, 24*time.Hour, 20); n != 0 {
			t.Fatalf("took the body for lost after %d polls", n)
		}
		var tries int
		must(t, s.db.QueryRow("SELECT max(missing_tries) FROM bodies").Scan(&tries))
		lost, waiting, err := s.LostBodies(context.Background())
		if err != nil || lost != 0 || waiting != wantWaiting || tries != min(wantWaiting, 1) {
			t.Errorf("%d lost, %d waiting, %d tries, want %d waiting: %v", lost, waiting, tries, wantWaiting, err)
		}
	}
	t.Run("the bucket refuses", func(t *testing.T) {
		b, s, c, ids := lossMailbox(t, 3)
		for _, id := range ids {
			b.deny(objectPath(t, s, id))
		}
		never(t, s, c, fmt.Sprint(ids[0]), 0)
	})
	t.Run("the bucket refuses this one", func(t *testing.T) {
		b, s, c, ids := lossMailbox(t, 3)
		b.deny(objectPath(t, s, ids[1]))
		never(t, s, c, fmt.Sprint(ids[0]), 0)
	})
	// New mail is written and read under the wrong prefix without trouble, so only an older
	// body tells.
	t.Run("a wrong prefix", func(t *testing.T) {
		_, s, c, ids := lossMailbox(t, 3)
		s.bodyPrefix = strings.Replace(s.bodyPrefix, "/orgs/", "/other/", 1)
		s.bodyPrefix = s.bodyPrefix[:len(s.bodyPrefix)-2] + "x/"
		for i := range 2 {
			appendLoss(t, s, 3+i)
		}
		never(t, s, c, fmt.Sprint(ids[0]), 2) // it and the older one, which the search read
	})
	// Nor does it lose the first body, which has no older one to compare with.
	t.Run("a wrong prefix from the first body on", func(t *testing.T) {
		_, s, c, _ := lossMailbox(t, 1)
		s.bodyPrefix = s.bodyPrefix[:len(s.bodyPrefix)-2] + "x/"
		appendLoss(t, s, 1)
		never(t, s, c, "0", 1)
	})
}

// The hour starts only when an older body reads: while objects are being brought back, one
// that has not arrived yet is not lost because the operator took longer than that.
func TestLostHourNeedsAnOlderBody(t *testing.T) {
	for name, damage := range map[string][]byte{"missing": nil, "damaged": []byte("\x01not what was stored")} {
		t.Run(name, func(t *testing.T) {
			b, s, c, ids := lossMailbox(t, 3)
			first := objectPath(t, s, ids[0])
			old := b.swap(first, damage)
			b.swap(objectPath(t, s, ids[1]), damage)
			if n, _ := passes(t, s, c, "0", 24*time.Hour, 20); n != 0 {
				t.Fatalf("a first body counts as lost after %d polls", n)
			}
			if n, _ := passes(t, s, c, fmt.Sprint(ids[0]), 24*time.Hour, 20); n != 0 {
				t.Fatalf("lost after %d polls with no older body that reads", n)
			}
			b.swap(first, old)
			if _, waiting, err := s.LostBodies(context.Background()); err != nil || waiting != 1 {
				t.Fatalf("%d waiting: %v", waiting, err)
			}
			// The first try is on record and LostBodies made the second; the third is a step later,
			// although the first is days old.
			if n, _ := passes(t, s, c, fmt.Sprint(ids[0]), lostStep, 20); n != lostTries-1 {
				t.Errorf("lost %d polls after the first older body read, want %d", n, lostTries-1)
			}
		})
	}
}

// One readable body, the oldest, among many damaged ones is proof enough: the search finds it,
// and every later try begins with it.
func TestLostAmongManyDamagedBodies(t *testing.T) {
	b, s, c, ids := lossMailbox(t, 60)
	for _, id := range ids[1:59] {
		b.swap(objectPath(t, s, id), nil)
	}
	checkpoint := fmt.Sprint(ids[57])
	if n, lost := passes(t, s, c, checkpoint, lostStep, 20); n != lostTries || fmt.Sprint(lost) != "[true false]" {
		t.Fatalf("past the lost body after %d polls, handed %v, want %d polls", n, lost, lostTries)
	}
	b.watchFree()
	if reads, _ := s.olderReads(context.Background(), int64(ids[58]), 1); !reads || len(b.asked) != 1 {
		t.Errorf("found an older body: %v, after %d reads, want 1", reads, len(b.asked))
	}
	// Without it nothing else is lost, however many are gone.
	b.swap(objectPath(t, s, ids[0]), nil)
	if n, _ := passes(t, s, c, fmt.Sprint(ids[30]), 24*time.Hour, 20); n != 0 {
		t.Errorf("lost after %d polls with no older body that reads", n)
	}
}

// A replica of the version before missing_since and missing_tries still files mail in a
// table that has them: both have a default. On PostgreSQL, where hosted mail is, they also
// come last, so an INSERT that names no columns works too.
func TestOldInsertIntoBodies(t *testing.T) {
	_, s, _, _ := lossMailbox(t, 1)
	statements := []string{"INSERT INTO bodies(message_id,object,size,sha256) VALUES(?,?,?,?)"}
	if dbbackend.Postgres() {
		statements = append(statements, "INSERT INTO bodies VALUES(?,?,?,?)")
	}
	for i, q := range statements {
		id, err := s.Append(context.Background(), "INBOX", strings.NewReader("From: a@outside.test\r\n\r\nsmall"), false)
		must(t, err)
		if _, err := s.db.Exec(q, id, fmt.Sprintf("%032d", i), 1, []byte("sum")); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var since, tries int
		must(t, s.db.QueryRow("SELECT missing_since,missing_tries FROM bodies WHERE message_id=?", id).Scan(&since, &tries))
		if since != 0 || tries != 0 {
			t.Errorf("%s: missing_since %d, missing_tries %d", q, since, tries)
		}
	}
}

// What is recorded about a failed read, or about the body being back, is about the object that
// was read: a body stored in its place in between keeps its own count.
func TestReplacedBodyKeepsItsOwnCount(t *testing.T) {
	ctx := context.Background()
	for what, tries := range map[string]int{"a healthy body": 0, "a body with failed reads": 3} {
		_, s, _, ids := lossMailbox(t, 3)
		_, err := s.db.Exec("UPDATE bodies SET missing_since=1,missing_tries=2 WHERE message_id=?", ids[1])
		must(t, err)
		other := appendLoss(t, s, 9) // its object takes the message's place
		must(t, s.ReplacedDuringLossCheckForTest(ctx, func() {
			var b storedBody
			must(t, s.db.QueryRow("SELECT object,size,sha256 FROM bodies WHERE message_id=?", other).Scan(&b.object, &b.size, &b.sum))
			_, err := s.db.Exec("DELETE FROM bodies WHERE message_id=?", other)
			must(t, err)
			_, err = s.db.Exec("UPDATE bodies SET object=?,size=?,sha256=?,missing_since=?,missing_tries=? WHERE message_id=?", b.object, b.size, b.sum, tries, tries, ids[1])
			must(t, err)
		}))
		var got int
		must(t, s.db.QueryRow("SELECT missing_tries FROM bodies WHERE message_id=?", ids[1]).Scan(&got))
		if got != tries {
			t.Errorf("%s in its place: %d failed reads, want its own %d", what, got, tries)
		}
	}
}
