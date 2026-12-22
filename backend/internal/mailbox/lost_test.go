package mailbox

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			if got, err := c.SearchMessages(ctx, "INBOX", "body", "needle", 50, 0); err != nil || len(got) != 2 {
				t.Errorf("search: %d matches: %v", len(got), err)
			}
			if n, err := s.LostBodies(ctx); err != nil || n != 1 {
				t.Errorf("%d lost bodies: %v", n, err)
			}

			// Brought back, it is shown at once and no longer counted.
			b.swap(path, old)
			if got, err := c.GetMessageBodies(ctx, "INBOX", ids); err != nil || !strings.Contains(got[ids[1]].Body, "needle1") || got[ids[1]].Lost {
				t.Errorf("restored: %+v: %v", got[ids[1]], err)
			}
			if n, err := s.LostBodies(ctx); err != nil || n != 0 {
				t.Errorf("%d lost bodies after the restore: %v", n, err)
			}
			var tries int
			must(t, s.db.QueryRow("SELECT max(missing_tries) FROM bodies").Scan(&tries))
			if tries != 0 {
				t.Errorf("a restored body keeps %d failed reads", tries)
			}
		})
	}
}

// What only looks like a loss marks nothing, however long it lasts.
func TestOutageAndWrongPrefixLoseNothing(t *testing.T) {
	never := func(t *testing.T, s *Store, c *Client, checkpoint string) {
		t.Helper()
		if n, _ := passes(t, s, c, checkpoint, 24*time.Hour, 20); n != 0 {
			t.Fatalf("took the body for lost after %d polls", n)
		}
		var counted int
		must(t, s.db.QueryRow("SELECT count(*) FROM bodies WHERE missing_tries>0").Scan(&counted))
		if counted != 0 {
			t.Errorf("%d bodies have a counted failure", counted)
		}
	}
	t.Run("the bucket refuses", func(t *testing.T) {
		b, s, c, ids := lossMailbox(t, 3)
		for _, id := range ids {
			b.deny(objectPath(t, s, id))
		}
		never(t, s, c, fmt.Sprint(ids[0]))
	})
	t.Run("the bucket refuses this one", func(t *testing.T) {
		b, s, c, ids := lossMailbox(t, 3)
		b.deny(objectPath(t, s, ids[1]))
		never(t, s, c, fmt.Sprint(ids[0]))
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
		never(t, s, c, fmt.Sprint(ids[0]))
	})
}

// A mailbox whose first body is lost has no older one to compare with: it takes a day, and a
// damaged first body never counts, since it looks like a wrong key.
func TestLostFirstBody(t *testing.T) {
	b, s, c, ids := lossMailbox(t, 2)
	path := objectPath(t, s, ids[0])
	b.swap(path, []byte("\x01damaged"))
	if n, _ := passes(t, s, c, "0", 24*time.Hour, 20); n != 0 {
		t.Errorf("a damaged first body counts as lost after %d polls", n)
	}
	b.swap(path, nil)
	if n, _ := passes(t, s, c, "0", lostStep, lostTries); n != 0 {
		t.Errorf("a lost first body counts within the hour, after %d polls", n)
	}
	if n, lost := passes(t, s, c, "0", lostStepAlone, lostTries); n == 0 || fmt.Sprint(lost) != "[true false]" {
		t.Errorf("a lost first body still holds up the mailbox after a day: %d, %v", n, lost)
	}
}
