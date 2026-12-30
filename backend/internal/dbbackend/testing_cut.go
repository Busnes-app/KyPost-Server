package dbbackend

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// OweEveryForTest sets Owe's pause until the returned func is called.
func OweEveryForTest(d time.Duration) (restore func()) {
	set := func(d time.Duration) (old time.Duration) {
		owed.Lock()
		defer owed.Unlock()
		old, owed.every = owed.every, d
		return old
	}
	old := set(d)
	return func() { set(old) }
}

// CutCommitForTest points the process at its database through a relay. After arm(n), the next n
// commits reach the server and are carried out, and the connection breaks instead of bringing
// the answer, as in a failover or a PgBouncer restart. cut reports how many did. Call it before
// the stores under test open.
func CutCommitForTest(t testing.TB) (arm func(n int32), cut func() int32) {
	t.Helper()
	var armed, done atomic.Int32
	answerRelay(t, func(message []byte) *lostAnswer {
		if !isCommit(message) || armed.Add(-1) < 0 {
			return nil
		}
		return &lostAnswer{tag: "COMMIT", landed: true, then: func() { done.Add(1) }}
	})
	return func(n int32) { armed.Store(n) }, done.Load
}

// CutAfterForTest is CutCommitForTest from one statement on: once SQL holding statement has gone
// to the server, the next commits bring no answer; with commits 0, that statement itself, which
// commits by itself, brings none.
func CutAfterForTest(t testing.TB) (after func(statement string, commits int32), cut func() int32) {
	t.Helper()
	var statement atomic.Pointer[string]
	var commits, armed, done atomic.Int32
	answerRelay(t, func(message []byte) *lostAnswer {
		lost := &lostAnswer{tag: "COMMIT", landed: true, then: func() { done.Add(1) }}
		if want := statement.Load(); want != nil && bytes.Contains(message, []byte(*want)) && statement.CompareAndSwap(want, nil) {
			if commits.Load() > 0 {
				armed.Store(commits.Load())
				return nil
			}
			lost.tag = "INSERT 0 1"
			return lost
		}
		if !isCommit(message) || armed.Add(-1) < 0 {
			return nil
		}
		return lost
	})
	return func(sql string, n int32) { commits.Store(n); armed.Store(0); statement.Store(&sql) }, done.Load
}

// InterruptCommitForTest is CutCommitForTest with something in between: the next commit after
// interrupt(landed, meanwhile) is carried out, or, with landed false, dropped, which ends its
// transaction. Then meanwhile runs, and only then the writer's connection breaks. interrupted
// reports, once, that it happened.
func InterruptCommitForTest(t testing.TB) (interrupt func(landed bool, meanwhile func()), interrupted func() bool) {
	t.Helper()
	var next atomic.Pointer[lostAnswer]
	var ran atomic.Bool
	answerRelay(t, func(message []byte) *lostAnswer {
		if !isCommit(message) {
			return nil
		}
		return next.Swap(nil)
	})
	return func(landed bool, meanwhile func()) {
		next.Store(&lostAnswer{tag: "COMMIT", landed: landed, then: func() { meanwhile(); ran.Store(true) }})
	}, func() bool { return ran.Swap(false) }
}

// LoseCommitForTest is CutCommitForTest for one commit further on: lose(skip, landed) lets skip
// commits pass and loses the one after them, carried out or, with landed false, dropped. lost
// reports whether there was one, and disarms.
func LoseCommitForTest(t testing.TB) (lose func(skip int32, landed bool), lost func() bool) {
	t.Helper()
	var left atomic.Int32
	var landed, done atomic.Bool
	answerRelay(t, func(message []byte) *lostAnswer {
		if !isCommit(message) {
			return nil
		}
		if left.Add(-1) != 0 {
			return nil
		}
		return &lostAnswer{tag: "COMMIT", landed: landed.Load(), then: func() { done.Store(true) }}
	})
	return func(skip int32, l bool) { landed.Store(l); left.Store(skip + 1) }, func() bool { left.Store(0); return done.Swap(false) }
}

type lostAnswer struct {
	tag    string // the answer's command tag
	landed bool   // the message reaches the server
	then   func() // runs before the writer's connection breaks
}

// isCommit: pgx sends COMMIT alone, as one simple query.
func isCommit(message []byte) bool {
	return message[0] == 'Q' && strings.ToUpper(strings.Trim(string(message[min(len(message), 5):]), "\x00; ")) == "COMMIT"
}

// answerRelay asks lose about every message that passes; nil lets its answer through.
func answerRelay(t testing.TB, lose func(message []byte) *lostAnswer) {
	t.Helper()
	RequirePostgres(t)
	u, err := url.Parse(current().url)
	if err != nil {
		t.Fatal(err)
	}
	target := u.Host
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var relays sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); relays.Wait() })
	relays.Go(func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			var cutting atomic.Pointer[lostAnswer]
			var holding sync.Mutex // the client's connection stays open while it is held
			relays.Go(func() {     // client to server
				defer server.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := client.Read(buf)
					if n > 0 {
						if l := lose(buf[:n]); l != nil && !l.landed {
							holding.Lock()
							defer holding.Unlock()
							_ = server.Close()
							l.then()
							return
						} else if l != nil {
							cutting.Store(l)
						}
						if _, err := server.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			})
			relays.Go(func() { // server to client
				defer func() { holding.Lock(); defer holding.Unlock(); _ = client.Close() }()
				buf := make([]byte, 64<<10)
				for {
					n, err := server.Read(buf)
					if l := cutting.Load(); l != nil && bytes.Contains(buf[:n], []byte(l.tag+"\x00")) {
						l.then()
						return // carried out, and never told
					}
					if n > 0 {
						if _, err := client.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			})
		}
	})
	u.Host = l.Addr().String()
	// By default a connection sends a statement's text once and then only its name, which lose
	// can't recognise.
	q := u.Query()
	q.Set("default_query_exec_mode", "cache_describe")
	u.RawQuery = q.Encode()
	SetURLForTest(t, u.String())
	// The first use of a new URL also drops the schemas that finished tests left, which takes long
	// in a full run. Do it here, so that it counts against no limit of the test. The shared layout
	// has none, and its tests may say only later that they serve it.
	if _, err := root(context.Background()); err != nil && !errors.Is(err, ErrSharedLayout) {
		t.Fatal(err)
	}
}
