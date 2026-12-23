package dbbackend

import (
	"bytes"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// CutCommitForTest points the process at its database through a relay. After arm(n), the next n
// commits reach the server and are carried out, and the connection breaks instead of bringing
// the answer, as in a failover or a PgBouncer restart. cut reports how many did. Call it before
// the stores under test open.
func CutCommitForTest(t testing.TB) (arm func(n int32), cut func() int32) {
	t.Helper()
	var armed, done atomic.Int32
	commitRelay(t, func() bool { return armed.Add(-1) >= 0 }, func() { done.Add(1) }, func() func() { return nil })
	return func(n int32) { armed.Store(n) }, done.Load
}

// LoseCommitForTest is CutCommitForTest for a commit that never reaches the server: after
// lose(meanwhile), the next one is dropped, its transaction ends, meanwhile runs, and only then
// does the writer's connection break. lost reports, once, that it happened.
func LoseCommitForTest(t testing.TB) (lose func(meanwhile func()), lost func() bool) {
	t.Helper()
	var next atomic.Pointer[func()]
	var ran atomic.Bool
	commitRelay(t, func() bool { return false }, func() {}, func() func() {
		if f := next.Swap(nil); f != nil {
			return func() { (*f)(); ran.Store(true) }
		}
		return nil
	})
	return func(meanwhile func()) { next.Store(&meanwhile) }, func() bool { return ran.Swap(false) }
}

// commitRelay asks lost, then cut, about every COMMIT that passes, and tells done of one cut.
func commitRelay(t testing.TB, cut func() bool, done func(), lost func() func()) {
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
			var cutting atomic.Bool
			var holding sync.Mutex // the client's connection stays open while it is held
			relays.Go(func() {     // client to server
				defer server.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := client.Read(buf)
					if n > 0 {
						// pgx sends COMMIT alone, as one simple query.
						if q := strings.ToUpper(strings.Trim(string(buf[min(n, 5):n]), "\x00; ")); buf[0] == 'Q' && q == "COMMIT" {
							if meanwhile := lost(); meanwhile != nil {
								holding.Lock()
								defer holding.Unlock()
								_ = server.Close()
								meanwhile()
								return
							}
							if cut() {
								cutting.Store(true)
							}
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
					if cutting.Load() && bytes.Contains(buf[:n], []byte("COMMIT\x00")) {
						done()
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
	SetURLForTest(t, u.String())
}
