package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The client addresses TestSharedStateHoldsNoClientAddress uses, and every form an older
// version stored them in: the address, the /64, and the SHA-256 of each (sharedKey's hash
// of a bare per-address key, alone and composed with an account, as the login, step-up and
// device keys were). A SHA-256 of an IPv4 address is reversed by hashing all of them.
const (
	traceV4     = "198.51.100.40"
	traceV6     = "2001:db8:40:1::7"
	traceV6Net  = "2001:db8:40:1::/64"
	traceV6Wide = "2001:db8:40:1:"
)

func clientTraces(accounts ...string) []string {
	hash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	traces := []string{traceV4, traceV6, traceV6Net, traceV6Wide}
	for _, addr := range []string{traceV4, traceV6, traceV6Net} {
		traces = append(traces, hash(addr), hash(deviceUnknownLockoutPrefix+addr))
		for _, account := range accounts {
			traces = append(traces, hash(account+"\x00"+addr), hash(clampLockoutKeyComponent(account)+"\x00"+addr))
		}
	}
	return traces
}

// After failed sign-ins, refused login-params handshakes and failed device credentials from
// an IPv4 address and from one IPv6 /64, every limit still binds per address and per /64,
// and no table of any store holds the address, the /64 or a plain hash of either: the
// shared windows are keyed on rotating iphash tokens (limiterAddr).
func TestSharedStateHoldsNoClientAddress(t *testing.T) {
	srv, victim := newTestServerWithUser(t)
	srv.loginIPLockout = newFailureLockout(4, loginIPLockoutFor)
	srv.UseSharedState(srv.globalStore)
	// login-params is a table-mode meter; mounted volumes need Postgres, so share it as
	// UseSharedState does in table mode.
	srv.loginParamsLimiter.shared, srv.loginParamsLimiter.name = srv.globalStore, "meter:login-params"
	srv.loginRateLimiter = nil // the instance budget would shed the burn before the lockouts

	v6 := func(i int) string { return fmt.Sprintf("2001:db8:40:1::%x", 7+i) }
	paramsOn := func(s *Server, ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/login-params?username=nosuchuser", nil)
		req.RemoteAddr = ip
		rec := httptest.NewRecorder()
		s.handleLoginParams(rec, req)
		return rec.Code
	}
	params := func(ip string) int { return paramsOn(srv, ip) }
	for i := range 4 {
		account := "nosuchuser"
		if i < 2 {
			account = victim.Username // two strikes on a real account: the (username, address) key
		}
		loginFrom(t, srv, traceV4, account, "wrong-password-here")
		loginFrom(t, srv, v6(i), "nosuchuser", "wrong-password-here")
		srv.deviceAuthFromRequest(withRemote(deviceRequest("no-such-device", "wrong"), traceV4+":1"))
		srv.deviceAuthFromRequest(withRemote(deviceRequest("no-such-device", "wrong"), "["+v6(i)+"]:1"))
	}
	for i := range loginParamsBurst {
		params(traceV4 + ":1")
		params("[" + v6(i) + "]:1")
	}

	if code := loginFrom(t, srv, traceV4, "nosuchuser", "wrong-password-here"); code != http.StatusTooManyRequests {
		t.Fatalf("the IPv4 sign-in lockout did not bind: %d", code)
	}
	if code := loginFrom(t, srv, "2001:db8:40:1::ffff", "nosuchuser", "wrong-password-here"); code != http.StatusTooManyRequests {
		t.Fatalf("the /64 sign-in lockout did not bind: %d", code)
	}
	if code := params(traceV4 + ":1"); code != http.StatusTooManyRequests {
		t.Fatalf("the IPv4 login-params limit did not bind: %d", code)
	}
	if code := params("[2001:db8:40:1::ffff]:1"); code != http.StatusTooManyRequests {
		t.Fatalf("the /64 login-params limit did not bind: %d", code)
	}
	if code := loginFrom(t, srv, "198.51.100.41", "nosuchuser", "wrong-password-here"); code == http.StatusTooManyRequests {
		t.Fatal("another address shares the IPv4 lockout")
	}
	if code := params("[2001:db8:40:2::1]:1"); code == http.StatusTooManyRequests {
		t.Fatal("another /64 shares the login-params window")
	}

	// ponytail: a replica hashes under its own key, so its per-address windows are its own.
	other := replicaOf(t, srv)
	other.UseSharedState(srv.globalStore)
	other.loginParamsLimiter.shared, other.loginParamsLimiter.name = srv.globalStore, "meter:login-params"
	if code := paramsOn(other, traceV4+":1"); code == http.StatusTooManyRequests {
		t.Fatal("a replica with its own key shares another replica's address window")
	}

	tagged := 0
	stores := scanStores(t, srv)
	for _, row := range stores[filepath.Join(srv.stateDir, "state.db")] {
		if strings.Contains(row, "security_windows") && strings.Contains(row, ":"+sharedKeyTag) {
			tagged++
		}
	}
	if tagged == 0 {
		t.Fatal("no shared window was written, so the scan below proves nothing")
	}
	traces := clientTraces(victim.ID, victim.Username, users.NormalizeUsername(victim.Username), "nosuchuser")
	for path, rows := range stores {
		for _, row := range rows {
			for _, trace := range traces {
				if strings.Contains(row, trace) {
					t.Fatalf("%s holds the client address (%q): %s", path, trace, row)
				}
			}
		}
	}
}

// shareLimiterKey gives b a's iphash key, as a replica-shared ephemeral key would. Each
// production replica hashes under its own key, so its per-address windows bind per replica
// (limiterAddr); tests about the shared table's bookkeeping across replicas use this.
func shareLimiterKey(a, b *Server) {
	b.ipHasher = a.ipHasher
}

func withRemote(r *http.Request, addr string) *http.Request {
	r.RemoteAddr = addr
	return r
}

// scanStores reads every row of every table in the server's stores, as "table: values". On
// SQLite that is every database file under the state and config directories; on Postgres,
// where a store has no file, the global state store, which holds every shared window.
func scanStores(t *testing.T, srv *Server) map[string][]string {
	t.Helper()
	paths := []string{filepath.Join(srv.stateDir, "state.db")}
	if !dbbackend.OnPostgresTest() {
		for _, dir := range []string{srv.stateDir, srv.configDir} {
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() && strings.HasSuffix(path, ".db") && !slices.Contains(paths, path) {
					paths = append(paths, path)
				}
				return nil
			})
		}
	}
	out := map[string][]string{}
	for _, path := range paths {
		db, err := dbbackend.OpenFile(path, "mode=ro")
		if err != nil {
			t.Fatal(path, err)
		}
		list := `SELECT name FROM sqlite_master WHERE type='table'`
		if dbbackend.OnPostgresTest() {
			list = `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'`
		}
		names, err := db.Query(list)
		if err != nil {
			t.Fatal(path, err)
		}
		var tables []string
		for names.Next() {
			var name string
			if err := names.Scan(&name); err != nil {
				t.Fatal(path, err)
			}
			tables = append(tables, name)
		}
		if err := names.Close(); err != nil || len(tables) == 0 {
			t.Fatalf("%s: listing tables: %v (%d)", path, err, len(tables))
		}
		for _, table := range tables {
			rows, err := db.Query(`SELECT * FROM "` + table + `"`)
			if err != nil {
				t.Fatal(path, table, err)
			}
			cols, _ := rows.Columns()
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					t.Fatal(path, table, err)
				}
				var b strings.Builder
				b.WriteString(table + ":")
				for _, v := range vals {
					if raw, ok := v.([]byte); ok {
						v = string(raw)
					}
					fmt.Fprintf(&b, " %v", v)
				}
				out[path] = append(out[path], b.String())
			}
			if err := rows.Close(); err != nil {
				t.Fatal(path, table, err)
			}
		}
		_ = db.Close()
	}
	return out
}
