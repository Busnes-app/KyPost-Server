//go:build linux

package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// On the shared layout every round trip to the database adds the network's delay to a request,
// and holds a connection meanwhile. The budgets are what each request needs today, with the
// session resets it causes; a request that needs more either lost a batch or reads twice.
func TestRequestRoundTrips(t *testing.T) {
	t.Setenv("KYPOST_STAFF_ORG_ID", sharedStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	e := sharedv2test.Setup(t)
	e.Serve(t)
	var trips atomic.Int64
	count := func(byte) { trips.Add(1) }
	dbbackend.SetURLsForTest(t, relayDatabase(t, e.RoleURL("kypost_system"), count), relayDatabase(t, e.RoleURL("kypost"), count))
	runSharedCell(t, e, func(d runDeps, deliver func(users.User, string), members []users.User) {
		paid := suitedir.Org{ID: "1a2b3c4d-0000-4000-8000-000000000001", Status: suitedir.OrgActive, Revision: 2, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "test-1"}
		if err := tenancy.ApplyOrg(t.Context(), d.tenancy, paid, time.Now(), tenancy.ExternalSend{State: "plan", PerHour: 30, Since: time.Now().Add(-30 * 24 * time.Hour).Unix()}); err != nil {
			t.Fatal(err)
		}
		for i := range 30 {
			deliver(members[0], fmt.Sprint("message ", i))
		}
		loadDNS(t, d.configDir)
		domain, err := sso.NewNativeDomainStore(d.configDir).Read()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mailmsg.SaveDomainRelay(t.Context(), filepath.Join(d.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"),
			mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: domain.Issuer, Host: "127.0.0.1", Port: acceptingRelay(t), Username: "operator", Password: "test-secret", SignRelay: true}); err != nil {
			t.Fatal(err)
		}
		srv := newAPIServer(d, nil)
		srv.Prepare()
		served := make(chan error, 1)
		go func() { served <- srv.Serve() }()
		defer func() {
			if err := errors.Join(srv.Shutdown(context.WithoutCancel(t.Context())), <-served); err != nil {
				t.Error(err)
			}
		}()
		ask := func(method, path, body string) (int, string) {
			t.Helper()
			for {
				req, _ := http.NewRequestWithContext(t.Context(), method, "http://127.0.0.1:"+os.Getenv("WEB_PORT")+path, strings.NewReader(body))
				req.AddCookie(&http.Cookie{Name: "kypost_session", Value: "token-u0"})
				req.Header.Set("X-CSRF-Token", "csrf")
				req.Header.Set("Content-Type", "application/json")
				res, err := http.DefaultClient.Do(req)
				if errors.Is(err, syscall.ECONNREFUSED) { // not listening yet
					time.Sleep(20 * time.Millisecond)
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				answer, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				return res.StatusCode, string(answer)
			}
		}
		do := func(method, path, body string) string {
			t.Helper()
			code, answer := ask(method, path, body)
			if code != http.StatusOK {
				t.Fatalf("%s %s: %d %s", method, path, code, answer)
			}
			return answer
		}
		// quiet waits until the request's work is over, what follows its answer included: every
		// connection has been back in its pool, reset, for 100 ms without a trip.
		quiet := func() int64 {
			t.Helper()
			n, since := trips.Load(), time.Now()
			for deadline := since.Add(30 * time.Second); time.Since(since) < 100*time.Millisecond; time.Sleep(time.Millisecond) {
				if now := trips.Load(); now != n || !dbbackend.PoolsIdleForTest() {
					n, since = now, time.Now()
				}
				if time.Now().After(deadline) {
					t.Fatal("the server never came to rest")
				}
			}
			return n
		}
		var inbox struct {
			ByTab map[string][]struct{ MessageID string }
		}
		do(http.MethodGet, "/api/auth/me", "") // the server is up
		// The first list opens the stores and reads every message, all of them together: it took
		// 136 round trips for 30 messages as for 60, and 196 with two for each message.
		before := quiet()
		if err := json.Unmarshal([]byte(do(http.MethodGet, "/api/inbox", "")), &inbox); err != nil {
			t.Fatal(err)
		}
		if took := quiet() - before; took > 150 {
			t.Errorf("the first inbox list takes %d round trips for 30 messages, more than 150", took)
		} else {
			t.Logf("the first inbox list: %d round trips", took)
		}
		var id string
		for _, tab := range inbox.ByTab {
			for _, m := range tab {
				id = m.MessageID
			}
		}
		for _, c := range []struct {
			name, method, path, body string
			budget                   int64
		}{
			{"the inbox list", http.MethodGet, "/api/inbox", "", 22},
			{"opening a message", http.MethodGet, "/api/mail/body?messageId=" + url.QueryEscape(id), "", 18},
			{"sending", http.MethodPost, "/api/mail/send", `{"to":"friend@example.org","subject":"hi","body":"hi","mode":"plain"}`, 245}, // with the delivery behind it: 226 to 241
		} {
			for range 12 { // every connection of the pools prepares the request's statements
				do(c.method, c.path, c.body)
			}
			var took []int64
			for range 5 {
				before := quiet()
				do(c.method, c.path, c.body)
				took = append(took, quiet()-before)
			}
			t.Logf("%s: %d round trips", c.name, took)
			// One of the five may have met a connection the pool opened meanwhile, with everything to prepare.
			slices.Sort(took)
			if took[3] > c.budget {
				t.Errorf("%s takes %d round trips, more than %d", c.name, took[3], c.budget)
			}
		}
		// What a request keeps ends with it: with every store and client warm, the very next
		// request sees a changed role, a disabled account and a sign-out.
		next := func(what string, want ...int) {
			t.Helper()
			for _, path := range []string{"/api/inbox", "/api/mail/body?messageId=" + url.QueryEscape(id)} {
				if code, answer := ask(http.MethodGet, path, ""); !slices.Contains(want, code) {
					t.Errorf("%s: %s answers %d %s, want %v", what, path, code, answer, want)
				}
			}
		}
		me := members[0].ID
		set := func(_ users.User, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		next("unchanged", http.StatusOK)
		role := func(role users.Role) { // as the directory sets it: the store allows an administrator in the staff org only
			t.Helper()
			u, err := d.users.Get(me)
			if err != nil {
				t.Fatal(err)
			}
			u.Role = role
			record, _ := json.Marshal(u)
			if _, err := e.Super.Exec(t.Context(), `UPDATE kypost_volumes.accounts SET record = $2 WHERE id = $1`, me, record); err != nil {
				t.Fatal(err)
			}
		}
		role(users.RoleAdmin)
		next("an administrator", http.StatusUnauthorized, http.StatusForbidden)
		role(users.RoleUser)
		next("a user again", http.StatusOK)
		set(d.users.SetPaused(me, true))
		next("paused", http.StatusUnauthorized, http.StatusForbidden)
		set(d.users.SetPaused(me, false))
		next("back", http.StatusOK)
		do(http.MethodPost, "/api/auth/logout", "")
		next("signed out", http.StatusUnauthorized)
	})
}

var testRoots sync.Once // SetFallbackRoots takes one call per process

// trustTestServers makes this process accept httptest's certificate, also on macOS.
func trustTestServers(t *testing.T, cert *x509.Certificate) {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	testRoots.Do(func() {
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		x509.SetFallbackRoots(roots)
	})
}

// acceptingRelay is an SMTP relay on this host that takes every message.
func acceptingRelay(t *testing.T) int {
	certified := httptest.NewTLSServer(nil)
	certified.Close()
	trustTestServers(t, certified.Certificate())
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certified.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.WriteString(conn, "220 relay\r\n")
				data := false
				for in := bufio.NewScanner(conn); in.Scan(); {
					answer := "250 ok"
					switch line := in.Text(); {
					case data && line != ".":
						continue
					case data:
						data = false
					case strings.HasPrefix(line, "EHLO"):
						answer = "250-relay\r\n250 AUTH PLAIN"
					case strings.HasPrefix(line, "AUTH"):
						answer = "235 ok"
					case line == "DATA":
						data, answer = true, "354 go on"
					case line == "QUIT":
						answer = "221 bye"
					}
					_, _ = io.WriteString(conn, answer+"\r\n")
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}
