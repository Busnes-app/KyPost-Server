//go:build linux

package app

import (
	"bufio"
	"bytes"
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
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// On the shared layout every round trip to the database adds the network's delay to a request,
// and holds a connection meanwhile. The budgets are what each request needs today, with the
// session resets it causes; a request that needs more either lost a batch or reads twice.
func TestRequestRoundTrips(t *testing.T) {
	t.Setenv("KYPOST_STAFF_ORG_ID", sharedStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	e := sharedv2test.Setup(t)
	e.Serve(t)
	// A connection prepares each statement the first time it runs it: a round trip that answers
	// ParseComplete (1) and runs nothing (no BindComplete, 2). One that was idle is asked whether it
	// still lives: an EmptyQueryResponse (I). Neither says anything about the request.
	var trips, prepares atomic.Int64
	count := func(_ byte, answered string) {
		if answered == "I" {
			return
		}
		if strings.Contains(answered, "1") && !strings.Contains(answered, "2") {
			prepares.Add(1)
		}
		trips.Add(1)
	}
	dbbackend.SetURLsForTest(t, relayDatabase(t, e.RoleURL("kypost_system"), count), relayDatabase(t, e.RoleURL("kypost"), count))
	runSharedCell(t, e, func(d runDeps, deliver func(users.User, string), members []users.User) {
		paid := suitedir.Org{ID: "1a2b3c4d-0000-4000-8000-000000000001", Status: suitedir.OrgActive, Revision: 2, Enabled: true, Quotas: json.RawMessage(`{"storage_bytes":1073741824}`), HomeRegion: "test-1", MemberSendPerHour: 60, MemberRecipientsPerDay: 1000}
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
		// uncharged lets the member send again: an account sends 30 messages an hour, fewer than
		// the test needs when many connections are cold.
		uncharged := func() {
			t.Helper()
			quiet()
			if _, err := e.Super.Exec(t.Context(), `DELETE FROM kypost_state.send_ledger WHERE user_id = $1`, members[0].ID); err != nil {
				t.Fatal(err)
			}
		}
		var inbox struct {
			ByTab map[string][]struct{ MessageID string }
		}
		do(http.MethodGet, "/api/auth/me", "") // the server is up
		// The first list opens the stores and reads every message, four with each query: it took
		// 142 round trips for 30 messages, and 196 with two for each message.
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
		sealed := sealedSend(t, e, d, members[0], members[2])
		const page = "/api/inbox?limit=500&bodies=0&preview=1&since=0&version="
		// measure runs each request and holds it to its budget and extra.
		measure := func(suffix string, extra int64) {
			t.Helper()
			for _, c := range []struct {
				name, method, path, body string
				budget                   int64
			}{
				{"the inbox list", http.MethodGet, "/api/inbox", "", 18},
				{"the unchanged inbox", http.MethodGet, page, "", 15},
				{"opening a message", http.MethodGet, "/api/mail/body?messageId=" + url.QueryEscape(id), "", 14},
				{"sending", http.MethodPost, "/api/mail/send", `{"to":"friend@example.org","subject":"hi","body":"hi","mode":"plain"}`, 204}, // with the delivery behind it: 194 to 200
				{"sending sealed to another organisation", http.MethodPost, "/api/mail/send-pgp", sealed, 304},                               // with the delivery behind it: 294 to 298
			} {
				c.name, c.budget = c.name+suffix, c.budget+extra
				uncharged()
				for range 12 { // most connections of the pools prepare the request's statements
					do(c.method, c.path, c.body)
				}
				if c.path == page {
					var list struct{ Version string }
					if err := json.Unmarshal([]byte(do(c.method, c.path, "")), &list); err != nil || list.Version == "" {
						t.Fatalf("the list names no version: %v", err)
					}
					c.path += list.Version
					if answer := strings.TrimSpace(do(c.method, c.path, "")); answer != `{"unchanged":true,"version":"`+list.Version+`"}` {
						t.Fatalf("nothing changed: %s", answer)
					}
				}
				// Only a request that met no connection with a statement yet to prepare counts: each
				// costs a trip, and a read its connection hasn't run before two more. Which
				// connections a request meets depends on how busy the machine is.
				var took, cold []int64
				for len(took) < 5 && len(cold) < 40 {
					uncharged()
					before, prepared := quiet(), prepares.Load()
					do(c.method, c.path, c.body)
					if n := quiet() - before; prepares.Load() == prepared {
						took = append(took, n)
					} else {
						cold = append(cold, n)
					}
				}
				t.Logf("%s: %d round trips, and %d while connections prepared statements", c.name, took, cold)
				if len(took) < 5 {
					t.Errorf("%s keeps preparing statements: does its SQL text differ each time?", c.name)
					continue
				}
				slices.Sort(took)
				if took[2] > c.budget {
					t.Errorf("%s takes %d round trips, more than %d", c.name, took[2], c.budget)
				}
			}
		}
		// A send that holds the domain fence reads before callers that hold nothing.
		var fences, beside, behind atomic.Int32
		vol.WatchFencesForTest(t, func(name string, held bool) {
			if name == vol.FenceNativeDomains && held {
				fences.Add(1)
			} else if name == vol.FenceNativeDomains {
				fences.Add(-1)
			}
		})
		dbbackend.WatchBorrowsForTest(t, func(_ context.Context, first bool) {
			if fences.Load() == 0 {
				return
			}
			stack := debug.Stack()
			if !bytes.Contains(stack, []byte("NativeOutbound.withAuthority")) {
				return // others may borrow meanwhile
			}
			if beside.Add(1); !first && behind.Add(1) == 1 {
				t.Logf("waits behind others beside the domain fence:\n%s", stack)
			}
		})
		measure("", 0)
		// A member with masked addresses: their table is one more read wherever the settings are.
		moveMasked(t, members[0], config.MaskedAddress{Address: "calm.otter.qabcdef@example.test", State: "active", CreatedAt: 1})
		measure(" with masked addresses", 0)
		if beside.Load() == 0 || behind.Load() > 0 {
			t.Errorf("%d of %d reads beside the domain fence wait behind others", behind.Load(), beside.Load())
		} else {
			t.Logf("%d reads beside the domain fence", beside.Load())
		}
		// The version of a list stands for all of it: whatever the page shows, a change to it
		// answers with the whole list, once, and a request that never sent one is told of none.
		if answer := do(http.MethodGet, "/api/inbox?limit=500&bodies=0&preview=1&since=0", ""); strings.Contains(answer, `"version"`) || strings.Contains(answer, `"unchanged"`) {
			t.Errorf("an older client is answered %.200s", answer)
		}
		type list struct {
			Version   string
			Unchanged bool
			Tabs      []string
			ByTab     map[string][]struct{ MessageID, Subject, Status, WokenAt string }
		}
		version := ""
		poll := func() (l list, raw string) {
			t.Helper()
			raw = do(http.MethodGet, page+version, "")
			if err := json.Unmarshal([]byte(raw), &l); err != nil {
				t.Fatal(err)
			}
			return l, raw
		}
		settle := func(what string) {
			t.Helper()
			for range 5 {
				l, raw := poll()
				if l.Unchanged {
					return
				}
				if l.Version == "" {
					t.Fatalf("%s: a list without a version: %.300s", what, raw)
				}
				version = l.Version
			}
			t.Fatalf("%s: the list never settles", what)
		}
		settle("at first")
		// A list nobody asked to compare writes nothing either while the mailbox stays as it is.
		written := func() (revision int64) {
			t.Helper()
			if err := e.Super.QueryRow(t.Context(), `SELECT revision FROM kypost_volumes.documents WHERE path = 'users/' || $1 || '/mailcache.json'`, members[0].ID).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			return revision
		}
		before = written()
		for range 5 {
			do(http.MethodGet, page, "")
		}
		if after := written(); after != before {
			t.Errorf("five lists of the same mail wrote the list cache %d times", after-before)
		}
		// Recipients stored in another order, as before they had a fixed one: put right by the next
		// list, once.
		cache, err := mailcache.New(config.UserDir(config.StateDir(), members[0].ID))
		if err != nil {
			t.Fatal(err)
		}
		rows, _, err := cache.Snapshot("INBOX", 500)
		if err != nil {
			t.Fatal(err)
		}
		reordered := 0
		for i := range rows {
			cc := strings.Split(rows[i].CC, ", ")
			if slices.Reverse(cc); len(cc) > 1 {
				rows[i].CC, reordered = strings.Join(cc, ", "), reordered+1
			}
		}
		before = written()
		if err := cache.Upsert("INBOX", rows); err != nil || reordered == 0 || written() == before {
			t.Fatalf("%d rows with recipients in another order, %v", reordered, err)
		}
		settle("recipients in another order")
		before = written()
		for range 5 {
			do(http.MethodGet, page, "")
		}
		if after := written(); after != before {
			t.Errorf("after recipients in another order, five lists wrote the list cache %d times", after-before)
		}
		changed := func(what, shows string, change func()) {
			t.Helper()
			change()
			if l, raw := poll(); l.Unchanged || len(l.Tabs) == 0 || !strings.Contains(raw, shows) {
				t.Errorf("%s is not shown: %.600s", what, raw)
			}
			settle(what)
		}
		act := func(body string) func() {
			return func() {
				t.Helper()
				if answer := do(http.MethodPost, "/api/inbox/actions", body); !strings.Contains(answer, `"failed":[]`) {
					t.Fatal(answer)
				}
			}
		}
		of := func(id string) string { return `"messageIds":["` + id + `"]` }
		changed("new mail", "a late message", func() { deliver(members[0], "a late message") })
		changed("a read message", `"status":"read"`, act(`{"action":"read",`+of(id)+`}`))
		changed("a flag", `"tabs"`, act(`{"action":"flag",`+of(id)+`}`))
		changed("a label", `Holidays`, act(`{"action":"label","keyword":"Holidays",`+of(id)+`}`))
		changed("a new list of labels", `"Suppliers"`, func() {
			do(http.MethodPut, "/api/labels/preferences", `{"allowlist":["Suppliers"]}`)
		})
		changed("a contact", `"tabs"`, func() {
			book, err := contacts.New(config.UserDir(config.StateDir(), members[0].ID))
			if err == nil {
				_, err = book.Upsert(contacts.Contact{FormattedName: "A Friend"})
			}
			if err != nil {
				t.Fatal(err)
			}
		})
		// The tabs need the label settings and a verdict on a signature the address book: while
		// one can't be read, the list says so, though its revision is the same.
		for _, file := range []string{"config.yaml", "contacts.json"} {
			const document = `kypost_volumes.documents WHERE path = 'users/' || $1 || '/' || $2`
			var kept []byte
			if err := e.Super.QueryRow(t.Context(), `SELECT body FROM `+document, members[0].ID, file).Scan(&kept); err != nil {
				t.Fatal(file, err)
			}
			write := func(body []byte) {
				t.Helper()
				if done, err := e.Super.Exec(t.Context(), strings.Replace(`UPDATE `+document, " WHERE", " SET body = $3 WHERE", 1), members[0].ID, file, body); err != nil || done.RowsAffected() != 1 {
					t.Fatal(file, done, err)
				}
			}
			write([]byte("unreadable"))
			if l, raw := poll(); l.Unchanged || l.Version != "" || len(l.Tabs) == 0 {
				t.Errorf("without %s: %.300s", file, raw)
			}
			write(kept)
			settle(file + " is back")
		}
		box, err := state.OpenShared(t.Context(), members[0].OrgID, members[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		defer box.Close()
		numeric := id[strings.LastIndex(id, ":")+1:]
		changed("a snooze that woke", `"wokenAt":"2026-06-01T10:00:00Z"`, func() {
			if err := errors.Join(box.Snooze("snoozed-1", 1), box.MarkWoken("snoozed-1", numeric, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC).Unix())); err != nil {
				t.Fatal(err)
			}
		})
		version = ""
		full, _ := poll()
		late := ""
		for _, mails := range full.ByTab {
			for _, m := range mails {
				if m.Subject == "a late message" {
					late = m.MessageID
				}
			}
		}
		settle("before the last change")
		changed("a message gone", `"tabs"`, act(`{"action":"archive",`+of(late)+`}`))
		// Whatever cursor a page kept, it gets the whole list with the version, never a delta.
		answer := do(http.MethodGet, strings.Replace(page, "since=0", "since=999999", 1), "")
		if err := json.Unmarshal([]byte(answer), &full); err != nil || full.Version == "" || !strings.Contains(answer, `"delta":false`) || !strings.Contains(answer, `"cursor":0`) || !strings.Contains(answer, id) {
			t.Errorf("with an old cursor (%v): %.600s", err, answer)
		}
		// Another request, another list: a version belongs to the one it was given for.
		for _, other := range []string{"/api/inbox?limit=100&bodies=0&preview=1&since=0&version=", "/api/inbox?limit=500&preview=1&since=0&version=", "/api/inbox?limit=500&bodies=0&since=0&version=", page + version + "x&unused="} {
			if answer := do(http.MethodGet, other+version, ""); strings.Contains(answer, `"unchanged"`) {
				t.Errorf("%s: %s", other, answer)
			}
		}
		if answer := do(http.MethodGet, page+version+"&mailbox=Archive", ""); strings.Contains(answer, `"unchanged"`) {
			t.Errorf("another folder: %s", answer)
		}
		// What a request keeps ends with it: with every store and client warm, the very next
		// request sees a changed role, a disabled account and a sign-out.
		next := func(what string, want ...int) {
			t.Helper()
			for _, path := range []string{"/api/inbox", page + version, "/api/mail/body?messageId=" + url.QueryEscape(id)} {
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

// sealedSend gives from and to keys and their organisations storage, and is a message the web
// app sealed for to, with the copy for Sent.
func sealedSend(t *testing.T, e *sharedv2test.Env, d runDeps, from, to users.User) string {
	t.Helper()
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	address := func(u users.User) string { return u.Username + "@example.test" }
	keys := map[string]string{}
	for _, u := range []users.User{from, to} {
		_, err := e.Super.Exec(t.Context(), `INSERT INTO kypost_tenancy.org_storage (org_id, seq, used_bytes, ceiling_bytes, pool_bytes, expires_at) VALUES ($1, 1, 0, 1073741824, 1073741824, $2)
			ON CONFLICT (org_id) DO UPDATE SET ceiling_bytes = excluded.ceiling_bytes, pool_bytes = excluded.pool_bytes, expires_at = excluded.expires_at`, u.OrgID, time.Now().Add(time.Hour).Unix())
		ck(err)
		id, err := pgpmailtest.GenerateIdentity(u.Username, address(u))
		ck(err)
		v4, err := pgpmail.InspectPublicKey(id.ArmoredPublicKey)
		ck(err)
		u, err = d.users.SetPGPIdentityClientProtected(u.ID, v4.Fingerprint, v4.KeyID, v4.ArmoredPublicKey, `{"v":2}`, "generated", "now", nil)
		ck(err)
		armored, err := pgpmailtest.GenerateV6PublicKey(u.Username, address(u), true)
		ck(err)
		v6, err := pgpmail.InspectPQCKey(armored)
		ck(err)
		_, err = d.users.CommitPGPKeyring(t.Context(), u.ID, users.PGPKeyringUpdate{ExpectedRevision: u.PGPRevision, MaterialGeneration: 1,
			PrimaryFingerprints: []string{u.PGPFingerprint, v6.Fingerprint}, KeyFingerprints: append(v4.KeyFingerprints, v6.KeyFingerprints...),
			PublicKey: u.PGPPublicKey, PublicKeyV6: armored, PasswordEnvelope: `{"v":2}`, RecoveryEnvelope: `{"v":2}`, Source: "generated"})
		ck(err)
		keys[u.ID] = armored
	}
	seal := func(key string) string {
		wire, err := pgpmail.EncryptMIME(mailmsg.Message{From: address(from), To: []string{address(to)}, Subject: "inside", Body: "inside"}.Build(), []string{key}, nil)
		ck(err)
		payload, err := pgpmail.ExtractPGPMIMEEncryptedPayload(wire)
		ck(err)
		const b = "kypost-pgp-boundary-070707070707070707070707" // as the web app writes it
		return "From: " + address(from) + "\r\nTo: " + address(to) + "\r\nSubject: " + pgpmail.OuterPlaceholderSubject + "\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=" + b + "\r\n\r\n--" + b + "\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--" + b +
			"\r\nContent-Type: application/octet-stream\r\n\r\n" + payload + "\r\n--" + b + "--\r\n"
	}
	body, err := json.Marshal(map[string]any{"to": []string{address(to)}, "mode": "plain", "sentCopy": seal(keys[from.ID]), "sentCopyEncrypted": true, "materialGeneration": 1,
		"deliveries": []map[string]any{{"recipients": []string{address(to)}, "ciphertext": seal(keys[to.ID])}}})
	ck(err)
	return string(body)
}

// moveMasked gives m masked addresses in their table, as a first creation does.
func moveMasked(t *testing.T, m users.User, list ...config.MaskedAddress) {
	t.Helper()
	st, save, err := config.LoadUserSettingsForSave(filepath.Join(config.UserDir(config.ConfigDir(), m.ID), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	box, err := state.OpenShared(t.Context(), m.OrgID, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if st.MarkMaskedInTable() {
		err = save(st)
	}
	if err = errors.Join(err, box.MoveMaskedAddresses(t.Context(), list)); err != nil {
		t.Fatal(err)
	}
}
