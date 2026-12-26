package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The other tests run on busy machines and are not about time.
var shippedSyncWork, shippedSyncAnswer = syncWorkTime, syncAnswerTime

func init() { syncWorkTime, syncAnswerTime = time.Minute, 2*time.Minute }

func TestSyncAnswerComesBeforeTheSenderGivesUp(t *testing.T) {
	const senderWaits = 5 * time.Second
	if syncFenceBudget >= shippedSyncWork || shippedSyncWork >= shippedSyncAnswer || shippedSyncAnswer > senderWaits-time.Second {
		t.Fatal(syncFenceBudget, shippedSyncWork, shippedSyncAnswer)
	}
}

func hostedSyncServer(t *testing.T) *Server {
	t.Helper()
	fx, _ := newOrgFixture(t)
	mountServerDocuments(t, fx.srv)
	fx.srv.nativeMail = false // the account is written with the event, not by the worker afterwards
	return fx.srv
}

func wantRetry(t *testing.T, what string, w interface{ Result() *http.Response }) {
	t.Helper()
	if r := w.Result(); r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Fatalf("%s: %d, Retry-After %q; want a 503 that says when", what, r.StatusCode, r.Header.Get("Retry-After"))
	}
}

// syncChanges are the events of one person that write something, each with the state it leaves.
var syncChanges = []struct {
	name      string
	eventType string
	before    []bool // the person's earlier events: active or not
	active    bool
}{
	{"created", "user.created", nil, true},
	{"back again", "user.updated", []bool{true, false}, true},
	{"disabled", "user.updated", []bool{true}, false},
	{"password reset", "user.mfa_reset", []bool{true}, true},
}

// settledSync sends the event again, then a late old one, and checks the state after each.
func settledSync(t *testing.T, srv *Server, what, eventType, id, sub string, revision int, active bool) {
	t.Helper()
	issuer := srv.ssoStore.Load().IssuerURL
	check := func(step string) {
		t.Helper()
		d, known, err := srv.ssoLifecycle.Directory(issuer, sub)
		if err != nil || !known || d.Revision != int64(revision) || d.Active != active {
			t.Fatalf("%s, %s: directory %+v %v %v", what, step, d, known, err)
		}
		if u, err := srv.users.GetBySSOSubIssuer(issuer, sub); err != nil || u.Active != active || u.OrgID != orgA {
			t.Fatalf("%s, %s: account active=%v org=%q %v", what, step, u.Active, u.OrgID, err)
		}
	}
	for range 2 {
		if w := postDirectory(t, srv, testSyncKey, eventType, id, revision, orgUser(sub, orgA, active)); w.Code != http.StatusOK {
			t.Fatalf("%s, sent again: %d %s", what, w.Code, w.Body)
		}
		check("sent again")
	}
	if revision > 1 {
		if w := postDirectory(t, srv, testSyncKey, "user.updated", id+"-late", revision-1, orgUser(sub, orgA, !active)); w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s, an old event: %d %s", what, w.Code, w.Body)
		}
		check("after an old event")
	}
}

// TestDirectoryEventSurvivesEveryLostCommit breaks the connection at each COMMIT of an event in
// turn, carried out or not. The answer is never a 500, and the same event sent again ends in
// the state it asks for: that is why a commit without an answer needs no answer of its own.
func TestDirectoryEventSurvivesEveryLostCommit(t *testing.T) {
	dbbackend.RequirePostgres(t)
	lose, lost := dbbackend.LoseCommitForTest(t)
	srv := hostedSyncServer(t)
	for _, c := range syncChanges {
		for _, landed := range []bool{true, false} {
			for n := int32(0); ; n++ {
				sub := fmt.Sprintf("lost-%s-%v-%d", strings.ReplaceAll(c.name, " ", "-"), landed, n)
				for i, active := range c.before {
					directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprintf("%s-%d", sub, i), i+1, orgUser(sub, orgA, active)))
				}
				revision, id := len(c.before)+1, sub+"-event"
				lose(n, landed)
				w := postDirectory(t, srv, testSyncKey, c.eventType, id, revision, orgUser(sub, orgA, c.active))
				hit := lost()
				what := fmt.Sprintf("%s, commit %d lost, carried out %v", c.name, n+1, landed)
				if w.Code != http.StatusOK { // a clean-up that failed is left to the sweeper
					wantRetry(t, what, w)
				}
				settledSync(t, srv, what, c.eventType, id, sub, revision, c.active)
				if !hit {
					if n == 0 {
						t.Fatal(c.name, "commits nothing")
					}
					t.Logf("%s: %d commits", c.name, n)
					break
				}
			}
		}
	}
}

// TestDirectoryEventAnswersARefusedWriteWith503 lets the database refuse each table an event
// writes or reads.
func TestDirectoryEventAnswersARefusedWriteWith503(t *testing.T) {
	dbbackend.RequirePostgres(t)
	srv := hostedSyncServer(t)
	onStore := func(path, statement string) {
		t.Helper()
		schema, _, err := dbbackend.SchemaName(path)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := dbbackend.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec(`SET LOCAL search_path TO ` + dbbackend.QuoteIdent(schema)); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(statement); err != nil {
			t.Fatal(statement, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	volumes, authority, orgs := filepath.Join(srv.stateDir, "volumes.db"), filepath.Join(srv.configDir, sso.NativeAuthorityFile), filepath.Join(srv.stateDir, "tenancy.db")
	for _, c := range []struct{ store, table string }{
		{orgs, "orgs"}, {orgs, "subject_orgs"}, {orgs, "user_orgs"}, {volumes, "accounts"}, {authority, "directory"}, {authority, "directory_events"},
	} {
		sub := "refused-" + c.table
		onStore(c.store, `ALTER TABLE `+c.table+` RENAME TO away`)
		w := postDirectory(t, srv, testSyncKey, "user.created", sub, 1, orgUser(sub, orgA, true))
		onStore(c.store, `ALTER TABLE away RENAME TO `+c.table)
		wantRetry(t, c.table, w)
		settledSync(t, srv, c.table, "user.created", sub, sub, 1, true)
	}
}

// TestDirectoryEventAnswersWhileAStepIsStuck: a step that takes no context waits for the
// database. The sender hears in time, nothing newer overtakes the step, and once the database
// answers again the event can be sent again.
func TestDirectoryEventAnswersWhileAStepIsStuck(t *testing.T) {
	dbbackend.RequirePostgres(t)
	srv := hostedSyncServer(t)
	const sub = "stuck"
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "stuck-1", 1, orgUser(sub, orgA, true)))
	schema, _, err := dbbackend.SchemaName(filepath.Join(srv.stateDir, "volumes.db"))
	if err != nil {
		t.Fatal(err)
	}
	held, err := dbbackend.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback() }()
	if _, err := held.Exec(`LOCK TABLE ` + dbbackend.QuoteIdent(schema) + `.accounts IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	oldWork, oldAnswer := syncWorkTime, syncAnswerTime
	syncWorkTime, syncAnswerTime = 300*time.Millisecond, 600*time.Millisecond
	setSyncFenceBudgetForTest(t, 200*time.Millisecond)
	t.Cleanup(func() { syncWorkTime, syncAnswerTime = oldWork, oldAnswer })
	for i, active := range []bool{false, true} { // the second is newer, and the first still holds the lock
		at := time.Now()
		w := postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprintf("stuck-%d", i+2), i+2, orgUser(sub, orgA, active))
		wantRetry(t, "stuck", w)
		if took := time.Since(at); took > 2*time.Second {
			t.Fatal("answered after", took)
		}
	}
	_ = held.Rollback()
	syncWorkTime, syncAnswerTime = oldWork, oldAnswer
	for try := 0; ; try++ { // until the stuck step has ended
		w := postDirectory(t, srv, testSyncKey, "user.updated", "stuck-3", 3, orgUser(sub, orgA, true))
		if w.Code == http.StatusOK {
			break
		}
		wantRetry(t, "still stuck", w)
		if try == 50 {
			t.Fatal("never let go")
		}
		time.Sleep(200 * time.Millisecond)
	}
	settledSync(t, srv, "stuck", "user.updated", "stuck-3", sub, 3, true)
}

// TestNewerDirectoryEventWaitsForTheOldStep: a sender that heard 503 may send something newer
// at once, to any replica. While the old event's step still runs, the newer one waits or hears
// 503, and nothing of it is written, so the old step can't end after it and undo it.
func TestNewerDirectoryEventWaitsForTheOldStep(t *testing.T) {
	run := func(t *testing.T, srv, other *Server) {
		const sub = "overtake"
		for i, active := range []bool{true, false} {
			directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", fmt.Sprintf("overtake-%d", i+1), i+1, orgUser(sub, orgA, active)))
		}
		oldWork, oldAnswer := syncWorkTime, syncAnswerTime
		syncWorkTime, syncAnswerTime = 300*time.Millisecond, 600*time.Millisecond
		setSyncFenceBudgetForTest(t, 200*time.Millisecond)
		blocked, goOn, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var first atomic.Bool
		activationCleanupHook = func() error {
			if first.CompareAndSwap(false, true) {
				close(blocked)
				<-goOn
				defer close(ended)
			}
			return nil
		}
		letGo := sync.OnceFunc(func() { close(goOn) })
		t.Cleanup(func() {
			letGo()
			<-ended
			activationCleanupHook, syncWorkTime, syncAnswerTime = nil, oldWork, oldAnswer
		})
		wantRetry(t, "the old event", postDirectory(t, srv, testSyncKey, "user.updated", "overtake-3", 3, orgUser(sub, orgA, true)))
		<-blocked
		newer := func(s *Server) *httptest.ResponseRecorder {
			return postDirectory(t, s, testSyncKey, "user.updated", "overtake-4", 4, orgUser(sub, orgA, false))
		}
		for range 2 {
			for _, s := range []*Server{srv, other} {
				wantRetry(t, "the newer event", newer(s))
				if d, _, err := srv.ssoLifecycle.Directory(srv.ssoStore.Load().IssuerURL, sub); err != nil || d.Revision != 2 {
					t.Fatalf("overtaken: %+v %v", d, err)
				}
			}
		}
		letGo()
		for try := 0; ; try++ {
			w := newer(other)
			if w.Code == http.StatusOK {
				break
			}
			wantRetry(t, "the old step has just ended", w)
			if try == 50 {
				t.Fatal("never let go")
			}
		}
		syncWorkTime, syncAnswerTime = oldWork, oldAnswer
		settledSync(t, srv, "the newer event", "user.updated", "overtake-4", sub, 4, false)
	}
	t.Run("files", func(t *testing.T) {
		fx, _ := newOrgFixture(t)
		fx.srv.nativeMail = false
		run(t, fx.srv, erasureReplica(t, fx.srv))
	})
	t.Run("tables", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		srv := hostedSyncServer(t)
		run(t, srv, erasureReplica(t, srv))
	})
}

// TestLateDirectoryEventAfterAnErasure: the sender may deliver an old "created" or an update
// after user.erased. Whatever its revision, and whether this server ever knew the person or
// not, it brings back no account and no mailbox: before the purge has run, after it, and after
// a restore.
func TestLateDirectoryEventAfterAnErasure(t *testing.T) {
	run := func(t *testing.T, tables bool) {
		px := newPurgeFixture(t)
		srv := px.srv
		if tables {
			mountServerDocuments(t, srv)
		}
		issuer := srv.ssoStore.Load().IssuerURL
		for _, sub := range []string{"member-a2", "never-here"} {
			erase := func() {
				t.Helper()
				directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.erased", "erase-"+sub, 5, orgUser(sub, orgA, false)))
			}
			nothing := func(what string) {
				t.Helper()
				if _, err := srv.users.GetBySSOSub(sub); !errors.Is(err, users.ErrNotFound) {
					t.Fatalf("%s, %s: an account: %v", sub, what, err)
				}
				// A purge keeps the ID of the primary mailbox it emptied, disabled and without an address.
				a, found, err := srv.ssoLifecycle.NativeAssignment(issuer, sub)
				if err != nil || found && (sub == "never-here" || a.DesiredActive || a.Address != "") {
					t.Fatalf("%s, %s: a mailbox: %+v %v %v", sub, what, a, found, err)
				}
				if _, err := os.Lstat(filepath.Join(a.Dir(srv.stateDir), "mailbox")); found && !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s, %s: files: %v", sub, what, err)
				}
				addresses, err := srv.ssoLifecycle.NativeAddresses()
				if _, found := addresses[sub+"@example.test"]; err != nil || found {
					t.Fatalf("%s, %s: an address: %v %v", sub, what, found, err)
				}
				for _, table := range []string{"user_orgs", "org_purge_members"} {
					var n int
					if err := px.db.QueryRow(`SELECT count(*) FROM ` + table + ` WHERE org_id = '` + orgA + `'`).Scan(&n); err != nil {
						t.Fatal(err)
					}
					if want := map[string]int{"user_orgs": 1}[table]; n != want { // member-a stays
						t.Fatalf("%s, %s: %d rows in %s, want %d", sub, what, n, table, want)
					}
				}
			}
			late := func(what string, check func(string)) {
				t.Helper()
				for i, c := range []struct {
					event    string
					revision int
				}{{"user.created", 1}, {"user.updated", 4}, {"user.updated", 5}, {"user.created", 9}, {"user.updated", 10}} {
					step := fmt.Sprintf("%s, %s at %d", what, c.event, c.revision)
					w := postDirectory(t, srv, testSyncKey, c.event, fmt.Sprintf("late-%s-%s-%d", sub, what, i), c.revision, orgUser(sub, orgA, true))
					if w.Code != http.StatusOK && w.Code != http.StatusUnprocessableEntity {
						t.Fatalf("%s, %s: %d %s", sub, step, w.Code, w.Body)
					}
					_ = srv.reconcileNativeSubject(t.Context(), issuer, sub) // what the worker does
					check(step)
				}
			}
			erase()
			late("before the purge", func(what string) {
				if u, err := srv.users.GetBySSOSub(sub); err == nil && u.Active || err != nil && !errors.Is(err, users.ErrNotFound) {
					t.Fatalf("%s, %s: active=%v %v", sub, what, u.Active, err)
				}
				if a, found, err := srv.ssoLifecycle.NativeAssignment(issuer, sub); err != nil || found && sub == "never-here" {
					t.Fatalf("%s, %s: a mailbox: %+v %v", sub, what, a, err)
				}
			})
			if err := srv.runPurges(t.Context(), time.Now()); err != nil {
				t.Fatal(err)
			}
			nothing("purged")
			late("after the purge", nothing)
			// A restore forgets that the purge has finished. The person's own entry still knows the
			// revision of the erasure, or a later one, and refuses everything from before it.
			if err := tenancy.ForgetRestored(t.Context(), px.db); err != nil {
				t.Fatal(err)
			}
			if gone, err := tenancy.Purged(t.Context(), px.db, orgA, sub); err != nil || gone {
				t.Fatal("the restore kept the purge record", err)
			}
			setOrg(t, px.db, orgA, "active", true, `{}`)
			for i, event := range []string{"user.created", "user.updated"} {
				w := postDirectory(t, srv, testSyncKey, event, fmt.Sprintf("restored-%s-%d", sub, i), 1+3*i, orgUser(sub, orgA, true))
				if w.Code != http.StatusUnprocessableEntity {
					t.Fatalf("%s, restored: %d %s", sub, w.Code, w.Body)
				}
				_ = srv.reconcileNativeSubject(t.Context(), issuer, sub)
				nothing("restored, " + event)
			}
		}
	}
	t.Run("files", func(t *testing.T) { run(t, false) })
	t.Run("tables", func(t *testing.T) {
		dbbackend.RequirePostgres(t)
		run(t, true)
	})
}

// TestDirectoryEventCutOffIsSentAgain: the connection ends after half of the body. That says
// nothing about the event, so the answer is a 503: a 400 would refuse a removal for good.
func TestDirectoryEventCutOffIsSentAgain(t *testing.T) {
	srv := newDirectoryTestServer(t)
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.created", "cut-1", 1, scimUser("cut", "cut", true)))
	ts := httptest.NewServer(http.HandlerFunc(srv.handleSyncWebhook))
	defer ts.Close()
	gone := scimUser("cut", "cut", false)
	gone["meta"] = map[string]any{"version": `W/"2"`}
	body, err := json.Marshal(gone)
	if err != nil {
		t.Fatal(err)
	}
	send := func(body, sent []byte) *http.Response {
		t.Helper()
		h, err := syncauth.Sign([]byte(testSyncKey), time.Now().UTC(), "user.updated", "cut-2", body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, ts.URL+"/api/sync/webhook", nil)
		h.Apply(req)
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		fmt.Fprintf(conn, "POST /api/sync/webhook HTTP/1.1\r\nHost: mail.test\r\nContent-Length: %d\r\n", len(body))
		_ = req.Header.Write(conn)
		_, _ = conn.Write(append([]byte("\r\n"), sent...))
		if len(sent) < len(body) {
			_ = conn.(*net.TCPConn).CloseWrite()
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := send(body, body[:len(body)/2]); res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Fatalf("half a body: %d, Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if u, err := srv.users.GetBySSOSub("cut"); err != nil || !u.Active {
		t.Fatal("half an event was applied", err)
	}
	if res := send(body, body); res.StatusCode != http.StatusOK {
		t.Fatal("the whole event", res.StatusCode)
	}
	if u, err := srv.users.GetBySSOSub("cut"); err != nil || u.Active {
		t.Fatal("still active", err)
	}
	large := bytes.Repeat([]byte("x"), maxSyncEventBytes+1)
	if res := send(large, large); res.StatusCode != http.StatusBadRequest {
		t.Fatal("too large", res.StatusCode)
	}
}

// TestDirectoryEventLogNamesNobody: the log has the cause of a failure, but nothing about the
// person that the cause quotes.
func TestDirectoryEventLogNamesNobody(t *testing.T) {
	fx, logs := newOrgFixture(t)
	srv := fx.srv
	const sub = "member-a2"
	person := func(active bool) map[string]any {
		u := orgUser(sub, orgA, active)
		u["displayName"] = "Anna Kern"
		return u
	}
	quoting := errors.New(`disk full while reading {"userName":"u_member-a2","displayName":"Anna Kern","mail":["member-a2@example.test","other@elsewhere.test"]}`)
	check := func(id string, w *httptest.ResponseRecorder) {
		t.Helper()
		wantRetry(t, id, w)
		line := ""
		for l := range strings.Lines(logs.take()) {
			if strings.Contains(l, id) && strings.Contains(l, "disk full") {
				line = l
			}
		}
		if !strings.Contains(line, "[removed]") {
			t.Errorf("%s: the log lacks the cause: %q", id, line)
		}
		for _, private := range []string{"u_member-a2", "Anna", "Kern", "example.test", "elsewhere"} {
			if strings.Contains(line, private) || strings.Contains(w.Body.String(), private) {
				t.Errorf("%s: %q got out: %s %s", id, private, line, w.Body)
			}
		}
	}
	directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "quote-1", 2, person(false)))
	activationCleanupHook = func() error { return quoting }
	t.Cleanup(func() { activationCleanupHook, eraseAfterPurgeHook = nil, nil })
	check("quote-2", postDirectory(t, srv, testSyncKey, "user.updated", "quote-2", 3, person(true)))
	eraseAfterPurgeHook = func() error { return quoting }
	check("quote-3", postDirectory(t, srv, testSyncKey, "user.erased", "quote-3", 4, person(false)))
}
