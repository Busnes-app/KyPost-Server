//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A hosted cell's api, sweepers, mail runtime and daemon run on the shared_v2 layout with
// its two database roles: accounts are provisioned, their mail is read over HTTP, one
// organization's members see only their own, and nothing in the logs says that a query was
// refused or that code still asks for a database of its own.
func TestServedSharedLayoutRunsACell(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfgDir, stateDir, secretDir := os.Getenv("CONFIG_DIR"), os.Getenv("STATE_DIR"), os.Getenv("SECRET_DIR")
	t.Setenv("LOG_DIR", filepath.Join(t.TempDir(), "log"))
	t.Setenv("KYPOST_BIND", "127.0.0.1")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	port := freeTCPPort(t)
	t.Setenv("WEB_PORT", strconv.Itoa(port))
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	provisionTableKeys(t, secretDir)
	release, err := startDocuments(ctx, cfgDir, stateDir, secretDir, config.TenancyMulti)
	ck(err)
	defer release()
	cfg := config.Default()
	cfg.Scan.IntervalSeconds = 2
	ck(config.Save(filepath.Join(cfgDir, "config.yaml"), cfg))
	accounts, err := users.OpenExisting(ctx, cfgDir)
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	defer st.Close()
	td, err := tenancy.Open(stateDir, true)
	ck(err)
	defer td.Close()
	reported := make(chan struct{}, 100)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/suite/email-domains":
			_, _ = io.WriteString(w, `{"domains":["example.test"]}`)
		case "/api/suite/orgs":
			_, _ = io.WriteString(w, `{"orgs":[]}`)
		case "/api/suite/storage":
			var body struct{ Reports []tenancy.StorageReport }
			_ = json.NewDecoder(r.Body).Decode(&body)
			results := make([]tenancy.StorageResult, 0, len(body.Reports))
			for _, x := range body.Reports {
				results = append(results, tenancy.StorageResult{OrgID: x.OrgID, Result: "ok", Seq: x.Seq, CeilingBytes: 1 << 30, TTLSeconds: 900, PoolBytes: 1 << 40})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			reported <- struct{}{}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	stub := newNativeDomains
	newNativeDomains = func(dir string) *sso.NativeDomainStore {
		s := stub(dir)
		s.SetLookupForTest(func(context.Context, string) ([]string, error) {
			d, err := s.Read()
			return []string{d.RecordValue()}, err
		})
		return s
	}
	defer func() { newNativeDomains = stub }()
	ck(sso.NewStoreWithState(cfgDir, stateDir).Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "receiving-suite-secret-32-bytes!!"}))
	domains := newNativeDomains(cfgDir)
	_, err = domains.Configure(ctx, "example.test", idp.URL)
	ck(err)
	life := sso.NewLifecycleStore(cfgDir)
	limits := mailbox.Limits{MessageBytes: 5 << 20, PayloadBytes: 32 << 20, Records: 10000}
	defer mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	})()
	epoch, err := st.SSOEpoch(ctx)
	ck(err)
	deliver := func(u users.User, subject string) {
		t.Helper()
		a, err := life.AdmitNativeMailbox(ctx, stateDir, idp.URL, u.ID, u.ID, accounts)
		ck(err)
		box, err := mailbox.OpenExisting(filepath.Join(a.Dir(stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		ck(err)
		_, err = box.Import(ctx, mailbox.Receipt{Gateway: "gw", Delivery: "d-" + subject, Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
			strings.NewReader("From: a@example.org\r\nTo: "+a.Address+"\r\nSubject: "+subject+"\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nhello\r\n"))
		ck(err)
		_ = box.Close()
	}
	var members []users.User
	for i, org := range []string{"1a2b3c4d-0000-4000-8000-000000000001", "1a2b3c4d-0000-4000-8000-000000000001", "1a2b3c4d-0000-4000-8000-000000000002"} {
		ck(tenancy.ApplyOrg(ctx, td, suitedir.Org{ID: org, Status: suitedir.OrgActive, Revision: 1, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "test-1"}, time.Now()))
		sub := fmt.Sprintf("u%d", i)
		raw := []byte(fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":true,"emails":[{"value":"%s@signin.test","type":"work","primary":true},{"value":"%s@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"1\""}}`, sub, sub, sub, sub, sub))
		var res sso.DirectoryUser
		ck(json.Unmarshal(raw, &res))
		ev := syncauth.Event{ID: "c-" + sub, Type: "user.created", At: time.Now()}
		_, err = life.ApplyDirectoryUser(idp.URL, ev, res, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil })
		ck(err)
		ck(tenancy.BindSubject(ctx, td, idp.URL, sub, org))
		u, err := life.AllocateNativeAccount(ctx, stateDir, idp.URL, sub, domains, accounts, limits, org)
		ck(err)
		ck(tenancy.BindUserAccount(ctx, td, stateDir, u.ID, org, "staff"))
		deliver(u, "for "+sub)
		data, _ := json.Marshal(api.Session{UserID: u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), CSRFToken: "csrf", CredentialGeneration: u.CredentialGeneration, SSOEpoch: epoch, CeilingVersion: 1})
		sum := sha256.Sum256([]byte("token-" + sub))
		_, err = e.Super.Exec(ctx, `INSERT INTO kypost_state.sessions (token_hash, user_id, data, expires_at) VALUES ($1, $2, $3, $4)`, hex.EncodeToString(sum[:]), u.ID, string(data), time.Now().Add(time.Hour).UnixMilli())
		ck(err)
		members = append(members, u)
	}

	logs := &syncBuffer{}
	logger, err := logging.NewWithOutput(logs)
	ck(err)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	defer slog.SetDefault(previous)
	d := runDeps{nativeMail: true, aiSortingOffCause: config.AIOffSetting, cfg: cfg, configDir: cfgDir, stateDir: stateDir, logger: logger, store: st, users: accounts, health: health.NewService(), tenancy: td, staffOrg: "staff", cells: []string{"test-1"}}
	var running sync.WaitGroup
	var backups sync.WaitGroup
	running.Go(func() {
		if err := runServer(ctx, d); err != nil {
			t.Errorf("the api: %v", err)
		}
	})
	running.Go(func() {
		if err := runDaemonRole(ctx, d, &backups); err != nil && ctx.Err() == nil {
			t.Errorf("the daemon: %v", err)
		}
	})
	defer func() {
		cancel()
		running.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()

	get := func(token, path string) (int, string) {
		t.Helper()
		var res *http.Response
		for range 100 {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
			req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
			var err error
			if res, err = http.DefaultClient.Do(req); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if res == nil {
			t.Fatal("the api does not answer")
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	for i := range members {
		token := fmt.Sprintf("token-u%d", i)
		for _, path := range []string{"/api/auth/me", "/api/inbox", "/api/inbox/folders", "/api/mailboxes", "/api/mail/search?q=hello", "/api/labels",
			"/api/decisions", "/api/notifications/preferences", "/api/notifications/native/devices", "/api/mail/junk-senders",
			"/api/mail/signatures", "/api/mail/out-of-office", "/api/inbox/conversations"} {
			status, body := get(token, path)
			if status != http.StatusOK {
				t.Errorf("u%d %s: %d %s", i, path, status, body)
			}
			if path == "/api/inbox" && (!strings.Contains(body, fmt.Sprintf("for u%d", i)) || strings.Count(body, "for u") != strings.Count(body, fmt.Sprintf("for u%d", i))) {
				t.Errorf("u%d's inbox: %s", i, body)
			}
		}
	}
	if status, _ := get("another", "/api/inbox"); status != http.StatusUnauthorized {
		t.Errorf("an unknown session: %d", status)
	}
	// The wake loop settles every mailbox, passes the one new mail lands in, and passes one
	// whose account changed though nothing in the mailbox did.
	within := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); !done(); time.Sleep(200 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within a minute", what)
			}
		}
	}
	settled := func() bool {
		return e.Int(t, `SELECT count(*) FROM kypost_mail.mailbox_dirty WHERE dirty_seq > settled_seq`) == 0
	}
	processed := func() int64 { return e.Int(t, `SELECT count(*) FROM kypost_user_state.processed`) }
	within("the mail from before the start", func() bool { return settled() && processed() == 3 })
	deliver(members[1], "later")
	within("new mail", func() bool { return settled() && processed() == 4 })
	ck(config.UpdateUserSettings(config.UserSettingsPath(cfgDir, members[2].ID), func(st *config.UserSettings) error {
		st.QueueNotice("email signatures")
		return nil
	}))
	within("a change notice", func() bool {
		_, body := get("token-u2", "/api/inbox")
		return strings.Contains(body, "Your email signatures changed")
	})
	select {
	case <-reported:
	case <-time.After(60 * time.Second):
		t.Error("the poller never reported")
	}
	time.Sleep(10 * time.Second)
	for line := range strings.Lines(logs.String()) {
		for _, bad := range []string{"42501", "permission denied", "shared_v2 layout", "database of its own", "scope is not active"} {
			if strings.Contains(line, bad) {
				t.Errorf("logged: %s", line)
				break
			}
		}
	}
}
