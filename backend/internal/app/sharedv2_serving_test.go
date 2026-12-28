//go:build linux

package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/jackc/pgx/v5"
)

// A hosted cell's api, sweepers, mail runtime and daemon run on the shared_v2 layout with
// its two database roles: accounts are provisioned, their mail is read over HTTP, one
// organization's members see only their own, and nothing in the logs says that a query was
// refused or that code still asks for a database of its own.
//
// Then its database is taken for a restored one: fence-restored-database makes it safe.
// The first start on a database as provisioning leaves it, then the next start, and then the
// same database restored to before its mark and to before its first start.
func TestFirstStartOnAProvisionedDatabase(t *testing.T) {
	t.Setenv("KYPOST_STAFF_ORG_ID", sharedStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_NATIVE_MAIL", "true")
	e := sharedv2test.Setup(t)
	fakeBucketEnv(t)
	e.Serve(t)
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	provisioned := map[string]string{}
	rows, err := e.Super.Query(t.Context(), `SELECT key, value FROM kypost_state.meta`)
	ck(err)
	for rows.Next() {
		var k, v string
		ck(rows.Scan(&k, &v))
		provisioned[k] = v
	}
	ck(rows.Err())
	for range 2 {
		dbbackend.ResetPoolsForTest() // every start has new connections
		if _, err := checkRestored(t.Context()); err != nil {
			t.Fatal(err)
		}
		dbbackend.CheckConnections(nil)
	}
	st, err := state.New(config.StateDir())
	ck(err)
	id, mark, err := st.RestoreMark(t.Context())
	ck(errors.Join(err, st.Close()))
	if id == "" || mark == 0 {
		t.Fatalf("the first start left the mark %q, %d", id, mark)
	}
	// Used, and without its mark: what a backup from before the mark brings back.
	_, err = e.Super.Exec(t.Context(), `DELETE FROM kypost_state.meta WHERE key IN ($1,$2)`, state.MetaRestoreID, state.MetaRestoreMark)
	ck(err)
	dbbackend.ResetPoolsForTest()
	if _, err := checkRestored(t.Context()); !errors.As(err, new(restoredError)) {
		t.Fatal("a used database without a mark was taken for a new one:", err)
	}
	// Restored to before the first start: just what provisioning left, but the bucket has a mark.
	_, err = e.Super.Exec(t.Context(), `DELETE FROM kypost_state.meta`)
	ck(err)
	for k, v := range provisioned {
		_, err = e.Super.Exec(t.Context(), `INSERT INTO kypost_state.meta (key, value) VALUES ($1, $2)`, k, v)
		ck(err)
	}
	dbbackend.ResetPoolsForTest()
	if _, err := checkRestored(t.Context()); !errors.As(err, new(restoredError)) {
		t.Fatal("a copy from before the first start was taken for a new database:", err)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_state.meta`); n != 1 {
		t.Fatalf("the refused start wrote to the database: %d entries", n)
	}
}

func TestServedSharedLayoutRunsACell(t *testing.T) {
	t.Setenv(dbbackend.EnvMinConns, "0") // this process must be able to leave the database
	t.Setenv("KYPOST_STAFF_ORG_ID", sharedStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	e := sharedv2test.Setup(t)
	e.Serve(t)
	members := runSharedCell(t, e, nil)
	if !t.Failed() {
		fenceSharedCell(t, e, members)
	}
}

const sharedStaffOrg = "00000000-0000-4000-8000-000000000001"

// runSharedCell sets a cell up and runs all of it; with instead, it hands the prepared cell
// over and starts nothing.
func runSharedCell(t *testing.T, e *sharedv2test.Env, instead func(d runDeps, deliver func(u users.User, subject string), members []users.User)) (members []users.User) {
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
	// The first start finds a provisioned database empty.
	empty := func() (bool, error) { return tenancy.Empty(0, cfgDir, stateDir) }
	ck(tenancy.Check(ctx, st, stateDir, config.TenancyMulti, "00000000-0000-4000-8000-00000000000a", empty))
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
	deliverTo := func(u users.User, id, subject string) {
		t.Helper()
		a, err := life.AdmitNativeMailbox(ctx, stateDir, idp.URL, u.ID, id, accounts)
		ck(err)
		box, err := mailbox.OpenExisting(filepath.Join(a.Dir(stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		ck(err)
		_, err = box.Import(ctx, mailbox.Receipt{Gateway: "gw", Delivery: "d-" + subject, Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}},
			strings.NewReader("From: a@example.org\r\nTo: "+a.Address+"\r\nSubject: "+subject+"\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nhello\r\n"))
		ck(err)
		_ = box.Close()
	}
	deliver := func(u users.User, subject string) { t.Helper(); deliverTo(u, u.ID, subject) }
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
		// The first attempts end once the storage and once the account is committed; the next goes on.
		for _, step := range []string{"storage", "account"} {
			cut := errors.New("ended after the " + step)
			restore := sso.SetAllocationStepForTest(func(s string) error {
				if s == step {
					return cut
				}
				return nil
			})
			_, err := life.AllocateNativeAccount(ctx, stateDir, idp.URL, sub, domains, accounts, limits, org)
			restore()
			if !errors.Is(err, cut) {
				t.Fatalf("%s: %v", step, err)
			}
		}
		u, err := life.AllocateNativeAccount(ctx, stateDir, idp.URL, sub, domains, accounts, limits, org)
		ck(err)
		ck(tenancy.BindUserAccount(ctx, td, stateDir, u.ID, org, sharedStaffOrg))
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
	d := runDeps{nativeMail: true, aiSortingOffCause: config.AIOffSetting, cfg: cfg, configDir: cfgDir, stateDir: stateDir, logger: logger, store: st, users: accounts, health: health.NewService(), tenancy: td, staffOrg: sharedStaffOrg, cells: []string{"test-1"}}
	if instead != nil {
		instead(d, deliver, members)
		return members
	}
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
	case <-time.After(20 * time.Second):
		t.Fatalf("the poller never reported:\n%s", logs.String())
	}
	// Until `receiving init` its buffer reads as missing, and the storage above was reported.
	receiving := filepath.Join(stateDir, "receiving")
	if _, err := ingress.OpenExisting(receiving, ingress.ReceivingLimits); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("receiving before its initialization: %v", err)
	}
	holding, err := ingress.Open(receiving, ingress.ReceivingLimits)
	ck(err)
	ck(holding.Close())
	holding, err = ingress.OpenExisting(receiving, ingress.ReceivingLimits)
	ck(err)
	ck(holding.Close())
	if ok, err := empty(); err != nil || ok {
		t.Errorf("an install with accounts and a buffer reads as empty: %v %v", ok, err)
	}
	// A phone is known by its ID alone, belongs to one account of the cell, and shows its own mail.
	pull := func(i int, secret string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/api/inbox", nil)
		req.Header.Set("X-Kypost-Device-Id", fmt.Sprintf("phone-u%d", i))
		req.Header.Set("X-Kypost-Device-Secret", secret)
		res, err := http.DefaultClient.Do(req)
		ck(err)
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	for i, u := range members {
		own, err := state.New(filepath.Join(stateDir, "users", u.ID))
		ck(err)
		sub := fmt.Sprintf("u%d", i)
		now := time.Now()
		phone := state.NativeDevice{DeviceID: "phone-" + sub, UserID: u.ID, Platform: "android", PushToken: "push-" + sub, SecretHash: users.HashDeviceSecret("secret-" + sub),
			SSOIssuer: idp.URL, SSOClientID: "kypost", SSOSubject: sub, SSOIssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), HardExpiresAt: now.Add(time.Hour).Unix()}
		ck(own.UpsertNativeDeviceByID(phone))
		if i > 0 {
			phone.DeviceID = "phone-u0"
			if err := own.UpsertNativeDeviceByID(phone); !errors.Is(err, state.ErrDeviceElsewhere) {
				t.Errorf("%s took u0's phone: %v", sub, err)
			}
		}
		ck(own.Close())
		if status, body := pull(i, "secret-"+sub); status != http.StatusOK || !strings.Contains(body, "for "+sub) || strings.Count(body, "for u") != strings.Count(body, "for "+sub) {
			t.Errorf("%s's phone: %d %s", sub, status, body)
		}
		if status, _ := pull(i, "another secret"); status != http.StatusUnauthorized {
			t.Errorf("%s's phone with another secret: %d", sub, status)
		}
	}
	// The mailboxes were made at a smaller quota: the running service raises them to its own.
	want := mailbox.NativeLimits(mailbox.DefaultQuotaBytes)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		behind := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.mailboxes WHERE payload_bytes_limit <> $1) + (SELECT count(*) FROM kypost_native_authority.mailboxes WHERE payload_bytes <> $1)`, want.PayloadBytes)
		if behind == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d mailbox records are still at the former quota", behind)
		}
	}
	// A removed person's sign-in ends and their mailbox is closed; a colleague's stays. The
	// mailbox the two share passes to the colleague, with its documents and the mail in it.
	team, err := life.CreateNativeMailbox(ctx, stateDir, members[0].ID, "team@example.test")
	ck(err)
	ck(tenancy.SetMailboxMembers(ctx, td, team.ID, []string{members[1].ID}))
	deliverTo(members[0], team.ID, pgpmail.OuterPlaceholderSubject)
	gone := []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u0","externalId":"u0","userName":"u0","active":false,"org_id":"1a2b3c4d-0000-4000-8000-000000000001","emails":[{"value":"u0@signin.test","type":"work","primary":true},{"value":"u0@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"2\""}}`)
	h, err := syncauth.Sign([]byte(api.ReadPairingSecret(config.SecretFile("PAIRING_SECRET_FILE", "pairing.key"))), time.Now(), "user.deleted", "removed-u0", gone)
	ck(err)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(port)+"/api/sync/webhook", strings.NewReader(string(gone)))
	h.Apply(req)
	res, err := http.DefaultClient.Do(req)
	ck(err)
	answer, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("removing u0: %d %s", res.StatusCode, answer)
	}
	if status, body := get("token-u0", "/api/inbox"); status != http.StatusUnauthorized {
		t.Errorf("a removed person's inbox: %d %s", status, body)
	}
	if status, _ := get("token-u1", "/api/inbox"); status != http.StatusOK {
		t.Errorf("a colleague's inbox: %d", status)
	}
	if status, body := pull(0, "secret-u0"); status == http.StatusOK || !strings.Contains(body, "device_revoked") {
		t.Errorf("a removed person's phone: %d %s", status, body)
	}
	if status, body := pull(1, "secret-u1"); status != http.StatusOK {
		t.Errorf("a colleague's phone: %d %s", status, body)
	}
	var phones int
	ck(e.Super.QueryRow(ctx, `SELECT count(*) FROM kypost_user_state.native_devices WHERE device_id = 'phone-u0'`).Scan(&phones))
	if phones != 0 {
		t.Error("a removed person's phone is still paired")
	}
	if _, err := life.AdmitNativeMailbox(ctx, stateDir, idp.URL, members[0].ID, members[0].ID, accounts); err == nil {
		t.Error("a removed person's mailbox is still admitted")
	}
	within("the hand-over", func() bool {
		owed, err := life.HandOversOwed(ctx)
		ck(err)
		return !owed
	})
	a, err := life.AdmitNativeMailbox(ctx, stateDir, idp.URL, members[1].ID, team.ID, accounts)
	if err != nil || a.Address != "team@example.test" || a.Owner.Subject != "u0" {
		t.Fatalf("u1 does not own the team mailbox: %+v %v", a, err)
	}
	if status, body := get("token-u1", "/api/mailboxes"); status != http.StatusOK || !strings.Contains(body, team.ID) || strings.Contains(body, `"kind":"shared"`) {
		t.Errorf("u1's mailboxes: %d %s", status, body)
	}
	if n := e.Int(t, `SELECT count(*) FILTER (WHERE owner = $1) * 1000 + count(*) FILTER (WHERE owner IS DISTINCT FROM $1) FROM kypost_volumes.documents WHERE path LIKE 'mailboxes/' || $2 || '/%'`, members[1].ID, team.ID); n < 1000 || n%1000 != 0 {
		t.Errorf("the team mailbox's documents: %d", n)
	}
	if n := e.Int(t, `SELECT count(*) FROM kypost_mail.shared_reads WHERE mailbox_id = $1 AND member = $2`, team.ID, members[0].ID); n != 1 {
		t.Errorf("the former owner is granted %d messages", n)
	}
	deliverTo(members[1], team.ID, "for the team")
	time.Sleep(10 * time.Second)
	for line := range strings.Lines(logs.String()) {
		for _, bad := range []string{"42501", "permission denied", "shared_v2 layout", "database of its own", "scope is not active"} {
			if strings.Contains(line, bad) {
				t.Errorf("logged: %s", line)
				break
			}
		}
	}
	return members
}

// TestFenceSharedProcess is fence-restored-database in a process of its own, which can trust
// the test bucket also on macOS.
func TestFenceSharedProcess(t *testing.T) {
	system, tenant, ok := strings.Cut(os.Getenv("KYPOST_FENCE_SHARED_TEST"), " ")
	if !ok {
		t.Skip("fenceSharedCell's child")
	}
	release, err := sharedv2.Release()
	if err != nil {
		t.Fatal(err)
	}
	dbbackend.FreshDatabaseForTest(t) // a server's schema names
	dbbackend.ServeSharedLayout(release)
	dbbackend.SetURLsForTest(t, system, tenant)
	cert, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	if err := runFenceRestored(flag.Args(), os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func fenceSharedCell(t *testing.T, e *sharedv2test.Env, members []users.User) {
	ctx := t.Context()
	configDir, stateDir := os.Getenv("CONFIG_DIR"), os.Getenv("STATE_DIR")
	fakeBucketEnv(t)
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// What the backup brings back: a paired device, its queue, a browser's target and mail that waits.
	for _, q := range []string{
		`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, registered_at, seq, secret_hash, sso_sid, sso_issued_at)
 SELECT org_id, scope_id, 'd' || scope_id, '2026-01-01T00:00:00Z', 1, 'h' || scope_id, 'sid', 7 FROM kypost_user_state.scopes`,
		`INSERT INTO kypost_mail.body_orphans (org_id, mailbox_id, object, seen_at) SELECT org_id, mailbox_id, 'orphan' || mailbox_id, 1 FROM kypost_mail.mailboxes`,
		`INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) SELECT org_id, mailbox_id, 'tombstone' || mailbox_id, 1 FROM kypost_mail.mailboxes`,
		`INSERT INTO kypost_user_state.notifications (org_id, scope_id, endpoint, updated_at, seq) SELECT org_id, scope_id, 'e', '2026-01-01T00:00:00Z', 1 FROM kypost_user_state.scopes`,
		`INSERT INTO kypost_user_state.pull_notifications (org_id, scope_id, seq, title, body, data, created_at) SELECT org_id, scope_id, 999, 't', '', '{}', '2026-01-01T00:00:00Z' FROM kypost_user_state.scopes`,
		`INSERT INTO kypost_mail.outbox (org_id, mailbox_id, id, ciphertext, sent_bytes, sent_reserved) SELECT org_id, mailbox_id, 'o', '', 0, 0 FROM kypost_mail.mailboxes`,
		`INSERT INTO kypost_mail.outbox_deliveries (org_id, mailbox_id, job, sequence, state) SELECT org_id, mailbox_id, 'o', 0, 'queued' FROM kypost_mail.mailboxes`,
	} {
		_, err := e.Super.Exec(ctx, q)
		ck(err)
	}
	waiting := func() int64 {
		return e.Int(t, `SELECT (SELECT count(*) FROM kypost_user_state.native_devices) + (SELECT count(*) FROM kypost_user_state.notifications) + (SELECT count(*) FROM kypost_user_state.pull_notifications) + (SELECT count(*) FROM kypost_mail.outbox_deliveries WHERE state = 'queued')`)
	}
	before := waiting()
	if before < 3*int64(len(members)) {
		t.Fatalf("%d rows to fence for %d members", before, len(members))
	}
	generations := func() (out string) {
		t.Helper()
		ck(e.Super.QueryRow(ctx, `SELECT string_agg(ref_gen_token, ',' ORDER BY mailbox_id) FROM kypost_mail.mailboxes`).Scan(&out))
		return out
	}
	generation := generations()
	databaseID := func() (id string) {
		t.Helper()
		ck(e.Super.QueryRow(ctx, `SELECT id FROM kypost_rls.database_id`).Scan(&id))
		return id
	}
	name := databaseID()
	objects, err := openObjects([]string{"test-1"})
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	mark, err := st.AcceptRestoreMark(ctx, 0)
	ck(err)
	id, _, err := st.RestoreMark(ctx)
	ck(errors.Join(err, st.Close()))

	starts := func() error {
		_, err := checkRestored(ctx)
		return err
	}
	run := func(url string, args ...string) (string, error) {
		t.Helper()
		if url != "" {
			file := filepath.Join(t.TempDir(), "url")
			ck(os.WriteFile(file, []byte(url+"\n"), 0o600))
			args = append(args, "--database-url-file", file)
		}
		ck(e.Super.Close(ctx)) // the command wants to be alone
		dbbackend.ResetPoolsForTest()
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestFenceSharedProcess$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), dbbackend.EnvTestSkipStaleSweep+"=1", "KYPOST_FENCE_SHARED_TEST="+e.RoleURL("kypost_system")+" "+e.RoleURL("kypost"))
		out, err := cmd.CombinedOutput()
		var again error
		e.Super, again = pgx.Connect(ctx, e.SuperURL)
		ck(again)
		return string(out), err
	}
	confirmed := []string{"--confirm", "test-1", "--reason", "restore drill"}
	refused := func(when string) {
		t.Helper()
		rows, generation := waiting(), generations()
		out, err := run(e.SuperURL, confirmed...)
		if err == nil || !strings.Contains(out, "--without-restore-mark") || !strings.Contains(out, `"restoreSeen": false`) {
			t.Fatalf("%s: %v\n%s", when, err, out)
		}
		if waiting() != rows || generations() != generation {
			t.Fatalf("%s: the refused run changed something", when)
		}
	}
	refused("on a live database")
	ck(objects.SetRestoreMark(ctx, id, mark+60)) // now the database is behind the bucket
	if err := starts(); !errors.As(err, new(restoredError)) {
		t.Fatal("a start on the restored database:", err)
	}
	for _, c := range []struct {
		url  string
		args []string
		want string
	}{
		{"", confirmed, "--database-url-file"},
		{e.RoleURL("kypost_system"), confirmed, "not a superuser"},
		{os.Getenv(dbbackend.EnvTestURL), confirmed, "another database"},
		{e.SuperURL, nil, "nothing was changed; keep this report"},
	} {
		out, err := run(c.url, c.args...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Fatalf("want %q: %v\n%s", c.want, err, out)
		}
		if waiting() != before || generations() != generation || databaseID() != name {
			t.Fatalf("a run refused with %q changed something", c.want)
		}
	}
	// The program itself serves the layout to a multi-tenant server only.
	file := filepath.Join(t.TempDir(), "url")
	ck(os.WriteFile(file, []byte(e.SuperURL), 0o600))
	ck(e.Super.Close(ctx))
	dbbackend.ResetPoolsForTest()
	for _, c := range []struct {
		tenancy, want string
		args          []string
	}{
		{"multi", "nothing was changed; keep this report", []string{fenceRestoredCommand, "--database-url-file", file}},
		{"single", dbbackend.ErrSharedLayout.Error(), []string{"setup-status"}},
	} {
		cmd := exec.Command(buildServer(t), c.args...)
		cmd.Env = append(os.Environ(), "KYPOST_TENANCY="+c.tenancy, dbbackend.EnvURL+"="+e.RoleURL("kypost"), dbbackend.EnvSystemURL+"="+e.RoleURL("kypost_system"))
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), c.want) {
			t.Errorf("a %s-tenant kypost-server %s: %v\n%s", c.tenancy, c.args[0], err, out)
		}
	}
	e.Super, err = pgx.Connect(ctx, e.SuperURL)
	ck(err)
	// The copy has its own name before anything else changes, so also when the run stops halfway.
	_, err = e.Super.Exec(ctx, `ALTER TABLE kypost_mail.mailboxes ADD CONSTRAINT stop CHECK (ref_gen_token = '') NOT VALID`)
	ck(err)
	if out, err := run(e.SuperURL, confirmed...); err == nil || !strings.Contains(out, "fence mailboxes") || databaseID() == name {
		t.Fatalf("a run that stops halfway: %v\n%s", err, out)
	}
	_, err = e.Super.Exec(ctx, `ALTER TABLE kypost_mail.mailboxes DROP CONSTRAINT stop`)
	ck(err)
	boxes := len(members) + 1 // and the one two of them share, whose members the first run takes off its list
	for attempt := 1; attempt <= 2; attempt++ {
		if attempt == 2 {
			refused("on a fenced database")
			confirmed = append(confirmed, "--without-restore-mark")
		}
		out, err := run(e.SuperURL, confirmed...)
		var report backup.RestoreReport
		if err != nil || json.NewDecoder(strings.NewReader(out[strings.Index(out, "{\n"):])).Decode(&report) != nil || len(report.Refusals) != 0 || report.RestoreSeen != (attempt == 1) ||
			report.Mailboxes != boxes || report.Sending.Stopped != boxes || len(report.SharedMailboxes) != 2-attempt {
			t.Fatalf("attempt %d: %v\n%s", attempt, err, out)
		}
		if n := waiting(); n != 0 || generations() == generation {
			t.Fatalf("attempt %d left %d rows", attempt, n)
		}
	}
	// Each member's phone keeps its note, and no body may be deleted before its time runs again.
	for _, m := range members {
		if n := e.Int(t, `SELECT count(*) FROM kypost_state.revoked_native_devices WHERE device_id = 'd' || $1 AND user_id = $1 AND secret_hash = 'h' || $1
 AND sign_in_again = 1 AND sso_sid = 'sid' AND sso_issued_at = 7`, m.ID); n != 1 {
			t.Errorf("%d notes of a member's phone", n)
		}
	}
	if n := e.Int(t, `SELECT (SELECT count(*) FROM kypost_mail.body_orphans) + (SELECT count(*) FROM kypost_mail.body_tombstones WHERE at < extract(epoch FROM now()) - 3600)`); n != 0 {
		t.Errorf("%d body marks are as old as the backup", n)
	}

	// The servers' own roles see what they need for the release, and that it holds.
	ck(starts())
	release, err := startDocuments(ctx, configDir, stateDir, os.Getenv("SECRET_DIR"), config.TenancyMulti)
	ck(err)
	defer release()
	if held, err := vol.Exists(filepath.Join(stateDir, sso.NativeRestoreHoldFile)); err != nil || !held {
		t.Fatal("mail is not held:", err)
	}
	life := sso.NewLifecycleStore(configDir)
	q, err := life.CheckNativeRestoreQualification(ctx, stateDir)
	if err != nil || len(q.Mailboxes) != boxes {
		t.Fatalf("the qualification: %v %+v", err, q)
	}
	left := func() string {
		t.Helper()
		rows, err := backup.RestoredLeft(ctx, q.CreatedAt)
		ck(err)
		return strings.Join(rows, "; ")
	}
	if s := left(); s != "" {
		t.Error("left:", s)
	}
	if databaseID() == name {
		t.Error("the restored copy still takes the erasure orders of the database it was made from")
	}
	for _, c := range []struct{ change, want string }{
		{`INSERT INTO kypost_user_state.native_devices (org_id, scope_id, device_id, registered_at, seq) SELECT org_id, scope_id, 'd' || scope_id, '2026-01-01T00:00:00Z', 1 FROM kypost_user_state.scopes LIMIT 1`, "1 "},
		{`UPDATE kypost_mail.outbox_deliveries SET state = 'queued'`, "queued or retryable"},
		{`UPDATE kypost_mail.mailboxes SET ref_gen_token = 'older'`, "generation"},
	} {
		_, err := e.Super.Exec(ctx, c.change)
		ck(err)
		_, err = life.CheckNativeRestoreQualification(ctx, stateDir)
		if said := fmt.Sprint(left(), err); !strings.Contains(said, c.want) {
			t.Errorf("after %s: %s", c.change, said)
		}
	}
}

// A hosted server starts only if it can read the receipt keys and can't change them, and on
// this layout only if nobody has a right that provisioning did not give. Both must hold at once,
// and a receipt must then verify over the stores' connection, as a report's does.
func TestHostedReceiptKeysOnTheSharedLayout(t *testing.T) {
	e := sharedv2test.Setup(t)
	e.Serve(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := e.Super.Exec(context.Background(), sql); err != nil {
			t.Fatal(sql, err)
		}
	}
	signer := "kt_signer_" + strings.ToLower(rand.Text()[:12])
	owner := signer + "_owner"
	database := func(right string) {
		t.Helper()
		exec(`DO $$ BEGIN EXECUTE format('` + right + ` ` + owner + `', current_database()); END $$`)
	}
	exec(`CREATE ROLE ` + owner + ` LOGIN; CREATE ROLE ` + signer + ` LOGIN`)
	t.Cleanup(func() {
		exec(`DROP OWNED BY ` + owner + `, ` + signer + ` CASCADE; DROP ROLE ` + owner + `, ` + signer)
	})
	if err := checkHostedReceiptAPI(t.Context()); err == nil {
		t.Fatal("started without receipt tables")
	}
	database(`GRANT CREATE ON DATABASE %I TO`)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// As docs/RECEIVING_SETUP.md: the tables' owner is only signed in for this one step.
	made, err := receipt.OpenSigner(e.RoleURL(owner), dir)
	if err == nil {
		err = errors.Join(made.Install(t.Context(), "kypost_system"), made.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
	database(`REVOKE CREATE ON DATABASE %I FROM`)
	start := func() error {
		dbbackend.ResetPoolsForTest()
		dbbackend.Inspecting(false) // Check answers from the first start otherwise
		unlock, err := sharedv2test.LockRoles(t.Context())
		if err != nil {
			return err
		}
		defer unlock()
		return errors.Join(checkHostedReceiptAPI(t.Context()), dbbackend.Check(t.Context()))
	}
	if err := start(); !errors.Is(err, dbbackend.ErrRoleRights) {
		t.Fatal("started although the owner of the receipt tables can sign in:", err)
	}
	open, err := pgx.Connect(t.Context(), e.RoleURL(owner))
	if err != nil {
		t.Fatal(err)
	}
	exec(`ALTER ROLE ` + owner + ` NOLOGIN PASSWORD NULL`)
	if err := start(); !errors.Is(err, dbbackend.ErrRoleRights) {
		t.Fatal("started although the owner of the receipt tables is still signed in:", err)
	}
	exec(`SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = '` + owner + `'`)
	_ = open.Close(context.Background())
	exec(`GRANT USAGE ON SCHEMA kypost_receipt TO ` + signer + `;
		GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA kypost_receipt TO ` + signer)
	if err := start(); err != nil {
		t.Fatal(err)
	}
	// Those rights are all that a signer's work takes.
	s, err := receipt.OpenSigner(e.RoleURL(signer), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for range 2 {
		if err := errors.Join(s.Rotate(t.Context()), s.Heartbeat(t.Context()), s.Maintain(t.Context())); err != nil {
			t.Fatal(err)
		}
	}
	stores, err := dbbackend.Pool("", false)
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()
	if err := s.CheckAPIView(t.Context(), stores); err != nil {
		t.Fatal("the stores don't see the active key:", err)
	}
	var active string
	if err := e.Super.QueryRow(t.Context(), `SELECT target_active_kid FROM kypost_receipt.receipt_target`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(t.Context(), active); err != nil {
		t.Fatal(err)
	}
	exec(`GRANT INSERT ON kypost_receipt.receipt_verify_keys TO kypost_system`)
	if err := start(); !errors.Is(err, dbbackend.ErrRoleRights) {
		t.Fatal("started although Mail may write receipt keys:", err)
	}
}
