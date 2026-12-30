//go:build linux

package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/api"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2/sharedv2test"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
	"github.com/Busnes-app/kypost-server/backend/internal/wkdpublish"
	"github.com/jackc/pgx/v5"
	"golang.org/x/net/dns/dnsmessage"
)

// The load run behind the pool sizes of a hosted cell: two web servers and a daemon, each a
// process of its own, against a throwaway PostgreSQL and PgBouncer. It uses invented people, a
// stand-in bucket and a stand-in KyIdentity on loopback and runs only with the settings below
// (docs/OPERATIONS.md, "Load run of the connection pools").

// loadDNS answers this process's TXT queries from a stub of its own: the proof of every domain
// configured in configDir, after 5 ms. Nothing else resolves.
func loadDNS(t *testing.T, configDir string) {
	t.Helper()
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dns.Close() })
	answer := func(query dnsmessage.Message, peer net.Addr) {
		time.Sleep(5 * time.Millisecond)
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError}, Questions: query.Questions}
		if q := query.Questions; len(q) == 1 && q[0].Type == dnsmessage.TypeTXT {
			if d, err := sso.NewNativeDomainStore(configDir).Read(); err == nil && strings.EqualFold(q[0].Name.String(), strings.TrimSuffix(d.RecordName(), ".")+".") {
				response.RCode = dnsmessage.RCodeSuccess
				response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q[0].Name, Type: q[0].Type, Class: dnsmessage.ClassINET, TTL: 1},
					Body: &dnsmessage.TXTResource{TXT: []string{d.RecordValue()}}}}
			}
		}
		if packet, err := response.Pack(); err == nil {
			_, _ = dns.WriteTo(packet, peer)
		}
	}
	go func() {
		for buffer := make([]byte, 1500); ; {
			n, peer, err := dns.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) == nil {
				go answer(query, peer)
			}
		}
	}()
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", dns.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
}

// TestPoolLoadChild is one server process of TestPoolLoad.
func TestPoolLoadChild(t *testing.T) {
	role := os.Getenv("POOL_LOAD_ROLE")
	if role == "" {
		t.Skip("TestPoolLoad's child")
	}
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	loadDNS(t, os.Getenv("CONFIG_DIR"))
	dbbackend.ServerPoolAgesForTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()

	system, tenant := os.Getenv("POOL_LOAD_SYSTEM_URL"), os.Getenv("POOL_LOAD_URL")
	dbbackend.UseDatabaseForTest(t, tenant)
	if system != "" {
		release, err := sharedv2.Release()
		ck(err)
		dbbackend.ServeSharedLayout(release)
		dbbackend.SetURLsForTest(t, system, tenant)
		ck(dbbackend.Check(ctx))
	}
	cfgDir, stateDir, secretDir := os.Getenv("CONFIG_DIR"), os.Getenv("STATE_DIR"), os.Getenv("SECRET_DIR")
	release, err := startDocuments(ctx, cfgDir, stateDir, secretDir, config.TenancyMulti)
	ck(err)
	defer release()
	ck(dbbackend.CheckNativePool(true))
	cfg := config.Default()
	logFile, err := os.Create(filepath.Join(os.Getenv("POOL_LOAD_OUT"), role+".log"))
	ck(err)
	logger, err := logging.NewWithOutput(logFile)
	ck(err)
	slog.SetDefault(slog.New(slog.NewTextHandler(logFile, nil)))
	accounts, err := users.OpenExisting(ctx, cfgDir)
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	defer st.Close()
	td, err := tenancy.Open(stateDir, false)
	ck(err)
	defer td.Close()
	client, err := config.ObjectStorage()
	ck(err)
	cells := []string{"testcell"}
	objects, unplace, err := useObjectBodies(client, sharedStaffOrg, cells, stateDir)
	ck(err)
	defer unplace()
	defer mailbox.InstallSeal(processor.IncomingSeal(accounts, stateDir, st, mailboxMembers(td)))()
	wkd, err := wkdpublish.New(stateDir)
	ck(err)
	h := health.NewService()
	h.MarkHealthy()
	d := runDeps{nativeMail: true, nativeReceiving: true, aiSortingOffCause: config.AIOffSetting, cfg: cfg, configPath: filepath.Join(cfgDir, "config.yaml"), configDir: cfgDir, stateDir: stateDir,
		logger: logger, store: st, users: accounts, health: h, wkdStore: wkd, tenancy: td, staffOrg: sharedStaffOrg, cells: cells, objects: objects}
	defer dbbackend.EndLimits()
	ck(dbbackend.LimitSessions(ctx))
	mailbox.HoldAdmissionHandles(mailbox.MaxHeldAdmissions())
	run := runServer
	if role == "daemon" {
		run = runDaemon
	}
	if err := run(ctx, d); err != nil && ctx.Err() == nil {
		fmt.Fprintln(logFile, "ENDED", err)
		t.Error(err)
	}
}

// rowsGone: the erasure has deleted the rows; the objects follow later.
func rowsGone(row string) bool {
	return strings.Contains(row, "db_rows_removed") || strings.Contains(row, `"done_at":`) && !strings.Contains(row, `"done_at":null`)
}

type phase struct {
	Name     string
	From, To time.Time
}

type opRec struct {
	at     time.Time
	op     string
	ms     float64
	status int
}

func loadInt(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return n
	}
	return def
}

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[min(len(v)-1, int(p*float64(len(v))))]
}

func roleURL(raw, user, host string) string {
	u, _ := url.Parse(raw)
	u.User = url.User(user)
	if host != "" {
		u.Host = host
	}
	return u.String()
}

// TestPoolLoad runs one variant and writes report.txt to POOL_LOAD_OUT.
func TestPoolLoad(t *testing.T) {
	out := os.Getenv("POOL_LOAD_OUT")
	variant := os.Getenv("POOL_LOAD") // "base" or "shared"
	if out == "" || variant == "" {
		t.Skip("needs POOL_LOAD and POOL_LOAD_OUT")
	}
	bouncer := os.Getenv("POOL_LOAD_BOUNCER")
	tenantSize, systemSize := os.Getenv("POOL_LOAD_TENANT"), os.Getenv("POOL_LOAD_SYSTEM")
	ck := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	for k, v := range map[string]string{"KYPOST_STAFF_ORG_ID": sharedStaffOrg, "KY_CELLS": "testcell", "KYPOST_TENANCY": "multi", "KYPOST_NATIVE_MAIL": "true", "KYPOST_NATIVE_RECEIVING": "true",
		"KYPOST_BIND": "127.0.0.1", config.InternalEncryptionEnv: config.EncryptionReport, "LOG_DIR": filepath.Join(t.TempDir(), "log"), "KYPOST_DATABASE_POOL_SIZE": "24",
		"PUSH_RELAY_URL": "", "APNS_RELAY_URL": ""} { // the servers inherit this environment: never the operator's relays
		t.Setenv(k, v)
	}

	// The bucket, with a little distance.
	bucket := objecttest.FakeServer(t, true)
	inner := bucket.Config.Handler
	var puts, gets, dels atomic.Int64
	bucket.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			puts.Add(1)
		case http.MethodGet:
			gets.Add(1)
		default:
			dels.Add(1)
		}
		time.Sleep(20 * time.Millisecond)
		inner.ServeHTTP(w, r)
	})
	cert := filepath.Join(t.TempDir(), "bucket.pem")
	ck(os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bucket.Certificate().Raw}), 0o600))
	for k, v := range map[string]string{"KYPOST_S3_ENDPOINT": bucket.URL, "KYPOST_S3_BUCKET": "b", "KYPOST_S3_ACCESS_KEY": "none", "KYPOST_S3_SECRET_KEY": "none", "SSL_CERT_FILE": cert} {
		t.Setenv(k, v)
	}
	if variant == "shared" {
		t.Setenv("KYPOST_BODY_OBJECT_THRESHOLD", "8192")
	}

	// The database.
	var super *pgx.Conn
	var superURL string
	if variant == "shared" {
		e := sharedv2test.Setup(t)
		superURL, super = e.SuperURL, e.Super
		for _, r := range []string{"kypost_system", "kypost_purge", "kypost"} {
			_, err := super.Exec(ctx, `ALTER ROLE `+r+` SET lock_timeout = '5s'`)
			ck(err)
			_, err = super.Exec(ctx, `ALTER ROLE `+r+` SET idle_in_transaction_session_timeout = '30s'`)
			ck(err)
		}
		e.Serve(t)
	} else {
		superURL = dbbackend.NewDatabaseForTest(t)
		var err error
		super, err = pgx.Connect(ctx, superURL)
		ck(err)
		defer super.Close(context.Background())
		u, _ := url.Parse(superURL)
		for _, q := range []string{
			`DO $$ BEGIN CREATE ROLE kpbase LOGIN IN ROLE pg_signal_backend; EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
			`ALTER ROLE kpbase SET lock_timeout = '5s'`, `ALTER ROLE kpbase SET idle_in_transaction_session_timeout = '30s'`,
			`ALTER DATABASE ` + strings.TrimPrefix(u.Path, "/") + ` OWNER TO kpbase`} {
			_, err := super.Exec(ctx, q)
			ck(err)
		}
		dir := t.TempDir()
		for k, sub := range map[string]string{"STATE_DIR": "state", "CONFIG_DIR": "config", "SECRET_DIR": "secret"} {
			ck(os.MkdirAll(filepath.Join(dir, sub), 0o700))
			t.Setenv(k, filepath.Join(dir, sub))
		}
		dbbackend.UseDatabaseForTest(t, roleURL(superURL, "kpbase", ""))
	}

	// KyIdentity.
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/suite/email-domains":
			_, _ = io.WriteString(w, `{"domains":["example.test"]}`)
		case "/api/suite/orgs":
			_, _ = io.WriteString(w, `{"orgs":[]}`)
		case "/api/suite/erased":
			_, _ = io.WriteString(w, `{"subjects":[]}`)
		case "/api/suite/storage":
			var body struct{ Reports []tenancy.StorageReport }
			_ = json.NewDecoder(r.Body).Decode(&body)
			results := make([]tenancy.StorageResult, 0, len(body.Reports))
			for _, x := range body.Reports {
				results = append(results, tenancy.StorageResult{OrgID: x.OrgID, Result: "ok", Seq: x.Seq, CeilingBytes: 1 << 35, TTLSeconds: 900, PoolBytes: 1 << 40})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/api/suite/purge-orders":
			var req struct {
				OrgID    string `json:"org_id"`
				Issuer   string `json:"issuer"`
				Subject  string `json:"subject"`
				Database string `json:"database"`
				List     []byte `json:"list"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			o := sharedv2test.PurgeOrder{Kind: "org", OrgID: req.OrgID, Issuer: req.Issuer, Subject: req.Subject, Database: req.Database, Cell: "testcell", Nonce: rand.Text(), IssuedAt: time.Now().Unix()}.Covering(string(req.List))
			if req.Subject != "" {
				o.Kind = "member"
			}
			ed, slh := sharedv2test.Authority().Sign(o.Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{"order": o.Bytes(), "key_id": 1, "ed25519": ed, "slhdsa": slh})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()

	// The install.
	cfgDir, stateDir, secretDir := os.Getenv("CONFIG_DIR"), os.Getenv("STATE_DIR"), os.Getenv("SECRET_DIR")
	provisionTableKeys(t, secretDir)
	release, err := startDocuments(ctx, cfgDir, stateDir, secretDir, config.TenancyMulti)
	ck(err)
	defer release()
	ck(config.Save(filepath.Join(cfgDir, "config.yaml"), config.Default()))
	accounts, err := users.OpenExisting(ctx, cfgDir)
	ck(err)
	st, err := state.New(stateDir)
	ck(err)
	defer st.Close()
	ck(tenancy.Check(ctx, st, stateDir, config.TenancyMulti, sharedStaffOrg, func() (bool, error) { return tenancy.Empty(0, cfgDir, stateDir) }))
	td, err := tenancy.Open(stateDir, true)
	ck(err)
	defer td.Close()
	loadDNS(t, cfgDir)
	ck(sso.NewStoreWithState(cfgDir, stateDir).Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "receiving-suite-secret-32-bytes!!"}))
	domains := newNativeDomains(cfgDir)
	_, err = domains.Configure(ctx, "example.test", idp.URL)
	ck(err)
	_, err = domains.Verify(ctx)
	ck(err)
	life := sso.NewLifecycleStore(cfgDir)
	rcv, err := openReceivingRuntime(ctx, true)
	ck(err)
	defer rcv.close()
	limits := mailbox.NativeLimits(mailbox.DefaultQuotaBytes)
	epoch, err := st.SSOEpoch(ctx)
	ck(err)

	type person struct {
		u     users.User
		token string
		addr  string
		ids   []string // message references for reading
	}
	const orgs, perOrg = 5, 20
	oldMail, goneMail := loadInt("POOL_LOAD_MAIL", 30), loadInt("POOL_LOAD_GONEMAIL", 150)
	orgID := func(i int) string { return fmt.Sprintf("1a2b3c4d-0000-4000-8000-0000000000%02d", i) }
	message := func(to, subject string) string {
		size := 3 << 10
		if mrand.IntN(10) < 3 {
			size = 40 << 10
		}
		line := strings.Repeat("hello text ", 6) + "\r\n"
		return "From: a@example.org\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\nMessage-ID: <" + rand.Text() + "@example.org>\r\n\r\n" + strings.Repeat(line, size/len(line))
	}
	org := func(i int, status string, rev int64) suitedir.Org {
		return suitedir.Org{ID: orgID(i), Status: status, Revision: rev, Enabled: true, Quotas: json.RawMessage(`{}`), HomeRegion: "testcell"}
	}
	setup := time.Now()
	people := make([]*person, (orgs+1)*perOrg)
	for i := range orgs + 1 {
		ck(tenancy.ApplyOrg(ctx, td, org(i, suitedir.OrgActive, 1), time.Now()))
		grantPool(t, td, orgID(i), 1<<35, 15*time.Minute)
	}
	for n := range people {
		sub := fmt.Sprintf("u%03d", n)
		raw := fmt.Appendf(nil, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":%q,"externalId":%q,"userName":%q,"active":true,"emails":[{"value":"%s@signin.test","type":"work","primary":true},{"value":"%s@example.test","type":"mailbox","primary":false}],"meta":{"version":"W/\"1\""}}`, sub, sub, sub, sub, sub)
		var res sso.DirectoryUser
		ck(json.Unmarshal(raw, &res))
		ev := syncauth.Event{ID: "c-" + sub, Type: "user.created", At: time.Now()}
		_, err = life.ApplyDirectoryUser(idp.URL, ev, res, sso.EventDigest(ev.Type, raw), func() (bool, error) { return false, nil })
		ck(err)
		o := orgID(n / perOrg)
		ck(tenancy.BindSubject(ctx, td, idp.URL, sub, o))
		u, err := life.AllocateNativeAccount(ctx, stateDir, idp.URL, sub, domains, accounts, limits, o)
		ck(err)
		ck(tenancy.BindUserAccount(ctx, td, stateDir, u.ID, o, sharedStaffOrg))
		p := &person{u: u, token: rand.Text(), addr: sub + "@example.test"}
		data, _ := json.Marshal(api.Session{UserID: u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(3 * time.Hour), CSRFToken: "csrf", CredentialGeneration: u.CredentialGeneration, SSOEpoch: epoch, CeilingVersion: 1})
		sum := sha256.Sum256([]byte(p.token))
		ck(st.PutSession(ctx, hex.EncodeToString(sum[:]), u.ID, sub, string(data), time.Now().Add(3*time.Hour).UnixMilli(), state.SessionFence{}))
		people[n] = p
	}
	t.Logf("%d people in %s", len(people), time.Since(setup).Round(time.Second))
	work := make(chan int)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for n := range work {
				p := people[n]
				count := oldMail
				if n/perOrg == orgs {
					count = goneMail
				}
				a, err := life.AdmitNativeMailbox(ctx, stateDir, idp.URL, p.u.ID, p.u.ID, accounts)
				if err != nil {
					t.Error(err)
					continue
				}
				box, err := mailbox.OpenExisting(filepath.Join(a.Dir(stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
				if err != nil {
					t.Error(err)
					continue
				}
				for i := range count {
					if _, err := box.Import(ctx, mailbox.Receipt{Gateway: "gw", Delivery: fmt.Sprintf("old-%d-%d", n, i), Sender: "a@example.org", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, strings.NewReader(message(a.Address, fmt.Sprintf("old %d", i)))); err != nil {
						t.Error(err)
						break
					}
				}
				_ = box.Close()
			}
		})
	}
	for n := range people {
		work <- n
	}
	close(work)
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	t.Logf("set up in %s, %d objects", time.Since(setup).Round(time.Second), puts.Load())
	_, err = super.Exec(ctx, `ANALYZE`)
	ck(err)

	// The servers.
	ports := map[string]int{"web1": freeTCPPort(t), "web2": freeTCPPort(t), "daemon": freeTCPPort(t)}
	var stops []func()
	stopAll := sync.OnceFunc(func() {
		for _, s := range stops {
			s()
		}
	})
	defer stopAll()
	for _, role := range []string{"web1", "web2", "daemon"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPoolLoadChild$", "-test.timeout=60m")
		env := slices.DeleteFunc(os.Environ(), func(s string) bool { return strings.HasPrefix(s, "KYPOST_DATABASE_POOL_SIZE=") })
		env = append(env, "POOL_LOAD_ROLE="+role, "HOSTNAME="+role, "WEB_PORT="+strconv.Itoa(ports[role]), "LOG_DIR="+filepath.Join(t.TempDir(), "log-"+role), "KYPOST_DATABASE_POOL_SIZE="+tenantSize, "GOMAXPROCS=4")
		if variant == "shared" {
			env = append(env, "KYPOST_SYSTEM_DATABASE_POOL_SIZE="+systemSize, "POOL_LOAD_URL="+roleURL(superURL, "kypost", bouncer), "POOL_LOAD_SYSTEM_URL="+roleURL(superURL, "kypost_system", bouncer))
			if role == "daemon" {
				env = append(env, dbbackend.EnvPurgeURL+"="+roleURL(superURL, "kypost_purge", bouncer))
			}
		} else {
			env = append(env, "POOL_LOAD_URL="+roleURL(superURL, "kpbase", bouncer))
		}
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		f, err := os.Create(filepath.Join(out, role+".out"))
		ck(err)
		cmd.Stdout, cmd.Stderr = f, f
		in, err := cmd.StdinPipe()
		ck(err)
		ck(cmd.Start())
		ended := make(chan error, 1)
		go func() { ended <- cmd.Wait() }()
		stops = append(stops, func() {
			_ = in.Close()
			select {
			case err := <-ended:
				if err != nil {
					t.Errorf("%s: %v", role, err)
				}
			case <-time.After(60 * time.Second):
				t.Errorf("%s does not stop", role)
				_ = cmd.Process.Kill()
			}
		})
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 200, MaxIdleConns: 400}}
	do := func(role, method, path, token, body string) (int, []byte, error) {
		req, _ := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:"+strconv.Itoa(ports[role])+path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "kypost_session", Value: token})
		if method == http.MethodPost {
			req.Header.Set("X-CSRF-Token", "csrf")
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return res.StatusCode, b, err
	}
	for _, role := range []string{"web1", "web2"} {
		up := false
		for range 600 {
			if s, _, err := do(role, http.MethodGet, "/api/auth/me", people[0].token, ""); err == nil && s == 200 {
				up = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !up {
			t.Fatalf("%s does not answer", role)
		}
	}
	active := people[:orgs*perOrg]
	for i, p := range active { // also warms both servers
		for _, role := range []string{"web1", "web2"} {
			s, b, err := do(role, http.MethodGet, "/api/inbox", p.token, "")
			var got struct {
				ByTab map[string][]struct {
					MessageID string `json:"messageId"`
				} `json:"byTab"`
			}
			if err != nil || s != 200 || json.Unmarshal(b, &got) != nil {
				t.Fatalf("inbox %d: %d %v %.200s", i, s, err, b)
			}
			p.ids = nil
			for _, tab := range got.ByTab {
				for _, m := range tab {
					p.ids = append(p.ids, m.MessageID)
				}
			}
		}
		if len(p.ids) == 0 {
			t.Fatalf("nobody's mail for %d", i)
		}
	}
	time.Sleep(time.Duration(loadInt("POOL_LOAD_SETTLE", 15)) * time.Second)

	// Watchers: PgBouncer, the erasure and the imports.
	var recMu sync.Mutex
	var ops []opRec
	record := func(at time.Time, op string, status int) {
		ms := float64(time.Since(at).Microseconds()) / 1000
		recMu.Lock()
		ops = append(ops, opRec{at, op, ms, status})
		recMu.Unlock()
	}
	watch, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	var watchers sync.WaitGroup
	type poolRec struct {
		at      time.Time
		user    string
		waiting int64
		maxwait float64
		active  int64
		idle    int64
	}
	var pools []poolRec
	dbname := strings.TrimPrefix(func() string { u, _ := url.Parse(superURL); return u.Path }(), "/")
	watchers.Go(func() {
		cfg, err := pgx.ParseConfig("postgres://postgres@" + bouncer + "/pgbouncer?sslmode=disable")
		if err != nil {
			t.Error(err)
			return
		}
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		c, err := pgx.ConnectConfig(watch, cfg)
		if err != nil {
			t.Error("the console:", err)
			return
		}
		defer c.Close(context.Background())
		for tick := time.NewTicker(200 * time.Millisecond); ; {
			select {
			case <-watch.Done():
				return
			case <-tick.C:
			}
			at := time.Now()
			rows, err := c.Query(watch, "SHOW POOLS")
			if err != nil {
				if watch.Err() == nil {
					t.Error("the console:", err)
				}
				return
			}
			names := map[string]int{}
			for i, f := range rows.FieldDescriptions() {
				names[f.Name] = i
			}
			for rows.Next() {
				v, err := rows.Values()
				if err != nil {
					t.Error("the console:", err)
					break
				}
				s := func(k string) string { return fmt.Sprint(v[names[k]]) }
				if s("database") != dbname {
					continue
				}
				n := func(k string) int64 { x, _ := strconv.ParseInt(s(k), 10, 64); return x }
				pools = append(pools, poolRec{at, s("user"), n("cl_waiting"), float64(n("maxwait"))*1000 + float64(n("maxwait_us"))/1000, n("sv_active"), n("sv_idle") + n("sv_used") + n("sv_tested") + n("sv_login")})
			}
			rows.Close()
		}
	})
	erasure := make(chan phase, 1)
	watchDB, err := pgx.Connect(ctx, superURL)
	ck(err)
	defer watchDB.Close(context.Background())
	accepted := sync.Map{} // id -> time.Time
	var acceptedN, importedN, pendingN atomic.Int64
	var delayMu sync.Mutex
	type delayRec struct {
		at time.Time
		s  float64
	}
	var delays []delayRec
	watchers.Go(func() {
		var began time.Time
		last := ""
		for tick := time.NewTicker(400 * time.Millisecond); ; {
			select {
			case <-watch.Done():
				if !began.IsZero() {
					erasure <- phase{"erasure (not finished)", began, time.Now()}
				}
				close(erasure)
				return
			case <-tick.C:
			}
			at := time.Now()
			rows, err := watchDB.Query(watch, `SELECT id FROM kypost_ingress.deliveries WHERE state IN ('pending','staged')`)
			if err != nil {
				if watch.Err() == nil {
					t.Error("watch:", err)
				}
				continue
			}
			held, _ := pgx.CollectRows(rows, pgx.RowTo[string])
			still := make(map[string]bool, len(held))
			for _, id := range held {
				still[id] = true
			}
			pendingN.Store(int64(len(held)))
			accepted.Range(func(k, v any) bool {
				if then := v.(time.Time); then.Before(at) && !still[k.(string)] {
					accepted.Delete(k)
					importedN.Add(1)
					delayMu.Lock()
					delays = append(delays, delayRec{then, at.Sub(then).Seconds()})
					delayMu.Unlock()
				}
				return true
			})
			var row sql.NullString
			err = watchDB.QueryRow(watch, `SELECT string_agg(row_to_json(p)::text, ' ') FROM kypost_tenancy.org_purges p WHERE org_id = $1 AND subject = ''`, orgID(orgs)).Scan(&row)
			if err != nil && watch.Err() == nil {
				t.Error("watch:", err)
			}
			if row.String != last {
				last = row.String
				t.Logf("erasure %s: %.300s", at.Format("15:04:05.0"), last)
				if began.IsZero() && !rowsGone(last) {
					began = at
				}
				if rowsGone(last) {
					if !began.IsZero() {
						erasure <- phase{"erasure", began, at}
						began = time.Time{}
					}
				}
			}
		}
	})

	// The load, open loop.
	var running sync.WaitGroup
	inFlight, maxInFlight := atomic.Int64{}, atomic.Int64{}
	every := func(ctx context.Context, perSecond float64, f func(n int, at time.Time)) {
		if perSecond == 0 {
			return
		}
		running.Go(func() {
			tick := time.NewTicker(time.Duration(float64(time.Second) / perSecond))
			defer tick.Stop()
			for n := 0; ; n++ {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				at := time.Now()
				if inFlight.Load() > 3000 {
					record(at, "dropped", 0)
					continue
				}
				running.Go(func() {
					maxInFlight.Store(max(maxInFlight.Load(), inFlight.Add(1)))
					defer inFlight.Add(-1)
					f(n, at)
				})
			}
		})
	}
	failures := sync.Map{}
	note := func(op string, status int, b []byte, err error) {
		if status != 200 && status != 202 {
			key := fmt.Sprintf("%s %d %.120s %v", op, status, b, err)
			v, _ := failures.LoadOrStore(key, new(atomic.Int64))
			v.(*atomic.Int64).Add(1)
		}
	}
	web := func(n int) string { return []string{"web1", "web2"}[n%2] }
	stage := func(name string, reads, sends, accepts float64, seconds int) phase {
		p := phase{Name: name, From: time.Now()}
		ctx, stop := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
		defer stop()
		every(ctx, reads, func(n int, at time.Time) {
			p := active[mrand.IntN(len(active))]
			op, path := "inbox", "/api/inbox"
			switch x := mrand.IntN(100); {
			case x < 45:
			case x < 55:
				op, path = "conversations", "/api/inbox/conversations"
			case x < 65:
				op, path = "folders", "/api/inbox/folders"
			case x < 75:
				op, path = "me", "/api/auth/me"
			case x < 80:
				op, path = "search", "/api/mail/search?q=hello"
			default:
				op, path = "body", "/api/mail/body?messageId="+url.QueryEscape(p.ids[mrand.IntN(len(p.ids))])
			}
			s, b, err := do(web(n), http.MethodGet, path, p.token, "")
			record(at, op, s)
			note(op, s, b, err)
		})
		every(ctx, sends, func(n int, at time.Time) {
			i := mrand.IntN(len(active))
			j := i/perOrg*perOrg + mrand.IntN(perOrg)
			s, b, err := do(web(n), http.MethodPost, "/api/mail/send", active[i].token, fmt.Sprintf(`{"to":%q,"subject":"sent %d","body":"hi","mode":"plain"}`, active[j].addr, n))
			record(at, "send", s)
			note("send", s, b, err)
		})
		every(ctx, accepts, func(n int, at time.Time) {
			to := active[mrand.IntN(len(active))].addr
			id := rand.Text()
			err := rcv.bindFrom(ctx, id, "a@example.org", to, "")
			if err == nil {
				err = rcv.accept(context.WithoutCancel(ctx), id, "a@example.org", strings.NewReader(message(to, "new")))
			}
			if err != nil {
				if ctx.Err() == nil {
					record(at, "accept", 500)
					note("accept", 500, nil, err)
				}
				return
			}
			record(at, "accept", 200)
			accepted.Store(id, time.Now())
			acceptedN.Add(1)
		})
		<-ctx.Done()
		p.To = time.Now()
		return p
	}
	if wait := loadInt("POOL_LOAD_ERASE", 0); wait > 0 {
		go func() {
			time.Sleep(time.Duration(wait) * time.Second)
			if err := tenancy.ApplyOrg(ctx, td, org(orgs, suitedir.OrgDeleted, 2), time.Now()); err != nil {
				t.Error(err)
			}
			t.Logf("the organisation is deleted at %s", time.Now().Format("15:04:05"))
		}()
	}
	// "reads:sends:accepts:seconds,…" per second
	phases := []phase{}
	for _, x := range strings.Split(os.Getenv("POOL_LOAD_STAGES"), ",") {
		var a, b, c float64
		var secs int
		if _, err := fmt.Sscanf(strings.ReplaceAll(x, ":", " "), "%g %g %g %d", &a, &b, &c, &secs); err != nil {
			t.Fatal(x, err)
		}
		phases = append(phases, stage(x, a, b, c, secs))
		for range 40 { // what is still open belongs to its own stage
			if inFlight.Load() == 0 {
				break
			}
			time.Sleep(time.Second)
		}
	}
	running.Wait()
	for range 60 { // the last imports
		if pendingN.Load() == 0 {
			break
		}
		time.Sleep(time.Second)
	}
	time.Sleep(time.Second)
	stopWatch()
	watchers.Wait()
	for p := range erasure {
		phases = append(phases, p)
		whole := phases[0]
		phases = append(phases, phase{"first stage before the erasure", whole.From, p.From})
	}
	stopAll()

	// The report.
	rep := &strings.Builder{}
	fmt.Fprintf(rep, "VARIANT %s tenant=%s system=%s bouncer=%s\n", variant, tenantSize, systemSize, os.Getenv("POOL_LOAD_LABEL"))
	fmt.Fprintf(rep, "bucket puts %d gets %d other %d; accepted %d imported %d; most in flight %d\n", puts.Load(), gets.Load(), dels.Load(), acceptedN.Load(), importedN.Load(), maxInFlight.Load())
	for _, ph := range phases {
		in := func(at time.Time) bool { return !at.Before(ph.From) && at.Before(ph.To) }
		fmt.Fprintf(rep, "== %s %.0f s\n", ph.Name, ph.To.Sub(ph.From).Seconds())
		by, bad := map[string][]float64{}, map[string]int{}
		for _, o := range ops {
			if !in(o.at) {
				continue
			}
			names := []string{o.op}
			if o.op != "send" && o.op != "accept" && o.op != "dropped" {
				names = append(names, "ALL READS")
			}
			for _, n := range names {
				by[n] = append(by[n], o.ms)
				if o.status != 200 && o.status != 202 {
					bad[n]++
				}
			}
		}
		for _, n := range []string{"ALL READS", "inbox", "conversations", "folders", "me", "search", "body", "send", "accept", "dropped"} {
			if v := by[n]; len(v) > 0 {
				fmt.Fprintf(rep, "%-14s n=%-6d p50 %7.1f p95 %7.1f p99 %7.1f max %8.1f ms  errors %d\n", n, len(v), pct(v, .5), pct(v, .95), pct(v, .99), v[len(v)-1], bad[n])
			}
		}
		var dl []float64
		for _, x := range delays {
			if in(x.at) {
				dl = append(dl, x.s)
			}
		}
		fmt.Fprintf(rep, "mail delay     n=%-6d p50 %7.1f p95 %7.1f p99 %7.1f max %8.1f s\n", len(dl), pct(dl, .5), pct(dl, .95), pct(dl, .99), pct(dl, 1))
		type pa struct {
			samples, waitingSamples int
			maxWaiting, maxActive   int64
			maxwait                 float64
			sumActive               int64
		}
		pp := map[string]*pa{}
		perTick := map[time.Time]int64{}
		for _, r := range pools {
			if !in(r.at) {
				continue
			}
			if pp[r.user] == nil {
				pp[r.user] = &pa{}
			}
			x := pp[r.user]
			x.samples++
			if r.waiting > 0 {
				x.waitingSamples++
			}
			x.maxWaiting, x.maxActive, x.maxwait = max(x.maxWaiting, r.waiting), max(x.maxActive, r.active), max(x.maxwait, r.maxwait)
			x.sumActive += r.active
			perTick[r.at] += r.active + r.idle
		}
		var top int64
		for _, n := range perTick {
			top = max(top, n)
		}
		for u, x := range pp {
			fmt.Fprintf(rep, "bouncer %-14s sessions max %d mean %.1f; clients waiting max %d in %d of %d samples, longest %0.f ms\n", u, x.maxActive, float64(x.sumActive)/float64(x.samples), x.maxWaiting, x.waitingSamples, x.samples, x.maxwait)
		}
		fmt.Fprintf(rep, "bouncer sessions together max %d\n", top)
	}
	failures.Range(func(k, v any) bool {
		fmt.Fprintf(rep, "FAILED %d x %s\n", v.(*atomic.Int64).Load(), k)
		return true
	})
	ck(os.WriteFile(filepath.Join(out, "report.txt"), []byte(rep.String()), 0o600))
	fmt.Println(rep.String())
}
