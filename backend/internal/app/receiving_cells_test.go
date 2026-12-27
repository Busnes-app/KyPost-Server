//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/directfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// MH10: an MX host forwards relay-domain mail to the cell its region code names, over the
// pinned transport. The cells, codes and endpoints here are fixtures; the production table
// stays empty.

// cellHost is one cell: its receiving runtime behind a pinned TLS listener on loopback.
type cellHost struct {
	r       *receivingRuntime
	created []users.User
	addr    string
	pin     string
	conns   atomic.Int32
	down    atomic.Bool
	limit   atomic.Int32 // above this many connections the cell drops them unanswered; 0 never
	masked  string
	gate    atomic.Pointer[func()]
}

func newCellHost(t *testing.T, masked string, setup ...func(*receivingRuntime)) *cellHost {
	t.Helper()
	r, created := importFixture(t, receivingOrgA, receivingOrgB)
	for _, configure := range setup {
		configure(r)
	}
	setRelay(t, r, "example.test")
	ctx := context.Background()
	if _, err := r.life.AddNativeAlias(ctx, r.stateDir, created[0].ID, masked); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	setAddressSettings(t, r, created[0].ID, func(s *config.UserSettings) {
		s.MaskedAddresses = []config.MaskedAddress{{Address: masked, State: "active", CreatedAt: now, ExpiresAt: now + 3600}}
	})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := receivingCertificate(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &cellHost{r: r, created: created, pin: keyPin(key), masked: masked}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveReceiving(serveCtx, ln, func(conn net.Conn) {
			if n := c.conns.Add(1); c.down.Load() || c.limit.Load() > 0 && n > c.limit.Load() {
				_ = conn.Close()
				return
			}
			if gate := c.gate.Load(); gate != nil {
				(*gate)()
			}
			r.serveTLS(conn, r.tenancy, cert)
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
	c.addr = ln.Addr().String()
	return c
}

// enrol pins an MX key as gateway id in this cell (RX R4, one row per cell).
func (c *cellHost) enrol(t *testing.T, id, pin string) {
	t.Helper()
	if _, err := tenancy.AddGateway(context.Background(), c.r.tenancy, id, pin, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func (c *cellHost) state(t *testing.T, gateway, id string) string {
	t.Helper()
	return stateOf(t, c.r, gateway, id)
}

// cellsHelper sets up this process as cell A's MX host, forwarding to cell B as well.
func cellsHelper(t *testing.T, setup ...func(*receivingRuntime)) (a, b *cellHost, mxKey, mxPin string, remote func(key string)) {
	t.Helper()
	t.Setenv("KYPOST_TENANCY", config.TenancyMulti)
	fakeBucketEnv(t)
	t.Setenv("KY_CELLS", "cell-a")
	t.Setenv("KYPOST_STAFF_ORG_ID", tlsStaffOrg)
	t.Setenv("PUSH_RELAY_URL", "")
	t.Setenv("APNS_RELAY_URL", "")
	previous := relayCellFor
	relayCellFor = fixtureRelayCell
	t.Cleanup(func() { relayCellFor = previous })
	a, b = newCellHost(t, "calm.raven.ak7q2xm@example.test", setup...), newCellHost(t, "quiet.otter.bk7q2xm@example.test")
	keys := t.TempDir()
	if err := os.Chmod(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	keygen := func(name string) (string, string) {
		path := filepath.Join(keys, name+".key")
		var out bytes.Buffer
		if err := runReceivingGateway([]string{"keygen", path}, &out); err != nil {
			t.Fatal(err)
		}
		return path, strings.TrimSpace(out.String())
	}
	mxKey, mxPin = keygen("mx-a")
	a.enrol(t, "mx-a", mxPin)
	b.enrol(t, "mx-a", mxPin)
	remote = func(key string) {
		raw, err := json.Marshal(map[string]any{"key": key, "servers": []string{a.addr}, "server_pins": []string{a.pin},
			"relay_domain": "example.test", "cells": map[string]any{"cell-b": map[string]any{"servers": []string{b.addr}, "server_pins": []string{b.pin}}}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(keys, fmt.Sprintf("remote-%d.json", time.Now().UnixNano()))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KYPOST_RECEIVING_REMOTE", path)
		t.Setenv(mxProfileEnv, "16gib")
	}
	remote(mxKey)
	return a, b, mxKey, mxPin, remote
}

func fixtureRelayCell(code string) (string, bool) {
	cell, ok := map[string]string{
		"a":  "cell-a",
		"b":  "cell-b",
		"c":  "cell-c",
		"7b": "cell-ext",
	}[code]
	return cell, ok
}

func helperBind(id, rcpt, source string) int {
	return exitCode(runReceivingCommand([]string{"bind", id, tlsSender, rcpt, source}, nil))
}

func helperAccept(id string, recipients ...string) int {
	return exitCode(runReceivingCommand([]string{"accept", id, tlsSender, probeSource, "fixture.test", strings.Join(recipients, "\n")}, bytes.NewReader(tlsMessage)))
}

// An address of cell B received at cell A's MX host lands in B, and only B gets the
// message. One message to recipients in A and B lands in both before 250.
func TestCrossCellRelayDelivers(t *testing.T) {
	a, b, _, _, _ := cellsHelper(t)
	if code := helperBind("tx-b", b.masked, probeSource); code != 0 {
		t.Fatalf("bind B's address: exit %d", code)
	}
	if a.state(t, "mx-a", "tx-b") != "gone" || b.state(t, "mx-a", "tx-b") != "staged" {
		t.Fatalf("bind landed A %s, B %s; want only B", a.state(t, "mx-a", "tx-b"), b.state(t, "mx-a", "tx-b"))
	}
	if code := helperAccept("tx-b", b.masked); code != 0 {
		t.Fatalf("accept: exit %d", code)
	}
	if a.state(t, "mx-a", "tx-b") != "gone" || b.state(t, "mx-a", "tx-b") != "pending" {
		t.Fatalf("accept left A %s, B %s; want B pending and nothing in A", a.state(t, "mx-a", "tx-b"), b.state(t, "mx-a", "tx-b"))
	}
	// A +tag on B's masked address still routes by its code, and B resolves it.
	tagged := strings.Replace(b.masked, "@", "+shop@", 1)
	if code := helperBind("tx-tag", tagged, probeSource); code != 0 || b.state(t, "mx-a", "tx-tag") != "staged" || a.state(t, "mx-a", "tx-tag") != "gone" {
		t.Fatalf("bind %s: exit %d, A %s, B %s; want it staged in B only", tagged, code, a.state(t, "mx-a", "tx-tag"), b.state(t, "mx-a", "tx-tag"))
	}
	if code := helperAccept("tx-tag", tagged); code != 0 {
		t.Fatalf("accept tagged recipient: %d", code)
	}

	for _, rcpt := range []string{a.masked, b.masked, "one@example.test"} {
		if code := helperBind("tx-ab", rcpt, probeSource); code != 0 {
			t.Fatalf("bind %s: exit %d", rcpt, code)
		}
	}
	if code := helperAccept("tx-ab", a.masked, b.masked, "one@example.test"); code != 0 {
		t.Fatalf("accept to both cells: exit %d", code)
	}
	for name, c := range map[string]*cellHost{"A": a, "B": b} {
		d, err := c.r.holding.Get(context.Background(), "mx-a", "tx-ab")
		// Sealed at each cell's edge: copies only, never the received bytes.
		if err != nil || d.State != "pending" || d.Raw != nil || len(d.Copies) == 0 {
			t.Fatalf("cell %s holds %q (%v), want the message pending as sealed copies", name, d.State, err)
		}
		meta, err := c.r.holding.GetMetadata(context.Background(), "mx-a", "tx-ab")
		if err != nil || meta.State != "pending" || meta.Raw != nil || len(meta.Copies) != 0 {
			t.Fatalf("cell %s probe loaded sealed copies or lost metadata: %v", name, err)
		}
	}
	if got := len(mustDelivery(t, b, "tx-ab").Bindings); got != 1 {
		t.Fatalf("cell B bound %d recipients, want only its own", got)
	}

	ctx := context.Background()
	scope := ingress.MailBlockScope{Org: receivingOrgA, Account: a.created[0].ID}
	if _, err := a.r.holding.PutMailBlock(ctx, scope, "address", tlsSender); err != nil {
		t.Fatal(err)
	}
	for _, rcpt := range []string{a.masked, b.masked} {
		if code := helperBind("tx-block-in-a", rcpt, probeSource); code != 0 {
			t.Fatalf("personal block changed the RCPT reply: %d", code)
		}
	}
	for range 2 {
		if code := helperAccept("tx-block-in-a", a.masked, b.masked); code != 0 {
			t.Fatalf("silent settlement in A changed the combined DATA reply: %d", code)
		}
	}
	stateA, stateB := a.state(t, "mx-a", "tx-block-in-a"), b.state(t, "mx-a", "tx-block-in-a")
	if stateA != "archived" || stateB != "pending" {
		t.Fatalf("cell-local block affected wrong obligation: A %s B %s", stateA, stateB)
	}
	_, days, err := a.r.holding.MailBlocks(ctx, scope)
	if err != nil || len(days) != 30 || days[29].Count != 1 {
		t.Fatalf("cross-cell DATA replay counted twice: %v %v", days, err)
	}
}

func mustDelivery(t *testing.T, c *cellHost, id string) (d struct{ Bindings []string }) {
	t.Helper()
	got, err := c.r.holding.Get(context.Background(), "mx-a", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range got.Bindings {
		d.Bindings = append(d.Bindings, x.Address)
	}
	return d
}

// A failure in B after A committed answers 451 (exit 1): the sender retries, and A keeps a
// second copy, at least once.
func TestCrossCellRelayFailureInOneCellIsTemporary(t *testing.T) {
	a, b, _, _, _ := cellsHelper(t)
	var aDNSDown atomic.Bool
	a.r.domains.SetLookupForTest(func(context.Context, string) ([]string, error) {
		if aDNSDown.Load() {
			return nil, errors.New("test DNS unavailable")
		}
		d, err := a.r.domains.Read()
		return []string{d.RecordValue()}, err
	})
	for _, rcpt := range []string{a.masked, b.masked} {
		if code := helperBind("tx-fail", rcpt, probeSource); code != 0 {
			t.Fatalf("bind %s: exit %d", rcpt, code)
		}
	}
	b.limit.Store(b.conns.Load() + 1) // B answers held, then drops the accept
	if code := helperAccept("tx-fail", a.masked, b.masked); code != 1 {
		t.Fatalf("accept with B failing: exit %d, want 1 (451)", code)
	}
	if a.state(t, "mx-a", "tx-fail") != "pending" || b.state(t, "mx-a", "tx-fail") != "staged" {
		t.Fatalf("A %s, B %s; want A committed and B still staged", a.state(t, "mx-a", "tx-fail"), b.state(t, "mx-a", "tx-fail"))
	}
	// A replay of the same DATA transaction completes B without recreating A.
	b.limit.Store(0)
	aDNSDown.Store(true)
	if code := helperAccept("tx-fail", a.masked, b.masked); code != 0 {
		t.Fatalf("exact replay must not require another proof from the committed cell: exit %d", code)
	}
	aDNSDown.Store(false)
	for _, c := range []*cellHost{a, b} {
		pass(t, c.r, "import")
		if got := inbox(t, c.r, c.created[0]); len(got) != 1 {
			t.Fatalf("%s: got %v, want one mailbox delivery", c.masked, got)
		}
	}
	if code := helperAccept("tx-fail", a.masked, b.masked); code != 0 {
		t.Fatalf("archived DATA retry: exit %d", code)
	}
	for _, c := range []*cellHost{a, b} {
		if c.state(t, "mx-a", "tx-fail") != "archived" {
			t.Fatalf("%s: exact replay reopened the delivery", c.masked)
		}
	}

	// A cell that bound a recipient but is lost before DATA is not irrelevant.
	if code := helperBind("tx-down", a.masked, probeSource); code != 0 {
		t.Fatal(code)
	}
	if code := helperBind("tx-down", b.masked, probeSource); code != 0 {
		t.Fatal(code)
	}
	b.limit.Store(b.conns.Load())
	if code := helperAccept("tx-down", a.masked, b.masked); code != 1 || a.state(t, "mx-a", "tx-down") != "staged" {
		t.Fatalf("B unreachable after RCPT: exit %d, A %s; want 1 and A untouched", code, a.state(t, "mx-a", "tx-down"))
	}

	if code := helperBind("tx-healthy", b.masked, probeSource); code != 1 {
		t.Fatalf("B unreachable at RCPT: exit %d, want 1 (451)", code)
	}
	if code := helperBind("tx-healthy", a.masked, probeSource); code != 0 {
		t.Fatal(code)
	}
	before := b.conns.Load()
	if code := helperAccept("tx-healthy", a.masked); code != 0 || b.conns.Load() != before {
		t.Fatalf("healthy DATA exit %d, irrelevant cell contacted %d times", code, b.conns.Load()-before)
	}

}

func TestCrossCellProbesAreParallel(t *testing.T) {
	a, b, _, _, _ := cellsHelper(t)
	for _, rcpt := range []string{a.masked, b.masked} {
		if code := helperBind("parallel", rcpt, probeSource); code != 0 {
			t.Fatal(code)
		}
	}
	aDial, bDial, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(done)
	gate := func(c *cellHost, here chan struct{}, peer <-chan struct{}) {
		f := sync.OnceFunc(func() {
			close(here)
			select {
			case <-peer:
			case <-done:
			}
		})
		c.gate.Store(&f)
	}
	gate(a, aDial, bDial)
	gate(b, bDial, aDial)
	if code := helperAccept("parallel", a.masked, b.masked); code != 0 {
		t.Fatalf("DATA did not have both metadata probes in flight: %d", code)
	}
}

func TestCrossCellRejectsEnvelopeMismatch(t *testing.T) {
	a, _, _, _, _ := cellsHelper(t)
	for _, addr := range []string{a.masked, "one@example.test"} {
		if code := helperBind("mismatch", addr, probeSource); code != 0 {
			t.Fatal(code)
		}
	}
	if code := helperAccept("mismatch", a.masked); code != 1 || a.state(t, "mx-a", "mismatch") != "staged" {
		t.Fatalf("holder probe accepted an extra unconfirmed binding: exit %d", code)
	}
	c, err := loadReceivingRemote()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	code, _, err := c.call(ctx, []string{"accept", "mismatch", tlsSender, probeSource, "fixture.test", a.masked}, tlsMessage)
	if err != nil || code != 3 || a.state(t, "mx-a", "mismatch") != "staged" {
		t.Fatalf("DATA accepted a changed binding snapshot: exit %d, %v", code, err)
	}
}

func TestCrossCellCommandHelper(t *testing.T) {
	if os.Getenv("KYPOST_TEST_CROSS_CELL_HELPER") != "true" {
		return
	}
	relayCellFor = fixtureRelayCell
	i := slices.Index(os.Args, "--")
	if i < 0 || len(os.Args) < i+3 || os.Args[i+1] != "receiving" {
		os.Exit(1)
	}
	err := runReceivingCommand(os.Args[i+2:], os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	code := exitCode(err)
	if code < 0 {
		code = 1
	}
	os.Exit(code)
}

// maddyProofBinary is the pinned Maddy, or the test is skipped.
func maddyProofBinary(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("MADDY_PROOF_BINARY")
	if binary == "" {
		t.Skip("set MADDY_PROOF_BINARY to pinned Maddy 0.9.8")
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	if hex.EncodeToString(hash[:]) != "c4f9fe43caac9f193679f97f8763337ea17cb02748dba0ef22d955ebb9c3a242" {
		t.Fatal("unqualified receiving binary")
	}
	return binary
}

// startHostedMaddy runs Maddy on the profile this MX host generates. The caller serves l.
func startHostedMaddy(t *testing.T, binary string) (root string, l *net.TCPListener, leaf *x509.Certificate, cmd *exec.Cmd, log *os.File) {
	t.Helper()
	root = t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STATE_DIR", root)
	t.Setenv("KYPOST_TEST_CROSS_CELL_HELPER", "true")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	address := l.Addr().String()
	cert, key, leaf := receivingTestCertificate(t, root)
	var generated bytes.Buffer
	if err := runReceivingConfig([]string{address, leaf.DNSNames[0], cert, key}, &generated); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prefix := strconv.Quote(executable)
	profile := strings.ReplaceAll(generated.String(), prefix+" receiving", prefix+" -test.run=^TestCrossCellCommandHelper$ -- receiving")
	path := filepath.Join(root, "maddy.conf")
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	log, err = os.Create(filepath.Join(root, "maddy.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	cmd = exec.Command(binary, "--config", path, "run")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			logs, _ := os.ReadFile(log.Name())
			t.Log(string(logs))
		}
	})
	waitMXSocket(t, root)
	return root, l, leaf, cmd, log
}

func dialHostedMaddy(t *testing.T, target string, leaf *x509.Certificate) *smtp.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	c, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client, err := smtp.NewClient(c, leaf.DNSNames[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := client.StartTLS(&tls.Config{RootCAs: roots, ServerName: leaf.DNSNames[0], MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestCrossCellMaddyOutage(t *testing.T) {
	binary := maddyProofBinary(t)
	feedback := feedbackProvider(t)
	a, b, _, _, _ := cellsHelper(t, func(r *receivingRuntime) {
		r.feedbackDomain = testFeedbackDomain
		r.hostedLookupTXT = feedback.dns
	})
	t.Setenv(mxFeedbackListenEnv, "127.0.0.1:2526") // this host runs the feedback listener
	root, l, leaf, cmd, log := startHostedMaddy(t, binary)
	address := l.Addr().String()
	waitSocket(t, mxFeedbackSocket(root))
	global, peer, err := mxConcurrency(true)
	if err != nil {
		t.Fatal(err)
	}
	// One admission across both listeners, split as runMXProxy splits it with --feedback.
	_, feedbackSessions := partitionLimit(global, 4)
	admission := newMXProxyAdmission(global, peer, feedbackSessions)
	go func() { _ = serveMXProxyWithAdmission(l, mxSocket(root), admission, mxSessionLifetime) }()
	fbListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fbListener.Close()
	go func() {
		_ = serveMXProxyWithAdmission(fbListener, mxFeedbackSocket(root), admission, mxSessionLifetime)
	}()
	dialTLS := func(target string) *smtp.Client { return dialHostedMaddy(t, target, leaf) }
	mbSMTP := dialTLS(address)
	fbSMTP := dialTLS(fbListener.Addr().String())
	dataTo := func(rcpt string) {
		t.Helper()
		if err := mbSMTP.Rcpt(rcpt); err != nil {
			t.Fatal(err)
		}
		w, err := mbSMTP.Data()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(tlsMessage); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b.down.Store(true)
	if err := mbSMTP.Mail(tlsSender); err != nil {
		t.Fatal(err)
	}
	var rejection *textproto.Error
	before := a.conns.Load()
	if err := mbSMTP.Rcpt("outside@unconfigured.test"); !errors.As(err, &rejection) || rejection.Code < 500 || a.conns.Load() != before {
		t.Fatalf("an unconfigured destination reached bind: %v", err)
	}
	if err := mbSMTP.Rcpt(b.masked); !errors.As(err, &rejection) || rejection.Code != 451 {
		t.Fatalf("down cell RCPT must get 451: %v", err)
	}
	before = b.conns.Load()
	dataTo(a.masked)
	if b.conns.Load() != before {
		t.Fatal("healthy recipient's DATA contacted the down cell")
	}
	pass(t, a.r, "import")
	if got := inbox(t, a.r, a.created[0]); len(got) != 1 {
		t.Fatalf("healthy cell inbox: %v", got)
	}
	if got := inbox(t, b.r, b.created[0]); len(got) != 0 {
		t.Fatalf("down cell inbox: %v", got)
	}

	b.down.Store(false)
	before = a.conns.Load()
	if err := mbSMTP.Mail(tlsSender); err != nil {
		t.Fatal(err)
	}
	dataTo(b.masked)
	if a.conns.Load() != before {
		t.Fatal("retry to recovered cell contacted the original recipient's cell")
	}
	for _, c := range []*cellHost{a, b} {
		pass(t, c.r, "import")
		if got := inbox(t, c.r, c.created[0]); len(got) != 1 {
			t.Fatalf("%s: want one delivery after sender retries B, got %v", c.masked, got)
		}
	}

	beforeA, beforeB := a.conns.Load(), b.conns.Load()
	if err := fbSMTP.Mail(""); err != nil {
		t.Fatal(err)
	}
	for _, rcpt := range []string{"fbl@b.fb.krotrimail.com", "fbl@missing.fb.krotrimail.com", "unknown@" + testFeedbackDomain} {
		if err := fbSMTP.Rcpt(rcpt); !errors.As(err, &rejection) || rejection.Code < 500 {
			t.Fatalf("reserved recipient %s: %v", rcpt, err)
		}
	}
	if a.conns.Load() != beforeA+1 || b.conns.Load() != beforeB {
		t.Fatal("foreign feedback domains passed the MX domain filter")
	}
	if err := fbSMTP.Reset(); err != nil {
		t.Fatal(err)
	}

	// Mixed mailbox + feedback transactions in EITHER RCPT order, with valid, invalid,
	// and oversized feedback, are rejected at RCPT with 5xx before DATA on both
	// listeners: zero committed mailbox deliveries and zero feedback-ledger mutations.
	// On the feedback listener (either order) and mailbox listener (feedback-first),
	// zero ingress deliveries are staged at all; on mailbox-first order on the mailbox
	// listener, the first valid mailbox RCPT creates only a bounded staged Bind
	// reservation (zero accepted/committed body bytes, later discarded by the normal
	// staged-reservation expiry sweep) before the feedback RCPT is rejected with 550.
	mixedID := strings.Repeat("d", 48)
	recordFeedbackFixture(t, a.r.state, a.created[0].ID, receivingOrgA, mixedID, "mixed@external.test")
	validMixed := feedback.sign(mixedID, state.SESComplaint, "mixed@external.test", "Valid mixed report")
	invalidMixed := bytes.Replace(validMixed, []byte("Valid mixed report"), []byte("Forged mixed report"), 1)
	oversizedMixed := feedback.sign(mixedID, state.SESComplaint, "mixed@external.test", strings.Repeat("fixture\r\n", directfeedback.MaxReport/8))
	mixedPayloads := map[string][]byte{"valid": validMixed, "invalid": invalidMixed, "oversized": oversizedMixed}
	snapshotIngress := func(c *cellHost, gateway string) (total int, nonStaged int) {
		list, err := c.r.holding.List(context.Background(), gateway, 0, 100)
		if err != nil {
			t.Fatalf("list ingress deliveries: %v", err)
		}
		for _, item := range list {
			if item.State != "staged" {
				nonStaged++
			}
		}
		return len(list), nonStaged
	}
	beforeTotalA, beforeNonStagedA := snapshotIngress(a, "mx-a")
	beforeTotalB, beforeNonStagedB := snapshotIngress(b, "mx-a")
	for _, tc := range []struct {
		listener string
		client   *smtp.Client
		order    []string
	}{
		{"feedback", fbSMTP, []string{a.masked, "fbl@" + testFeedbackDomain}},
		{"feedback", fbSMTP, []string{"fbl@" + testFeedbackDomain, a.masked}},
		{"mailbox", mbSMTP, []string{"fbl@" + testFeedbackDomain, a.masked}},
	} {
		for payloadName, payload := range mixedPayloads {
			err := sendFeedbackSMTP(tc.client, payload, tc.order...)
			if !errors.As(err, &rejection) || rejection.Code < 500 {
				t.Fatalf("mixed transaction (%s listener, %v, %s) not rejected with 5xx: %v", tc.listener, tc.order, payloadName, err)
			}
			if err := tc.client.Reset(); err != nil {
				t.Fatalf("reset after mixed rejection (%s, %v, %s): %v", tc.listener, tc.order, payloadName, err)
			}
		}
	}
	if afterTotalA, _ := snapshotIngress(a, "mx-a"); afterTotalA != beforeTotalA {
		t.Fatalf("feedback-listener / feedback-first mixed attempts staged ingress rows on cell A: before=%d after=%d", beforeTotalA, afterTotalA)
	}
	if afterTotalB, _ := snapshotIngress(b, "mx-a"); afterTotalB != beforeTotalB {
		t.Fatalf("feedback-listener / feedback-first mixed attempts staged ingress rows on cell B: before=%d after=%d", beforeTotalB, afterTotalB)
	}
	for payloadName, payload := range mixedPayloads {
		err := sendFeedbackSMTP(mbSMTP, payload, a.masked, "fbl@"+testFeedbackDomain)
		if !errors.As(err, &rejection) || rejection.Code < 500 {
			t.Fatalf("mixed transaction (mailbox listener, mailbox-first, %s) not rejected with 5xx: %v", payloadName, err)
		}
		if err := mbSMTP.Reset(); err != nil {
			t.Fatalf("reset after mixed rejection (mailbox, mailbox-first, %s): %v", payloadName, err)
		}
	}
	if _, afterNonStagedA := snapshotIngress(a, "mx-a"); afterNonStagedA != beforeNonStagedA {
		t.Fatalf("mailbox-first mixed attempts committed ingress deliveries on cell A: before=%d after=%d", beforeNonStagedA, afterNonStagedA)
	}
	if _, afterNonStagedB := snapshotIngress(b, "mx-a"); afterNonStagedB != beforeNonStagedB {
		t.Fatalf("mailbox-first mixed attempts committed ingress deliveries on cell B: before=%d after=%d", beforeNonStagedB, afterNonStagedB)
	}
	if held, err := a.r.holding.HeldBytesByMailbox(context.Background()); err != nil || len(held) != 0 {
		t.Fatalf("mixed transactions admitted body bytes into holding store: %v, %v", held, err)
	}
	if got, err := a.r.state.Suppressions(context.Background(), a.created[0].ID, time.Now().Unix()); err != nil || len(got) != 0 {
		t.Fatalf("mixed transactions mutated feedback ledger: %v, %v", got, err)
	}
	for _, c := range []*cellHost{a, b} {
		pass(t, c.r, "import")
		if got := inbox(t, c.r, c.created[0]); len(got) != 1 {
			t.Fatalf("mixed transactions mutated mailbox inbox: %v", got)
		}
	}

	for _, tc := range []struct {
		kind, id, original string
		recipients         []string
	}{
		{state.SESComplaint, strings.Repeat("a", 48), "arf@external.test", []string{"fbl@" + testFeedbackDomain, "b+" + strings.Repeat("a", 48) + "@" + testFeedbackDomain}},
		{state.SESHard, strings.Repeat("b", 48), "dsn@external.test", []string{"b+" + strings.Repeat("b", 48) + "@" + testFeedbackDomain}},
		// Near-limit valid report (~240 KiB) passes full outer DKIM verification on the 320K listener.
		{state.SESComplaint, strings.Repeat("e", 48), "nearlimit@external.test", []string{"fbl@" + testFeedbackDomain}},
	} {
		recordFeedbackFixture(t, a.r.state, a.created[0].ID, receivingOrgA, tc.id, tc.original)
		human := "Report"
		if tc.original == "nearlimit@external.test" {
			human = strings.Repeat("ok-line!\r\n", 24*1024)
		}
		raw := feedback.sign(tc.id, tc.kind, tc.original, human)
		if err := sendFeedbackSMTP(fbSMTP, raw, tc.recipients...); err != nil {
			t.Fatalf("signed %s report (%s): %v", tc.kind, tc.original, err)
		}
	}
	got, err := a.r.state.Suppressions(context.Background(), a.created[0].ID, time.Now().Unix())
	if err != nil || len(got) != 3 || b.conns.Load() != beforeB {
		t.Fatalf("feedback not processed in its own cell: %v %v, peer calls=%d", got, err, b.conns.Load()-beforeB)
	}

	// Finding 2: >256 KiB feedback with omitted SIZE and false/understated SIZE rejects with 552 + alert log,
	// declared oversized SIZE rejects immediately at MAIL FROM with 552, and multi-MiB floods with omitted or
	// understated SIZE stop at Maddy's 320 KiB feedback cap without buffering 25 MiB in RAM.
	raw := feedback.sign(strings.Repeat("c", 48), state.SESComplaint, "", strings.Repeat("fixture\r\n", directfeedback.MaxReport/8))
	for _, tc := range []struct {
		name string
		size int // -1 omits SIZE
	}{
		{"omitted SIZE", -1},
		{"understated SIZE", 100},
	} {
		err = sendFeedbackSMTPWithSize(fbSMTP, tc.size, raw, "fbl@"+testFeedbackDomain)
		if !errors.As(err, &rejection) || rejection.Code != 552 {
			t.Fatalf("oversized SMTP report (%s) did not get 552: %v", tc.name, err)
		}
	}
	logged, err := os.ReadFile(log.Name())
	if err != nil || bytes.Count(logged, []byte(`"exit_code":15`)) < 2 || bytes.Count(logged, []byte(`"smtp_msg":"Feedback report exceeds 256 KiB"`)) < 2 {
		t.Fatalf("oversized SMTP reports produced no MX log signal: %v\n%s", err, logged)
	}
	// Declared oversized SIZE is refused immediately at MAIL FROM with 552.
	if err := sendFeedbackSMTPWithSize(fbSMTP, 1<<20, []byte("From: a@b.test\r\n\r\nhi\r\n"), "fbl@"+testFeedbackDomain); !errors.As(err, &rejection) || rejection.Code != 552 {
		t.Fatalf("declared oversized SIZE did not get immediate 552: %v", err)
	}
	// Multi-MiB DATA floods with omitted and false/understated SIZE must not buffer 16-25 MiB in Maddy RAM.
	hwmBefore := procVmHWMKiB(t, cmd.Process.Pid)
	connsBeforeFlood := a.conns.Load()
	floodHeader := []byte("From: reports@reporter.test\r\nSubject: flood\r\n\r\n")
	floodChunk := bytes.Repeat([]byte(strings.Repeat("x", 78)+"\r\n"), 1024) // 80 KiB
	for _, tc := range []struct {
		name string
		size int
	}{
		{"16MiB omitted SIZE", -1},
		{"16MiB understated SIZE", 100},
	} {
		err = sendFeedbackSMTPChunks(fbSMTP, tc.size, "fbl@"+testFeedbackDomain, floodHeader, floodChunk, 200) // ~16 MiB
		if !errors.As(err, &rejection) || rejection.Code != 552 {
			t.Fatalf("flood (%s) did not get 552: %v", tc.name, err)
		}
		if err := fbSMTP.Reset(); err != nil {
			fbSMTP = dialTLS(fbListener.Addr().String())
		}
	}
	hwmAfter := procVmHWMKiB(t, cmd.Process.Pid)
	// Two 16 MiB floods (32 MiB total) must leave Maddy's peak RSS well below a single 16 MiB buffer.
	if deltaKiB := hwmAfter - hwmBefore; deltaKiB > 12*1024 {
		t.Fatalf("Maddy VmHWM grew by %d KiB during 16 MiB feedback floods (before=%d KiB, after=%d KiB)", deltaKiB, hwmBefore, hwmAfter)
	}
	// Only the two RCPT binds should have contacted cell A; neither flood should have reached receiving feedback.
	if gotConns := a.conns.Load() - connsBeforeFlood; gotConns != 2 {
		t.Fatalf("16 MiB feedback floods contacted replica %d times, want 2 (RCPT bind only)", gotConns)
	}
	logged, err = os.ReadFile(log.Name())
	if err != nil || bytes.Count(logged, []byte(`SMTP error 552: Maximum message size exceeded`)) < 2 {
		t.Fatalf("16 MiB feedback floods lacked Maddy max_message_size 552 log signal: %v\n%s", err, logged)
	}
	if got, err := a.r.state.Suppressions(context.Background(), a.created[0].ID, time.Now().Unix()); err != nil || len(got) != 3 {
		t.Fatalf("oversized reports or floods mutated feedback ledger: %v %v", got, err)
	}
	for _, c := range []*cellHost{a, b} {
		pass(t, c.r, "import")
		if got := inbox(t, c.r, c.created[0]); len(got) != 1 {
			t.Fatal("feedback went to a mailbox", got)
		}
	}
}

func waitSocket(t *testing.T, path string) {
	t.Helper()
	limit := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(limit) {
			t.Fatalf("pinned Maddy did not open socket %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func procVmHWMKiB(t *testing.T, pid int) int64 {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				v, err := strconv.ParseInt(fields[0], 10, 64)
				if err == nil {
					return v
				}
			}
		}
	}
	t.Fatalf("VmHWM not found in /proc/%d/status", pid)
	return 0
}

func sendFeedbackSMTP(s *smtp.Client, raw []byte, recipients ...string) error {
	return sendFeedbackSMTPWithSize(s, -1, raw, recipients...)
}

func sendFeedbackSMTPWithSize(s *smtp.Client, size int, raw []byte, recipients ...string) error {
	if size < 0 {
		if err := s.Mail(""); err != nil {
			return err
		}
	} else {
		id, err := s.Text.Cmd("MAIL FROM:<> SIZE=%d", size)
		if err != nil {
			return err
		}
		s.Text.StartResponse(id)
		_, _, err = s.Text.ReadResponse(250)
		s.Text.EndResponse(id)
		if err != nil {
			return err
		}
	}
	for _, recipient := range recipients {
		if err := s.Rcpt(recipient); err != nil {
			return err
		}
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	return w.Close()
}

func sendFeedbackSMTPChunks(s *smtp.Client, size int, recipient string, header, chunk []byte, count int) error {
	if size < 0 {
		if err := s.Mail(""); err != nil {
			return err
		}
	} else {
		id, err := s.Text.Cmd("MAIL FROM:<> SIZE=%d", size)
		if err != nil {
			return err
		}
		s.Text.StartResponse(id)
		_, _, err = s.Text.ReadResponse(250)
		s.Text.EndResponse(id)
		if err != nil {
			return err
		}
	}
	if err := s.Rcpt(recipient); err != nil {
		return err
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	for range count {
		if _, err := w.Write(chunk); err != nil {
			return err
		}
	}
	return w.Close()
}

// An extended 2-character region code (7-prefixed) routes to its cell with the 6 random
// characters intact, including with a +tag, while bare '7', reserved '77', wrong-length
// tails and unknown extended codes fall back to the own cell (never contacting the extended
// cell) and count against the probe budget.
func TestCrossCellRelayExtendedCode(t *testing.T) {
	a, b, mxKey, mxPin, _ := cellsHelper(t)
	ext := newCellHost(t, "bright.falcon.7bk7q2xm@example.test")
	ext.enrol(t, "mx-a", mxPin)
	raw, err := json.Marshal(map[string]any{
		"key": mxKey, "servers": []string{a.addr}, "server_pins": []string{a.pin},
		"relay_domain": "example.test",
		"cells": map[string]any{
			"cell-b":   map[string]any{"servers": []string{b.addr}, "server_pins": []string{b.pin}},
			"cell-ext": map[string]any{"servers": []string{ext.addr}, "server_pins": []string{ext.pin}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(mxKey), "remote-ext.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYPOST_RECEIVING_REMOTE", path)

	if code := helperBind("tx-ext", ext.masked, probeSource); code != 0 {
		t.Fatalf("bind extended-code address %s: exit %d", ext.masked, code)
	}
	if a.state(t, "mx-a", "tx-ext") != "gone" || b.state(t, "mx-a", "tx-ext") != "gone" || ext.state(t, "mx-a", "tx-ext") != "staged" {
		t.Fatalf("extended bind landed A=%s B=%s ext=%s; want only ext staged",
			a.state(t, "mx-a", "tx-ext"), b.state(t, "mx-a", "tx-ext"), ext.state(t, "mx-a", "tx-ext"))
	}
	if code := helperAccept("tx-ext", ext.masked); code != 0 {
		t.Fatalf("accept extended-code address: exit %d", code)
	}
	if ext.state(t, "mx-a", "tx-ext") != "pending" || a.state(t, "mx-a", "tx-ext") != "gone" {
		t.Fatalf("accept left A=%s ext=%s; want ext pending and nothing in A",
			a.state(t, "mx-a", "tx-ext"), ext.state(t, "mx-a", "tx-ext"))
	}

	// Plus-tagged extended address still routes by "7b".
	tagged := strings.Replace(ext.masked, "@", "+news@", 1)
	if code := helperBind("tx-ext-tag", tagged, probeSource); code != 0 || ext.state(t, "mx-a", "tx-ext-tag") != "staged" || a.state(t, "mx-a", "tx-ext-tag") != "gone" {
		t.Fatalf("bind tagged extended %s: exit %d A=%s ext=%s", tagged, code, a.state(t, "mx-a", "tx-ext-tag"), ext.state(t, "mx-a", "tx-ext-tag"))
	}
	if code := helperAccept("tx-ext-tag", tagged); code != 0 {
		t.Fatalf("accept tagged extended: exit %d", code)
	}

	// Bare '7', reserved '77', wrong random length and unknown extended codes go to own cell A.
	const badSource = "192.0.2.78"
	beforeB, beforeExt := b.conns.Load(), ext.conns.Load()
	badAddrs := []string{
		"bare.bear.7k7q2xm@example.test",   // bare 7 + 6 random (invalid)
		"res.ram.77k7q2xm@example.test",    // reserved 77 + 6 random
		"short.seal.7bk7q2x@example.test",  // 7b + only 5 random
		"long.lark.7bk7q2xm4@example.test", // 7b + 7 random
		"unk.urchin.7zk7q2xm@example.test", // unassigned extended code 7z
	}
	for i := range probeLimit {
		rcpt := badAddrs[i%len(badAddrs)]
		if code := helperBind(fmt.Sprint("bad-ext-", i), rcpt, badSource); code != 3 {
			t.Fatalf("bad extended %d (%s): exit %d, want 3", i, rcpt, code)
		}
	}
	if code := helperBind("bad-ext-limit", a.masked, badSource); code != 13 {
		t.Fatalf("past probe budget for bad extended addresses: exit %d, want 13", code)
	}
	if b.conns.Load() != beforeB || ext.conns.Load() != beforeExt {
		t.Fatalf("remote cells contacted for invalid/unknown extended codes: B=%d ext=%d",
			b.conns.Load()-beforeB, ext.conns.Load()-beforeExt)
	}
}

// A relay address whose code names no cell this host forwards to goes to the own cell, which
// refuses it as unknown and counts it against the source's budget; B sees none of it.
func TestCrossCellRelayUnknownCodeIsCountedHere(t *testing.T) {
	a, b, _, _, _ := cellsHelper(t)
	const source = "192.0.2.77"
	before := b.conns.Load()
	for i := range probeLimit {
		rcpt := []string{"lost.lynx.z7q2xm4@example.test", "far.fox.c7q2xm4@example.test", "odd.owl.b7q2@example.test"}[i%3]
		if code := helperBind(fmt.Sprint("u", i), rcpt, source); code != 3 {
			t.Fatalf("unknown code %d (%s): exit %d, want 3", i, rcpt, code)
		}
	}
	if code := helperBind("u-live", a.masked, source); code != 13 {
		t.Fatalf("past the budget: exit %d, want 13 (the refusals were counted in A)", code)
	}
	if b.conns.Load() != before {
		t.Fatalf("cell B was contacted %d times for codes it does not own", b.conns.Load()-before)
	}
}

// A cell that has not pinned the MX host refuses it in the handshake: B's address answers
// 451 and nothing is staged in B, while A, which pinned it, still takes its own mail.
func TestCrossCellRelayUnpinnedGatewayRefused(t *testing.T) {
	a, b, _, _, remote := cellsHelper(t)
	path := filepath.Join(filepath.Dir(os.Getenv("KYPOST_RECEIVING_REMOTE")), "mx-x.key")
	var out bytes.Buffer
	if err := runReceivingGateway([]string{"keygen", path}, &out); err != nil {
		t.Fatal(err)
	}
	a.enrol(t, "mx-x", strings.TrimSpace(out.String()))
	remote(path)
	before := b.conns.Load()
	if code := helperBind("tx-x", b.masked, probeSource); code != 1 {
		t.Fatalf("bind into a cell without the pin: exit %d, want 1 (451)", code)
	}
	if b.conns.Load() == before || b.state(t, "mx-x", "tx-x") != "gone" {
		t.Fatalf("B: %d connections, %s; want a refused handshake and nothing staged", b.conns.Load()-before, b.state(t, "mx-x", "tx-x"))
	}
	if code := helperBind("tx-x", a.masked, probeSource); code != 0 || a.state(t, "mx-x", "tx-x") != "staged" {
		t.Fatalf("A's own address: exit %d, %s", code, a.state(t, "mx-x", "tx-x"))
	}
}

// held answers 0 for a transaction the caller's gateway holds and 3 for one it does not, and
// a remote file with cells is checked like the own cell's servers.
func TestCrossCellRemoteFile(t *testing.T) {
	a, _, mxKey, _, _ := cellsHelper(t)
	c, err := loadReceivingRemote()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if code, _, err := c.call(ctx, []string{"held", "nothing-here"}, nil); err != nil || code != 3 {
		t.Fatalf("held, nothing bound: %d %v", code, err)
	}
	if code := helperBind("tx-held", a.masked, probeSource); code != 0 {
		t.Fatal(code)
	}
	if code, _, err := c.call(ctx, []string{"held", "tx-held"}, nil); err != nil || code != 0 {
		t.Fatalf("held, bound: %d %v", code, err)
	}
	cell := func(servers []string, pins []string) map[string]any {
		return map[string]any{"servers": servers, "server_pins": pins}
	}
	good := cell([]string{"10.0.0.2:4650"}, []string{a.pin})
	for name, file := range map[string]map[string]any{
		"cells without relay_domain": {"cells": map[string]any{"cell-b": good}},
		"relay_domain without cells": {"relay_domain": "example.test"},
		"bad relay_domain":           {"relay_domain": "Example.Test", "cells": map[string]any{"cell-b": good}},
		"bad cell slug":              {"relay_domain": "example.test", "cells": map[string]any{"Cell-B": good}},
		"public server":              {"relay_domain": "example.test", "cells": map[string]any{"cell-b": cell([]string{"203.0.113.5:4650"}, []string{a.pin})}},
		"no pins":                    {"relay_domain": "example.test", "cells": map[string]any{"cell-b": cell([]string{"10.0.0.2:4650"}, nil)}},
		"bad pin":                    {"relay_domain": "example.test", "cells": map[string]any{"cell-b": cell([]string{"10.0.0.2:4650"}, []string{"zz"})}},
		"unknown field":              {"relay_domain": "example.test", "cells": map[string]any{"cell-b": map[string]any{"servers": []string{"10.0.0.2:4650"}, "server_pins": []string{a.pin}, "x": 1}}},
		"null cell":                  {"relay_domain": "example.test", "cells": map[string]any{"cell-b": nil}},
	} {
		file["key"], file["servers"], file["server_pins"] = mxKey, []string{a.addr}, []string{a.pin}
		raw, _ := json.Marshal(file)
		path := filepath.Join(t.TempDir(), "remote.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KYPOST_RECEIVING_REMOTE", path)
		if _, err := loadReceivingRemote(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
