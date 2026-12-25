package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNSBL answers each list from a table: "listed", "clear", "error", "timeout" or
// "other" (an answer other than 127.0.0.2). It records every query.
func fakeDNSBL(t *testing.T, answers map[string]string) *[]string {
	t.Helper()
	var mu sync.Mutex
	queries := &[]string{}
	t.Setenv(receivingDNSBLResolverEnv, "127.0.0.1:53")
	previous, previousTimeout := receivingDNSBLLookup, receivingDNSBLTimeout
	receivingDNSBLTimeout = 50 * time.Millisecond
	receivingDNSBLLookup = func(ctx context.Context, host string) ([]string, error) {
		mu.Lock()
		*queries = append(*queries, host)
		mu.Unlock()
		for _, list := range receivingDNSBLs {
			if !strings.HasSuffix(host, "."+list.zone+".") {
				continue
			}
			switch answers[list.name] {
			case "listed":
				return []string{"127.0.0.2"}, nil
			case "error":
				return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
			case "timeout":
				<-ctx.Done()
				return nil, ctx.Err()
			case "other":
				return []string{"127.255.255.254"}, nil
			}
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	t.Cleanup(func() { receivingDNSBLLookup, receivingDNSBLTimeout = previous, previousTimeout })
	return queries
}

// Every case: none, one, both, a lookup error or timeout on each list and on both. Only an
// exact 127.0.0.2 listing counts; an unreadable list counts as not listing the peer and is
// logged; IPv6 peers are never looked up; the log names the list, never the peer.
func TestReceivingDNSBLHits(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "events")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(receivingEventLogEnv, logPath)
	for _, tc := range []struct {
		name          string
		brbl, spamcop string
		want          []string
		logged        []string
	}{
		{"none", "clear", "clear", nil, nil},
		{"brbl only", "listed", "clear", []string{"brbl"}, []string{"brbl listed"}},
		{"spamcop only", "clear", "listed", []string{"spamcop"}, []string{"spamcop listed"}},
		{"both", "listed", "listed", []string{"brbl", "spamcop"}, []string{"brbl listed", "spamcop listed"}},
		{"brbl error, spamcop listed", "error", "listed", []string{"spamcop"}, []string{"brbl error", "spamcop listed"}},
		{"spamcop error, brbl listed", "listed", "error", []string{"brbl"}, []string{"brbl listed", "spamcop error"}},
		{"both error", "error", "error", nil, []string{"brbl error", "spamcop error"}},
		{"both time out", "timeout", "timeout", nil, []string{"brbl error", "spamcop error"}},
		{"brbl times out, spamcop listed", "timeout", "listed", []string{"spamcop"}, []string{"brbl error", "spamcop listed"}},
		{"unexpected answers", "other", "other", nil, []string{"brbl error", "spamcop error"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Truncate(logPath, 0); err != nil {
				t.Fatal(err)
			}
			queries := fakeDNSBL(t, map[string]string{"brbl": tc.brbl, "spamcop": tc.spamcop})
			start := time.Now()
			got := receivingDNSBLHits(context.Background(), "192.0.2.7")
			if !slices.Equal(got, tc.want) {
				t.Fatalf("hits %v, want %v", got, tc.want)
			}
			if time.Since(start) > time.Second {
				t.Fatal("a slow list held the lookup past its timeout")
			}
			slices.Sort(*queries)
			if !slices.Equal(*queries, []string{"7.2.0.192.b.barracudacentral.org.", "7.2.0.192.bl.spamcop.net."}) {
				t.Fatalf("queries %v", *queries)
			}
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			var logged []string
			for line := range strings.Lines(string(raw)) {
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil || entry["message"] != "mx dnsbl lookup" {
					t.Fatalf("log line %q", line)
				}
				logged = append(logged, entry["target"].(string)+" "+entry["result"].(string))
			}
			slices.Sort(logged)
			if !slices.Equal(logged, tc.logged) || strings.Contains(string(raw), "192.0.2.7") {
				t.Fatalf("logged %v (%s), want %v and no peer", logged, raw, tc.logged)
			}
		})
	}
	queries := fakeDNSBL(t, map[string]string{"brbl": "listed", "spamcop": "listed"})
	for _, ip := range []string{"2001:db8::7", "::192.0.2.7", "2002:c000:207::1", "64:ff9b::192.0.2.7", "not-an-ip", ""} {
		if hits := receivingDNSBLHits(context.Background(), ip); hits != nil {
			t.Fatalf("%q: %v", ip, hits)
		}
	}
	if hits := receivingDNSBLHits(context.Background(), "::ffff:192.0.2.7"); len(hits) != 2 {
		t.Fatalf("an IPv4-mapped peer was not checked: %v", hits)
	}
	if len(*queries) != 2 {
		t.Fatalf("non-IPv4 peers were looked up: %v", *queries)
	}
}

// RFC 5782 query names: reversed octets for IPv4 and reversed nibbles for IPv6 (its section
// 2.4 example). An IPv6 peer is asked only of lists marked ipv6, by nibble name, through the
// same verdict path; IPv4 peers still ask every list; the startup check asks an IPv6 list for
// its ::ffff:7f00:2 test entry. No shipped list is IPv6 (Owner decision 8), so a test list
// stands in.
func TestReceivingDNSBLIPv6(t *testing.T) {
	const rfcName = "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2"
	for ip, want := range map[string]string{
		"192.0.2.7":                 "7.2.0.192",
		"2001:db8:1:2:3:4:567:89ab": rfcName,
		"::ffff:7f00:2":             "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",
	} {
		if got := receivingDNSBLQuery(netip.MustParseAddr(ip)); got != want {
			t.Fatalf("%s: %s, want %s", ip, got, want)
		}
	}
	for _, list := range receivingDNSBLs {
		if list.ipv6 {
			t.Fatalf("%s is marked IPv6 without an owner-approved terms check (Owner decision 8)", list.name)
		}
	}
	previous := receivingDNSBLs
	receivingDNSBLs = append(slices.Clone(previous), receivingDNSBL{"v6test", "v6.dnsbl.test", "KRT_RBL_V6TEST", true})
	t.Cleanup(func() { receivingDNSBLs = previous })
	t.Setenv(receivingDNSBLResolverEnv, "127.0.0.1:53")
	t.Setenv("STATE_DIR", t.TempDir())
	var mu sync.Mutex
	var queries []string
	listed := map[string]bool{
		rfcName + ".v6.dnsbl.test.": true,
		"7.2.0.192.v6.dnsbl.test.":  true,
		"2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.v6.dnsbl.test.": true,
		"2.0.0.127.v6.dnsbl.test.":          true,
		"2.0.0.127.b.barracudacentral.org.": true,
		"2.0.0.127.bl.spamcop.net.":         true,
	}
	previousLookup := receivingDNSBLLookup
	receivingDNSBLLookup = func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		queries = append(queries, host)
		mu.Unlock()
		if listed[host] {
			return []string{"127.0.0.2"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	t.Cleanup(func() { receivingDNSBLLookup = previousLookup })
	reset := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := slices.Sorted(slices.Values(queries))
		queries = nil
		return got
	}

	if hits := receivingDNSBLVerdict(context.Background(), "tx-v6", "2001:db8:1:2:3:4:567:89ab", true); !slices.Equal(hits, []string{"v6test"}) {
		t.Fatalf("IPv6 peer hits %v", hits)
	}
	if got := reset(); !slices.Equal(got, []string{rfcName + ".v6.dnsbl.test."}) {
		t.Fatalf("IPv6 peer asked %v; only the IPv6 list, by nibble name", got)
	}
	if hits := receivingDNSBLHits(context.Background(), "2001:db8::8"); hits != nil {
		t.Fatalf("unlisted IPv6 peer hits %v", hits)
	}
	if got := reset(); len(got) != 1 || !strings.HasSuffix(got[0], ".8.b.d.0.1.0.0.2.v6.dnsbl.test.") {
		t.Fatalf("unlisted IPv6 peer asked %v", got)
	}
	// IPv4-compatible, 6to4 and NAT64 peers stay IPv6: only the IPv6 list, by nibble name.
	for _, ip := range []string{"::192.0.2.7", "2002:c000:207::1", "64:ff9b::192.0.2.7"} {
		want := receivingDNSBLQuery(netip.MustParseAddr(ip)) + ".v6.dnsbl.test."
		if hits := receivingDNSBLHits(context.Background(), ip); hits != nil {
			t.Fatalf("%s: hits %v", ip, hits)
		}
		if got := reset(); !slices.Equal(got, []string{want}) || len(want) != len(rfcName+".v6.dnsbl.test.") {
			t.Fatalf("%s asked %v, want only %s", ip, got, want)
		}
	}
	if hits := receivingDNSBLHits(context.Background(), "fe80::1%eth0"); hits != nil || len(reset()) != 0 {
		t.Fatalf("a zoned address was looked up: %v", hits)
	}
	if hits := receivingDNSBLHits(context.Background(), "192.0.2.7"); !slices.Equal(hits, []string{"v6test"}) {
		t.Fatalf("IPv4 peer hits %v", hits)
	}
	if got := reset(); !slices.Equal(got, []string{"7.2.0.192.b.barracudacentral.org.", "7.2.0.192.bl.spamcop.net.", "7.2.0.192.v6.dnsbl.test."}) {
		t.Fatalf("IPv4 peer asked %v", got)
	}

	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", tlsStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_RECEIVING_REMOTE", "/kypost/mx/remote.json")
	t.Setenv(receivingEventLogEnv, "")
	var out bytes.Buffer
	if err := runReceivingDNSBLCheck(&out); err != nil || out.Len() != 0 {
		t.Fatalf("every test entry answered, yet: %v %q", err, out.String())
	}
	if got := reset(); !slices.Contains(got, "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.v6.dnsbl.test.") {
		t.Fatalf("the IPv6 list's test entry was not asked: %v", got)
	}
	delete(listed, "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.v6.dnsbl.test.")
	if err := runReceivingDNSBLCheck(&out); err != nil || !strings.Contains(out.String(), "v6.dnsbl.test did not list its test entry") {
		t.Fatalf("a missing IPv6 test entry was not warned: %v %q", err, out.String())
	}
}

// The MX helper refuses bind and accept with exit 16 when both lists agree, before any
// replica is asked; with one list, accept carries it in the request's rbl field; bind never
// carries it; errors on either or both lists change nothing.
func TestReceivingDNSBLForward(t *testing.T) {
	f := multiReceivingFixture(t)
	key, _ := f.key(t, "a", "mx-a")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.cert}, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	headers := make(chan map[string]any, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadSlice('\n')
			var header map[string]any
			_ = json.Unmarshal(line, &header)
			headers <- header
			_, _ = c.Write([]byte{0})
			_ = c.Close()
		}
	}()
	f.remote(t, key, []string{ln.Addr().String()})
	for _, tc := range []struct {
		name          string
		brbl, spamcop string
		code          int
		rbl           []any
	}{
		{"none", "clear", "clear", 0, nil},
		{"brbl", "listed", "clear", 0, []any{"brbl"}},
		{"spamcop", "clear", "listed", 0, []any{"spamcop"}},
		{"both", "listed", "listed", receivingDNSBLListed, nil},
		{"brbl error", "error", "clear", 0, nil},
		{"spamcop error", "clear", "error", 0, nil},
		{"both error", "error", "error", 0, nil},
		{"brbl error, spamcop listed", "error", "listed", 0, []any{"spamcop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeDNSBL(t, map[string]string{"brbl": tc.brbl, "spamcop": tc.spamcop})
			id := "tx-" + strings.ReplaceAll(tc.name, " ", "-")
			bind := []string{"bind", id, tlsSender, "one@example.test", "192.0.2.7"}
			accept := []string{"accept", id, tlsSender, "192.0.2.7", "mx.outside.test"}
			for _, args := range [][]string{bind, accept} {
				var input io.Reader
				if args[0] == "accept" {
					input = bytes.NewReader(tlsMessage)
				}
				err := runReceivingCommand(args, input)
				if got := exitCode(err); got != tc.code {
					t.Fatalf("%s exited %d (%v), want %d", args[0], got, err, tc.code)
				}
				if tc.code != 0 {
					if !errors.Is(err, errReceivingDNSBLListed) {
						t.Fatalf("%s: %v", args[0], err)
					}
					select {
					case h := <-headers:
						t.Fatalf("a listed peer reached the replica: %v", h)
					case <-time.After(50 * time.Millisecond):
					}
					continue
				}
				h := <-headers
				rbl, present := h["rbl"]
				if args[0] == "bind" && present || args[0] == "accept" && (tc.rbl == nil) == present ||
					tc.rbl != nil && args[0] == "accept" && !slices.Equal(rbl.([]any), tc.rbl) {
					t.Fatalf("%s header %v, want rbl %v", args[0], h, tc.rbl)
				}
			}
		})
	}
}

// The RCPTs of one transaction are looked up once, however many there are: a slow, failing
// resolver costs one lookup per list for all 100 binds, and accept looks up afresh once, so
// the transaction stays well inside its budget. A new transaction looks up again.
func TestReceivingDNSBLOncePerTransaction(t *testing.T) {
	f := multiReceivingFixture(t)
	key, _ := f.key(t, "a", "mx-a")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.cert}, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = bufio.NewReader(c).ReadSlice('\n')
				_, _ = c.Write([]byte{0})
				_ = c.Close()
			}()
		}
	}()
	f.remote(t, key, []string{ln.Addr().String()})
	queries := fakeDNSBL(t, map[string]string{"brbl": "timeout", "spamcop": "listed"})
	start := time.Now()
	for i := range 100 {
		if err := runReceivingCommand([]string{"bind", "tx-many", tlsSender, fmt.Sprintf("r%d@example.test", i), "192.0.2.9"}, nil); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := runReceivingCommand([]string{"accept", "tx-many", tlsSender, "192.0.2.9", "mx.outside.test"}, bytes.NewReader(tlsMessage)); err != nil {
		t.Fatal(err)
	}
	if len(*queries) != 4 || time.Since(start) > 10*time.Second {
		t.Fatalf("100 RCPTs and accept made %d queries in %v, want 2 for the binds and 2 for accept", len(*queries), time.Since(start))
	}
	if err := runReceivingCommand([]string{"bind", "tx-next", tlsSender, "one@example.test", "192.0.2.9"}, nil); err != nil || len(*queries) != 6 {
		t.Fatalf("a new transaction reused the verdict: %d queries, %v", len(*queries), err)
	}
	// The stored verdict holds list names only, never the peer or the transaction ID.
	entries, _ := os.ReadDir(filepath.Join(config.StateDir(), "dnsbl"))
	for _, e := range entries {
		if raw, err := os.ReadFile(filepath.Join(config.StateDir(), "dnsbl", e.Name())); err == nil && (strings.Contains(string(raw), "192.0.2.9") || strings.Contains(e.Name(), "tx-")) {
			t.Fatalf("verdict %s holds %q", e.Name(), raw)
		}
	}
}

// Accept looks up afresh: a sender listed on both lists after RCPT is refused at accept, and
// a single hit that has cleared by DATA no longer reaches the cell. With every slot busy,
// accept falls back to the transaction's stored verdict.
func TestReceivingDNSBLFreshAccept(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	answers := map[string]string{"brbl": "clear", "spamcop": "clear"}
	fakeDNSBL(t, answers)
	ctx := context.Background()
	if hits := receivingDNSBLVerdict(ctx, "tx-change", "192.0.2.7", false); hits != nil {
		t.Fatal(hits)
	}
	answers["brbl"], answers["spamcop"] = "listed", "listed"
	if hits := receivingDNSBLVerdict(ctx, "tx-change", "192.0.2.7", false); hits != nil {
		t.Fatalf("a later RCPT did not reuse the verdict: %v", hits)
	}
	if hits := receivingDNSBLVerdict(ctx, "tx-change", "192.0.2.7", true); len(hits) != 2 {
		t.Fatalf("accept did not see the new listing: %v", hits)
	}
	answers["spamcop"] = "clear"
	if hits := receivingDNSBLVerdict(ctx, "tx-clears", "192.0.2.8", false); !slices.Equal(hits, []string{"brbl"}) {
		t.Fatal(hits)
	}
	answers["brbl"] = "clear"
	if hits := receivingDNSBLVerdict(ctx, "tx-clears", "192.0.2.8", true); hits != nil {
		t.Fatalf("accept kept a cleared hit: %v", hits)
	}
	answers["brbl"] = "listed"
	if hits := receivingDNSBLVerdict(ctx, "tx-busy", "192.0.2.9", false); !slices.Equal(hits, []string{"brbl"}) {
		t.Fatal(hits)
	}
	dir := filepath.Join(config.StateDir(), "dnsbl")
	var releases []func()
	for range receivingDNSBLSlots {
		release, ok := takeReceivingDNSBLSlot(dir)
		if !ok {
			t.Fatal("a free slot was refused")
		}
		releases = append(releases, release)
	}
	defer func() {
		for _, release := range releases {
			release()
		}
	}()
	answers["brbl"] = "clear"
	if hits := receivingDNSBLVerdict(ctx, "tx-busy", "192.0.2.9", true); !slices.Equal(hits, []string{"brbl"}) {
		t.Fatalf("a busy accept did not fall back to the stored verdict: %v", hits)
	}
}

// The store stays fixed-size under public transaction churn: 5,000 transactions leave at
// most receivingDNSBLBuckets verdict files (plus slots), each found again while fresh. Expired
// entries are lookups again, and the sweep deletes them and any stray file.
func TestReceivingDNSBLStoreBounded(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	queries := fakeDNSBL(t, map[string]string{"brbl": "listed", "spamcop": "clear"})
	now := time.Unix(1_800_000_000, 0)
	previousNow := receivingDNSBLNow
	receivingDNSBLNow = func() time.Time { return now }
	t.Cleanup(func() { receivingDNSBLNow = previousNow })
	ctx := context.Background()
	start := time.Now()
	for i := range 5000 {
		if hits := receivingDNSBLVerdict(ctx, fmt.Sprintf("tx-%d", i), "192.0.2.7", false); !slices.Equal(hits, []string{"brbl"}) {
			t.Fatal(i, hits)
		}
	}
	dir := filepath.Join(config.StateDir(), "dnsbl")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		size += info.Size()
	}
	if len(entries) > receivingDNSBLBuckets+receivingDNSBLSlots || size > receivingDNSBLBuckets*100 {
		t.Fatalf("churn left %d files, %d bytes", len(entries), size)
	}
	if elapsed := time.Since(start); elapsed > 20*time.Second {
		t.Fatalf("5,000 transactions took %v", elapsed)
	}
	before := len(*queries)
	if hits := receivingDNSBLVerdict(ctx, "tx-4999", "192.0.2.7", false); !slices.Equal(hits, []string{"brbl"}) || len(*queries) != before {
		t.Fatalf("a fresh stored verdict was not reused: %v, %d new queries", hits, len(*queries)-before)
	}
	if err := os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(receivingDNSBLVerdictAge)
	if hits := receivingDNSBLVerdict(ctx, "tx-4998", "192.0.2.7", false); !slices.Equal(hits, []string{"brbl"}) || len(*queries) != before+2 {
		t.Fatalf("an expired verdict was reused: %d new queries", len(*queries)-before)
	}
	if err := runReceivingDNSBLSweep(); err != nil {
		t.Fatal(err)
	}
	entries, _ = os.ReadDir(dir)
	var kept []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "slot-") {
			kept = append(kept, e.Name())
		}
	}
	if len(kept) != 1 {
		t.Fatalf("the sweep kept %v, want only tx-4998's fresh bucket", kept)
	}
	t.Setenv("STATE_DIR", t.TempDir())
	if err := runReceivingDNSBLSweep(); err != nil {
		t.Fatal("sweeping a host with no store:", err)
	}
}

// With every lookup slot held, a transaction counts as not listed and makes no query.
func TestReceivingDNSBLSlotsCapConcurrency(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	queries := fakeDNSBL(t, map[string]string{"brbl": "listed", "spamcop": "listed"})
	dir := filepath.Join(config.StateDir(), "dnsbl")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var releases []func()
	for range receivingDNSBLSlots {
		release, ok := takeReceivingDNSBLSlot(dir)
		if !ok {
			t.Fatal("a free slot was refused")
		}
		releases = append(releases, release)
	}
	if hits := receivingDNSBLVerdict(context.Background(), "tx-busy", "192.0.2.7", true); hits != nil || len(*queries) != 0 {
		t.Fatalf("busy slots still looked up: %v %v", hits, *queries)
	}
	releases[0]()
	if hits := receivingDNSBLVerdict(context.Background(), "tx-free", "192.0.2.7", false); len(hits) != 2 {
		t.Fatalf("a freed slot did not look up: %v", hits)
	}
	for _, release := range releases[1:] {
		release()
	}
}

// The helper asks only the configured loopback resolver, and only for A records; an AAAA
// record cannot change the verdict. Off, unset or a non-loopback setting asks nothing.
func TestReceivingDNSBLResolver(t *testing.T) {
	for _, bad := range []string{"8.8.8.8:53", "192.168.1.1:53", "127.0.0.1", "127.0.0.1:0", "localhost:53", "[fe80::1%lo]:53", "garbage"} {
		t.Setenv(receivingDNSBLResolverEnv, bad)
		if _, _, err := receivingDNSBLServer(); !errors.Is(err, errReceivingDNSBLResolver) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:53", "127.0.0.53:5353", "[::1]:53"} {
		t.Setenv(receivingDNSBLResolverEnv, good)
		if _, ok, err := receivingDNSBLServer(); !ok || err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	var mu sync.Mutex
	var types []dnsmessage.Type
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := dns.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			for _, q := range query.Questions {
				mu.Lock()
				types = append(types, q.Type)
				mu.Unlock()
				hdr := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 1}
				switch q.Type {
				case dnsmessage.TypeA:
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}})
				case dnsmessage.TypeAAAA:
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: hdr, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}})
				}
			}
			if packet, err := response.Pack(); err == nil {
				_, _ = dns.WriteTo(packet, peer)
			}
		}
	}()
	previous := receivingDNSBLLookup
	receivingDNSBLLookup = lookupReceivingDNSBL // the production lookup, not TestMain's
	t.Cleanup(func() { receivingDNSBLLookup = previous })
	t.Setenv(receivingDNSBLResolverEnv, dns.LocalAddr().String())
	if hits := receivingDNSBLHits(context.Background(), "192.0.2.7"); !slices.Equal(hits, []string{"brbl", "spamcop"}) {
		t.Fatalf("hits through the loopback resolver %v", hits)
	}
	mu.Lock()
	if len(types) != 2 || types[0] != dnsmessage.TypeA || types[1] != dnsmessage.TypeA {
		t.Fatalf("query types %v, want two A queries", types)
	}
	mu.Unlock()
	for _, off := range []string{"", "off", "8.8.8.8:53"} {
		t.Setenv(receivingDNSBLResolverEnv, off)
		if hits := receivingDNSBLHits(context.Background(), "192.0.2.7"); hits != nil {
			t.Fatalf("%q: %v", off, hits)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(types) != 2 {
		t.Fatalf("an off or misconfigured resolver was asked: %v", types)
	}
}

// The launcher's startup check refuses a malformed setting only; an off resolver, a list
// that does not answer its test entry and an unwritable event log are warnings.
func TestReceivingDNSBLCheck(t *testing.T) {
	t.Setenv("KYPOST_TENANCY", "multi")
	t.Setenv("KYPOST_STAFF_ORG_ID", tlsStaffOrg)
	t.Setenv("KY_CELLS", "test-1")
	t.Setenv("KYPOST_RECEIVING_REMOTE", "")
	var out bytes.Buffer
	if err := runReceivingDNSBLCheck(&out); err == nil {
		t.Fatal("ran outside a hosted MX")
	}
	t.Setenv("KYPOST_RECEIVING_REMOTE", "/kypost/mx/remote.json")
	t.Setenv(receivingDNSBLResolverEnv, "8.8.8.8:53")
	if err := runReceivingDNSBLCheck(&out); !errors.Is(err, errReceivingDNSBLResolver) {
		t.Fatalf("public resolver accepted: %v", err)
	}
	t.Setenv(receivingDNSBLResolverEnv, "off")
	out.Reset()
	if err := runReceivingDNSBLCheck(&out); err != nil || !strings.Contains(out.String(), "is off") {
		t.Fatalf("%v %q", err, out.String())
	}
	logPath := filepath.Join(t.TempDir(), "events")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(receivingEventLogEnv, logPath)
	fakeDNSBL(t, map[string]string{"brbl": "listed", "spamcop": "error"})
	out.Reset()
	if err := runReceivingDNSBLCheck(&out); err != nil || strings.Contains(out.String(), "b.barracudacentral.org") || !strings.Contains(out.String(), "bl.spamcop.net did not list its test entry") {
		t.Fatalf("%v %q", err, out.String())
	}
	if raw, _ := os.ReadFile(logPath); !strings.Contains(string(raw), `"message":"mx dnsbl check"`) {
		t.Fatalf("the check wrote no event line: %q", raw)
	}
	t.Setenv(receivingEventLogEnv, filepath.Join(t.TempDir(), "missing", "events"))
	out.Reset()
	if err := runReceivingDNSBLCheck(&out); err != nil || !strings.Contains(out.String(), "event log cannot take a line") {
		t.Fatalf("%v %q", err, out.String())
	}
}

// The replica takes rbl only on accept, only as exactly one known list name.
func TestReceivingRBLRequestField(t *testing.T) {
	limit := time.Now().Add(30 * time.Second)
	parse := func(extra string, args string) ([]string, bool) {
		line := `{"v":3,"args":` + args + `,"budget_ms":1000,"length":10` + extra + "}\n"
		_, _, _, rbl, ok := parseReceivingRequest([]byte(line), receivingRemoteProtocol, limit)
		return rbl, ok
	}
	accept := `["accept","tx","sender@outside.test","192.0.2.7","mx.outside.test"]`
	for _, good := range []struct {
		extra string
		want  []string
	}{{"", nil}, {`,"rbl":["brbl"]`, []string{"brbl"}}, {`,"rbl":["spamcop"]`, []string{"spamcop"}}} {
		if rbl, ok := parse(good.extra, accept); !ok || !slices.Equal(rbl, good.want) {
			t.Errorf("%s: %v %v", good.extra, rbl, ok)
		}
	}
	for _, bad := range []string{`,"rbl":["brbl","spamcop"]`, `,"rbl":[]`, `,"rbl":["zen"]`, `,"rbl":["spamcop","brbl"]`, `,"rbl":["brbl","brbl"]`, `,"rbl":"brbl"`, `,"rbl":["KRT_RBL_BRBL"]`} {
		if rbl, ok := parse(bad, accept); ok {
			t.Errorf("accepted %s: %v", bad, rbl)
		}
	}
	if rbl, ok := parse(`,"rbl":null`, accept); !ok || rbl != nil {
		t.Error("an explicit null rbl was not treated as absent")
	}
	if _, ok := parse(`,"rbl":["brbl"]`, `["bind","tx","sender@outside.test","one@example.test","192.0.2.7"]`); ok {
		t.Error("bind accepted an rbl field")
	}
}

// A hit becomes the list's fixed Rspamd symbol in the Settings header; without one the
// direct scan sends no Settings, and Cloudflare's stays byte for byte.
func TestReceivingRBLSettingsHeader(t *testing.T) {
	raw := []byte("From: sender@outside.test\r\nSubject: x\r\n\r\nBody\r\n")
	d := ingress.Delivery{ID: "tx-rbl", Sender: "sender@outside.test", Gateway: "mx-a"}
	for _, tc := range []struct {
		hits    []string
		gateway string
		want    string
	}{
		{nil, "mx-a", ""},
		{[]string{"brbl"}, "mx-a", `{"symbols":["KRT_RBL_BRBL"]}`},
		{[]string{"spamcop"}, "mx-a", `{"symbols":["KRT_RBL_SPAMCOP"]}`},
		{nil, cloudflareGateway, `{"groups_disabled":["spf","dmarc","arc"]}`},
	} {
		var got string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("Settings")
			_, _ = w.Write([]byte(`{"action":"no action","is_skipped":false,"score":0,"required_score":15,"symbols":{}}`))
		}))
		d.Gateway = tc.gateway
		ip, helo := "192.0.2.7", "mx.outside.test"
		if tc.gateway == cloudflareGateway {
			ip, helo = "", ""
		}
		_, err := scanReceivingSpam(withReceivingRBL(context.Background(), tc.hits), raw, d, ip, helo, server.URL)
		server.Close()
		if err != nil || got != tc.want {
			t.Errorf("%v %s: Settings %q (%v), want %q", tc.hits, tc.gateway, got, err, tc.want)
		}
	}
}

// The hosted profile leaves the blocklists to the helper: Maddy runs no dnsbl check, and
// bind and accept map the helper's exit 16 to the 554 naming both lists. A single-tenant
// profile has neither.
func TestHostedMXDNSBLProfile(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, leaf := receivingTestCertificate(t, root)
	t.Setenv(mxProfileEnv, "16gib")
	load := func(context.Context) (receivingConfigReply, error) {
		return receivingConfigReply{Destinations: []string{"example.test"}}, nil
	}
	render := func(bind, accept string) string {
		var out bytes.Buffer
		if err := writeReceivingConfig(context.Background(), "/usr/local/bin/kypost-server", root, "127.0.0.1:2525", leaf.DNSNames[0], cert, key, "", bind, accept, false, load, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	hosted, single := render(hostedBindCodes, hostedAcceptCodes), render("", "")
	refusal := `code 16 reject 554 5.7.0 "Listed by Barracuda BRBL; Listed by SpamCop SCBL"`
	if strings.Contains(hosted, "dnsbl") || strings.Count(hosted, refusal) != 2 {
		t.Fatalf("hosted profile must leave lookups to the helper and map exit 16 at bind and accept:\n%s", hosted)
	}
	if strings.Contains(single, "dnsbl") || strings.Contains(single, "code 16") {
		t.Fatal("a single-tenant profile has the blocklist refusal")
	}
	zones := []string{}
	for _, list := range receivingDNSBLs {
		zones = append(zones, list.zone)
	}
	if !slices.Equal(zones, []string{"b.barracudacentral.org", "bl.spamcop.net"}) {
		t.Fatalf("blocklists %v, want exactly BRBL and SCBL", zones)
	}
}

// DNSBL_PROOF=true asks the real lists through the host's resolver: 127.0.0.2 is every RFC
// 5782 list's test entry, so both list it; 127.0.0.1 is on neither.
func TestReceivingDNSBLLive(t *testing.T) {
	if os.Getenv("DNSBL_PROOF") != "true" || os.Getenv(receivingDNSBLResolverEnv) == "" {
		t.Skip("set DNSBL_PROOF=true and " + receivingDNSBLResolverEnv + " (a loopback resolver) to query Barracuda BRBL and SpamCop SCBL")
	}
	previous, previousTimeout := receivingDNSBLLookup, receivingDNSBLTimeout
	receivingDNSBLLookup, receivingDNSBLTimeout = lookupReceivingDNSBL, 5*time.Second
	t.Cleanup(func() { receivingDNSBLLookup, receivingDNSBLTimeout = previous, previousTimeout })
	if hits := receivingDNSBLHits(context.Background(), "127.0.0.2"); !slices.Equal(hits, []string{"brbl", "spamcop"}) {
		t.Fatalf("127.0.0.2: %v, want both lists", hits)
	}
	if hits := receivingDNSBLHits(context.Background(), "127.0.0.1"); hits != nil {
		t.Fatalf("127.0.0.1: %v, want none", hits)
	}
}

// A missing or closed event log never blocks or fails a lookup: the write error is reported
// to the caller, and logReceivingDNSBL falls back to stderr.
func TestReceivingEventLogWriteErrors(t *testing.T) {
	dir := t.TempDir()
	if err := writeReceivingEvent(filepath.Join(dir, "missing", "events"), "mx dnsbl lookup", "target", "brbl"); err == nil {
		t.Fatal("writing to a missing path reported no error")
	}
	if err := writeReceivingEvent(dir, "mx dnsbl lookup", "target", "brbl"); err == nil {
		t.Fatal("writing to a directory reported no error")
	}
	path := filepath.Join(dir, "events")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeReceivingEvent(path, "mx dnsbl lookup", "target", "brbl", "result", "error"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); strings.Count(string(raw), "\n") != 1 || !strings.Contains(string(raw), `"target":"brbl"`) {
		t.Fatalf("event line %q", raw)
	}
	t.Setenv(receivingEventLogEnv, filepath.Join(dir, "missing", "events"))
	logReceivingDNSBL("brbl", "error") // must not panic or block
}

// The host collector counts the helper's own blocklist lines by list and result, and counts
// a forged or unknown one as a bad line, never as a label.
func TestReceivingDNSBLLinesInCollector(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "events")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(receivingEventLogEnv, logPath)
	fakeDNSBL(t, map[string]string{"brbl": "listed", "spamcop": "error"})
	receivingDNSBLHits(context.Background(), "192.0.2.7")
	t.Setenv(receivingDNSBLResolverEnv, "off")
	receivingDNSBLHits(context.Background(), "192.0.2.7")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	forged := `{"message":"mx dnsbl lookup","actor":"mx-helper","action":"lookup","target":"192.0.2.7","result":"listed"}` + "\n"
	collector, err := filepath.Abs("../../../scripts/mx-proxy-metrics.py")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", collector)
	cmd.Stdin = strings.NewReader(string(raw) + forged)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`kypost_mx_dnsbl_lookups{list="brbl",result="listed"} 1`,
		`kypost_mx_dnsbl_lookups{list="spamcop",result="error"} 1`,
		`kypost_mx_dnsbl_lookups{list="resolver",result="off"} 1`,
		`kypost_mx_dnsbl_lookups{list="slots",result="busy"} 0`,
		"kypost_mx_proxy_bad_lines 1",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(out), "192.0.2.7") {
		t.Fatal("a peer reached the metrics")
	}
}

// The real binary's `receiving mx-proxy` writes its session lines as the suite's JSON (main
// installs the JSON handler before any command) and enforces the profile's per-IP session cap,
// so the host collector counts admits, peer refusals and releases.
func TestMXProxyBinaryLogsJSON(t *testing.T) {
	bin := buildServer(t)
	f := multiReceivingFixture(t)
	key, _ := f.key(t, "a", "")
	f.remote(t, key, []string{"127.0.0.1:1"})
	state := t.TempDir()
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// Stand-in listener on the Maddy Unix socket that consumes the PROXY line and holds each
	// session open until closed so the per-IP limit (4 on 8gib) is exercised end to end.
	sockLn, err := net.Listen("unix", mxSocket(state))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sockLn.Close() })
	go func() {
		for {
			c, err := sockLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				_, _ = conn.Write([]byte("OK\n"))
				_, _ = io.Copy(io.Discard, br)
			}(c)
		}
	}()
	t.Setenv("STATE_DIR", state)
	t.Setenv("KYPOST_RECEIVING_PROFILE", "8gib")
	t.Setenv("KYPOST_RECEIVING_CONCURRENCY", "24")
	t.Setenv("KYPOST_RECEIVING_IP_CONCURRENCY", "4")
	t.Setenv("KYPOST_RECEIVING_RATE_PER_MINUTE", "2250")
	t.Setenv("KYPOST_RECEIVING_IP_RATE_PER_MINUTE", "225")
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(freeTCPPort(t)))
	stderr := &lockedBuffer{}
	cmd := exec.Command(bin, "receiving", "mx-proxy", addr)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	dialProxy := func() (net.Conn, bool) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return nil, false
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 3)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "OK\n" {
			_ = c.Close()
			return nil, false
		}
		return c, true
	}
	const perIP = 4
	held := make([]net.Conn, 0, perIP)
	t.Cleanup(func() {
		for _, c := range held {
			_ = c.Close()
		}
	})
	for {
		if c, ok := dialProxy(); ok {
			held = append(held, c)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mx-proxy did not accept first session:\n%s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for len(held) < perIP {
		c, ok := dialProxy()
		if !ok {
			t.Fatalf("session %d of %d refused unexpectedly:\n%s", len(held)+1, perIP, stderr.String())
		}
		held = append(held, c)
	}
	// The (perIP + 1)-th connection from the same address must be refused by the per-peer cap.
	if extra, ok := dialProxy(); ok {
		_ = extra.Close()
		t.Fatalf("connection %d from one address was not refused (perIP=%d):\n%s", perIP+1, perIP, stderr.String())
	}
	for _, c := range held {
		_ = c.Close()
	}
	for strings.Count(stderr.String(), `"action":"release"`) < perIP {
		if time.Now().After(deadline) {
			t.Fatalf("missing release lines:\n%s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for line := range strings.Lines(stderr.String()) {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil {
			t.Fatalf("mx-proxy wrote a non-JSON line: %q", line)
		}
	}
	collector, err := filepath.Abs("../../../scripts/mx-proxy-metrics.py")
	if err != nil {
		t.Fatal(err)
	}
	collect := exec.Command("python3", "-I", collector)
	collect.Stdin = strings.NewReader(stderr.String())
	out, err := collect.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`kypost_mx_proxy_sessions{listener="mailbox",event="admit"} 4`,
		`kypost_mx_proxy_sessions{listener="mailbox",event="refuse"} 1`,
		`kypost_mx_proxy_sessions{listener="mailbox",event="release"} 4`,
		`kypost_mx_proxy_refusals{listener="mailbox",reason="peer"} 1`,
		"kypost_mx_proxy_bad_lines 0",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
}
