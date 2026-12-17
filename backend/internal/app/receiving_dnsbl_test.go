package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
)

// fakeDNSBL answers each list from a table: "listed", "clear", "error", "timeout" or
// "other" (an answer other than 127.0.0.2). It records every query.
func fakeDNSBL(t *testing.T, answers map[string]string) *[]string {
	t.Helper()
	var mu sync.Mutex
	queries := &[]string{}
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
	for _, ip := range []string{"2001:db8::7", "not-an-ip", ""} {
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
	bind := []string{"bind", "tx-rbl", tlsSender, "one@example.test", "192.0.2.7"}
	accept := []string{"accept", "tx-rbl", tlsSender, "192.0.2.7", "mx.outside.test"}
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

// The replica takes rbl only on accept, only as known list names in list order, each once.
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
	}{{"", nil}, {`,"rbl":["brbl"]`, []string{"brbl"}}, {`,"rbl":["spamcop"]`, []string{"spamcop"}}, {`,"rbl":["brbl","spamcop"]`, []string{"brbl", "spamcop"}}} {
		if rbl, ok := parse(good.extra, accept); !ok || !slices.Equal(rbl, good.want) {
			t.Errorf("%s: %v %v", good.extra, rbl, ok)
		}
	}
	for _, bad := range []string{`,"rbl":[]`, `,"rbl":["zen"]`, `,"rbl":["spamcop","brbl"]`, `,"rbl":["brbl","brbl"]`, `,"rbl":"brbl"`, `,"rbl":["KRT_RBL_BRBL"]`, `,"rbl":null`} {
		if rbl, ok := parse(bad, accept); ok && rbl != nil {
			t.Errorf("accepted %s: %v", bad, rbl)
		}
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
	if os.Getenv("DNSBL_PROOF") != "true" {
		t.Skip("set DNSBL_PROOF=true to query Barracuda BRBL and SpamCop SCBL")
	}
	previous, previousTimeout := receivingDNSBLLookup, receivingDNSBLTimeout
	receivingDNSBLLookup, receivingDNSBLTimeout = net.DefaultResolver.LookupHost, 5*time.Second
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
