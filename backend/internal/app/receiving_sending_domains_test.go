//go:build linux

package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// sendingFixture is a replica with customers' domains on, and a clock the test moves.
func sendingFixture(t *testing.T) (*tlsFixture, *atomic.Int64) {
	t.Helper()
	f := multiReceivingFixture(t)
	setOrg(t, f.db, receivingOrgA, "active")
	var now atomic.Int64
	now.Store(time.Now().Unix())
	f.r.customDomains = &customDomains{db: f.db, now: func() time.Time { return time.Unix(now.Load(), 0) }}
	return f, &now
}

func (f *tlsFixture) domains(t *testing.T, at int64, listed ...tenancy.MailDomain) {
	t.Helper()
	if err := tenancy.ApplyMailDomains(context.Background(), f.db, sso.HoldDomains(f.r.configDir), []string{"test-1"}, listed, time.Unix(at, 0)); err != nil {
		t.Fatal(err)
	}
}

// frame is a protocol 3 request without a body.
func frame(args ...string) string {
	return fmt.Sprintf(`{"v":3,"args":["%s"],"budget_ms":10000,"length":0}`, strings.Join(args, `","`))
}

func TestSendingDomains(t *testing.T) {
	f, now := sendingFixture(t)
	addr, _ := f.serve(t)
	path, pin := f.key(t, "out", "")
	t.Setenv(config.SendingGatewayPinsEnv, pin)
	f.remote(t, path, []string{addr})
	expect := func(what, want string) {
		t.Helper()
		var out bytes.Buffer
		err := runSendingDomains(&out)
		if want == "" {
			if err == nil || out.Len() != 0 {
				t.Errorf("%s: %q, %v, want a refusal and no output", what, out.String(), err)
			}
			return
		}
		if err != nil || strings.TrimSpace(out.String()) != want {
			t.Errorf("%s: %q, %v, want %s", what, out.String(), err, want)
		}
	}
	at := now.Load()
	if code, reply := f.r.sendingDomainsReply(context.Background()); code != 1 || reply != nil {
		t.Errorf("before the first read of the feed: %d %q", code, reply)
	}
	expect("before the first read of the feed", "")
	verified := []tenancy.MailDomain{
		domainBinding(1, "z.example", tenancy.DomainVerified, time.Time{}),
		domainBinding(2, "a-b.example", tenancy.DomainVerified, time.Time{}),
		domainBinding(3, "ab.example", tenancy.DomainVerified, time.Time{}),
	}
	f.domains(t, at, append(slices.Clone(verified),
		domainBinding(4, "pending.example", tenancy.DomainPending, time.Time{}),
		domainBinding(5, "lapsed.example", tenancy.DomainLapsed, time.Unix(at, 0)))...)
	expect("proven domains only, by bytes", fmt.Sprintf(`{"generation":%d,"domains":["a-b.example","ab.example","z.example"]}`, at))
	// The answer rises with each read, and an empty list is a list.
	now.Add(60)
	for i := range verified {
		verified[i] = domainBinding(i+1, verified[i].Domain, tenancy.DomainRemoved, time.Time{})
		verified[i].Revision = 9
	}
	f.domains(t, at+60, verified...)
	expect("after a removal", fmt.Sprintf(`{"generation":%d,"domains":[]}`, at+60))
	// A copy stamped by a clock that runs ahead would block every later list.
	now.Store(at + 60 - int64(tenancy.MailDomainClockSkew/time.Second) - 1)
	expect("a stamp beyond the allowed difference", "")
	now.Add(1)
	expect("a stamp within the allowed difference", fmt.Sprintf(`{"generation":%d,"domains":[]}`, at+60))
	t.Setenv(config.SendingGatewayPinsEnv, "")
	expect("a key taken out of the setting", "")
	t.Setenv(config.SendingGatewayPinsEnv, pin)
	f.remote(t, path, []string{addr}, strings.Repeat("0", 64))
	expect("another server's key", "")
	t.Setenv("KYPOST_RECEIVING_REMOTE", "")
	expect("without a remote file", "")
}

// With the switch off there is no list, which is not an empty one.
func TestSendingDomainsSwitchedOff(t *testing.T) {
	f, now := sendingFixture(t)
	f.domains(t, now.Load())
	f.r.customDomains = nil
	if code, reply := f.r.sendingDomainsReply(context.Background()); code != 1 || reply != nil {
		t.Errorf("answered %d %q", code, reply)
	}
}

// A list over the limit is refused whole.
func TestSendingDomainsTooLong(t *testing.T) {
	f, now := sendingFixture(t)
	f.domains(t, now.Load())
	long := strings.Repeat(strings.Repeat("a", 60)+".", 3)
	fill := func(from, to int) {
		t.Helper()
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		for i := from; i < to; i++ {
			d := domainBinding(i, fmt.Sprintf("d%05d.%sexample", i, long), tenancy.DomainVerified, time.Time{})
			if _, err := tx.Exec(`INSERT INTO mail_domains(id, org_id, domain, state, revision, proof_name, proof, lapsed_at, release_at, scope) VALUES(?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`, d.ID, d.Org, d.Domain, d.State, d.Revision, d.ProofName, d.Proof, fmt.Sprintf("s%d", i)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	fill(1, 5001)
	if code, reply := f.r.sendingDomainsReply(context.Background()); code != 0 || len(reply) > sendingDomainsBytes {
		t.Fatalf("5000 domains: %d, %d bytes", code, len(reply))
	}
	fill(5001, 5401)
	if code, reply := f.r.sendingDomainsReply(context.Background()); code != 1 || reply != nil {
		t.Errorf("over the limit: %d, %d bytes", code, len(reply))
	}
}

// One key, one role, also when the same key is enrolled as an MX host's.
func TestSendingGatewayKeyOnlyReadsItsList(t *testing.T) {
	f, now := sendingFixture(t)
	f.domains(t, now.Load())
	addr, _ := f.serve(t)
	outPath, outPin := f.key(t, "out", "")
	bothPath, bothPin := f.key(t, "both", "mx-b")
	mxPath, _ := f.key(t, "mx", "mx-a")
	t.Setenv(config.SendingGatewayPinsEnv, outPin+","+bothPin)
	ok := func(answer []byte) bool { return len(answer) > 1 && answer[0] == 0 }
	bind := frame("bind", "tx-1", tlsSender, "one@example.test")
	for name, path := range map[string]string{"out": outPath, "both": bothPath} {
		key := readKey(t, path)
		if answer, err := rawCall(t, addr, key, frame(sendingDomainsCommand), nil); err != nil || !ok(answer) {
			t.Errorf("%s: the list: %q %v", name, answer, err)
		}
		for what, header := range map[string]string{
			"bind": bind, "config": frame("config"), "held": frame("held", "tx-1"),
			"accept":    frame("accept", "tx-1", tlsSender),
			"feedback":  frame("feedback", "tx-1", tlsSender, "one@example.test"),
			"arguments": frame(sendingDomainsCommand, "x"),
			"a body":    strings.Replace(frame(sendingDomainsCommand), `"length":0`, `"length":1`, 1),
		} {
			if answer, err := rawCall(t, addr, key, header, bytes.Repeat([]byte("x"), strings.Count(header, `"length":1`))); err != nil || !bytes.Equal(answer, []byte{1}) {
				t.Errorf("%s: %s: %q %v, want exit 1", name, what, answer, err)
			}
		}
	}
	mx := readKey(t, mxPath)
	if answer, err := rawCall(t, addr, mx, frame(sendingDomainsCommand), nil); err != nil || !bytes.Equal(answer, []byte{1}) {
		t.Errorf("an MX host read the list: %q %v", answer, err)
	}
	// The same requests work with a key that may make them.
	if answer, err := rawCall(t, addr, mx, frame("config"), nil); err != nil || !ok(answer) {
		t.Errorf("an MX host's config: %q %v", answer, err)
	}
	if answer, err := rawCall(t, addr, mx, bind, nil); err != nil || !bytes.Equal(answer, []byte{0}) {
		t.Errorf("an MX host's bind: %q %v", answer, err)
	}
	// A setting that can't be read lets no key in, rather than fall through to the MX hosts' pins.
	t.Setenv(config.SendingGatewayPinsEnv, bothPin+",x")
	if answer, err := rawCall(t, addr, readKey(t, bothPath), bind, nil); err == nil {
		t.Errorf("an unreadable setting: %q", answer)
	}
	// The local socket's protocol does not know the command.
	if _, _, _, _, ok := parseReceivingRequest([]byte(fmt.Sprintf(`{"v":2,"args":["%s"],"deadline":%d,"length":0}`, sendingDomainsCommand, time.Now().Add(10*time.Second).UnixNano())), 2, time.Now().Add(20*time.Second)); ok {
		t.Error("the socket took the command")
	}
}

// The gateway's helper prints nothing unless the whole answer is valid.
func TestSendingDomainsRefusesAnInvalidAnswer(t *testing.T) {
	f := multiReceivingFixture(t)
	path, pin := f.key(t, "out", "")
	t.Setenv(config.SendingGatewayPinsEnv, pin)
	for name, tc := range map[string]struct {
		reply string
		ok    bool
	}{
		"valid":            {`{"generation":7,"domains":["a.example","b.example"]}`, true},
		"empty":            {`{"generation":7,"domains":[]}`, true},
		"no list":          {`{"generation":7}`, false},
		"no generation":    {`{"domains":[]}`, false},
		"unknown field":    {`{"generation":7,"domains":[],"x":1}`, false},
		"two values":       {`{"generation":7,"domains":[]}{}`, false},
		"cut off":          {`{"generation":7,"domains":["a.example"`, false},
		"upper case":       {`{"generation":7,"domains":["A.example"]}`, false},
		"not a name":       {`{"generation":7,"domains":["a.example OK"]}`, false},
		"unsorted":         {`{"generation":7,"domains":["b.example","a.example"]}`, false},
		"twice":            {`{"generation":7,"domains":["a.example","a.example"]}`, false},
		"longer than 1MiB": {`{"generation":7,"domains":[]}` + strings.Repeat(" ", sendingDomainsBytes), false},
	} {
		t.Run(name, func(t *testing.T) {
			addr := replyWith(t, f, append([]byte{0}, tc.reply...))
			f.remote(t, path, []string{addr})
			var out bytes.Buffer
			err := runSendingDomains(&out)
			if tc.ok && (err != nil || strings.TrimSpace(out.String()) != tc.reply) || !tc.ok && (err == nil || out.Len() != 0) {
				t.Errorf("%q, %v", out.String(), err)
			}
		})
	}
}

// replyWith is a server with the replicas' key that gives every connection one answer.
func replyWith(t *testing.T, f *tlsFixture, answer []byte) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{f.cert}, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write(answer)
			}()
		}
	}()
	return ln.Addr().String()
}
