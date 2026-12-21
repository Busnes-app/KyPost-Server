package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// Hosted MX DNS blocklists (shared MX design, "DNS blocklists", owner decision 8 and the
// 17 Dec owner choice of helper-side lookups). The MX helper, not Maddy, asks the host's own
// registered resolver whether an IPv4 peer is on Barracuda BRBL and SpamCop SCBL:
//   - both lists: bind refuses with exit 16 (554 at RCPT, before DATA; accept, after DATA,
//     refuses the same way if bind did not);
//   - one list: accepted, and accept sends the hit to the cell in the request's "rbl" field,
//     where the cell's Rspamd adds that list's fixed symbol;
//   - a lookup error, a timeout, a busy lookup slot, no configured resolver or an A answer
//     other than 127.0.0.2 counts as "not listed" for that list. It is logged and never
//     defers or refuses mail.
// Lookups go only to KYPOST_DNSBL_RESOLVER, a literal loopback IP:port (the host's Unbound,
// which recurses from the registered address), and ask only for A records. Each transaction
// is looked up once: later RCPTs and accept reuse the verdict from STATE_DIR. The cell never
// queries the lists. An IPv6 peer is asked only of lists marked ipv6 (RFC 5782 section 2.4
// nibble names); BRBL and SCBL are IPv4 only, so today IPv6 peers are not checked. An IPv6
// list needs Owner decision 8's terms check first (shared MX design, "DNS blocklists").

type receivingDNSBL struct {
	name, zone, symbol string
	ipv6               bool // the list answers RFC 5782 section 2.4 IPv6 queries
}

var receivingDNSBLs = []receivingDNSBL{
	{"brbl", "b.barracudacentral.org", "KRT_RBL_BRBL", false},
	{"spamcop", "bl.spamcop.net", "KRT_RBL_SPAMCOP", false},
}

// receivingDNSBLPeer parses a peer and reports whether any list covers its family. An
// IPv4-mapped IPv6 peer counts as IPv4.
func receivingDNSBLPeer(ip string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	return addr, addr.Is4() || slices.ContainsFunc(receivingDNSBLs, func(l receivingDNSBL) bool { return l.ipv6 })
}

// receivingDNSBLQuery is RFC 5782's query prefix for addr: the IPv4 octets reversed, or the
// 32 IPv6 nibbles reversed, each a label.
func receivingDNSBLQuery(addr netip.Addr) string {
	if addr.Is4() {
		o := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d", o[3], o[2], o[1], o[0])
	}
	const hexDigits = "0123456789abcdef"
	b := addr.As16()
	labels := make([]byte, 0, 64)
	for i := len(b) - 1; i >= 0; i-- {
		labels = append(labels, hexDigits[b[i]&0xf], '.', hexDigits[b[i]>>4], '.')
	}
	return string(labels[:len(labels)-1])
}

const (
	receivingDNSBLListed = 16
	// receivingDNSBLResolverEnv is the only resolver the helper asks: "off" (or unset) for
	// none, otherwise a literal loopback IP and port.
	receivingDNSBLResolverEnv = "KYPOST_DNSBL_RESOLVER"
	// receivingDNSBLSlots caps concurrent lookups on the host; with every slot busy a
	// transaction counts as not listed.
	receivingDNSBLSlots = 16
	// receivingDNSBLVerdictAge outlives any SMTP session (mxSessionLifetime).
	receivingDNSBLVerdictAge = 5 * time.Minute
)

var (
	errReceivingDNSBLListed   = errors.New("peer is listed by Barracuda BRBL and SpamCop SCBL")
	errReceivingDNSBLResolver = errors.New(receivingDNSBLResolverEnv + " must be off or a literal loopback IP and port, such as 127.0.0.1:53")
)

// Test hooks: the A lookup and each list's time limit.
var (
	receivingDNSBLLookup  = lookupReceivingDNSBL
	receivingDNSBLTimeout = 2 * time.Second
)

// receivingDNSBLServer reads the resolver setting: ok is false when blocklists are off.
func receivingDNSBLServer() (server netip.AddrPort, ok bool, err error) {
	switch v := os.Getenv(receivingDNSBLResolverEnv); v {
	case "", "off":
		return netip.AddrPort{}, false, nil
	default:
		server, err := netip.ParseAddrPort(v)
		if err != nil || server.Port() == 0 || server.Addr().Zone() != "" || !server.Addr().IsLoopback() {
			return netip.AddrPort{}, false, errReceivingDNSBLResolver
		}
		return server, true, nil
	}
}

// lookupReceivingDNSBL asks the configured loopback resolver, and nothing else, for host's
// A records.
func lookupReceivingDNSBL(ctx context.Context, host string) ([]string, error) {
	server, ok, err := receivingDNSBLServer()
	if err != nil || !ok {
		return nil, errReceivingDNSBLResolver
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, server.String())
	}}
	ips, err := resolver.LookupIP(ctx, "ip4", host)
	answers := make([]string, len(ips))
	for i, ip := range ips {
		answers[i] = ip.String()
	}
	return answers, err
}

// receivingDNSBLHits returns the names of the lists that list ip, in receivingDNSBLs order.
// It never fails: a list that cannot be read counts as not listing the peer.
func receivingDNSBLHits(ctx context.Context, ip string) []string {
	addr, ok := receivingDNSBLPeer(ip)
	if !ok {
		return nil
	}
	if _, ok, err := receivingDNSBLServer(); err != nil || !ok {
		result := "off"
		if err != nil {
			result = "misconfigured"
		}
		logReceivingDNSBL("resolver", result)
		return nil
	}
	query := receivingDNSBLQuery(addr)
	listed := make([]bool, len(receivingDNSBLs))
	var wg sync.WaitGroup
	for i, list := range receivingDNSBLs {
		if addr.Is6() && !list.ipv6 {
			continue // an IPv4-only list is never asked about an IPv6 peer
		}
		wg.Go(func() { listed[i] = askReceivingDNSBL(ctx, list, query) })
	}
	wg.Wait()
	var hits []string
	for i, list := range receivingDNSBLs {
		if listed[i] {
			hits = append(hits, list.name)
		}
	}
	return hits
}

// askReceivingDNSBL asks one list about one RFC 5782 query prefix. Only an exact 127.0.0.2
// answer lists it; an error, a timeout or another answer is logged and counts as not listed.
func askReceivingDNSBL(ctx context.Context, list receivingDNSBL, query string) bool {
	lookup, cancel := context.WithTimeout(ctx, receivingDNSBLTimeout)
	defer cancel()
	answers, err := receivingDNSBLLookup(lookup, query+"."+list.zone+".")
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return false
	case err != nil:
		logReceivingDNSBL(list.name, "error")
		return false
	case len(answers) > 0 && !slices.ContainsFunc(answers, func(a string) bool { return a != "127.0.0.2" }):
		logReceivingDNSBL(list.name, "listed")
		return true
	default:
		// Lists answer other codes for refused or rate-limited resolvers.
		logReceivingDNSBL(list.name, "error")
		return false
	}
}

// receivingDNSBLVerdict returns a transaction's blocklist hits. A bind (fresh false) reuses
// the transaction's stored verdict, so its RCPTs cost one lookup; accept (fresh true) always
// looks up again, so a listing that appears after RCPT still counts, and falls back to the
// stored verdict only when every lookup slot is busy. At most receivingDNSBLSlots lookups run
// on the host at once; a lookup with no slot and no stored verdict counts as not listed. Any
// failure to use the store only costs a repeat lookup.
func receivingDNSBLVerdict(ctx context.Context, txID, ip string, fresh bool) []string {
	if _, ok := receivingDNSBLPeer(ip); !ok {
		return nil
	}
	if _, ok, err := receivingDNSBLServer(); err != nil || !ok {
		return receivingDNSBLHits(ctx, ip) // logs the off or misconfigured resolver; no store
	}
	dir := filepath.Join(config.StateDir(), "dnsbl")
	sum := sha256.Sum256([]byte(txID + "\x00" + ip))
	key := hex.EncodeToString(sum[:])
	stored, found := readReceivingDNSBLVerdict(dir, key)
	if found && !fresh {
		return stored
	}
	if os.MkdirAll(dir, 0o700) != nil {
		return receivingDNSBLHits(ctx, ip)
	}
	release, ok := takeReceivingDNSBLSlot(dir)
	if !ok {
		logReceivingDNSBL("slots", "busy")
		return stored
	}
	hits := receivingDNSBLHits(ctx, ip)
	release()
	writeReceivingDNSBLVerdict(dir, key, hits)
	return hits
}

// The verdict store is fixed-size: receivingDNSBLBuckets files named b-NNNN, each holding the
// latest "<key> <unix-seconds> <lists>" line that hashed to it, so public transaction churn
// can never grow it, whatever the rate. A collision or a torn read only misses (one more
// lookup). Entries expire after receivingDNSBLVerdictAge, and the launcher's 5-minute
// `receiving dnsbl-sweep` deletes expired ones. Bound: 1024 files of under 100 bytes, plus the
// slot files. Keys are hashes and values list names: no peer or transaction ID is stored.
const receivingDNSBLBuckets = 1024 // 16 times the largest profile's 64 sessions

// receivingDNSBLNow is the store's clock (a test hook).
var receivingDNSBLNow = time.Now

func receivingDNSBLBucket(dir, key string) string {
	n, _ := strconv.ParseUint(key[:8], 16, 32)
	return filepath.Join(dir, fmt.Sprintf("b-%04d", n%receivingDNSBLBuckets))
}

func readReceivingDNSBLVerdict(dir, key string) ([]string, bool) {
	raw, err := os.ReadFile(receivingDNSBLBucket(dir, key))
	if err != nil || len(raw) > 256 {
		return nil, false
	}
	fields := strings.Split(strings.TrimSuffix(string(raw), "\n"), " ")
	if len(fields) != 3 || fields[0] != key {
		return nil, false
	}
	at, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || receivingDNSBLNow().Sub(time.Unix(at, 0)) >= receivingDNSBLVerdictAge {
		return nil, false
	}
	return parseReceivingDNSBLVerdict(fields[2])
}

func writeReceivingDNSBLVerdict(dir, key string, hits []string) {
	verdict := strings.Join(hits, ",")
	if verdict == "" {
		verdict = "-"
	}
	_ = os.WriteFile(receivingDNSBLBucket(dir, key), []byte(key+" "+strconv.FormatInt(receivingDNSBLNow().Unix(), 10)+" "+verdict+"\n"), 0o600)
}

func parseReceivingDNSBLVerdict(raw string) ([]string, bool) {
	if raw == "-" {
		return nil, true
	}
	hits := strings.Split(raw, ",")
	return hits, validReceivingRBL(hits)
}

// takeReceivingDNSBLSlot locks one free slot file without waiting.
func takeReceivingDNSBLSlot(dir string) (release func(), ok bool) {
	for i := range receivingDNSBLSlots {
		f, err := os.OpenFile(filepath.Join(dir, "slot-"+strconv.Itoa(i)), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, false
		}
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return func() { _ = f.Close() }, true // closing releases the lock
		}
		_ = f.Close()
	}
	return nil, false
}

// runReceivingDNSBLSweep deletes expired verdict buckets and anything else that is not a
// bucket or slot file. The MX launcher runs it every 5 minutes; it touches at most
// receivingDNSBLBuckets files and never fails the launcher.
func runReceivingDNSBLSweep() error {
	dir := filepath.Join(config.StateDir(), "dnsbl")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "slot-") {
			continue
		}
		path := filepath.Join(dir, name)
		if strings.HasPrefix(name, "b-") && len(name) == 6 {
			if raw, err := os.ReadFile(path); err == nil {
				if fields := strings.Fields(string(raw)); len(fields) == 3 {
					if _, ok := readReceivingDNSBLVerdict(dir, fields[0]); ok && receivingDNSBLBucket(dir, fields[0]) == path {
						continue
					}
				}
			}
		}
		_ = os.Remove(path)
	}
	return nil
}

// runReceivingDNSBLCheck is the MX launcher's startup check. A malformed resolver setting
// refuses the start. Everything else only warns, because the lists must never stop mail: the
// event log must take a line from this Go process, and each list must answer its RFC 5782
// test entry (127.0.0.2, and ::ffff:7f00:2 for an IPv6 list) through the configured resolver,
// or it counts as not listed.
func runReceivingDNSBLCheck(output io.Writer) error {
	if os.Getenv("KYPOST_RECEIVING_REMOTE") == "" {
		return errors.New("receiving dnsbl-check runs on a hosted MX only (KYPOST_RECEIVING_REMOTE)")
	}
	if err := receivingMultiEnv(); err != nil {
		return err
	}
	_, ok, err := receivingDNSBLServer()
	if err != nil {
		return err
	}
	if path := os.Getenv(receivingEventLogEnv); path != "" {
		if err := writeReceivingEvent(path, "mx dnsbl check", "actor", "mx-helper", "task_id", "native-receiving", "action", "check", "target", "event-log", "result", "ok"); err != nil {
			_, _ = fmt.Fprintln(output, "warning: the MX event log cannot take a line; blocklist events will be lost:", err)
		}
	}
	if !ok {
		_, _ = fmt.Fprintln(output, "warning: "+receivingDNSBLResolverEnv+" is off; this MX checks no DNS blocklists")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*receivingDNSBLTimeout)
	defer cancel()
	hits := receivingDNSBLHits(ctx, "127.0.0.2")
	// RFC 5782 section 5: an IPv6 list's test entry is ::ffff:7f00:2, asked in nibble form
	// (receivingDNSBLHits would unmap it to 127.0.0.2).
	testV6 := receivingDNSBLQuery(netip.MustParseAddr("::ffff:7f00:2"))
	for _, list := range receivingDNSBLs {
		if !slices.Contains(hits, list.name) || (list.ipv6 && !askReceivingDNSBL(ctx, list, testV6)) {
			_, _ = fmt.Fprintf(output, "warning: %s did not list its test entry through %s; it counts as not listed until it does\n", list.zone, os.Getenv(receivingDNSBLResolverEnv))
		}
	}
	return nil
}

// receivingEventLogEnv names where an MX helper writes its log lines. Maddy discards a
// command check's stderr, so start-receiving.sh points this at its own stderr, which is the
// container's log stream.
const receivingEventLogEnv = "KYPOST_RECEIVING_EVENT_LOG"

// logReceivingDNSBL writes one count-only line per listing or failed lookup: the list and
// the result, never the peer.
func logReceivingDNSBL(list, result string) {
	attrs := []any{"actor", "mx-helper", "task_id", "native-receiving", "action", "lookup", "target", list, "result", result}
	path := os.Getenv(receivingEventLogEnv)
	if path == "" {
		slog.Info("mx dnsbl lookup", attrs...)
		return
	}
	if err := writeReceivingEvent(path, "mx dnsbl lookup", attrs...); err != nil {
		// The line is lost from the container log; stderr is the only place left to say so.
		slog.Warn("mx event log unwritable; line dropped", append(attrs, "error", err.Error())...)
	}
}

// writeReceivingEvent formats one JSON log line and writes it to path in one write, so
// concurrent helpers' lines (well under PIPE_BUF) never interleave. Nonblocking: a full or
// readerless pipe drops the line rather than delay mail.
func writeReceivingEvent(path, message string, attrs ...any) (err error) {
	var line bytes.Buffer
	l, err := logging.NewWithOutput(&line)
	if err != nil {
		return err
	}
	slog.New(l.Handler()).Info(message, attrs...)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	_, err = f.Write(line.Bytes())
	return err
}

// receivingRBLKey carries an accept's single-list hits: on the MX from forward to the
// request header, on the replica from the request header to the Rspamd scan.
type receivingRBLKey struct{}

func withReceivingRBL(ctx context.Context, hits []string) context.Context {
	if len(hits) == 0 {
		return ctx
	}
	return context.WithValue(ctx, receivingRBLKey{}, hits)
}

func receivingRBL(ctx context.Context) []string {
	hits, _ := ctx.Value(receivingRBLKey{}).([]string)
	return hits
}

// validReceivingRBLField accepts the gateway request's field: exactly one known list. Both
// lists never reach a cell, because the MX refuses that peer itself.
func validReceivingRBLField(hits []string) bool {
	return len(hits) == 1 && validReceivingRBL(hits)
}

// validReceivingRBL accepts known list names, in list order, each at most once.
func validReceivingRBL(hits []string) bool {
	next := 0
	for _, hit := range hits {
		i := slices.IndexFunc(receivingDNSBLs, func(l receivingDNSBL) bool { return l.name == hit })
		if i < next {
			return false
		}
		next = i + 1
	}
	return true
}

// receivingRBLSymbols maps validated hits to the cell's fixed Rspamd symbols.
func receivingRBLSymbols(hits []string) []string {
	var symbols []string
	for _, list := range receivingDNSBLs {
		if slices.Contains(hits, list.name) {
			symbols = append(symbols, list.symbol)
		}
	}
	return symbols
}
