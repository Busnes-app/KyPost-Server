package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// Hosted MX DNS blocklists (shared MX design, "DNS blocklists", owner decision 8 and the
// 17 Dec owner choice of helper-side lookups). The MX helper, not Maddy, asks the host's own
// registered resolver whether an IPv4 peer is on Barracuda BRBL and SpamCop SCBL:
//   - both lists: bind and accept refuse with exit 16 (554 at SMTP, before DATA);
//   - one list: accepted, and accept sends the hit to the cell in the request's "rbl" field,
//     where the cell's Rspamd adds that list's fixed symbol;
//   - a lookup error, a timeout or an answer other than 127.0.0.2 counts as "not listed" for
//     that list. It is logged and never defers or refuses mail.
// The cell never queries the lists. IPv6 peers are not checked (both lists are IPv4 only).

type receivingDNSBL struct {
	name, zone, symbol string
}

var receivingDNSBLs = []receivingDNSBL{
	{"brbl", "b.barracudacentral.org", "KRT_RBL_BRBL"},
	{"spamcop", "bl.spamcop.net", "KRT_RBL_SPAMCOP"},
}

const receivingDNSBLListed = 16

var errReceivingDNSBLListed = errors.New("peer is listed by Barracuda BRBL and SpamCop SCBL")

// Test hooks: the lookup (the host's resolver) and each list's time limit.
var (
	receivingDNSBLLookup  = net.DefaultResolver.LookupHost
	receivingDNSBLTimeout = 2 * time.Second
)

// receivingDNSBLHits returns the names of the lists that list ip, in receivingDNSBLs order.
// It never fails: a list that cannot be read counts as not listing the peer.
func receivingDNSBLHits(ctx context.Context, ip string) []string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Unmap().Is4() {
		return nil
	}
	octets := addr.Unmap().As4()
	reversed := netip.AddrFrom4([4]byte{octets[3], octets[2], octets[1], octets[0]}).String()
	listed := make([]bool, len(receivingDNSBLs))
	var wg sync.WaitGroup
	for i, list := range receivingDNSBLs {
		wg.Go(func() {
			lookup, cancel := context.WithTimeout(ctx, receivingDNSBLTimeout)
			defer cancel()
			answers, err := receivingDNSBLLookup(lookup, reversed+"."+list.zone+".")
			var dnsErr *net.DNSError
			switch {
			case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			case err != nil:
				logReceivingDNSBL(list.name, "error")
			case len(answers) > 0 && !slices.ContainsFunc(answers, func(a string) bool { return a != "127.0.0.2" }):
				listed[i] = true
				logReceivingDNSBL(list.name, "listed")
			default:
				// Lists answer other codes for refused or rate-limited resolvers.
				logReceivingDNSBL(list.name, "error")
			}
		})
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

// validReceivingRBL accepts the request field as sent: known list names, in list order,
// each at most once.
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
