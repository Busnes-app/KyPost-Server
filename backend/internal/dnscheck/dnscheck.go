// Package dnscheck reads TXT records through one configured validating resolver. It tells a
// definitive answer (found, absent, DNSSEC-bogus) from a temporary failure, and reports the
// aliases and cache times the answer was built from. Go's own resolver gives none of these.
// KyIdentity-server's internal/dnscheck is the same client without aliases and cache times.
package dnscheck

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Result is what one lookup proves.
type Result int

const (
	// Temporary is a timeout, a transport error or a SERVFAIL without a DNSSEC reason.
	Temporary Result = iota
	// Absent is NXDOMAIN or an answer with no TXT record.
	Absent
	// Bogus is a SERVFAIL whose Extended DNS Error (RFC 8914) is a DNSSEC failure.
	Bogus
	// Found is an answer with at least one TXT record.
	Found
)

// Answer is one TXT lookup.
type Answer struct {
	Result Result
	// TXT is each record at the end of the alias chain, its strings joined.
	TXT []string
	// Aliases are the CNAME targets in order, lowercase, without the final dot. An absent
	// name can have them: the alias exists and its target does not.
	Aliases []string
	// TTL is how long a cache may still hold what was seen: the longest of the chain, the
	// records and, for an absent name, the zone's negative TTL. Zero when nothing said.
	TTL time.Duration
}

// Resolver asks only Addr (host:port). The operator points it at a validating resolver
// that refuses private nameservers; nothing here follows a customer-supplied address.
type Resolver struct {
	Addr    string
	Timeout time.Duration
}

// DNSSEC Extended DNS Error codes: bogus, signature expired, not yet valid, DNSKEY,
// RRSIGs and NSEC missing.
var bogusEDE = map[uint16]bool{6: true, 7: true, 8: true, 9: true, 10: true, 12: true}

const (
	maxMessage = 65535
	maxAliases = 8
)

// TXT looks name up.
func (r Resolver) TXT(ctx context.Context, name string) Answer {
	if r.Addr == "" {
		return Answer{}
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	query, id, qname, err := buildQuery(name)
	if err != nil {
		return Answer{}
	}
	resp, err := exchange(ctx, "udp", r.Addr, query)
	if err == nil && truncated(resp) {
		resp, err = exchange(ctx, "tcp", r.Addr, query)
	}
	if err != nil {
		return Answer{}
	}
	return parse(resp, id, qname)
}

func buildQuery(name string) ([]byte, uint16, dnsmessage.Name, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, 0, dnsmessage.Name{}, err
	}
	// A validating resolver answers a bogus name with SERVFAIL and an Extended DNS Error.
	// Unsigned zones legitimately come back without AD, so AD is asked for and not required.
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true},
		Questions:   []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}},
	}
	b, err := msg.Pack()
	return b, id, n, err
}

func exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if network == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, maxMessage)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := conn.Write(append(framed, query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err = io.ReadFull(conn, buf)
	return buf, err
}

func truncated(resp []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	return err == nil && h.Truncated
}

func canonical(n dnsmessage.Name) string {
	return strings.TrimSuffix(strings.ToLower(n.String()), ".")
}

func parse(resp []byte, id uint16, want dnsmessage.Name) Answer {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != id {
		return Answer{}
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 || canonical(qs[0].Name) != canonical(want) || qs[0].Type != dnsmessage.TypeTXT || qs[0].Class != dnsmessage.ClassINET {
		return Answer{}
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	case dnsmessage.RCodeServerFailure:
		if hasBogusEDE(&p) {
			return Answer{Result: Bogus}
		}
		return Answer{}
	default:
		return Answer{}
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return Answer{}
	}
	var out Answer
	seen := func(ttl uint32) { out.TTL = max(out.TTL, time.Duration(ttl)*time.Second) }
	aliases := map[string]string{}
	for _, a := range answers {
		cn, ok := a.Body.(*dnsmessage.CNAMEResource)
		if !ok || a.Header.Class != dnsmessage.ClassINET {
			continue
		}
		owner, target := canonical(a.Header.Name), canonical(cn.CNAME)
		if prev, exists := aliases[owner]; exists && prev != target {
			return Answer{}
		}
		aliases[owner] = target
		seen(a.Header.TTL)
	}
	name := canonical(want)
	visited := map[string]bool{name: true}
	for next, ok := aliases[name]; ok; next, ok = aliases[name] {
		if visited[next] || len(out.Aliases) == maxAliases {
			return Answer{}
		}
		visited[next] = true
		out.Aliases = append(out.Aliases, next)
		name = next
	}
	for _, a := range answers {
		txt, ok := a.Body.(*dnsmessage.TXTResource)
		if ok && a.Header.Class == dnsmessage.ClassINET && canonical(a.Header.Name) == name {
			out.TXT = append(out.TXT, strings.Join(txt.TXT, ""))
			seen(a.Header.TTL)
		}
	}
	switch {
	case len(out.TXT) == 0:
		out.Result = Absent
	case h.RCode == dnsmessage.RCodeNameError: // records of a name that does not exist
		return Answer{}
	default:
		out.Result = Found
		return out
	}
	authorities, err := p.AllAuthorities()
	if err != nil {
		return out
	}
	for _, a := range authorities {
		// The record's own TTL counts down in the resolver's cache; the field does not.
		if soa, ok := a.Body.(*dnsmessage.SOAResource); ok {
			seen(soa.MinTTL)
		}
	}
	return out
}

func hasBogusEDE(p *dnsmessage.Parser) bool {
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return false
	}
	extra, err := p.AllAdditionals()
	if err != nil {
		return false
	}
	for _, rr := range extra {
		opt, ok := rr.Body.(*dnsmessage.OPTResource)
		if !ok {
			continue
		}
		for _, o := range opt.Options {
			if o.Code == 15 && len(o.Data) >= 2 && bogusEDE[binary.BigEndian.Uint16(o.Data)] {
				return true
			}
		}
	}
	return false
}
