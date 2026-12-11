package imap

import (
	"bufio"
	"bytes"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// maxDKIMVerifications caps signatures verified per message, bounding DNS
// queries and verifier goroutines for hostile mail.
const maxDKIMVerifications = 3

// VerifyDKIMCoversHeader reports whether raw carries a valid DKIM signature
// for domain that actually covers header — that is, the header is named in the
// signature's h= tag and appears exactly once in the message.
//
// A domain-only DKIM pass proves the headers the signature *covered* are intact;
// it says nothing about a header the signer never included. Per RFC 6376 the
// verifier hashes only the fields named in h=, selects the LAST occurrence of
// each, and tolerates additional fields — so an attacker holding any genuinely
// signed message from the domain can:
//
//   - rewrite a header the signer left out of h= (common for Subject), or
//   - prepend a second copy above the signed one, which the verifier ignores
//     and every other reader (IMAP SEARCH included) sees first,
//
// and the signature still verifies. Two call sites trusted exactly that:
// send-as verification located a challenge code by Subject, and Autocrypt
// harvest read a key out of an Autocrypt header, each gated on a d= match
// alone. Both were forgeable by replaying someone else's signed mail.
//
// The duplicate check is deliberately "exactly once" rather than "the last
// one": if the header appears twice, which copy a given reader honors is not
// something this function can decide for it, so it refuses.
func VerifyDKIMCoversHeader(raw []byte, domain, header string) bool {
	return verifyDKIMCoversHeaderWithLookup(raw, domain, header, nil)
}

func verifyDKIMCoversHeaderWithLookup(raw []byte, domain, header string, lookupTXT func(string) ([]string, error)) bool {
	_, ok := DKIMSignedHeadersWithLookup(raw, domain, lookupTXT)[strings.ToLower(strings.TrimSpace(header))]
	return ok
}

// DKIMSignedHeaders returns, by lowercased name, the value of each header that
// a valid DKIM signature for domain covers and that occurs exactly once, so
// the value returned is the instance that was signed. Empty when no signature
// for domain verifies. Read values from here, not from net/mail: names are
// matched as the verifier matches them, so "Subject :" is a second Subject.
func DKIMSignedHeaders(raw []byte, domain string) map[string]string {
	return DKIMSignedHeadersWithLookup(raw, domain, nil)
}

// DKIMSignedHeadersWithLookup is DKIMSignedHeaders with the DNS TXT lookup
// injected, for tests; nil uses DNS.
func DKIMSignedHeadersWithLookup(raw []byte, domain string, lookupTXT func(string) ([]string, error), required ...string) map[string]string {
	return dkimSignedHeaders(raw, domain, lookupTXT, required)
}

func dkimSignedHeaders(raw []byte, domain string, lookupTXT func(string) ([]string, error), required []string) map[string]string {
	out := map[string]string{}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || len(raw) == 0 {
		return out
	}
	fields, err := dkimHeaderFields(raw)
	if err != nil {
		return out
	}
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT:        lookupTXT,
		MaxVerifications: maxDKIMVerifications,
	})
	if err != nil {
		return out
	}
	for _, v := range verifications {
		if v.Err != nil || !strings.EqualFold(strings.TrimSpace(v.Domain), domain) {
			continue
		}
		if !coversHeaders(v.HeaderKeys, fields, required) {
			continue
		}
		for _, signed := range v.HeaderKeys {
			name := strings.ToLower(strings.TrimSpace(signed))
			if vals := fields[name]; len(vals) == 1 {
				out[name] = vals[0]
			}
		}
	}
	return out
}

func coversHeaders(signed []string, fields map[string][]string, required []string) bool {
	for _, name := range required {
		if len(fields[name]) != 1 || !slices.ContainsFunc(signed, func(key string) bool {
			return strings.EqualFold(strings.TrimSpace(key), name)
		}) {
			return false
		}
	}
	return true
}

// dkimHeaderFields splits raw's header block the way go-msgauth's verifier
// does (dkim/header.go readHeader, parseHeaderField): continuation lines join
// the field above, and names are whitespace-trimmed. Keys are lowercased;
// values are unfolded and trimmed.
func dkimHeaderFields(raw []byte) (map[string][]string, error) {
	tr := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	fields := map[string][]string{}
	var field strings.Builder
	flush := func() {
		if field.Len() == 0 {
			return
		}
		k, v, _ := strings.Cut(field.String(), ":")
		k = strings.ToLower(strings.TrimSpace(k))
		fields[k] = append(fields[k], strings.TrimSpace(v))
		field.Reset()
	}
	for {
		line, err := tr.ReadLine()
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
		}
		field.WriteString(line)
	}
	flush()
	return fields, nil
}

// DKIMAlignedFrom returns the lowercased From address when raw carries a
// valid DKIM signature whose d= is exactly that address's domain and whose
// signed headers include From (occurring once), and "" otherwise. The address
// is read from the signed From instance; a From naming more than one mailbox
// is refused. Additional lowercased names must be covered by the same signature.
// nil lookupTXT uses DNS.
func DKIMAlignedFrom(raw []byte, lookupTXT func(string) ([]string, error), required ...string) string {
	fields, err := dkimHeaderFields(raw)
	if err != nil || len(fields["from"]) != 1 {
		return ""
	}
	from, err := mail.ParseAddress(fields["from"][0])
	if err != nil {
		return ""
	}
	addr := strings.ToLower(from.Address)
	_, domain, ok := strings.Cut(addr, "@")
	if !ok || domain == "" {
		return ""
	}
	signed, ok := dkimSignedHeaders(raw, domain, lookupTXT, append([]string{"from"}, required...))["from"]
	if !ok || signed != fields["from"][0] {
		return ""
	}
	return addr
}

// DKIMVerifiedHeader returns the unique header value and the verified domain
// whose signature covers it and passes allowDomain. The value and domain are
// empty when the message has no such signature.
func DKIMVerifiedHeader(raw []byte, name string, allowDomain func(string) bool, lookupTXT func(string) ([]string, error)) (value, domain string) {
	fields, err := dkimHeaderFields(raw)
	if err != nil || len(fields[name]) != 1 {
		return "", ""
	}
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT: lookupTXT, MaxVerifications: maxDKIMVerifications,
	})
	if err != nil {
		return "", ""
	}
	for _, v := range verifications {
		d := strings.ToLower(strings.TrimSpace(v.Domain))
		if v.Err == nil && allowDomain(d) && coversHeaders(v.HeaderKeys, fields, []string{name}) {
			return fields[name][0], d
		}
	}
	return "", ""
}
