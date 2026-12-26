package calpart

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

// Proof says who vouched for the mail's sender (contract 4.2b).
type Proof string

const (
	Sender       Proof = "sender"        // the From domain signed the mail and what it is made of
	SenderPartly Proof = "sender_partly" // the From domain signed, but not every header that matters
	Provider     Proof = "provider"      // only the provider of the From domain signed
)

const (
	// maxSignatures is how many DKIM signatures of one mail are checked, the From domain's first.
	maxSignatures = 10
	// A mail beyond one of these is no mail that a calendar program writes. Checking it would cost
	// far more than its size.
	maxSignature  = 8 << 10  // one DKIM-Signature field
	maxKeyRecord  = 4 << 10  // one DNS record
	maxEmptyLines = 64 << 10 // line ends in a row, which the verifier keeps in memory
)

// CheckSender returns the mail's bare From address in small letters and who vouched for it, or ""
// and "" when nobody did. lookup reads DNS TXT records and has to end with ctx.
func CheckSender(ctx context.Context, raw []byte, lookup func(string) ([]string, error)) (from string, proof Proof) {
	fields, body, code := splitMail(ctx, raw)
	if code != None {
		return "", ""
	}
	count := map[string]int{}
	value := map[string]string{}
	for _, f := range fields {
		count[f.name]++
		value[f.name] = f.value
	}
	if count["from"] != 1 || count["content-type"] != 1 || count["mime-version"] > 1 || count["content-transfer-encoding"] > 1 {
		return "", ""
	}
	if from = oneSender(value["from"]); from == "" {
		return "", ""
	}
	local, domain, _ := strings.Cut(from, "@")
	records := func(name string) ([]string, error) {
		all, err := lookup(name)
		return slices.DeleteFunc(all, func(r string) bool { return len(r) > maxKeyRecord }), err
	}
	whole := &untilStopped{ctx: ctx, r: limitSignatures(fields, body, domain)}
	found, err := dkim.VerifyWithOptions(whole, &dkim.VerifyOptions{LookupTXT: records, MaxVerifications: maxSignatures})
	if err != nil || whole.stopped() { // a signature may fit what was read before the stop
		return "", ""
	}
	for _, v := range found {
		if v.Err != nil || !agentIs(v.Identifier, local, v.Domain) {
			continue
		}
		covers := func(name string) bool {
			return slices.ContainsFunc(v.HeaderKeys, func(k string) bool { return strings.EqualFold(strings.TrimSpace(k), name) })
		}
		d := lowerASCII(v.Domain)
		switch {
		case !covers("From"):
		case d == domain:
			if covers("Content-Type") && count["mime-version"] == 1 && covers("MIME-Version") &&
				(count["content-transfer-encoding"] == 0 || covers("Content-Transfer-Encoding")) {
				return from, Sender
			}
			proof = SenderPartly
		case proof == "" && providerOf(d, domain):
			proof = Provider
		}
	}
	if proof == "" {
		return "", ""
	}
	return from, proof
}

// SenderKeys names the DNS records CheckSender may need for raw: the keys of those signatures that can
// say anything about its sender. For any other name lookup may answer with an error.
func SenderKeys(ctx context.Context, raw []byte) (names []string) {
	fields, _, code := splitMail(ctx, raw)
	if code != None {
		return nil
	}
	from := ""
	for _, f := range fields {
		if f.name == "from" {
			from = oneSender(f.value)
		}
	}
	_, domain, _ := strings.Cut(from, "@")
	if domain == "" {
		return nil
	}
	for i := range keptSignatures(fields, domain) {
		d, s := tagOf(signingDomain, fields[i].value), tagOf(signingSelector, fields[i].value)
		if d := lowerASCII(d); d != domain && !providerOf(d, domain) {
			continue
		}
		if name := lowerASCII(s + "._domainkey." + d); s != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// agentIs reports whether a signature's i= names nobody, or the sender, at exactly the domain that
// signed: somebody below it may have a key there without speaking for it.
func agentIs(identifier, local, domain string) bool {
	agent, at, ok := strings.Cut(lowerASCII(identifier), "@")
	return ok && at == lowerASCII(domain) && (agent == "" || agent == local)
}

// oneSender is the one bare address of a From value, in small letters, or "". The name beside it
// isn't decoded: it proves nothing and may be in any character set. A list, a group or an empty entry
// is refused, not read around.
func oneSender(value string) string {
	var plain strings.Builder // outside of the brackets, quotes and comments
	address, depth, quoted, closed := "", 0, false, false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (quoted || depth > 0) && c == '\\' {
			i++ // and what it escapes
			continue
		}
		switch {
		case c < ' ' && c != '\t' || c == 0x7f:
			return ""
		case quoted:
			quoted = c != '"'
		case c == '(':
			depth++
			plain.WriteByte(' ')
		case depth > 0:
			if c == ')' {
				depth--
			}
		case closed && c != ' ' && c != '\t':
			return ""
		case c == '"':
			quoted = true
		case c == '<':
			end := strings.IndexByte(value[i:], '>')
			if end < 0 {
				return ""
			}
			address, closed = strings.Trim(value[i+1:i+end], " \t"), true
			i += end
		case strings.IndexByte(",;:>)", c) >= 0:
			return ""
		default:
			plain.WriteByte(c)
		}
	}
	if !closed {
		address = strings.Trim(plain.String(), " \t")
	}
	if quoted || depth > 0 || !closed && strings.Contains(value, `"`) || !BareAddress(address) {
		return ""
	}
	return lowerASCII(address)
}

// untilStopped reads r until ctx ends or a run of empty lines gets too long. Then it ends early,
// without an error, on which the verifier would leave its goroutines behind. The caller has to ask
// stopped before it believes any signature.
type untilStopped struct {
	ctx   context.Context
	r     io.Reader
	empty int
}

func (u *untilStopped) stopped() bool { return u.ctx.Err() != nil || u.empty > maxEmptyLines }

func (u *untilStopped) Read(p []byte) (int, error) {
	if u.stopped() {
		return 0, io.EOF
	}
	n, err := u.r.Read(p)
	for _, c := range p[:n] {
		switch c {
		case '\r', '\n':
			u.empty++
		case ' ', '\t':
		default:
			if u.empty <= maxEmptyLines {
				u.empty = 0
			}
		}
	}
	return n, err
}

var (
	googleKey    = regexp.MustCompile(`^([a-z0-9-]+)\.[0-9]{8}\.gappssmtp\.com$`)
	microsoftKey = regexp.MustCompile(`^[a-z0-9-]+\.onmicrosoft\.com$`)
)

// providerOf reports whether d is the domain with which the provider of domain signs for a customer
// who has no signature of their own. It proves the provider, never the person.
func providerOf(d, domain string) bool {
	if m := googleKey.FindStringSubmatch(d); m != nil {
		return m[1] == strings.ReplaceAll(domain, ".", "-")
	}
	return microsoftKey.MatchString(d) || d == "icloud.com" && (domain == "me.com" || domain == "mac.com")
}

type field struct {
	name, value string // the name in small letters, the value unfolded
	raw         []byte
}

// Bounds of a mail's own header.
const (
	maxHeader = 256 << 10
	maxFields = 1000
)

// splitMail splits a mail into its header fields, named as the DKIM verifier reads them, and the rest
// from the empty line on. Both are slices of raw.
func splitMail(ctx context.Context, raw []byte) (fields []field, body []byte, code Code) {
	rest := raw
	var start int // where the last field starts in raw
	var value strings.Builder
	finish := func(end int) {
		if len(fields) > 0 {
			f := &fields[len(fields)-1]
			f.value, f.raw = strings.TrimSpace(value.String()), raw[start:end:end]
			value.Reset()
		}
	}
	for {
		at := len(raw) - len(rest)
		n := bytes.IndexByte(rest[:min(len(rest), maxHeader+2-at)], '\n')
		switch {
		case ctx.Err() != nil:
			return nil, nil, Busy
		case n < 0 && len(raw) > maxHeader+2:
			return nil, nil, TooLarge
		case n < 0:
			return nil, nil, None // it has no end
		}
		text := bytes.TrimSuffix(rest[:n], []byte("\r"))
		rest = rest[n+1:]
		if len(text) == 0 {
			finish(at)
			return fields, rest, None
		}
		if text[0] == ' ' || text[0] == '\t' {
			if len(fields) == 0 {
				return nil, nil, Unreadable
			}
			value.Write(text)
			continue
		}
		finish(at)
		if len(fields) == maxFields {
			return nil, nil, TooLarge
		}
		name, first, _ := bytes.Cut(text, []byte(":"))
		if bytes.ContainsFunc(name, func(r rune) bool { return r > 0x7e }) {
			return nil, nil, Unreadable
		}
		start = at
		fields = append(fields, field{name: lowerASCII(string(bytes.TrimSpace(name)))})
		value.Write(bytes.TrimSpace(first))
	}
}

var (
	signingDomain   = regexp.MustCompile(`(?:^|;)\s*d\s*=\s*([^;]*)`)
	signingSelector = regexp.MustCompile(`(?:^|;)\s*s\s*=\s*([^;]*)`)
)

// tagOf is the value of a signature's tag without its white space.
func tagOf(tag *regexp.Regexp, signature string) string {
	if m := tag.FindStringSubmatch(signature); m != nil {
		return strings.Join(strings.Fields(m[1]), "")
	}
	return ""
}

// keptSignatures are the indexes of the at most maxSignatures DKIM signatures that are looked at: those
// of domain first, so that others in front of a valid one can't push it out.
func keptSignatures(fields []field, domain string) map[int]bool {
	var own, others []int
	for i, f := range fields {
		if f.name != "dkim-signature" || len(f.raw) > maxSignature {
			continue
		}
		if lowerASCII(tagOf(signingDomain, f.value)) == domain {
			own = append(own, i)
		} else {
			others = append(others, i)
		}
	}
	all, keep := append(own, others...), map[int]bool{}
	for _, i := range all[:min(len(all), maxSignatures)] {
		keep[i] = true
	}
	return keep
}

// limitSignatures reads the mail with its keptSignatures alone.
func limitSignatures(fields []field, body []byte, domain string) io.Reader {
	keep := keptSignatures(fields, domain)
	var kept []io.Reader
	for i, f := range fields {
		if f.name != "dkim-signature" || keep[i] {
			kept = append(kept, bytes.NewReader(f.raw))
		}
	}
	return io.MultiReader(append(kept, strings.NewReader("\r\n"), bytes.NewReader(body))...)
}
