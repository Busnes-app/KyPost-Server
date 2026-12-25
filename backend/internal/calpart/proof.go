package calpart

import (
	"bytes"
	"net/mail"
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

// maxSignatures is how many DKIM signatures of one mail are checked, the From domain's first.
const maxSignatures = 10

// CheckSender returns the mail's bare From address in small letters and who vouched for it, or ""
// and "" when nobody did. lookup reads DNS TXT records and has to end by itself in time.
func CheckSender(raw []byte, lookup func(string) ([]string, error)) (from string, proof Proof) {
	fields, body, ok := splitMail(raw)
	if !ok {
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
	list, err := mail.ParseAddressList(value["from"])
	if err != nil || len(list) != 1 || !BareAddress(list[0].Address) {
		return "", ""
	}
	from = lowerASCII(list[0].Address)
	local, domain, _ := strings.Cut(from, "@")
	found, err := dkim.VerifyWithOptions(bytes.NewReader(limitSignatures(fields, body, raw, domain)),
		&dkim.VerifyOptions{LookupTXT: lookup, MaxVerifications: maxSignatures})
	if err != nil {
		return "", ""
	}
	for _, v := range found {
		if v.Err != nil || !agentIs(v.Identifier, local) {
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

// agentIs reports whether a signature's i= names nobody, or the sender.
func agentIs(identifier, local string) bool {
	agent, _, ok := strings.Cut(identifier, "@")
	return ok && (agent == "" || lowerASCII(agent) == local)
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

// splitMail splits a mail into its header fields, named as the DKIM verifier reads them, and the rest
// from the empty line on.
func splitMail(raw []byte) (fields []field, body []byte, ok bool) {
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
		line, after, found := bytes.Cut(rest, []byte("\n"))
		if !found {
			return nil, nil, false
		}
		at := len(raw) - len(rest)
		text := bytes.TrimSuffix(line, []byte("\r"))
		rest = after
		if len(text) == 0 {
			finish(at)
			return fields, rest, true
		}
		if text[0] == ' ' || text[0] == '\t' {
			if len(fields) == 0 {
				return nil, nil, false
			}
			value.Write(text)
			continue
		}
		finish(at)
		name, first, _ := bytes.Cut(text, []byte(":"))
		start = at
		fields = append(fields, field{name: lowerASCII(string(bytes.TrimSpace(name)))})
		value.Write(bytes.TrimSpace(first))
	}
}

var signingDomain = regexp.MustCompile(`(?:^|;)\s*d\s*=\s*([^;]*)`)

// limitSignatures is raw with at most maxSignatures DKIM signatures: those of domain first, so that
// others in front of a valid one can't push it out.
func limitSignatures(fields []field, body, raw []byte, domain string) []byte {
	var own, others []int
	for i, f := range fields {
		if f.name != "dkim-signature" {
			continue
		}
		if m := signingDomain.FindStringSubmatch(f.value); m != nil && lowerASCII(strings.Join(strings.Fields(m[1]), "")) == domain {
			own = append(own, i)
		} else {
			others = append(others, i)
		}
	}
	all := append(own, others...)
	if len(all) <= maxSignatures {
		return raw
	}
	drop := map[int]bool{}
	for _, i := range all[maxSignatures:] {
		drop[i] = true
	}
	var out bytes.Buffer
	for i, f := range fields {
		if !drop[i] {
			out.Write(f.raw)
		}
	}
	out.WriteString("\r\n")
	out.Write(body)
	return out.Bytes()
}
