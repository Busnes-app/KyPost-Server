package ingress

import (
	"bytes"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// NormalizeMailBlock preserves the local part's non-ASCII bytes and does not
// share validation changes with the installation-wide Worker wire contract.
func NormalizeMailBlock(kind, value string) (string, error) {
	if len(value) > 320 || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
	}) {
		return "", ErrBlockInvalid
	}
	local, domain := "", value
	if kind == "address" {
		var ok bool
		local, domain, ok = strings.Cut(value, "@")
		if !ok || local == "" {
			return "", ErrBlockInvalid
		}
	}
	domain, err := idna.Lookup.ToASCII(domain)
	if err != nil || len(domain) == 0 || len(domain) > 253 || strings.HasSuffix(domain, ".") {
		return "", ErrBlockInvalid
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", ErrBlockInvalid
		}
	}
	if local != "" {
		return NormalizeBlock(kind, local+"@"+domain)
	}
	return NormalizeBlock(kind, domain)
}

type senderMatch struct{ kind, value string }

func senderMatches(envelope string, raw []byte) map[senderMatch]bool {
	matches := make(map[senderMatch]bool)
	add := func(address string) {
		if value, err := NormalizeMailBlock("address", address); err == nil {
			_, domain, _ := strings.Cut(value, "@")
			matches[senderMatch{"address", value}] = true
			matches[senderMatch{"domain", domain}] = true
		}
	}
	add(envelope)
	header := raw[:min(len(raw), 64<<10)]
	end := bytes.Index(header, []byte("\n\n"))
	if crlf := bytes.Index(header, []byte("\r\n\r\n")); crlf >= 0 && (end < 0 || crlf < end) {
		end = crlf + 2
	}
	if end < 0 {
		return matches
	}
	m, err := mail.ReadMessage(bytes.NewReader(header[:end+2]))
	if err != nil || len(m.Header["From"]) != 1 {
		return matches
	}
	list, err := m.Header.AddressList("From")
	if err == nil {
		for _, a := range list {
			add(a.Address)
		}
	}
	return matches
}
