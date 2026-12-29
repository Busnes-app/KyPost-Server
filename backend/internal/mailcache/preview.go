package mailcache

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/inbucket/html2text"
)

// maxPreviewRunes bounds a list preview; previewInputBytes bounds the work of
// producing one from a large body.
const (
	maxPreviewRunes   = 200
	previewInputBytes = 32 << 10
)

// Preview flattens a body to one line of plain text. HTML goes through
// html2text, which drops style/script/head; a plain body is never parsed as
// markup, so an address in angle brackets survives. Control characters,
// including line breaks, become spaces.
func Preview(body, mode string) string {
	if len(body) > previewInputBytes {
		body = body[:previewInputBytes]
	}
	if strings.EqualFold(strings.TrimSpace(mode), "html") {
		text, err := html2text.FromString(body, html2text.Options{TextOnly: true, OmitLinks: true})
		if err != nil {
			return ""
		}
		body = text
	}
	body = redactPickupLinkFragments(body)
	// Stops at the last rune shown: most bodies are far longer than their preview.
	var out strings.Builder
	n, gap := 0, false
	for i, r := range body {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(body[i:]); size == 1 {
				continue // invalid UTF-8
			}
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			gap = n > 0
			continue
		}
		if gap {
			gap = false
			out.WriteByte(' ')
			n++
		}
		if n >= maxPreviewRunes {
			break
		}
		out.WriteRune(r)
		if n++; n >= maxPreviewRunes {
			break
		}
	}
	return out.String()
}
