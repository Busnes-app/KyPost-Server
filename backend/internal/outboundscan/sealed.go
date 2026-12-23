package outboundscan

import (
	"bytes"
	"net/mail"
	"net/textproto"
	"regexp"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
)

var messageIDs = regexp.MustCompile(`^<[^<>\s]+>(\s+<[^<>\s]+>)*$`)

// SealedMail reports whether raw is OnlyCiphertext and its envelope says nothing either:
// the placeholder Subject, addresses without names, a date and the server's threading.
func SealedMail(raw []byte) bool {
	if !OnlyCiphertext(raw) {
		return false
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	h := message.Header
	if _, err := mail.ParseDate(h.Get("Date")); err != nil || h.Get("Mime-Version") != "1.0" || !slices.Contains(brand.EncryptedMailSubjects(), h.Get("Subject")) {
		return false
	}
	if from, err := mail.ParseAddressList(h.Get("From")); err != nil || len(from) != 1 || !onlyAddresses(h.Get("From")) {
		return false
	}
	for _, name := range []string{"In-Reply-To", "References"} {
		if len(h[name]) > 0 && !messageIDs.MatchString(h.Get(name)) {
			return false
		}
	}
	return onlyAddresses(h.Get("To")) && onlyAddresses(h.Get("Cc"))
}

// onlyAddresses reports whether an address header holds addresses alone, or nothing.
func onlyAddresses(value string) bool {
	if strings.TrimSpace(value) == "" {
		return true
	}
	addresses, ok := bareAddresses(value)
	squeeze := strings.NewReplacer("<", "", ">", "", " ", "", "\t", "").Replace
	return ok && squeeze(value) == squeeze(strings.Join(addresses, ","))
}

func bareAddresses(value string) ([]string, bool) {
	list, err := mail.ParseAddressList(value)
	if err != nil {
		return nil, false
	}
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = strings.Trim((&mail.Address{Address: a.Address}).String(), "<>")
	}
	return out, true
}

// WithoutNames returns raw with the display names taken out of To and Cc, which the apps
// pass on as the user typed them. A header that doesn't parse stays, for SealedMail to
// refuse; every other byte is kept.
func WithoutNames(raw []byte) []byte { return cleanRecipients(raw, false) }

// DraftWithoutNames is WithoutNames for a draft, whose To and Cc may be half typed: one
// that isn't addresses yet is emptied. The apps keep what was typed inside the ciphertext.
func DraftWithoutNames(raw []byte) []byte { return cleanRecipients(raw, true) }

func cleanRecipients(raw []byte, emptyText bool) []byte {
	var out bytes.Buffer
	rest := raw
	for len(rest) > 0 {
		field := headerField(rest)
		rest = rest[len(field):]
		if len(bytes.TrimRight(field, "\r\n")) == 0 { // the end of the headers
			out.Write(field)
			break
		}
		name, value, _ := strings.Cut(string(field), ":")
		name = textproto.CanonicalMIMEHeaderKey(name)
		if value = strings.NewReplacer("\r", "", "\n", "").Replace(value); (name == "To" || name == "Cc") && !onlyAddresses(value) {
			if addresses, ok := bareAddresses(value); ok || emptyText {
				eol := "\n"
				if bytes.HasSuffix(field, []byte("\r\n")) {
					eol = "\r\n"
				}
				out.WriteString(name + ": " + strings.Join(addresses, ","+eol+" ") + eol)
				continue
			}
		}
		out.Write(field)
	}
	out.Write(rest)
	return out.Bytes()
}

// headerField is the first line of b and the lines that continue it.
func headerField(b []byte) []byte {
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' && (i+1 == len(b) || i == 0 || b[i+1] != ' ' && b[i+1] != '\t') {
			return b[:i+1]
		}
	}
	return b
}
