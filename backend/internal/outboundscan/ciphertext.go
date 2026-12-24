package outboundscan

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"regexp"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// envelopeHeaders are the only headers a message may show around its ciphertext, each at
// most once. What our apps write (wrapAsPGPMime, PgpMimeWriter) plus the threading the
// server adds (threadClientMessage).
var envelopeHeaders = []string{"From", "To", "Cc", "Subject", "Date", "Mime-Version", "Content-Type", "In-Reply-To", "References"}

// ciphertextParts are the only headers of the two parts, with their only values.
var ciphertextParts = [2]map[string][]string{
	{
		"Content-Type":        {"application/pgp-encrypted"},
		"Content-Description": {"PGP/MIME version identification"},
	},
	{
		"Content-Type":        {"application/octet-stream", `application/octet-stream; name="encrypted.asc"`},
		"Content-Description": {"OpenPGP encrypted message"},
		"Content-Disposition": {`inline; filename="encrypted.asc"`},
	},
}

// boundaries are the only separators, since a message shows its own: random hex behind the
// name each app gives it (web, Android and Apple; Linux).
var boundaries = regexp.MustCompile(`^(kypost-pgp-boundary-[0-9a-f]{24}|=_kypost_[0-9a-f]{32}_=)$`)

// armorVersion is the one line an armor may carry before its data: the library's name.
var armorVersion = regexp.MustCompile(`^Version: (BCPG|GopenPGP|OpenPGP\.js) v?[0-9][0-9A-Za-z.-]{0,15}$`)

// OnlyCiphertext reports whether raw is one RFC 3156 encrypted message and shows nothing
// else: only envelopeHeaders, exactly the control and the ciphertext part, and nothing
// readable before, between or after them or in the armor. It can't see inside. A copy the
// sender keeps may show the headers in more too.
func OnlyCiphertext(raw []byte, more ...string) bool {
	// The header reader drops a line without a name and keeps a lone carriage return, so
	// neither would show below.
	lines := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if encrypted(raw) == nil || bytes.HasPrefix(lines, []byte(":")) || bytes.Contains(lines, []byte("\n:")) || bytes.ContainsRune(lines, '\r') {
		return false
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	for name, values := range message.Header {
		if len(values) != 1 || !slices.Contains(envelopeHeaders, name) && !slices.Contains(more, name) {
			return false
		}
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || len(params) != 2 || !boundaries.MatchString(params["boundary"]) { // and protocol, which encrypted needs
		return false
	}
	parts := multipart.NewReader(message.Body, params["boundary"])
	for i, allowed := range ciphertextParts {
		part, err := parts.NextRawPart()
		if err != nil {
			return false
		}
		for name, values := range part.Header {
			if len(values) != 1 || !slices.Contains(allowed[name], values[0]) {
				return false
			}
		}
		if i == 0 {
			if body, err := io.ReadAll(io.LimitReader(part, 65)); err != nil || len(body) > 64 || strings.TrimSpace(string(body)) != "Version: 1" {
				return false
			}
		}
	}
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(raw)
	if err != nil {
		return false
	}
	armor := strings.Split(strings.TrimSpace(strings.ReplaceAll(armored, "\r\n", "\n")), "\n")
	last := len(armor) - 1
	if last < 3 || armor[0] != "-----BEGIN PGP MESSAGE-----" || armor[last] != "-----END PGP MESSAGE-----" {
		return false
	}
	data := armor[1:last]
	if armorVersion.MatchString(data[0]) {
		data = data[1:]
	}
	// The armor reader stops at the checksum line, so what follows one would go unseen.
	if n := len(data) - 1; len(data[n]) == 5 && data[n][0] == '=' && isBase64Chars(data[n][1:], false) {
		data = data[:n]
	}
	if len(data) < 2 || strings.TrimSpace(data[0]) != "" {
		return false
	}
	for i, line := range data[1:] {
		if line == "" || !isBase64Chars(line, i == len(data)-2) {
			return false
		}
	}
	return true
}
