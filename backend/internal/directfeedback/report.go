// Package directfeedback parses authenticated direct-delivery reports. Parsing
// alone is not authentication: callers must verify the outer report's signature.
package directfeedback

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

const MaxReport = 256 << 10
const maxOuterHeader = 16 << 10
const maxOuterFolds = 64

func boundedOuterHeader(raw []byte) bool {
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if lf := bytes.Index(raw, []byte("\n\n")); lf >= 0 && (end < 0 || lf < end) {
		end = lf
	}
	if end < 0 || end > maxOuterHeader {
		return false
	}
	folds := 0
	for line := range bytes.SplitSeq(raw[:end], []byte("\n")) {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			folds++
		}
	}
	return folds <= maxOuterFolds
}

var ErrReport = errors.New("invalid direct delivery report")
var idPattern = regexp.MustCompile(`^[0-9a-f]{48}$`)
var domainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Reporter authorizes one DKIM signer for one recipient domain and report kind.
// These are operator-provisioned enrollment facts, never message header claims.
type Reporter struct {
	Signer          string `json:"signer"`
	From            string `json:"from"`
	RecipientDomain string `json:"recipientDomain"`
	Kind            string `json:"kind"` // hard (DSN) or complaint (ARF)
}

func ParseReporters(raw string) ([]Reporter, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []Reporter
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > 8192 || dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF || len(out) == 0 || len(out) > 32 {
		return nil, ErrReport
	}
	for _, r := range out {
		from, err := mail.ParseAddress(r.From)
		if err != nil || from.Address != r.From || r.From != strings.ToLower(r.From) || len(r.From) > 320 {
			return nil, ErrReport
		}
		for _, other := range out {
			if other.From == r.From && other.Signer != r.Signer {
				return nil, ErrReport
			}
		}
		if len(r.Signer) > 253 || !domainPattern.MatchString(r.Signer) || len(r.RecipientDomain) > 253 || !domainPattern.MatchString(r.RecipientDomain) || r.Kind != "hard" && r.Kind != "complaint" {
			return nil, ErrReport
		}
	}
	return out, nil
}

func Allows(reporters []Reporter, from, recipient, kind string) bool {
	_, domain, ok := strings.Cut(strings.ToLower(recipient), "@")
	if !ok {
		return false
	}
	for _, r := range reporters {
		if r.From == from && r.RecipientDomain == domain && r.Kind == kind {
			return true
		}
	}
	return false
}

type Report struct {
	ID, Kind, Recipient, From string
	Date                      time.Time
}

func ValidID(id string) bool { return idPattern.MatchString(id) }

// Parse requires a machine report and the returned original's server-stamped
// delivery ID in the same outer body. Neither Message-ID nor X-Ky-Org is authority.
func Parse(raw []byte) (Report, error) {
	var out Report
	if len(raw) > MaxReport || !boundedOuterHeader(raw) {
		return out, ErrReport
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out, ErrReport
	}
	from, err := mail.ParseAddress(field(m.Header, "From"))
	if err != nil {
		return out, ErrReport
	}
	out.From = strings.ToLower(from.Address)
	out.Date, err = mail.ParseDate(field(m.Header, "Date"))
	if err != nil {
		return out, ErrReport
	}
	typ, params, err := mime.ParseMediaType(field(m.Header, "Content-Type"))
	report := params["report-type"]
	if err != nil || typ != "multipart/report" || params["boundary"] == "" || report != "delivery-status" && report != "feedback-report" {
		return out, ErrReport
	}
	parts := multipart.NewReader(m.Body, params["boundary"])
	var machine, original []byte
	for i := range 3 {
		p, err := parts.NextRawPart()
		if err != nil {
			return out, ErrReport
		}
		typ, _, err := mime.ParseMediaType(field(mail.Header(p.Header), "Content-Type"))
		if err != nil || len(p.Header["Content-Transfer-Encoding"]) > 1 {
			return out, ErrReport
		}
		if enc := strings.ToLower(p.Header.Get("Content-Transfer-Encoding")); enc != "" && enc != "7bit" && enc != "8bit" {
			return out, ErrReport
		}
		body, err := io.ReadAll(p)
		if err != nil {
			return out, ErrReport
		}
		switch i {
		case 0:
			if typ != "text/plain" {
				return out, ErrReport
			}
		case 1:
			if typ != "message/"+report {
				return out, ErrReport
			}
			machine = body
		case 2:
			if typ != "message/rfc822" && typ != "text/rfc822-headers" {
				return out, ErrReport
			}
			original = body
		}
	}
	if _, err := parts.NextRawPart(); err != io.EOF {
		return out, ErrReport
	}
	orig := headers(original)
	out.ID = field(orig, "X-KyPost-Delivery-ID")
	if !ValidID(out.ID) {
		return out, ErrReport
	}
	blocks := bytes.Split(bytes.TrimRight(bytes.ReplaceAll(machine, []byte("\r\n"), []byte("\n")), "\n"), []byte("\n\n"))
	if report == "delivery-status" {
		if len(blocks) != 2 {
			return out, ErrReport
		}
		h := headers(blocks[1])
		status := strings.Split(field(h, "Status"), ".")
		if field(h, "Action") != "failed" || len(status) != 3 || status[0] != "5" {
			return out, ErrReport
		}
		for _, p := range status[1:] {
			if len(p) < 1 || len(p) > 3 || strings.ContainsFunc(p, func(c rune) bool { return c < '0' || c > '9' }) {
				return out, ErrReport
			}
		}
		kind, recipient, ok := strings.Cut(field(h, "Final-Recipient"), ";")
		if !ok || !strings.EqualFold(strings.TrimSpace(kind), "rfc822") {
			return out, ErrReport
		}
		out.Kind, out.Recipient = "hard", strings.TrimSpace(recipient)
		if values, present := h["Original-Recipient"]; present && (len(values) != 1 || !strings.EqualFold(strings.TrimSpace(values[0]), "rfc822; "+out.Recipient)) {
			return out, ErrReport
		}
	} else {
		if len(blocks) != 1 || field(headers(blocks[0]), "Feedback-Type") != "abuse" {
			return out, ErrReport
		}
		out.Kind = "complaint"
		h := headers(blocks[0])
		if v, present := h["Original-Rcpt-To"]; present {
			if len(v) != 1 || v[0] == "" {
				return out, ErrReport
			}
			out.Recipient = strings.Trim(v[0], "<>")
		}
	}
	if out.Recipient != "" {
		a, err := mail.ParseAddress(out.Recipient)
		if err != nil || a.Address != out.Recipient || len(out.Recipient) > 320 {
			return out, ErrReport
		}
	} else if out.Kind != "complaint" {
		return out, ErrReport
	}
	out.Recipient = strings.ToLower(out.Recipient)
	return out, nil
}

func headers(raw []byte) mail.Header {
	m, err := mail.ReadMessage(bytes.NewReader(append(bytes.Clone(raw), '\n', '\n')))
	if err != nil {
		return nil
	}
	return m.Header
}

func field(h mail.Header, name string) string {
	var found []string
	for k, values := range h {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			found = append(found, values...)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return ""
}
