package mailmsg

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

// ForwardFeedbackScope is resolved from a durable attempt by the trusted relay
// transport. Neither an asserted From nor a report's addresses select a scope.
type ForwardFeedbackScope struct {
	ReturnPath string
	Recipient  string
}

// ForwardFeedback accepts only terminal failure or abuse for the one attempted
// recipient. The caller must authenticate the reporting relay before lookup or
// parsing; a valid SRS path alone isn't proof that a report came from that relay.
func ForwardFeedback(scope ForwardFeedbackScope, envelopeFrom, envelopeTo, returnDomain string, key []byte, now time.Time, raw []byte) string {
	if len(raw) > 256<<10 || scope.ReturnPath != envelopeTo ||
		!ValidForwardSRS(envelopeTo, returnDomain, key, now) ||
		scope.Recipient == "" || validateSMTPAddress("recipient", scope.Recipient) != nil {
		return ""
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(msg.Header["Content-Type"]) != 1 {
		return ""
	}
	kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/report" || params["boundary"] == "" {
		return ""
	}
	report := strings.ToLower(params["report-type"])
	if report != "delivery-status" && report != "feedback-report" || report == "delivery-status" && envelopeFrom != "" {
		return ""
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	var result string
	found := false
	for i := 0; i < 3; i++ {
		part, err := r.NextRawPart()
		if err == io.EOF {
			return result
		}
		if err != nil || len(part.Header["Content-Type"]) > 1 {
			return ""
		}
		typ, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			return ""
		}
		if typ != "message/"+report {
			continue
		}
		if i != 1 || found || part.Header.Get("Content-Transfer-Encoding") != "" {
			return ""
		}
		found = true
		body, err := io.ReadAll(part)
		if err != nil {
			return ""
		}
		result = forwardReport(report, scope.Recipient, body)
	}
	if _, err := r.NextRawPart(); err != io.EOF {
		return ""
	}
	return result
}

func forwardReport(report, recipient string, body []byte) string {
	body = bytes.TrimRight(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")), "\n")
	blocks := bytes.Split(body, []byte("\n\n"))
	if report == "delivery-status" {
		if len(blocks) != 2 || reportHeaders(blocks[0]) == nil {
			return ""
		}
		h := reportHeaders(blocks[1])
		if reportField(h, "Action") != "failed" || !validFailureStatus(reportField(h, "Status")) ||
			!reportRecipient(reportField(h, "Final-Recipient"), recipient) {
			return ""
		}
		if _, present := h["Original-Recipient"]; present && !reportRecipient(reportField(h, "Original-Recipient"), recipient) {
			return ""
		}
		return "bounce"
	}
	if len(blocks) != 1 {
		return ""
	}
	h := reportHeaders(blocks[0])
	if reportField(h, "Feedback-Type") == "abuse" && reportField(h, "Original-Rcpt-To") == recipient {
		return "complaint"
	}
	return ""
}

func reportHeaders(block []byte) mail.Header {
	m, err := mail.ReadMessage(bytes.NewReader(append(bytes.Clone(block), '\n', '\n')))
	if err != nil || len(m.Header) == 0 {
		return nil
	}
	return m.Header
}

func reportField(h mail.Header, key string) string {
	if v := h[textproto.CanonicalMIMEHeaderKey(key)]; len(v) == 1 {
		return v[0]
	}
	return ""
}

func reportRecipient(value, recipient string) bool {
	kind, address, ok := strings.Cut(value, ";")
	return ok && strings.EqualFold(strings.TrimSpace(kind), "rfc822") && strings.TrimSpace(address) == recipient
}

func validFailureStatus(status string) bool {
	parts := strings.Split(status, ".")
	if len(parts) != 3 || parts[0] != "5" {
		return false
	}
	for _, p := range parts[1:] {
		if len(p) < 1 || len(p) > 3 || strings.ContainsFunc(p, func(c rune) bool { return c < '0' || c > '9' }) {
			return false
		}
	}
	return true
}
