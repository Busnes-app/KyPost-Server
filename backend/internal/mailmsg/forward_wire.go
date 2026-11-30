package mailmsg

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/mail"
	"strconv"
	"strings"
)

const (
	forwardTraceLimit = 16
	forwardHopLimit   = 3
)

var errForwardWire = errors.New("message retained locally: forwarding loop, automated message or unsafe wire format")

// PrepareForwardMIME preserves the signed message or refuses it. Raw trace
// evidence can only suppress forwarding, never authenticate a new delivery.
func PrepareForwardMIME(raw []byte, sourceID, sourceAddress, destination string, traceKey []byte) ([]byte, error) {
	if len(traceKey) != 32 || sourceID == "" || strings.EqualFold(sourceAddress, destination) ||
		validateSMTPAddress("source", sourceAddress) != nil || validateSMTPAddress("destination", destination) != nil {
		return nil, errForwardWire
	}
	wire, err := NormalizeSMTPMessage(raw)
	if err != nil || !bytes.Equal(wire, raw) || !bytes.HasSuffix(raw, []byte("\r\n")) {
		return nil, errForwardWire
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errForwardWire
	}
	from, err := msg.Header.AddressList("From")
	if err != nil || len(msg.Header["From"]) != 1 || len(from) != 1 {
		return nil, errForwardWire
	}
	if submitted := msg.Header["Auto-Submitted"]; len(submitted) > 0 &&
		(len(submitted) != 1 || !strings.EqualFold(strings.TrimSpace(submitted[0]), "no")) {
		return nil, errForwardWire
	}
	for _, delivery := range msg.Header["Delivered-To"] {
		address, err := mail.ParseAddress(delivery)
		if err != nil || strings.EqualFold(address.Address, sourceAddress) || strings.EqualFold(address.Address, destination) {
			return nil, errForwardWire
		}
	}
	removed := map[string]bool{}
	for _, name := range []string{"Bcc", "Resent-Bcc", "Return-Path", "Envelope-To", "X-Envelope-To", "X-Original-To", "Delivered-To", "Received"} {
		if len(msg.Header[name]) != 0 {
			removed[strings.ToLower(name)] = true
		}
	}
	for _, signature := range msg.Header["Dkim-Signature"] {
		for _, tag := range strings.Split(signature, ";") {
			name, value, found := strings.Cut(tag, "=")
			if found && strings.TrimSpace(name) == "h" {
				for _, signedHeader := range strings.Split(value, ":") {
					header := strings.ToLower(strings.TrimSpace(signedHeader))
					if header == "x-loop" || removed[header] {
						return nil, errForwardWire
					}
				}
			}
		}
	}
	traces := msg.Header["X-Loop"]
	if len(traces) >= forwardTraceLimit {
		return nil, errForwardWire
	}
	id := forwardLoopMAC(traceKey, "source", sourceID)
	hops := 0
	for _, trace := range traces {
		parts := strings.Split(trace, ".")
		if len(parts) != 4 || parts[0] != "ky1" || len(parts[1]) != len(id) {
			continue
		}
		signed := strings.Join(parts[:3], ".")
		if !hmac.Equal([]byte(parts[3]), []byte(forwardLoopMAC(traceKey, "trace", signed))) {
			continue
		}
		count, err := strconv.Atoi(parts[2])
		if err != nil || count < 1 || count >= forwardHopLimit || parts[1] == id {
			return nil, errForwardWire
		}
		hops = max(hops, count)
	}
	trace := "ky1." + id + "." + strconv.Itoa(hops+1)
	prefix := []byte("X-Loop: " + trace + "." + forwardLoopMAC(traceKey, "trace", trace) + "\r\n")
	if len(removed) == 0 {
		return append(prefix, raw...), nil
	}
	head, body, found := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !found {
		return nil, errForwardWire
	}
	omit := false
	for len(head) > 0 {
		var line []byte
		line, head, _ = bytes.Cut(head, []byte("\r\n"))
		if len(line) == 0 {
			return nil, errForwardWire
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, _, ok := bytes.Cut(line, []byte(":"))
			if !ok {
				return nil, errForwardWire
			}
			omit = removed[strings.ToLower(string(name))]
		}
		if !omit {
			prefix = append(prefix, line...)
			prefix = append(prefix, '\r', '\n')
		}
	}
	return append(append(prefix, '\r', '\n'), body...), nil
}

func forwardLoopMAC(key []byte, purpose, value string) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte("kypost-forward-loop\x00" + purpose + "\x00" + value))
	return srsEncoding.EncodeToString(m.Sum(nil)[:16])
}
