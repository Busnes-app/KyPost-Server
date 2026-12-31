// Package outboundscan checks native wire deliveries without retaining correspondence.
// Outside recipients get links, not files: visible MIME may carry only a body, and an
// opaque PGP/MIME delivery is capped at MaxOpaqueBytes. See docs/OUTBOUND_SCANNING.md.
package outboundscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/textproto"
	"slices"
	"sort"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/net/html"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
)

// MaxOpaqueBytes caps end-to-end encrypted mail the server cannot inspect: too small
// for meaningful files. A modified client can still send this much opaque data.
const MaxOpaqueBytes = 1 << 20

var (
	ErrPending    = errors.New("safety checks are temporarily unavailable; your message is queued and will be checked again before sending; do not resubmit")
	ErrSpam       = errors.New("not sent: this message was blocked by the sending safety policy; review the content, links and recipient list before trying again, or contact support")
	ErrMetadata   = errors.New("not sent: this message exceeds the sending safety limits; reduce its size or recipients before trying again")
	ErrFiles      = errors.New("not sent: files can't be attached to mail for outside recipients; remove them, or share them with Drive if public links are open to you")
	ErrOpaqueSize = errors.New("not sent: encrypted mail to outside recipients, or any encrypted mail from a new account, is limited to 1 MB; remove any files")
	// Warm-up allows no files at all, Drive links included (owner, 4 Dec), so it offers no Drive.
	ErrWarmupFiles = errors.New("not sent: new accounts can't send files until 7 days after their first payment; remove them")
)

// Four scans bound parser and engine pressure independently of mailbox workers.
var slots = make(chan struct{}, 4)

// Outside reports whether any recipient is outside the local domains.
// localDomains must come from retained domain authority, never the sender's MIME.
func Outside(recipients, localDomains []string) bool {
	for _, r := range recipients {
		_, domain, _ := strings.Cut(r, "@")
		local := false
		for _, own := range localDomains {
			local = local || strings.EqualFold(domain, own)
		}
		if !local {
			return true
		}
	}
	return false
}

// Check applies the policy to the entire message, before any delivery is admitted.
// warmup refuses files to every recipient, local ones included.
func Check(ctx context.Context, c config.OutboundScanConfig, deliveries []mailbox.OutboundDelivery, localDomains []string, warmup bool) (string, error) {
	if !c.Enabled {
		return "disabled", nil
	}
	total, outside, opaque := 0, false, true
	var scan [][]byte
	seen := map[[32]byte]bool{}
	for _, d := range deliveries {
		total += len(d.Recipients)
		if len(d.Raw) == 0 || int64(len(d.Raw)) > mailmsg.MaxInboundMessageBytes {
			return "metadata", ErrMetadata
		}
		for _, r := range d.Recipients {
			if a, err := mail.ParseAddress(r); err != nil || a.Address != r || !strings.Contains(r, "@") {
				return "metadata", ErrMetadata
			}
		}
		out := Outside(d.Recipients, localDomains)
		outside = outside || out
		if headers := encrypted(d.Raw); headers != nil {
			if (out || warmup) && len(d.Raw) > MaxOpaqueBytes {
				return "opaque_size", ErrOpaqueSize
			}
			// The ciphertext isn't scanned, so its visible Subject can't carry text either,
			// and every other visible header (display names, Reply-To) goes to Rspamd.
			if (out || warmup) && !placeholderSubject(d.Raw) {
				return "metadata", ErrMetadata
			}
			if hash := sha256.Sum256(headers); out && !seen[hash] {
				seen[hash] = true
				scan = append(scan, headers)
			}
			continue
		}
		opaque = false
		if out || warmup {
			if err := bodyOnly(d.Raw); err != nil {
				if warmup && errors.Is(err, ErrFiles) {
					err = ErrWarmupFiles
				}
				return "files", err
			}
		}
		if hash := sha256.Sum256(d.Raw); out && !seen[hash] {
			seen[hash] = true
			scan = append(scan, d.Raw)
		}
	}
	if total == 0 || total > 100 {
		return "metadata", ErrMetadata
	}
	verdict := "clean"
	switch {
	case !outside:
		return "internal", nil
	case opaque && total < 5:
		verdict = "encrypted_small"
	case opaque:
		// Visible headers only: size above, sending rate, suppression and pause in admission.
		verdict = "encrypted_metadata"
	}
	wait, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-wait.Done():
		return "unavailable", ErrPending
	}
	// Each delivery gets its own timeout, so many distinct deliveries can't exhaust one budget.
	for _, raw := range scan {
		one, cancelOne := context.WithTimeout(ctx, c.Timeout)
		rules, err := rspamd(one, c, raw)
		cancelOne()
		if err != nil {
			if errors.Is(err, ErrSpam) {
				return rules, err
			}
			return "unavailable", ErrPending
		}
	}
	return verdict, nil
}

// encryptedPreamble is the one line our web, Android and Apple apps write before the
// first boundary (wrapAsPGPMime). Exact on purpose: other text there is readable mail.
const encryptedPreamble = "This is an OpenPGP/MIME encrypted message (RFC 3156)."

// onlyParts reports whether body is its MIME parts and nothing readable around them:
// encryptedPreamble or nothing before the first boundary, only blank space after the
// closing one. A MIME reader skips every line it does not take for a boundary, so both
// must be exactly that.
func onlyParts(body []byte, boundary string) bool {
	delimiter := []byte("--" + boundary)
	rest := body
	if after, ok := bytes.CutPrefix(body, []byte(encryptedPreamble)); ok {
		if rest, ok = cutNewline(after); !ok {
			return false
		}
	}
	rest, ok := bytes.CutPrefix(rest, delimiter)
	if !ok {
		return false
	}
	if _, ok = cutNewline(rest); !ok {
		return false
	}
	// The first closing line, not the last: a reader stops there.
	_, epilogue, ok := bytes.Cut(rest, slices.Concat([]byte("\n"), delimiter, []byte("--")))
	return ok && len(bytes.TrimSpace(epilogue)) == 0
}

func cutNewline(b []byte) ([]byte, bool) {
	return bytes.CutPrefix(bytes.TrimPrefix(b, []byte("\r")), []byte("\n"))
}

// EndToEndEncrypted reports whether raw is end-to-end encrypted mail and nothing else: its
// packets parse, there is no readable text around the encrypted part, and the control part
// holds its version and nothing more. That last one is asked here only: Check, for outgoing
// mail, takes what encrypted takes.
func EndToEndEncrypted(raw []byte) bool {
	if encrypted(raw) == nil {
		return false
	}
	control, _, err := pgpmail.PGPMIMEParts(raw)
	return err == nil && strings.EqualFold(string(bytes.TrimSpace(control)), "Version: 1")
}

// encrypted returns the header block of end-to-end encrypted mail, or nil for any other.
// The block is every byte the header reader took, whatever its line endings, so no
// visible header can sit outside of what is scanned.
func encrypted(raw []byte) []byte {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["Content-Type"]) != 1 {
		return nil
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return nil
	}
	body, err := io.ReadAll(message.Body)
	if err != nil {
		return nil
	}
	if !onlyParts(body, params["boundary"]) {
		return nil
	}
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(raw)
	if err != nil {
		return nil
	}
	if _, err = pgpmail.InspectEncryptedPackets(armored); err != nil {
		return nil
	}
	return raw[:len(raw)-len(body)]
}

// bodyOnly refuses any file: a named or attachment part, or any leaf that is not
// body text, a calendar alternative or signature data.
func bodyOnly(raw []byte) error {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ErrMetadata
	}
	w := walker{control: maxControlBytes}
	return w.walk(textproto.MIMEHeader(message.Header), message.Body, "", 0)
}

// HasCalendar reports whether raw carries a calendar part that bodyOnly would let through. One in
// a file or in encrypted mail isn't seen: Check refuses the first, and nobody can read the second.
func HasCalendar(raw []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false // Check refuses it
	}
	w := walker{control: maxControlBytes}
	_ = w.walk(textproto.MIMEHeader(message.Header), message.Body, "", 0)
	return w.calendar
}

// Calendar, header and signature parts are not body text: together they may carry
// at most maxControlBytes, and a signature only as part of multipart/signed.
const (
	maxControlBytes   = 256 << 10
	maxSignatureBytes = 16 << 10
)

type walker struct {
	parts    int
	control  int64
	calendar bool // a calendar part was met
}

// spend reads a control part, counting it against the shared budget and its own cap.
func (w *walker) spend(body io.Reader, limit int64) ([]byte, error) {
	limit = min(limit, w.control)
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, ErrMetadata
	}
	if int64(len(data)) > limit {
		return nil, ErrFiles
	}
	w.control -= int64(len(data))
	return data, nil
}

// calendarFile refuses any iCalendar ATTACH: outside recipients get no files,
// links included, so no parameter or value parsing is needed.
func calendarFile(h textproto.MIMEHeader, data []byte) error {
	decoded, err := io.ReadAll(transferDecoded(h, bytes.NewReader(data)))
	if err != nil {
		return ErrMetadata
	}
	text := strings.NewReplacer("\r\n ", "", "\r\n\t", "", "\n ", "", "\n\t", "").Replace(string(decoded))
	for _, line := range strings.Split(text, "\n") {
		name, _, _ := strings.Cut(line, ":")
		prop, _, _ := strings.Cut(name, ";")
		if strings.EqualFold(strings.TrimSpace(prop), "ATTACH") {
			return ErrFiles
		}
	}
	return nil
}

func transferDecoded(h textproto.MIMEHeader, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, newlineStripper{r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// htmlFile refuses a file inside the text: a data: address, as a pasted picture is one. Text that
// only speaks of "data:" is none.
func htmlFile(h textproto.MIMEHeader, charset string, body io.Reader) error {
	// Bytes of UTF-16 and the like would hide one from the reading below.
	if c := strings.ToLower(strings.TrimSpace(charset)); strings.HasPrefix(c, "ucs") || strings.HasPrefix(c, "utf") && c != "utf-8" && c != "utf8" {
		return ErrFiles
	}
	return pageFile(transferDecoded(h, body))
}

// HTMLFile reports whether an HTML text holds a file, for a caller that is about to encrypt it.
func HTMLFile(text string) bool { return pageFile(strings.NewReader(text)) != nil }

func pageFile(text io.Reader) error {
	page := html.NewTokenizer(text)
	style := false
	for {
		switch page.Next() {
		case html.ErrorToken:
			if page.Err() != io.EOF {
				return ErrMetadata
			}
			return nil
		case html.StartTagToken, html.SelfClosingTagToken:
			token := page.Token()
			style = token.Data == "style"
			for _, a := range token.Attr {
				if dataAddress(a.Key, a.Val) {
					return ErrFiles
				}
			}
		case html.TextToken:
			if style && dataAddress("style", page.Token().Data) {
				return ErrFiles
			}
		case html.EndTagToken:
			style = false
		}
	}
}

func dataAddress(attribute, value string) bool {
	value = strings.ToLower(strings.Map(func(r rune) rune { // browsers skip these in an address
		if r <= ' ' {
			return -1
		}
		return r
	}, value))
	switch attribute {
	case "style", "srcset", "imagesrcset", "srcdoc":
		return strings.Contains(value, "data:")
	case "alt", "title", "aria-label", "placeholder", "value":
		return false // words, never an address
	}
	return strings.HasPrefix(value, "data:")
}

// newlineStripper drops CR and LF so base64 bodies wrapped at 76 columns decode.
type newlineStripper struct{ r io.Reader }

func (n newlineStripper) Read(p []byte) (int, error) {
	k, err := n.r.Read(p)
	j := 0
	for _, c := range p[:k] {
		if c != '\r' && c != '\n' {
			p[j] = c
			j++
		}
	}
	return j, err
}

func (w *walker) walk(h textproto.MIMEHeader, body io.Reader, expectedSigProtocol string, depth int) error {
	w.parts++
	if depth > 20 || w.parts > 1000 {
		return ErrMetadata
	}
	// A repeated header could hide a second, different value from this check.
	if len(h.Values("Content-Type")) > 1 || len(h.Values("Content-Disposition")) > 1 || len(h.Values("Content-Transfer-Encoding")) > 1 {
		return ErrMetadata
	}
	// An encoding this check can't read could hide a file from it.
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
	default:
		return ErrFiles
	}
	typ, params := "text/plain", map[string]string{}
	if raw := h.Get("Content-Type"); raw != "" {
		var err error
		if typ, params, err = mime.ParseMediaType(raw); err != nil {
			return ErrMetadata
		}
	}
	disposition, details := "", map[string]string{}
	if raw := h.Get("Content-Disposition"); raw != "" {
		var err error
		if disposition, details, err = mime.ParseMediaType(raw); err != nil {
			return ErrFiles
		}
	}
	// RFC 1847 / 3156: detached OpenPGP signature parts are permitted ONLY as the
	// second part of a two-part multipart/signed entity matching its protocol.
	// CMS/PKCS#7 signature parts remain classified as files under the no-files rule.
	if expectedSigProtocol != "" {
		if typ != expectedSigProtocol || typ != "application/pgp-signature" {
			return ErrFiles
		}
		if disposition != "" && disposition != "inline" && disposition != "attachment" {
			return ErrFiles
		}
		if !signatureFilename(typ, details["filename"]) || !signatureFilename(typ, params["name"]) {
			return ErrFiles
		}
		data, err := w.spend(body, maxSignatureBytes)
		if err != nil {
			return err
		}
		decoded, err := decodeSignatureTransfer(h, data, maxSignatureBytes)
		if err != nil || !validPGPSignature(decoded) {
			return ErrFiles
		}
		return nil
	}
	if disposition == "attachment" || details["filename"] != "" || params["name"] != "" {
		return ErrFiles
	}
	switch typ {
	case "text/plain":
		return nil
	case "text/html":
		return htmlFile(h, params["charset"], body)
	case "text/calendar":
		w.calendar = true
		data, err := w.spend(body, maxControlBytes)
		if err != nil {
			return err
		}
		return calendarFile(h, data)
	case "text/rfc822-headers":
		_, err := w.spend(body, maxControlBytes)
		return err
	}
	// Only the containers compose builds: digest (and the like) give untyped
	// parts another default type, which could carry an embedded message's files.
	switch typ {
	case "multipart/mixed", "multipart/alternative", "multipart/related", "multipart/signed":
	default:
		return ErrFiles
	}
	if params["boundary"] == "" {
		return ErrFiles
	}
	reader := multipart.NewReader(body, params["boundary"])
	if typ == "multipart/signed" {
		protocol := strings.ToLower(strings.TrimSpace(params["protocol"]))
		if protocol != "application/pgp-signature" {
			return ErrFiles
		}
		// Part 1: signed content (never a detached signature part).
		signedPart, err := reader.NextRawPart()
		if err == io.EOF {
			return ErrFiles
		}
		if err != nil {
			return ErrMetadata
		}
		err = w.walk(signedPart.Header, signedPart, "", depth+1)
		_ = signedPart.Close()
		if err != nil {
			return err
		}
		// Part 2: detached signature matching the container's protocol.
		sigPart, err := reader.NextRawPart()
		if err == io.EOF {
			return ErrFiles
		}
		if err != nil {
			return ErrMetadata
		}
		err = w.walk(sigPart.Header, sigPart, protocol, depth+1)
		_ = sigPart.Close()
		if err != nil {
			return err
		}
		// RFC 1847: multipart/signed must contain exactly two parts.
		extraPart, err := reader.NextRawPart()
		if err == io.EOF {
			return nil
		}
		if extraPart != nil {
			_ = extraPart.Close()
		}
		if err != nil {
			return ErrMetadata
		}
		return ErrFiles
	}
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrMetadata
		}
		err = w.walk(part.Header, part, "", depth+1)
		_ = part.Close()
		if err != nil {
			return err
		}
	}
}

// signatureFilename allows omitted or standard detached-signature basenames
// (e.g. signature.asc, signature.sig) while rejecting non-signature filenames.
func signatureFilename(typ, name string) bool {
	if name == "" {
		return true
	}
	if len(name) > 128 || strings.ContainsAny(name, "/\\\x00\r\n") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	lower := strings.ToLower(name)
	switch typ {
	case "application/pgp-signature":
		return (strings.HasSuffix(lower, ".asc") && len(lower) > len(".asc")) ||
			(strings.HasSuffix(lower, ".sig") && len(lower) > len(".sig"))
	default:
		return false
	}
}

func decodeSignatureTransfer(h textproto.MIMEHeader, data []byte, limit int64) ([]byte, error) {
	var r io.Reader = bytes.NewReader(data)
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "", "7bit", "8bit", "binary":
		return data, nil
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, newlineStripper{r})
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	default:
		return nil, ErrFiles
	}
	decoded, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(decoded)) > limit {
		return nil, ErrFiles
	}
	return decoded, nil
}

const (
	maxSignaturePackets      = 8
	maxArmorHeaderBytes      = 512
	maxSignatureNotationSize = 512
)

// validateRawOpenPGPSignaturePackets walks the raw RFC 4880 / 9580 packet
// framing directly so unknown, unsupported, partial-length, indeterminate, or
// trailing packets can never be skipped by a higher-level packet reader.
// Every packet must have tag 2 (Signature).
func validateRawOpenPGPSignaturePackets(data []byte) (int, bool) {
	pos := 0
	count := 0
	for pos < len(data) {
		hdr := data[pos]
		if hdr&0x80 == 0 {
			return 0, false
		}
		pos++
		var tag byte
		var bodyLen uint64
		if hdr&0x40 != 0 {
			// New-format packet header (RFC 4880 §4.2.2).
			tag = hdr & 0x3f
			if pos >= len(data) {
				return 0, false
			}
			b0 := data[pos]
			pos++
			switch {
			case b0 < 192:
				bodyLen = uint64(b0)
			case b0 <= 223:
				if pos >= len(data) {
					return 0, false
				}
				bodyLen = (uint64(b0-192) << 8) + uint64(data[pos]) + 192
				pos++
			case b0 == 255:
				if len(data)-pos < 4 {
					return 0, false
				}
				bodyLen = uint64(binary.BigEndian.Uint32(data[pos : pos+4]))
				pos += 4
			default:
				// Partial body lengths (224..254) are refused for detached signatures.
				return 0, false
			}
		} else {
			// Old-format packet header (RFC 4880 §4.2.1).
			tag = (hdr >> 2) & 0x0f
			switch hdr & 0x03 {
			case 0:
				if len(data)-pos < 1 {
					return 0, false
				}
				bodyLen = uint64(data[pos])
				pos++
			case 1:
				if len(data)-pos < 2 {
					return 0, false
				}
				bodyLen = uint64(binary.BigEndian.Uint16(data[pos : pos+2]))
				pos += 2
			case 2:
				if len(data)-pos < 4 {
					return 0, false
				}
				bodyLen = uint64(binary.BigEndian.Uint32(data[pos : pos+4]))
				pos += 4
			default:
				// Indeterminate-length old-format packets are refused.
				return 0, false
			}
		}
		if tag != 2 || bodyLen == 0 || bodyLen > uint64(len(data)-pos) {
			return 0, false
		}
		pos += int(bodyLen)
		count++
		if count > maxSignaturePackets {
			return 0, false
		}
	}
	return count, count > 0
}

// decodeStrictPGPSignatureArmor validates the entire ASCII-armored PGP SIGNATURE
// block from opening to closing delimiter, rejecting unconsumed lines or bytes
// between the base64 body / CRC-24 checksum and the END delimiter.
func decodeStrictPGPSignatureArmor(trimmed []byte) ([]byte, bool) {
	normalized := strings.ReplaceAll(string(trimmed), "\r\n", "\n")
	if strings.Contains(normalized, "\r") {
		return nil, false
	}
	const (
		beginLine = "-----BEGIN PGP SIGNATURE-----\n"
		endLine   = "\n-----END PGP SIGNATURE-----"
	)
	if !strings.HasPrefix(normalized, beginLine) ||
		!strings.HasSuffix(normalized, endLine) ||
		strings.Count(normalized, "-----BEGIN ") != 1 ||
		strings.Count(normalized, "-----END ") != 1 {
		return nil, false
	}
	inner := normalized[len(beginLine) : len(normalized)-len(endLine)]
	var headerSection, armorBody string
	if strings.HasPrefix(inner, "\n") {
		armorBody = inner[1:]
	} else {
		var ok bool
		headerSection, armorBody, ok = strings.Cut(inner, "\n\n")
		if !ok || len(headerSection) > maxArmorHeaderBytes {
			return nil, false
		}
		for _, line := range strings.Split(headerSection, "\n") {
			k, _, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(k) == "" {
				return nil, false
			}
		}
	}
	if len(armorBody) == 0 {
		return nil, false
	}
	lines := strings.Split(armorBody, "\n")
	// Optional single CRC-24 checksum line (=XXXX) allowed only as the final line.
	if last := lines[len(lines)-1]; strings.HasPrefix(last, "=") {
		if len(last) != 5 || !isBase64Chars(last[1:], false) {
			return nil, false
		}
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, false
	}
	var b64 strings.Builder
	for i, line := range lines {
		if line == "" || !isBase64Chars(line, i == len(lines)-1) {
			return nil, false
		}
		b64.WriteString(line)
	}
	directBytes, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || len(directBytes) == 0 || int64(len(directBytes)) > maxSignatureBytes {
		return nil, false
	}
	block, err := armor.Decode(strings.NewReader(normalized))
	if err != nil || block.Type != "PGP SIGNATURE" {
		return nil, false
	}
	armorBytes, err := io.ReadAll(io.LimitReader(block.Body, maxSignatureBytes+1))
	if err != nil || !bytes.Equal(directBytes, armorBytes) {
		return nil, false
	}
	return directBytes, true
}

func isBase64Chars(s string, allowTrailingPad bool) bool {
	padStarted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
		if isAlpha {
			if padStarted {
				return false
			}
			continue
		}
		if c == '=' && allowTrailingPad {
			padStarted = true
			continue
		}
		return false
	}
	return true
}

// validPGPSignature checks that decoded contains only OpenPGP detached
// document Signature packets (tag 2), either as one clean ASCII-armored
// PGP SIGNATURE block or raw binary signature packets.
func validPGPSignature(decoded []byte) bool {
	trimmed := bytes.TrimSpace(decoded)
	if len(trimmed) == 0 {
		return false
	}
	pktBytes := decoded
	if bytes.Contains(trimmed, []byte("-----BEGIN ")) || bytes.Contains(trimmed, []byte("-----END ")) {
		var ok bool
		pktBytes, ok = decodeStrictPGPSignatureArmor(trimmed)
		if !ok {
			return false
		}
	}
	rawCount, ok := validateRawOpenPGPSignaturePackets(pktBytes)
	if !ok {
		return false
	}
	pr := packet.NewReader(bytes.NewReader(pktBytes))
	parsedCount := 0
	for {
		p, err := pr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false
		}
		sig, ok := p.(*packet.Signature)
		if !ok {
			return false
		}
		if sig.SigType != packet.SigTypeBinary && sig.SigType != packet.SigTypeText {
			return false
		}
		notationBytes := 0
		for _, n := range sig.Notations {
			notationBytes += len(n.Name) + len(n.Value)
		}
		if notationBytes > maxSignatureNotationSize {
			return false
		}
		parsedCount++
	}
	return parsedCount == rawCount
}

// Resolve once, then dial only private addresses. No proxy, redirect or public DNS target.
func privateDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrPending
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, ErrPending
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsPrivate() && !ip.IsLoopback() || ip.Zone() != "" {
			return nil, ErrPending
		}
	}
	var dialer net.Dialer
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(netip.Addr(ip).String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, ErrPending
}

func rspamd(ctx context.Context, c config.OutboundScanConfig, raw []byte) (string, error) {
	transport := &http.Transport{Proxy: nil, DialContext: privateDial, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Rspamd, bytes.NewReader(raw))
	if err != nil {
		return "", ErrPending
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Pass", "all")
	response, err := client.Do(req)
	if err != nil {
		return "", ErrPending
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", ErrPending
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	if err != nil || len(body) > 256<<10 {
		return "", ErrPending
	}
	var verdict struct {
		Score   *float64                   `json:"score"`
		Action  string                     `json:"action"`
		Skipped *bool                      `json:"is_skipped"`
		Error   json.RawMessage            `json:"error"`
		Symbols map[string]json.RawMessage `json:"symbols"`
	}
	if json.Unmarshal(body, &verdict) != nil || verdict.Score == nil || verdict.Error != nil && string(verdict.Error) != "null" {
		return "", ErrPending
	}
	// Rspamd's own reject (for example force_actions) is spam whatever the score.
	if *verdict.Score >= c.RejectScore || verdict.Action == "reject" {
		var rules []string
		for id := range verdict.Symbols {
			if safeRule(id) {
				rules = append(rules, id)
			}
		}
		sort.Strings(rules)
		if len(rules) > 32 {
			rules = rules[:32]
		}
		return strings.Join(rules, ","), ErrSpam
	}
	if verdict.Skipped == nil || *verdict.Skipped {
		return "", ErrPending
	}
	switch verdict.Action {
	// greylist scores under the reject threshold: below it, the message is not spam.
	case "no action", "add header", "rewrite subject", "greylist":
		return "", nil
	default:
		return "", ErrPending
	}
}

func safeRule(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if c != '_' && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// placeholderSubject reports whether encrypted mail's outer Subject is empty or a
// known encrypted-mail placeholder: either flavour's, or "...".
func placeholderSubject(raw []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["Subject"]) > 1 {
		return false
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil {
		return false
	}
	subject = strings.TrimSpace(subject)
	return subject == "" || subject == "..." || slices.Contains(brand.EncryptedMailSubjects(), subject)
}
