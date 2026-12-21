// Package outboundscan checks native wire deliveries without retaining correspondence.
// Outside recipients get links, not files: visible MIME may carry only a body, and an
// opaque PGP/MIME delivery is capped at MaxOpaqueBytes. See docs/OUTBOUND_SCANNING.md.
package outboundscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/asn1"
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
	"sort"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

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
	ErrFiles      = errors.New("not sent: files can't be attached to mail for outside recipients; remove them and share them with Drive instead")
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
		if encrypted(d.Raw) {
			if (out || warmup) && len(d.Raw) > MaxOpaqueBytes {
				return "opaque_size", ErrOpaqueSize
			}
			// The ciphertext isn't scanned, so its visible Subject can't carry text either,
			// and every other visible header (display names, Reply-To) goes to Rspamd.
			if (out || warmup) && !placeholderSubject(d.Raw) {
				return "metadata", ErrMetadata
			}
			if head, _, ok := bytes.Cut(d.Raw, []byte("\r\n\r\n")); ok && out {
				headers := append(append([]byte{}, head...), "\r\n\r\n"...)
				if hash := sha256.Sum256(headers); !seen[hash] {
					seen[hash] = true
					scan = append(scan, headers)
				}
			} else if out {
				return "metadata", ErrMetadata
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

func encrypted(raw []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["Content-Type"]) != 1 {
		return false
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return false
	}
	body, err := io.ReadAll(message.Body)
	if err != nil {
		return false
	}
	boundary := []byte("--" + params["boundary"])
	first, last := bytes.Index(body, boundary), bytes.LastIndex(body, append(append([]byte{}, boundary...), '-', '-'))
	if first < 0 || last < first || len(bytes.TrimSpace(body[:first])) != 0 || len(bytes.TrimSpace(body[last+len(boundary)+2:])) != 0 {
		return false
	}
	armored, err := pgpmail.ExtractPGPMIMEEncryptedPayload(raw)
	if err != nil {
		return false
	}
	_, err = pgpmail.InspectEncryptedPackets(armored)
	return err == nil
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

// Calendar, header and signature parts are not body text: together they may carry
// at most maxControlBytes, and a signature only as part of multipart/signed.
const (
	maxControlBytes   = 256 << 10
	maxSignatureBytes = 16 << 10
)

type walker struct {
	parts   int
	control int64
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
	var r io.Reader = bytes.NewReader(data)
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, newlineStripper{r})
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	decoded, err := io.ReadAll(r)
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
	// RFC 1847 / 3156 / 5751: detached signature parts are permitted ONLY as the
	// second part of a two-part multipart/signed entity matching its protocol.
	if expectedSigProtocol != "" {
		if typ != expectedSigProtocol {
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
		if err != nil {
			return ErrFiles
		}
		switch typ {
		case "application/pgp-signature":
			if !validPGPSignature(decoded) {
				return ErrFiles
			}
		case "application/pkcs7-signature":
			if !validPKCS7Signature(decoded) {
				return ErrFiles
			}
		default:
			return ErrFiles
		}
		return nil
	}
	if disposition == "attachment" || details["filename"] != "" || params["name"] != "" {
		return ErrFiles
	}
	switch typ {
	case "text/plain", "text/html":
		return nil
	case "text/calendar":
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
		if protocol != "application/pgp-signature" && protocol != "application/pkcs7-signature" {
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
// (e.g. signature.asc, smime.p7s) while rejecting non-signature filenames.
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
	case "application/pkcs7-signature":
		return strings.HasSuffix(lower, ".p7s") && len(lower) > len(".p7s")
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
	maxCMSAlgParamBytes      = 256
	maxCMSCertificatesBytes  = 12 << 10
	maxCMSCRLsBytes          = 4 << 10
	maxCMSSIDBytes           = 1024
	maxCMSSignatureBytes     = 5120
	maxCMSSignedAttrsBytes   = 2048
	maxCMSUnsignedAttrsBytes = 4096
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
		normalized := strings.ReplaceAll(string(trimmed), "\r\n", "\n")
		if strings.Contains(normalized, "\r") {
			return false
		}
		if !strings.HasPrefix(normalized, "-----BEGIN PGP SIGNATURE-----\n") ||
			!strings.HasSuffix(normalized, "\n-----END PGP SIGNATURE-----") ||
			strings.Count(normalized, "-----BEGIN ") != 1 ||
			strings.Count(normalized, "-----END ") != 1 {
			return false
		}
		// Bound armor header lines before the blank separator line.
		afterBegin := normalized[len("-----BEGIN PGP SIGNATURE-----\n"):]
		var headerSection string
		if !strings.HasPrefix(afterBegin, "\n") {
			var ok bool
			headerSection, _, ok = strings.Cut(afterBegin, "\n\n")
			if !ok {
				return false
			}
		}
		if len(headerSection) > maxArmorHeaderBytes {
			return false
		}
		block, err := armor.Decode(strings.NewReader(normalized))
		if err != nil || block.Type != "PGP SIGNATURE" {
			return false
		}
		var readErr error
		pktBytes, readErr = io.ReadAll(io.LimitReader(block.Body, maxSignatureBytes+1))
		if readErr != nil || len(pktBytes) == 0 || int64(len(pktBytes)) > maxSignatureBytes {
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

var (
	oidCMSSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCMSData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

// asn1CompoundElements unpacks every child TLV of a compound DER container,
// failing on BER indefinite-length encodings or trailing unparsed bytes.
func asn1CompoundElements(bytes []byte) ([]asn1.RawValue, bool) {
	var elems []asn1.RawValue
	for rem := bytes; len(rem) > 0; {
		var elem asn1.RawValue
		var err error
		rem, err = asn1.Unmarshal(rem, &elem)
		if err != nil {
			return nil, false
		}
		elems = append(elems, elem)
	}
	return elems, true
}

func asn1SequenceElements(der []byte) ([]asn1.RawValue, bool) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, false
	}
	return asn1CompoundElements(seq.Bytes)
}

func asn1SetElements(raw asn1.RawValue) ([]asn1.RawValue, bool) {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSet || !raw.IsCompound {
		return nil, false
	}
	return asn1CompoundElements(raw.Bytes)
}

func asn1ContextElements(raw asn1.RawValue, tag int) ([]asn1.RawValue, bool) {
	if raw.Class != asn1.ClassContextSpecific || raw.Tag != tag || !raw.IsCompound {
		return nil, false
	}
	return asn1CompoundElements(raw.Bytes)
}

func validASN1Int(raw asn1.RawValue, allowed ...int) bool {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagInteger || raw.IsCompound {
		return false
	}
	var v int
	rest, err := asn1.Unmarshal(raw.FullBytes, &v)
	if err != nil || len(rest) != 0 {
		return false
	}
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func validASN1OID(raw asn1.RawValue, want asn1.ObjectIdentifier) bool {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagOID || raw.IsCompound {
		return false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.FullBytes, &oid)
	if err != nil || len(rest) != 0 || len(oid) == 0 {
		return false
	}
	return want == nil || oid.Equal(want)
}

func validCMSAlgorithmIdentifier(raw asn1.RawValue) bool {
	elems, ok := asn1SequenceElements(raw.FullBytes)
	if !ok || len(elems) < 1 || len(elems) > 2 {
		return false
	}
	if !validASN1OID(elems[0], nil) {
		return false
	}
	return len(elems) == 1 || len(elems[1].FullBytes) <= maxCMSAlgParamBytes
}

func validCMSAttributeSet(raw asn1.RawValue, tag int, maxBytes int) bool {
	if len(raw.Bytes) > maxBytes {
		return false
	}
	attrs, ok := asn1ContextElements(raw, tag)
	if !ok {
		return false
	}
	for _, attr := range attrs {
		elems, ok := asn1SequenceElements(attr.FullBytes)
		if !ok || len(elems) != 2 || !validASN1OID(elems[0], nil) {
			return false
		}
		if _, ok := asn1SetElements(elems[1]); !ok {
			return false
		}
	}
	return true
}

func validCMSSignerIdentifier(raw asn1.RawValue) bool {
	if len(raw.Bytes) == 0 || len(raw.FullBytes) > maxCMSSIDBytes {
		return false
	}
	// RFC 5652 §5.3: IssuerAndSerialNumber (SEQUENCE of 2) or [0] IMPLICIT SubjectKeyIdentifier.
	if raw.Class == asn1.ClassContextSpecific && raw.Tag == 0 && !raw.IsCompound {
		return true
	}
	elems, ok := asn1SequenceElements(raw.FullBytes)
	return ok && len(elems) == 2 && elems[1].Class == asn1.ClassUniversal && elems[1].Tag == asn1.TagInteger && !elems[1].IsCompound
}

func validCMSSignerInfo(raw asn1.RawValue) bool {
	elems, ok := asn1SequenceElements(raw.FullBytes)
	if !ok || len(elems) < 5 || len(elems) > 7 {
		return false
	}
	if !validASN1Int(elems[0], 1, 3) || !validCMSSignerIdentifier(elems[1]) || !validCMSAlgorithmIdentifier(elems[2]) {
		return false
	}
	i := 3
	if i < len(elems) && elems[i].Class == asn1.ClassContextSpecific && elems[i].Tag == 0 {
		if !validCMSAttributeSet(elems[i], 0, maxCMSSignedAttrsBytes) {
			return false
		}
		i++
	}
	if i+2 > len(elems) {
		return false
	}
	if !validCMSAlgorithmIdentifier(elems[i]) {
		return false
	}
	i++
	sig := elems[i]
	if sig.Class != asn1.ClassUniversal || sig.Tag != asn1.TagOctetString || sig.IsCompound || len(sig.Bytes) == 0 || len(sig.Bytes) > maxCMSSignatureBytes {
		return false
	}
	i++
	if i < len(elems) && elems[i].Class == asn1.ClassContextSpecific && elems[i].Tag == 1 {
		if !validCMSAttributeSet(elems[i], 1, maxCMSUnsignedAttrsBytes) {
			return false
		}
		i++
	}
	return i == len(elems)
}

// validPKCS7Signature validates a DER-encoded CMS/PKCS#7 SignedData structure
// element-by-element with exact field consumption at every nesting level:
// detached (absent) eContent, bounded DER certificates/CRLs (without requiring
// Go's x509 parser to accept every legacy CA), valid SignerInfo entries, and no
// extra fields or trailing bytes. BER indefinite-length encodings fail closed.
func validPKCS7Signature(decoded []byte) bool {
	if len(decoded) == 0 {
		return false
	}
	ciElems, ok := asn1SequenceElements(decoded)
	if !ok || len(ciElems) != 2 || !validASN1OID(ciElems[0], oidCMSSignedData) {
		return false
	}
	contentElems, ok := asn1ContextElements(ciElems[1], 0)
	if !ok || len(contentElems) != 1 {
		return false
	}
	sdElems, ok := asn1SequenceElements(contentElems[0].FullBytes)
	if !ok || len(sdElems) < 4 || len(sdElems) > 6 {
		return false
	}
	if !validASN1Int(sdElems[0], 1, 3, 4, 5) {
		return false
	}
	algs, ok := asn1SetElements(sdElems[1])
	if !ok {
		return false
	}
	for _, alg := range algs {
		if !validCMSAlgorithmIdentifier(alg) {
			return false
		}
	}
	// EncapsulatedContentInfo must contain ONLY oidCMSData (detached: eContent absent).
	eciElems, ok := asn1SequenceElements(sdElems[2].FullBytes)
	if !ok || len(eciElems) != 1 || !validASN1OID(eciElems[0], oidCMSData) {
		return false
	}
	i := 3
	if i < len(sdElems) && sdElems[i].Class == asn1.ClassContextSpecific && sdElems[i].Tag == 0 {
		if len(sdElems[i].Bytes) > maxCMSCertificatesBytes {
			return false
		}
		if _, ok := asn1ContextElements(sdElems[i], 0); !ok {
			return false
		}
		i++
	}
	if i < len(sdElems) && sdElems[i].Class == asn1.ClassContextSpecific && sdElems[i].Tag == 1 {
		if len(sdElems[i].Bytes) > maxCMSCRLsBytes {
			return false
		}
		if _, ok := asn1ContextElements(sdElems[i], 1); !ok {
			return false
		}
		i++
	}
	if i != len(sdElems)-1 {
		return false
	}
	signers, ok := asn1SetElements(sdElems[i])
	if !ok || len(signers) == 0 || len(signers) > maxSignaturePackets {
		return false
	}
	for _, si := range signers {
		if !validCMSSignerInfo(si) {
			return false
		}
	}
	return true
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
// known encrypted-mail placeholder: this build's, Ky's pre-rename one, or "...".
func placeholderSubject(raw []byte) bool {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(message.Header["Subject"]) > 1 {
		return false
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil {
		return false
	}
	switch strings.TrimSpace(subject) {
	case "", "...", pgpmail.OuterPlaceholderSubject, legacyPlaceholderSubject:
		return true
	}
	return false
}

const legacyPlaceholderSubject = "[Encrypted] Email Sent by KyPost"
