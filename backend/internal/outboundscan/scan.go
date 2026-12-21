// Package outboundscan checks native wire deliveries without retaining correspondence.
// Outside recipients get links, not files: visible MIME may carry only a body, and an
// opaque PGP/MIME delivery is capped at MaxOpaqueBytes. See docs/OUTBOUND_SCANNING.md.
package outboundscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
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
	maxCMSSIDBytes           = 1024
	maxCMSSignatureBytes     = 5120
	maxCMSSignedAttrsBytes   = 2048
	maxCMSUnsignedAttrsBytes = 4096
)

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
	pr := packet.NewReader(bytes.NewReader(pktBytes))
	count := 0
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
		count++
		if count > maxSignaturePackets {
			return false
		}
	}
	return count > 0
}

var (
	oidCMSSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCMSData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsEncapContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo cmsEncapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// validPKCS7Signature checks that decoded is a single DER-encoded CMS/PKCS#7
// SignedData structure with detached (absent) eContent, valid certificates/CRLs,
// at least one SignerInfo, and no trailing bytes.
func validPKCS7Signature(decoded []byte) bool {
	if len(decoded) == 0 {
		return false
	}
	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(decoded, &ci)
	if err != nil || len(rest) != 0 || !ci.ContentType.Equal(oidCMSSignedData) {
		return false
	}
	if ci.Content.Class != asn1.ClassContextSpecific || ci.Content.Tag != 0 || !ci.Content.IsCompound {
		return false
	}
	var sd cmsSignedData
	rest, err = asn1.Unmarshal(ci.Content.Bytes, &sd)
	if err != nil || len(rest) != 0 {
		return false
	}
	switch sd.Version {
	case 1, 3, 4, 5:
	default:
		return false
	}
	if !sd.EncapContentInfo.ContentType.Equal(oidCMSData) || len(sd.EncapContentInfo.Content.FullBytes) != 0 {
		return false
	}
	if sd.DigestAlgorithms.Class != asn1.ClassUniversal || sd.DigestAlgorithms.Tag != asn1.TagSet || !sd.DigestAlgorithms.IsCompound {
		return false
	}
	for rem := sd.DigestAlgorithms.Bytes; len(rem) > 0; {
		var alg pkix.AlgorithmIdentifier
		if rem, err = asn1.Unmarshal(rem, &alg); err != nil || len(alg.Algorithm) == 0 {
			return false
		}
	}
	if len(sd.Certificates.FullBytes) > 0 {
		if sd.Certificates.Class != asn1.ClassContextSpecific || sd.Certificates.Tag != 0 || !sd.Certificates.IsCompound {
			return false
		}
		for rem := sd.Certificates.Bytes; len(rem) > 0; {
			var rawCert asn1.RawValue
			if rem, err = asn1.Unmarshal(rem, &rawCert); err != nil {
				return false
			}
			if _, err = x509.ParseCertificate(rawCert.FullBytes); err != nil {
				return false
			}
		}
	}
	if len(sd.CRLs.FullBytes) > 0 {
		if sd.CRLs.Class != asn1.ClassContextSpecific || sd.CRLs.Tag != 1 || !sd.CRLs.IsCompound {
			return false
		}
		for rem := sd.CRLs.Bytes; len(rem) > 0; {
			var rawCRL asn1.RawValue
			if rem, err = asn1.Unmarshal(rem, &rawCRL); err != nil {
				return false
			}
			if _, err = x509.ParseRevocationList(rawCRL.FullBytes); err != nil {
				return false
			}
		}
	}
	if sd.SignerInfos.Class != asn1.ClassUniversal || sd.SignerInfos.Tag != asn1.TagSet || !sd.SignerInfos.IsCompound {
		return false
	}
	signers := 0
	for rem := sd.SignerInfos.Bytes; len(rem) > 0; {
		var si cmsSignerInfo
		if rem, err = asn1.Unmarshal(rem, &si); err != nil {
			return false
		}
		if (si.Version != 1 && si.Version != 3) || len(si.Signature) == 0 || len(si.Signature) > maxCMSSignatureBytes || len(si.SID.Bytes) == 0 || len(si.SID.Bytes) > maxCMSSIDBytes || len(si.DigestAlgorithm.Algorithm) == 0 || len(si.SignatureAlgorithm.Algorithm) == 0 {
			return false
		}
		if len(si.SignedAttrs.Bytes) > maxCMSSignedAttrsBytes || len(si.UnsignedAttrs.Bytes) > maxCMSUnsignedAttrsBytes {
			return false
		}
		signers++
		if signers > maxSignaturePackets {
			return false
		}
	}
	return signers > 0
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
