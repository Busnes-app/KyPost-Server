package imap

import (
	"bytes"
	"errors"
	"net/mail"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	goimap "github.com/BrianLeishman/go-imap"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/jhillyerd/enmime/v2"
	"github.com/jhillyerd/enmime/v2/mediatype"
)

var ErrMalformedMIME = errors.New("mail MIME cannot be parsed; original mail retained")

// ErrBodyLost is a stored message whose content is gone from object storage for good.
var ErrBodyLost = errors.New("the content of this message was lost in storage; only its sender, subject and date are left")

// ErrIncomplete marks a search that could not look at every message: what it returns
// beside it matches, but there may be more.
var ErrIncomplete = errors.New("some messages could not be searched")

// ErrSearchBusy means that no search ran, because the server runs too many already.
var ErrSearchBusy = errors.New("too many searches are running; try again shortly")

// ErrOpenBusy means that a large message was not opened, because the server opens too many
// already.
var ErrOpenBusy = errors.New("too many large messages are being opened; try again shortly")

// ErrInlineParseLimit reports that a message exceeded the raw-size, header-size,
// or MIME-part budget for synchronous inline parsing.
var ErrInlineParseLimit = errors.New("message exceeds inline MIME parse limits")

// ParsedContent reuses IMAP's rendering, signer binding and PGP candidate rules
// for permanent raw mail. It never decrypts or reconstructs signed MIME.
type ParsedContent struct {
	Header       mail.Header
	Overview     Overview
	Content      MessageContent
	Text, HTML   string
	Attachments  []mailmsg.Attachment
	MIMEWarnings bool
}

// SealedRoot reports whether headers announce an encrypted message (RFC 3156), without a look
// at what is in it.
func SealedRoot(headers mail.Header) bool {
	return isPGPMIMERootContentType(headers.Get("Content-Type"))
}

// OverviewFromHeaders decodes metadata without reading a stored body BLOB.
// Addresses use the same enmime parser as go-imap; only a single mailbox binds.
func OverviewFromHeaders(uid int, headers mail.Header) Overview {
	return overviewFromEmail(uid, emailFromHeaders(headers))
}
func emailFromHeaders(headers mail.Header) *goimap.Email {
	e := &goimap.Email{Subject: enmime.DecodeRFC2047(headers.Get("Subject"))}
	for _, field := range []struct {
		key    string
		target *goimap.EmailAddresses
	}{{"From", &e.From}, {"To", &e.To}, {"Cc", &e.CC}, {"Bcc", &e.BCC}} {
		addresses, _ := enmime.ParseAddressList(headers.Get(field.key))
		*field.target = make(goimap.EmailAddresses, len(addresses))
		for _, a := range addresses {
			(*field.target)[strings.ToLower(a.Address)] = a.Name
		}
	}
	e.Sent, _ = headers.Date()
	return e
}

// maxCalendarParts bounds how many undisposed calendar parts are exposed.
const maxCalendarParts = 4

// calendarParts exposes the text/calendar parts enmime leaves in OtherParts —
// an iMIP invite sent as a multipart/alternative body part has no
// Content-Disposition — as attachments named invite.ics. They go after every
// real attachment, so existing attachment indexes do not move.
func calendarParts(env *enmime.Envelope) []goimap.Attachment {
	var out []goimap.Attachment
	for _, p := range env.OtherParts {
		if strings.EqualFold(p.ContentType, "text/calendar") && len(out) < maxCalendarParts {
			out = append(out, goimap.Attachment{Name: "invite.ics", MimeType: "text/calendar", Content: p.Content})
		}
	}
	return out
}

// calendarMethodPattern is an iTIP method name (RFC 5546 §1.4 plus x-names).
var calendarMethodPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`)

// CalendarMethod returns the uppercase METHOD property of an iCalendar
// object, or "" when there is none or it is not a plain token. Only the head
// of the object is scanned: METHOD precedes the first component.
func CalendarMethod(ics []byte) string {
	if len(ics) > 64<<10 {
		ics = ics[:64<<10]
	}
	for _, line := range strings.Split(string(ics), "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if !ok {
			continue
		}
		switch strings.ToUpper(name) {
		case "METHOD":
			if value = strings.TrimSpace(value); calendarMethodPattern.MatchString(value) {
				return strings.ToUpper(value)
			}
			return ""
		case "BEGIN":
			if !strings.EqualFold(strings.TrimSpace(value), "VCALENDAR") {
				return ""
			}
		}
	}
	return ""
}

// ParseRawContentBounded parses raw like ParseRawContent, but fails fast with
// ErrInlineParseLimit before or during parsing when raw exceeds maxRawBytes,
// its top-level header block exceeds maxHeaderBytes, or it contains more than
// maxMIMEParts MIME parts (enforced early by enmime.MaxMIMEParts). Zero or
// negative limits disable the corresponding check.
func ParseRawContentBounded(raw []byte, maxRawBytes, maxHeaderBytes, maxMIMEParts int) (ParsedContent, error) {
	if maxRawBytes > 0 && len(raw) > maxRawBytes {
		return ParsedContent{}, ErrInlineParseLimit
	}
	if maxHeaderBytes > 0 && HeaderBlockExceeds(raw, maxHeaderBytes) {
		return ParsedContent{}, ErrInlineParseLimit
	}
	return parseRawContent(raw, maxMIMEParts)
}

// HeaderBlockExceeds reports whether the RFC 5322 header block of raw exceeds
// limit bytes without allocating or scanning beyond limit+2 bytes.
func HeaderBlockExceeds(raw []byte, limit int) bool {
	if len(raw) <= limit {
		return false
	}
	if raw[0] == '\n' || (len(raw) >= 2 && raw[0] == '\r' && raw[1] == '\n') {
		return false
	}
	scanEnd := min(len(raw), limit+2)
	for i := 0; i < scanEnd; i++ {
		if raw[i] != '\n' {
			continue
		}
		if i+1 >= len(raw) || raw[i+1] == '\n' || (raw[i+1] == '\r' && i+2 < len(raw) && raw[i+2] == '\n') {
			return i+1 > limit
		}
	}
	return true
}

func ParseRawContent(raw []byte) (ParsedContent, error) {
	return parseRawContent(raw, 0)
}

// PGPEncrypted reports whether raw is OpenPGP-encrypted mail, as Content.PGPEncrypted does, and
// looks only at the header of any that doesn't say so.
func PGPEncrypted(raw []byte) bool {
	if HeaderBlockExceeds(raw, MaxHeader) {
		return false
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || !SealedRoot(m.Header) {
		return false
	}
	parsed, err := ParseLargeStoredContent(raw)
	return err == nil && parsed.Content.PGPEncrypted
}

// ParseStoredContent is ParseRawContent for a page or a search: a text whose own character
// set is plainly right is read as it says, not guessed. MIMEWarnings leaves the guess's
// warnings out; what admits, encrypts and sorts arriving mail uses ParseRawContent.
func ParseStoredContent(raw []byte) (ParsedContent, error) {
	return parseContent(raw, func(raw []byte) (*enmime.Envelope, error) { return withText(readDeclared, raw) })
}

// ParseLargeStoredContent is ParseStoredContent for showing a message and searching a large one: one that has only
// HTML gets no text version, so the caller looks through the HTML itself. Making the text takes
// ten times the size of the HTML, and both together may be over the size limit.
func ParseLargeStoredContent(raw []byte) (ParsedContent, error) {
	return parseContent(raw, func(raw []byte) (*enmime.Envelope, error) {
		return readDeclared(raw, enmime.DisableTextConversion(true))
	})
}

// readDeclared parses raw without guessing the character set of the texts that name one, as
// long as each name is certain to be right; else it guesses all. The guess compares each text
// with every known character set, which was nearly all the work of a search.
func readDeclared(raw []byte, options ...enmime.Option) (*enmime.Envelope, error) {
	env, err := readEnvelope(raw, append(options, enmime.DisableCharacterDetection(true))...)
	if err != nil || env.Root == nil || env.Root.BreadthMatchFirst(charsetInDoubt) == nil {
		return env, err
	}
	return readEnvelope(raw, options...)
}

// charsetInDoubt reports whether p is a text that names a character set, and is neither valid
// UTF-8 that says so nor plain ASCII under a set that contains it. A mail without a type
// counts as US-ASCII; a text whose type names no set was guessed already.
func charsetInDoubt(p *enmime.Part) bool {
	declared := strings.ToLower(p.Header.Get("Content-Type"))
	if !strings.HasPrefix(p.ContentType, "text/") || declared != "" && !strings.Contains(declared, "charset") {
		return false
	}
	switch strings.ToLower(p.Charset) {
	case "utf-8", "utf8":
		return !utf8.Valid(p.Content)
	case "us-ascii", "ascii", "iso-8859-1", "iso-8859-15", "windows-1252":
		return !plainASCII(p.Content)
	}
	return true
}

// plainASCII reports whether b holds ASCII only and no escape byte, with which other
// character sets switch.
func plainASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf || c == 0x1b || c == 0 {
			return false
		}
	}
	return true
}

// MaxHeader is the largest header a message may have.
const MaxHeader = 1 << 20

// HeaderLineRoom is about what a header line takes beside its text once it is kept on its own.
const HeaderLineRoom = 64

// HeaderRoom is about what the header lines of raw take once each is kept on its own.
func HeaderRoom(raw []byte) (n int) {
	for len(raw) > 0 {
		line, rest, _ := bytes.Cut(raw, []byte("\n"))
		if len(bytes.TrimSuffix(line, []byte("\r"))) == 0 {
			break
		}
		n, raw = n+len(line)+HeaderLineRoom, rest
	}
	return n
}

// LineRoom is about what raw takes with each of its lines kept on its own, as a parse keeps those
// of every header.
func LineRoom(raw []byte) int { return len(raw) + bytes.Count(raw, []byte("\n"))*HeaderLineRoom }

// largeContent is the size above which a parse avoids what takes many times a message's size.
const largeContent = 1 << 20

// maxPartHeaders is how much all headers of a message's parts may hold together: far more than
// mail has. A header takes many times its size, as every line is kept on its own.
const maxPartHeaders = 2 << 20

// maxBoundaries is how many boundaries of a message over largeContent are looked for one by one.
const maxBoundaries = 64

// maxPartErrors is how many of its faults a part keeps. Each quotes the text it is about.
const maxPartErrors = 100

// partHeaders is the size of the headers that follow the lines of raw with delimiter in them.
func partHeaders(raw, delimiter []byte) int {
	size := 0
	for {
		at := bytes.Index(raw, delimiter)
		if at < 0 {
			return size
		}
		raw = raw[at:]
		for first := true; len(raw) > 0; first = false {
			line := raw
			if end := bytes.IndexByte(raw, '\n'); end >= 0 {
				line = raw[:end+1]
			}
			raw = raw[len(line):]
			if len(line) <= 2 && len(bytes.Trim(line, "\r\n")) == 0 {
				break
			}
			if !first {
				size += len(line)
			}
		}
	}
}

// maxNesting limits how multiparts nest in one message: each counts two to the power of its depth
// for each look at its header, of which there are two. That is room for 16 in each other, or for
// thousands side by side. Mail nests a handful; a forwarded message is one part, whatever it holds.
const maxNesting = 1 << 17

var (
	errNesting = errors.New("message nests too many multiparts")
	errHeaders = errors.New("message has too much header")
)

// ReadParts is enmime's, and fails above maxNesting, MaxHeader and maxPartHeaders. Every parse of a
// message goes through here (TestEveryParseIsLimited).
func ReadParts(raw []byte, options ...enmime.Option) (*enmime.Part, error) {
	_, root, err := readParts(raw, options)
	return root, err
}

func readParts(raw []byte, options []enmime.Option) (*enmime.Parser, *enmime.Part, error) {
	if HeaderBlockExceeds(raw, MaxHeader) {
		return nil, nil, errHeaders
	}
	// What follows any two dashes is at least what follows the boundaries, and mostly little.
	looked, headers := map[string]bool{}, 0
	look := len(raw) > largeContent && partHeaders(raw, []byte("--")) > maxPartHeaders
	var refused error
	reading, first, nesting := true, 0, 0
	limit := enmime.SetCustomParseMediaType(func(value string) (string, map[string]string, []string, error) {
		kind, params, invalid, err := mediatype.Parse(value)
		if !reading {
			return kind, params, invalid, err
		}
		// enmime doesn't say how deep a part is, but calls itself once for each multipart
		// around it: the depth is how much longer the stack is than for the message itself.
		var stack [512]uintptr
		frames := runtime.Callers(0, stack[:])
		if first == 0 {
			first = frames
		}
		// Every part that names a boundary is opened, whatever its type.
		boundary := params["boundary"]
		if boundary != "" {
			nesting += 1 << min(max(frames-first, 0), 30)
		}
		if nesting > maxNesting || frames == len(stack) {
			refused = errNesting
			return "", nil, nil, refused
		}
		if look && boundary != "" && !looked[boundary] {
			looked[boundary] = true
			headers += partHeaders(raw, []byte("--"+boundary))
			if headers > maxPartHeaders || len(looked) > maxBoundaries {
				refused = errHeaders
				return "", nil, nil, refused
			}
		}
		return kind, params, invalid, err
	})
	parser := enmime.NewParser(append([]enmime.Option{limit, enmime.MaxStoredPartErrors(maxPartErrors)}, options...)...)
	root, err := parser.ReadParts(bytes.NewReader(raw))
	reading = false // the envelope asks for every header again
	if err == nil {
		err = refused // enmime ignores an error about a Content-Disposition
	}
	return parser, root, err
}

// readEnvelope is enmime.ReadEnvelope through readParts.
func readEnvelope(raw []byte, options ...enmime.Option) (*enmime.Envelope, error) {
	parser, root, err := readParts(raw, options)
	if err != nil {
		return nil, err
	}
	env, err := parser.EnvelopeFromPart(root)
	if err != nil {
		return nil, err
	}
	return env, env.GatherNestedErrors()
}

// withText parses raw with read for a caller that needs its text: a message over largeContent that
// has only HTML gets pageText.
func withText(read func([]byte, ...enmime.Option) (*enmime.Envelope, error), raw []byte, options ...enmime.Option) (*enmime.Envelope, error) {
	if len(raw) <= largeContent {
		return read(raw, options...)
	}
	env, err := read(raw, append(options, enmime.DisableTextConversion(true))...)
	if err == nil && env.Text == "" {
		env.Text = pageText(env.HTML)
	}
	return env, err
}

func parseRawContent(raw []byte, maxMIMEParts int) (ParsedContent, error) {
	return parseContent(raw, func(raw []byte) (*enmime.Envelope, error) {
		if maxMIMEParts <= 0 {
			return withText(readEnvelope, raw)
		}
		env, err := withText(readEnvelope, raw, enmime.MaxMIMEParts(maxMIMEParts))
		var tooMany *enmime.TooManyPartsError
		if errors.As(err, &tooMany) {
			return nil, ErrInlineParseLimit
		}
		return env, err
	})
}

func parseContent(raw []byte, read func([]byte) (*enmime.Envelope, error)) (ParsedContent, error) {
	if int64(len(raw)) > mailmsg.MaxInboundMessageBytes {
		return ParsedContent{}, mailmsg.ErrMessageTooLarge
	}
	if HeaderBlockExceeds(raw, MaxHeader) {
		return ParsedContent{}, ErrMalformedMIME
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ParsedContent{}, ErrMalformedMIME
	}
	env, err := read(raw)
	if errors.Is(err, ErrInlineParseLimit) {
		return ParsedContent{}, err
	}
	if err != nil {
		return ParsedContent{}, ErrMalformedMIME
	}
	e := emailFromHeaders(m.Header)
	e.Text, e.HTML = env.Text, env.HTML
	for _, parts := range [][]*enmime.Part{env.Attachments, env.Inlines} {
		for _, a := range parts {
			e.Attachments = append(e.Attachments, goimap.Attachment{Name: a.FileName, MimeType: a.ContentType, Content: a.Content})
		}
	}
	e.Attachments = append(e.Attachments, calendarParts(env)...)
	if emailContentSize(e) > mailmsg.MaxInboundMessageBytes {
		return ParsedContent{}, mailmsg.ErrMessageTooLarge
	}
	body, mode := clientBody(e)
	text, html := inboxBodies(e)
	payload := ""
	if body == "" && isPGPMIMERootContentType(m.Header.Get("Content-Type")) {
		payload = pgpEnvelopePayload(e.Attachments)
	}
	result := ParsedContent{Header: m.Header, Overview: overviewFromEmail(0, e), Content: MessageContent{Body: body, BodyMode: mode, Sender: singleMailboxSender(e), HasAttachments: len(e.Attachments) > 0, PGPEncryptedPayload: payload, PGPEncrypted: payload != "", PGPSignaturePayload: ""}, Text: text, HTML: html, Attachments: []mailmsg.Attachment{}, MIMEWarnings: len(env.Errors) > 0}
	if payload != "" {
		result.Content.HasAttachments = false
	} else if body != "" {
		result.Content.PGPSignaturePayload = pgpDetectSignature(e.Attachments)
	}
	for _, a := range e.Attachments {
		result.Attachments = append(result.Attachments, mailmsg.Attachment{Name: a.Name, MimeType: a.MimeType, Content: a.Content})
	}
	return result, nil
}
