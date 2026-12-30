package mailbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
)

// Own copies (Sent and Drafts written by the account itself, not received or
// imported) go through the same installed seal as received mail, so an account
// whose mail is end-to-end encrypted keeps no readable copy of what it sent
// (E2E_PGP.md, "Own copies"). A keyless account's copy is stored as before.

type ownCopyKey struct{}

// OwnCopy marks ctx as sealing the account's own copy rather than received mail:
// the incoming-encryption policy does not apply, and an end-to-end encrypted
// account without a usable key gets ErrOwnCopyUnsealable instead of a readable copy.
func OwnCopy(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownCopyKey{}, true)
}

// ErrOwnCopyNotKept ends a Sent copy that could not be sealed for ownCopyKeepFor:
// the copy is gone and the notice about it is in the account's Inbox.
var ErrOwnCopyNotKept = errors.New("the Sent copy could not be kept encrypted and was dropped")

// errNoticeOwed: the copy is gone, and there is no room yet to say so.
var errNoticeOwed = errors.New("the notice about a Sent copy that was not kept has no room yet")

// errOwnCopyEnds tells FileOutboundSent that a failing copy is past ownCopyKeepFor;
// the failure it is joined with says why.
var errOwnCopyEnds = errors.New("the Sent copy is past its last retry")

// errNeverWhole says that a copy which can't be sealed couldn't be in an empty mailbox either.
var errNeverWhole = errors.New("the account's message limit is too small for the copy")

// ownCopyKeepFor is how long after queueing a Sent copy that cannot be kept sealed
// (no usable key, or no room even for a note) is retried before it ends.
const ownCopyKeepFor = 7 * 24 * time.Hour

// ownCopyRetries spaces the retries of an unsealable Sent copy, then of its notice, doubling
// from a minute to six hours; a restart starts the pauses over.
var ownCopyRetries sync.Map // namespace/id -> ownCopyRetry

type ownCopyRetry struct {
	next time.Time
	wait time.Duration
}

// ownCopyDue reports whether a filing attempt may seal now.
func ownCopyDue(namespace, id string) bool {
	r, ok := ownCopyRetries.Load(namespace + "/" + id)
	return !ok || !time.Now().Before(r.(ownCopyRetry).next)
}

// pauseOwnCopy lets the next attempt for job id wait twice as long as the last.
func (s *Store) pauseOwnCopy(id string) {
	key, wait := s.namespace+"/"+id, time.Minute
	if r, ok := ownCopyRetries.Load(key); ok {
		wait = min(r.(ownCopyRetry).wait*2, 6*time.Hour)
	}
	ownCopyRetries.Store(key, ownCopyRetry{next: time.Now().Add(wait), wait: wait})
}

// ownCopyFailed marks a copy that cannot be kept sealed, of a job queued at created
// (Unix seconds), with errOwnCopyEnds past ownCopyKeepFor. Any other error (a store
// or key lookup that failed) is returned for the usual retry.
func ownCopyFailed(created int64, err error) error {
	if (errors.Is(err, ErrOwnCopyUnsealable) || errors.Is(err, ErrSealTooLarge)) && time.Since(time.Unix(created, 0)) >= ownCopyKeepFor {
		return errors.Join(errOwnCopyEnds, err)
	}
	return err
}

// endedCopy is what a job keeps of a Sent copy that was given up: enough to tell
// the account, no subject and no content.
type endedCopy struct {
	Intent        []byte // SHA-256 of the job as queued, for its exact replay
	Own, To, Date string `json:",omitempty"`
	NoRoom        bool   `json:",omitempty"` // no room, rather than no usable key
	Told          bool   `json:",omitempty"`
}

// reserves is the record an owed notice holds in outbox.sent_reserved, which also
// keeps the job among the pending ones; 0 without one.
func (e *endedCopy) reserves() int64 {
	if e == nil || e.Told {
		return 0
	}
	return 1
}

// NoticeOwed reports whether the job's Sent copy was given up and its account does
// not know yet; FileOutboundSent tells it.
func (j OutboundJob) NoticeOwed() bool { return j.Ended.reserves() == 1 }

// endedJob is job sealed again without its Sent copy, the notice owed.
func (s *Store) endedJob(master []byte, id string, job OutboundJob, noRoom bool) ([]byte, error) {
	intent, err := intentDigest(job)
	if err != nil {
		return nil, err
	}
	msg, err := mail.ReadMessage(bytes.NewReader(job.Sent))
	if err != nil {
		return nil, ErrOutbound
	}
	to := strings.Join(slices.DeleteFunc([]string{msg.Header.Get("To"), msg.Header.Get("Cc")}, func(v string) bool { return v == "" }), ", ")
	if plain, err := new(mime.WordDecoder).DecodeHeader(to); err == nil {
		to = plain
	}
	job.Sent = nil
	job.Ended = &endedCopy{Intent: intent, Own: job.From, To: to, Date: msg.Header.Get("Date"), NoRoom: noRoom}
	return s.sealOutbound(master, id, job)
}

// settledJob is job sealed again once its account was told: its receipt when the
// deliveries are done, else the whole job for them.
func (s *Store) settledJob(master []byte, id string, job OutboundJob, statuses []OutboundStatus) ([]byte, error) {
	job.Ended = &endedCopy{Intent: job.Ended.Intent, Told: true}
	if job.intent == nil {
		return s.sealOutbound(master, id, job)
	}
	if sealed := s.outboundReceipt(master, id, job, statuses, 0); sealed != nil {
		return sealed, nil
	}
	return nil, ErrOutbound
}

// noticeFits asks the mailbox, the drive reserve and the org's pool for the notice.
func (s *Store) noticeFits(ctx context.Context, used int64, raw []byte) error {
	err := error(ErrCapacity)
	if used+int64(len(raw)) <= s.limits.PayloadBytes {
		err = s.admitBytes(ctx, int64(len(raw)))
	}
	if errors.Is(err, ErrCapacity) {
		return errors.Join(errNoticeOwed, err)
	}
	return err
}

// notice is the Inbox message that says the copy is gone, and why.
func (e *endedCopy) notice(now time.Time) []byte {
	to, date := e.To, e.Date
	if to == "" {
		to = "your recipients"
	}
	if date == "" {
		date = "the day it was sent"
	}
	why := "Your encryption key couldn't be used for seven days, and " + brand.Name() + " doesn't keep a copy that anyone else could read. " +
		"To keep copies of the mail you send from now on, restore or update your key in Settings, Security."
	if e.NoRoom {
		why = "There was no room for the encrypted copy for seven days. To keep copies of the mail you send from now on, free some space in your mailbox, or ask your administrator for more."
	}
	text := "Your message to " + to + " on " + date + " was sent, but your own copy of it is gone: it isn't in Sent and can't be recovered.\r\n\r\n" + why
	return []byte("From: " + brand.Name() + " <" + e.Own + ">\r\nTo: " + e.Own + "\r\nSubject: Your copy of a sent message is gone\r\nDate: " + now.UTC().Format(time.RFC1123Z) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + qpEncode(text) + "\r\n")
}

// ownCopyFolder is a folder the account writes its own copies to.
func ownCopyFolder(folder string) bool { return folder == "Sent" || folder == "Drafts" }

// IsOwnCopy reports whether ctx seals an own copy.
func IsOwnCopy(ctx context.Context) bool { return ctx.Value(ownCopyKey{}) == true }

// ErrOwnCopyUnsealable refuses to store an end-to-end encrypted account's own copy
// while it has no usable key: nothing is stored rather than a readable copy.
var ErrOwnCopyUnsealable = errors.New("the account's own copy cannot be encrypted: its key is not usable")

// OwnCopyFits reports whether an own copy of n bytes fits limit once sealed,
// without leaving anything out.
func OwnCopyFits(n int, limit int64) bool { return sealGrowth(n) <= limit }

// sealGrowth bounds the sealed size of n plaintext bytes: armored OpenPGP is 4/3 of
// the ciphertext plus line breaks; measured 1.35x for the largest plain send.
func sealGrowth(n int) int64 { return int64(n)*14/10 + 64<<10 }

// ownCopyProbe is a tiny message that asks the seal whether it would encrypt an
// own copy for this owner at all, before anything is left out of a large one.
var ownCopyProbe = []byte("Subject: probe\r\n\r\nprobe\r\n")

// SealedFits is how many bytes a message may have for its sealed form to fit limit: armor
// makes 65 bytes, with the line break, of 48, and nothing is compressed before
// (pgpmail.TestEncryptedMailIsNotCompressed).
func SealedFits(limit int64) int64 { return limit / 65 * 48 }

// SealedSize is about how many bytes the sealed form of a message of size bytes has.
func SealedSize(size int64) int64 { return size / 48 * 65 }

// NeverFits reports whether owner's mailbox, with room for messages of limit bytes, is sure to
// refuse raw for its size. It asks the seal only about a message whose sealed form is too large;
// one nobody can tell about now isn't sure to be refused.
func NeverFits(ctx context.Context, owner Owner, raw []byte, limit int64) bool {
	n := int64(len(raw))
	if n > limit {
		return true
	}
	if n <= SealedFits(limit) || pgpBody(raw) {
		return false
	}
	sealed, _, _, release, err := SealFor(ctx, owner, ownCopyProbe)
	release()
	return err == nil && sealed
}

// sealOwnCopy seals raw as the account's own copy so it fits limit. Whether it is
// sealed at all is decided first: a copy already encrypted (PGP/MIME, as a client
// stores it), or one the seal leaves as it is (an account without a key), stays
// byte for byte, whatever its size. Only a copy that will be sealed has its
// largest files (or signed or encrypted blocks) left out, each replaced by a
// note, until its sealed form fits; a note replaces the body as a last resort,
// so a copy always remains. dropped names what was left out. release ends the
// key hold; call it only after the commit. It is never nil.
func (s *Store) sealOwnCopy(ctx context.Context, raw []byte, limit int64) (sealed bool, out []byte, release func(), dropped []string, err error) {
	ctx = OwnCopy(ctx)
	noop := func() {}
	if pgpBody(raw) {
		return false, raw, noop, nil, nil
	}
	// A small copy is sealed and measured; only a large one is judged by its size
	// first, so it is not sealed twice.
	if len(raw) <= largeSealBytes || OwnCopyFits(len(raw), limit) {
		sealed, out, _, release, err = SealFor(ctx, s.owner, raw)
		if err != nil {
			return false, nil, noop, nil, err
		}
		if !sealed || int64(len(out)) <= limit {
			return sealed, out, release, nil, nil
		}
		release()
	} else {
		probe, _, _, probeRelease, err := SealFor(ctx, s.owner, ownCopyProbe)
		if err != nil {
			return false, nil, noop, nil, err
		}
		if !probe {
			// Kept readable, so the hold is the caller's until its commit: no key can be
			// set up in between.
			return false, raw, probeRelease, nil, nil
		}
		probeRelease()
	}
	fitted, dropped := fitOwnCopy(raw, limit)
	for {
		sealed, out, _, release, err = SealFor(ctx, s.owner, fitted)
		if err != nil {
			return false, nil, noop, nil, err
		}
		if int64(len(out)) <= limit {
			return sealed, out, release, dropped, nil
		}
		release()
		// The estimate was short: leave out one more part and seal again.
		smaller, more := fitOwnCopy(fitted, int64(len(fitted))*limit/int64(len(out))-(64<<10))
		if len(smaller) >= len(fitted) { // already down to the note: it has no room
			return false, nil, noop, nil, ErrSealTooLarge
		}
		fitted, dropped = smaller, append(dropped, more...)
	}
}

// fitOwnCopy returns raw, or raw with its largest attachments replaced by notes,
// so its sealed form should fit limit; dropped describes each part left out.
func fitOwnCopy(raw []byte, limit int64) ([]byte, []string) {
	if sealGrowth(len(raw)) <= limit {
		return raw, nil
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return bodyNotice(raw, nil), []string{"the message body"}
	}
	header := rawHeader(raw)
	body, _ := io.ReadAll(msg.Body)
	tree, err := parsePart(textproto.MIMEHeader(msg.Header), body, 0)
	if err == nil && tree.block != "" {
		// The whole message is signed: keep its text and a note, never a part of it.
		tree.drop()
		out := routingHeaders(raw)
		out = append(out, "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"...)
		out = append(out, tree.body...)
		if sealGrowth(len(out)) <= limit {
			return out, []string{tree.note}
		}
		return bodyNotice(raw, []string{tree.note}), []string{tree.note, "the message body"}
	}
	if err != nil || len(tree.parts) == 0 {
		return bodyNotice(raw, nil), []string{"the message body"}
	}
	leaves := tree.attachments(nil)
	slices.SortStableFunc(leaves, func(a, b *mimePart) int { return len(b.body) - len(a.body) })
	var dropped []string
	for _, leaf := range leaves {
		leaf.drop()
		dropped = append(dropped, leaf.note)
		out := append(append([]byte{}, header...), tree.render()...)
		if sealGrowth(len(out)) <= limit {
			return out, dropped
		}
	}
	return bodyNotice(raw, dropped), append(dropped, "the message body")
}

// mimePart is one parsed part: a leaf keeps its raw (still encoded) body. A
// rebuilt multipart drops its preamble and epilogue, text no client shows.
type mimePart struct {
	header   textproto.MIMEHeader
	body     []byte
	boundary string
	parts    []*mimePart
	note     string
	// block is "signed" or "encrypted" for a multipart/signed or
	// multipart/encrypted part: kept whole or replaced whole, never entered,
	// so a signature is never left over parts that changed.
	block string
}

const maxOwnCopyDepth = 8

func parsePart(h textproto.MIMEHeader, body []byte, depth int) (*mimePart, error) {
	p := &mimePart{header: h, body: body}
	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	switch mediaType {
	case "multipart/signed":
		p.block = "signed"
		return p, nil
	case "multipart/encrypted":
		p.block = "encrypted"
		return p, nil
	}
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" || depth >= maxOwnCopyDepth {
		return p, nil
	}
	p.boundary = params["boundary"]
	r := multipart.NewReader(bytes.NewReader(body), p.boundary)
	for {
		part, err := r.NextRawPart()
		if errors.Is(err, io.EOF) {
			return p, nil
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		child, err := parsePart(part.Header, b, depth+1)
		if err != nil {
			return nil, err
		}
		p.parts = append(p.parts, child)
	}
}

// attachments lists the leaves that are files: a filename or an attachment disposition.
func (p *mimePart) attachments(out []*mimePart) []*mimePart {
	if p.block != "" {
		return append(out, p)
	}
	if p.boundary != "" {
		for _, c := range p.parts {
			out = c.attachments(out)
		}
		return out
	}
	disposition, dparams, _ := mime.ParseMediaType(p.header.Get("Content-Disposition"))
	_, cparams, _ := mime.ParseMediaType(p.header.Get("Content-Type"))
	if disposition == "attachment" || dparams["filename"] != "" || cparams["name"] != "" {
		out = append(out, p)
	}
	return out
}

// drop replaces the leaf with a note naming the file left out of this copy. A
// signed or encrypted block is replaced whole: its readable text, if any, is kept
// above the note as plain text (the copy is sealed), the rest is not.
func (p *mimePart) drop() {
	if p.block != "" {
		text := blockText(p.header, p.body, 0)
		p.note = "The " + p.block + " message (" + approxSize(len(p.body)) + ") isn't kept in this copy."
		if text != "" {
			text += "\r\n\r\n"
		}
		p.header = textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
		p.body = []byte(qpEncode(text+"["+p.note+"]") + "\r\n")
		p.block = ""
		return
	}
	_, dparams, _ := mime.ParseMediaType(p.header.Get("Content-Disposition"))
	_, cparams, _ := mime.ParseMediaType(p.header.Get("Content-Type"))
	name := dparams["filename"]
	if name == "" {
		name = cparams["name"]
	}
	if name == "" {
		name = "An attachment"
	}
	p.note = fmt.Sprintf("%s (%s) isn't kept in this copy.", name, approxSize(decodedSize(p)))
	p.header = textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
	p.body = []byte(qpEncode(p.note) + "\r\n")
}

// maxKeptText bounds the text kept from a signed block that is left out.
const maxKeptText = 1 << 20

// blockText is the first text/plain part inside a block, decoded, for the note
// that replaces the block; "" for an encrypted block or one without text.
func blockText(h textproto.MIMEHeader, body []byte, depth int) string {
	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil && h.Get("Content-Type") != "" || depth >= maxOwnCopyDepth || mediaType == "multipart/encrypted" {
		return ""
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			part, err := r.NextRawPart()
			if err != nil {
				return ""
			}
			b, err := io.ReadAll(io.LimitReader(part, maxKeptText*2))
			if err != nil {
				return ""
			}
			if text := blockText(part.Header, b, depth+1); text != "" {
				return text
			}
		}
	}
	if mediaType != "" && mediaType != "text/plain" {
		return ""
	}
	var decoded []byte
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "quoted-printable":
		decoded, _ = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	case "base64":
		decoded, _ = io.ReadAll(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(bytes.Join(bytes.Fields(body), nil))))
	default:
		decoded = body
	}
	if len(decoded) > maxKeptText {
		decoded = decoded[:maxKeptText]
	}
	return strings.TrimSpace(string(decoded))
}

func (p *mimePart) render() []byte {
	if p.boundary == "" {
		return p.body
	}
	var b bytes.Buffer
	for _, c := range p.parts {
		b.WriteString("--" + p.boundary + "\r\n")
		writeMIMEHeader(&b, c.header)
		b.WriteString("\r\n")
		b.Write(c.render())
		if !bytes.HasSuffix(b.Bytes(), []byte("\r\n")) {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("--" + p.boundary + "--\r\n")
	return b.Bytes()
}

func writeMIMEHeader(b *bytes.Buffer, h textproto.MIMEHeader) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
}

// rawHeader is raw's header block, blank line included, byte for byte.
func rawHeader(raw []byte) []byte {
	for _, sep := range [][]byte{[]byte("\r\n\r\n"), []byte("\n\n")} {
		if i := bytes.Index(raw, sep); i >= 0 {
			return raw[:i+len(sep)]
		}
	}
	return append(append([]byte{}, raw...), "\r\n\r\n"...)
}

// routingHeaders is raw's address, subject, date and threading headers.
func routingHeaders(raw []byte) []byte {
	var keep bytes.Buffer
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		for _, k := range []string{"From", "To", "Cc", "Bcc", "Subject", "Date", "Message-Id", "In-Reply-To", "References", "Reply-To"} {
			for _, v := range msg.Header[textproto.CanonicalMIMEHeaderKey(k)] {
				keep.WriteString(k + ": " + v + "\r\n")
			}
		}
	}
	return keep.Bytes()
}

// bodyNotice keeps raw's routing headers and replaces its content with a note.
func bodyNotice(raw []byte, dropped []string) []byte {
	var keep bytes.Buffer
	keep.Write(routingHeaders(raw))
	text := "This message was too large to keep in this copy."
	if len(dropped) > 0 {
		text += "\r\n\r\n" + strings.Join(dropped, "\r\n")
	}
	keep.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	keep.WriteString(qpEncode(text) + "\r\n")
	return keep.Bytes()
}

func decodedSize(p *mimePart) int {
	if strings.EqualFold(strings.TrimSpace(p.header.Get("Content-Transfer-Encoding")), "base64") {
		return len(bytes.Join(bytes.Fields(p.body), nil)) * 3 / 4
	}
	return len(p.body)
}

func approxSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", (n+(1<<19))>>20)
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", (n+(1<<9))>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

func qpEncode(s string) string {
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	_, _ = io.WriteString(w, s)
	_ = w.Close()
	return b.String()
}
