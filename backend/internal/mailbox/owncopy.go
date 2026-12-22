package mailbox

import (
	"bytes"
	"context"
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

// sealOwnCopy seals raw as the account's own copy so it fits limit. Attachments are
// left out largest first, each replaced by a short note, until it fits, and the
// body itself as a last resort: a copy always remains. Sizes are decided before
// sealing, so a large message is sealed once. dropped names what was left out.
func (s *Store) sealOwnCopy(ctx context.Context, raw []byte, limit int64) (sealed bool, out []byte, members []string, release func(), dropped []string, err error) {
	ctx = OwnCopy(ctx)
	fitted, dropped := fitOwnCopy(raw, limit)
	for {
		sealed, out, members, release, err = SealFor(ctx, s.owner, fitted)
		if err != nil {
			return false, nil, nil, func() {}, nil, err
		}
		if int64(len(out)) <= limit {
			return sealed, out, members, release, dropped, nil
		}
		release()
		// The estimate was short: leave out one more part and seal again.
		smaller, more := fitOwnCopy(fitted, int64(len(fitted))*limit/int64(len(out))-(64<<10))
		if len(more) == 0 && bytes.Equal(smaller, fitted) {
			return false, nil, nil, func() {}, nil, ErrSealTooLarge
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

// mimePart is one parsed part: a leaf keeps its raw (still encoded) body.
type mimePart struct {
	header   textproto.MIMEHeader
	body     []byte
	boundary string
	preamble []byte
	parts    []*mimePart
	note     string
}

const maxOwnCopyDepth = 8

func parsePart(h textproto.MIMEHeader, body []byte, depth int) (*mimePart, error) {
	p := &mimePart{header: h, body: body}
	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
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

// drop replaces the leaf with a note naming the file left out of this copy.
func (p *mimePart) drop() {
	_, dparams, _ := mime.ParseMediaType(p.header.Get("Content-Disposition"))
	_, cparams, _ := mime.ParseMediaType(p.header.Get("Content-Type"))
	name := dparams["filename"]
	if name == "" {
		name = cparams["name"]
	}
	if name == "" {
		name = "An attachment"
	}
	p.note = fmt.Sprintf("%s (%s) was sent, but isn't kept in this copy.", name, approxSize(decodedSize(p)))
	p.header = textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
	p.body = []byte(qpEncode(p.note) + "\r\n")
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

// bodyNotice keeps raw's routing headers and replaces its content with a note.
func bodyNotice(raw []byte, dropped []string) []byte {
	var keep bytes.Buffer
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		for _, k := range []string{"From", "To", "Cc", "Bcc", "Subject", "Date", "Message-Id", "In-Reply-To", "References", "Reply-To"} {
			for _, v := range msg.Header[textproto.CanonicalMIMEHeaderKey(k)] {
				keep.WriteString(k + ": " + v + "\r\n")
			}
		}
	}
	text := "This message was sent, but it was too large to keep in this copy."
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
