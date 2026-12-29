package pgpmail

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"

	"github.com/ProtonMail/gopenpgp/v3/crypto"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpprofile"
)

// envelopeHeaderOrder lists the outer RFC 5322 headers preserved verbatim on a
// PGP/MIME-wrapped message, in the order mailmsg.Message.Build() writes them.
// PGP/MIME wraps only the content (Content-Type + body); OpenPGP does not
// protect routing metadata, so routing and display headers stay outside the
// encrypted/signed part. Autocrypt is here rather than folded into the encrypted
// content because it exists to let a receiving client opportunistically pick up
// the sender's public key without decrypting anything.
var envelopeHeaderOrder = []string{"From", "To", "Cc", "Bcc", "Subject", "Autocrypt", "Date", "Message-ID", "Reply-To", "In-Reply-To", "References"}

// OuterHeader reports whether an encrypted message still shows header name as it was. The
// Subject outside is a placeholder, and any other header may be inside only.
func OuterHeader(name string) bool {
	return !strings.EqualFold(name, "Subject") && slices.ContainsFunc(envelopeHeaderOrder, func(h string) bool { return strings.EqualFold(h, name) })
}

// splitMessage separates a raw RFC 5322 message (as produced by
// mailmsg.Message.Build()) into its preserved envelope headers and its inner
// content part (the original Content-Type header plus body, byte-identical
// to the input).
func splitMessage(raw []byte) (envelope textproto.MIMEHeader, content []byte, err error) {
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	header, err := readEnvelope(reader)
	if err != nil {
		return nil, nil, err
	}

	contentType := header.Get("Content-Type")
	if contentType == "" {
		contentType = "text/plain; charset=UTF-8"
	}

	var body bytes.Buffer
	if _, err := body.ReadFrom(reader.R); err != nil {
		return nil, nil, fmt.Errorf("pgpmail: read message body: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString("Content-Type: " + contentType + "\r\n")
	if transferEncoding := header.Get("Content-Transfer-Encoding"); transferEncoding != "" {
		buf.WriteString("Content-Transfer-Encoding: " + transferEncoding + "\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(body.Bytes())

	return header, buf.Bytes(), nil
}

func readEnvelope(reader *textproto.Reader) (textproto.MIMEHeader, error) {
	header, err := reader.ReadMIMEHeader()
	if err != nil && header == nil {
		return nil, fmt.Errorf("pgpmail: read message headers: %w", err)
	}
	return header, nil
}

// writeEnvelopeHeaders refolds encoded Subjects and Froms and Autocrypt keydata after
// splitMessage unfolds them, preserving SMTP physical-line limits.
func writeEnvelopeHeaders(w io.Writer, envelope textproto.MIMEHeader) {
	for _, name := range envelopeHeaderOrder {
		v := envelope.Get(name)
		if v == "" {
			continue
		}
		switch name {
		case "Autocrypt":
			v = mailmsg.FoldHeaderValue(v)
		case "Subject", "From":
			v = mailmsg.FoldEncodedWords(v)
		}
		_, _ = io.WriteString(w, name+": "+v+"\r\n")
	}
}

// OuterPlaceholderSubject replaces the real Subject on the unencrypted outer
// envelope of a PGP/MIME-encrypted message. The real subject is instead
// carried inside the encrypted payload via protected headers (protectContent)
// and restored by the reading client. Also reused
// for the outer subject of pickup notifications so the real subject never
// travels in cleartext. It comes from the build's ky-ui brand profile (Ky's
// "[Encrypted] Email Sent by KyPost", also the pre-rename subject, or the hosted
// build's Krotri one). Nothing decides by comparing against it, so all read the same; "Run
// rules now" only counts by it.
var OuterPlaceholderSubject = brand.EncryptedMailSubject()

// protectContent is what wraps an inner MIME content part (a Content-Type header line
// plus body, as produced by splitMessage) in a Protected Headers v1 structure —
// the "memoryhole" convention of draft-ietf-lamps-header-protection emitted and
// consumed by Thunderbird, Mutt and K-9. The real subject is copied onto the
// wrapper's own headers (protected-headers="v1") so an aware client shows it,
// and, when non-empty, into a leading text/rfc822-headers "legacy display" part
// so any other client still renders it readably. The original content is nested
// byte-verbatim as the final part: it goes between before and after.
//
// Scope is deliberately Subject-only (LAMPS baseline). Hand-assembled rather
// than via a mime/multipart.Writer: CreatePart injects its own header
// separator and would corrupt the byte-verbatim nested content.
//
// autoSubmitted is the message's own Auto-Submitted, "" for a person's: the envelope never
// shows that a message is an automatic reply, so it says so in here. readable names who got
// the message readable; see EncryptOwnCopyMIME.
func protectContent(subject, autoSubmitted string, arrival bool, readable string) (before []byte, after string) {
	subject = mailmsg.FoldEncodedWords(mailmsg.SanitizeHeaderValue(subject))
	boundary := randomBoundary()

	var msg bytes.Buffer
	if readable != "" {
		msg.WriteString("X-KyPost-Readable-Recipients: " + mailmsg.SanitizeHeaderValue(readable) + "\r\n")
	}
	if subject != "" {
		msg.WriteString("Subject: " + subject + "\r\n")
	}
	if autoSubmitted != "" {
		msg.WriteString("Auto-Submitted: " + mailmsg.SanitizeHeaderValue(autoSubmitted) + "\r\n")
	}
	msg.WriteString(`Content-Type: multipart/mixed; boundary="` + boundary + `"; protected-headers="v1"`)
	if arrival {
		msg.WriteString(`; x-kypost-seal="arrival-v1"`)
	}
	msg.WriteString("\r\n\r\n")

	if subject != "" {
		msg.WriteString("--" + boundary + "\r\n")
		msg.WriteString("Content-Type: text/rfc822-headers; protected-headers=\"v1\"\r\n")
		msg.WriteString("Content-Disposition: inline\r\n")
		msg.WriteString("\r\n")
		msg.WriteString("Subject: " + subject + "\r\n")
		msg.WriteString("\r\n")
	}

	// Per RFC 2046 the CRLF before a boundary delimiter belongs to the
	// delimiter; write it unconditionally after the (possibly multipart)
	// content.
	msg.WriteString("--" + boundary + "\r\n")
	return msg.Bytes(), "\r\n--" + boundary + "--\r\n"
}

// EncryptMIME wraps a plaintext RFC 5322 message (as produced by
// mailmsg.Message.Build()) in an RFC 3156 multipart/encrypted envelope. The
// message's Content-Type and body become the encrypted payload; From/To/Cc/Bcc
// stay on the outer, unencrypted envelope headers. A Subject is moved into the
// encrypted payload via protected headers and the outer Subject replaced with
// OuterPlaceholderSubject, so the real subject never travels in cleartext. A
// non-nil signer signs the content before encryption, so the recipient
// verifies it while decrypting.
func EncryptMIME(plaintext []byte, recipientArmoredPubKeys []string, signer *Identity) ([]byte, error) {
	return encryptMIME(plaintext, recipientArmoredPubKeys, signer, false, false, false)
}

// EncryptLikeApps is EncryptMIME with the envelope the web app writes: its separator, and no
// Message-ID. Both are visible, and mail that waits in the outbox may show nothing else
// (outboundscan.SealedMail).
func EncryptLikeApps(plaintext []byte, recipientArmoredPubKeys []string) ([]byte, error) {
	wire, err := EncryptMIME(plaintext, recipientArmoredPubKeys, nil)
	if err != nil {
		return nil, err
	}
	message, err := mail.ReadMessage(bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	_, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id) // never fails
	if head, body, ok := bytes.Cut(wire, []byte("\r\n\r\n")); ok {
		lines := slices.DeleteFunc(strings.Split(string(head), "\r\n"), func(line string) bool { return strings.HasPrefix(line, "Message-ID:") })
		wire = append([]byte(strings.Join(lines, "\r\n")+"\r\n\r\n"), body...)
	}
	return bytes.ReplaceAll(wire, []byte(params["boundary"]), []byte("kypost-pgp-boundary-"+hex.EncodeToString(id))), nil
}

// EncryptStoredMIME preserves the complete original RFC 5322 bytes inside the
// encrypted MIME entity, including trace headers and sender signatures. It
// does not sign on behalf of the original sender.
func EncryptStoredMIME(plaintext []byte, publicKey string, more ...string) ([]byte, error) {
	return encryptMIME(plaintext, append([]string{publicKey}, more...), nil, true, false, false)
}

// EncryptArrivalMIME adds a protection label only inside the new edge ciphertext.
func EncryptArrivalMIME(plaintext []byte, publicKey string, more ...string) ([]byte, error) {
	return encryptMIME(plaintext, append([]string{publicKey}, more...), nil, true, true, false)
}

// EncryptOwnCopyMIME is EncryptStoredMIME for the account's own copy of a message it sent
// readable: inside the ciphertext, X-KyPost-Readable-Recipients names To, Cc and Bcc, as
// webmail does for its own Sent copies. The reader's "encrypted" is about how the message
// went out, not about how this copy is stored.
func EncryptOwnCopyMIME(plaintext []byte, publicKey string, more ...string) ([]byte, error) {
	return encryptMIME(plaintext, append([]string{publicKey}, more...), nil, true, false, true)
}

// recipientList is every address in To, Cc and Bcc. A line that can't be parsed leaves an
// entry that is no address: readers then say that someone can't be shown.
func recipientList(envelope textproto.MIMEHeader) string {
	var all []string
	for _, name := range []string{"To", "Cc", "Bcc"} {
		for _, line := range envelope.Values(name) {
			if strings.TrimSpace(line) == "" {
				continue
			}
			list, err := mail.ParseAddressList(line)
			if err != nil {
				all = append(all, "unknown")
			}
			for _, a := range list {
				all = append(all, a.Address)
			}
		}
	}
	return strings.Join(all, ", ")
}

func encryptMIME(plaintext []byte, recipientArmoredPubKeys []string, signer *Identity, preserveOriginal, arrival, readable bool) ([]byte, error) {
	if len(recipientArmoredPubKeys) == 0 {
		return nil, errors.New("pgpmail: at least one recipient key required")
	}
	var envelope textproto.MIMEHeader
	content, err := plaintext, error(nil)
	if preserveOriginal {
		envelope, err = readEnvelope(textproto.NewReader(bufio.NewReader(bytes.NewReader(plaintext))))
	} else {
		envelope, content, err = splitMessage(plaintext)
	}
	if err != nil {
		return nil, err
	}
	realSubject := envelope.Get("Subject")
	if realSubject != "" {
		envelope.Set("Subject", OuterPlaceholderSubject)
	}
	recipientsRead := ""
	if readable {
		recipientsRead = recipientList(envelope)
	}
	var before []byte
	after := ""
	if realSubject != "" || arrival || recipientsRead != "" {
		before, after = protectContent(realSubject, envelope.Get("Auto-Submitted"), arrival, recipientsRead)
	}

	recipients, err := crypto.NewKeyRing(nil)
	if err != nil {
		return nil, fmt.Errorf("pgpmail: new recipient keyring: %w", err)
	}
	version := 0
	for _, armored := range recipientArmoredPubKeys {
		key, err := crypto.NewKeyFromArmored(armored)
		if err != nil {
			return nil, fmt.Errorf("pgpmail: parse recipient key: %w", err)
		}
		if err := requireStrongRSA(key, false); err != nil {
			return nil, err
		}
		if version != 0 && key.GetVersion() != version {
			return nil, errors.New("pgpmail: cannot mix v4 and v6 recipient keys in one message")
		}
		version = key.GetVersion()
		if err := recipients.AddKey(key); err != nil {
			return nil, fmt.Errorf("pgpmail: add recipient key: %w", err)
		}
	}

	handle := crypto.PGP()
	if version == 6 {
		handle = pgpprofile.V6()
	}
	builder := handle.Encryption().Recipients(recipients)
	if signer != nil {
		if err := requireStrongRSA(signer.key, true); err != nil {
			return nil, err
		}
		if signer.key.GetVersion() != version {
			return nil, errors.New("pgpmail: signing key version does not match recipient key version")
		}
		builder = builder.SigningKey(signer.key)
	}
	encHandle, err := builder.New()
	if err != nil {
		return nil, fmt.Errorf("pgpmail: build encryption handle: %w", err)
	}
	return buildEncryptedEnvelope(envelope, len(content), func(armored io.Writer) error {
		w, err := encHandle.EncryptingWriter(armored, crypto.Armor)
		if err != nil {
			return fmt.Errorf("pgpmail: encrypt: %w", err)
		}
		for _, part := range [][]byte{before, content, []byte(after)} {
			if _, err := w.Write(part); err != nil {
				return fmt.Errorf("pgpmail: encrypt: %w", err)
			}
		}
		if err := w.Close(); err != nil {
			return fmt.Errorf("pgpmail: encrypt: %w", err)
		}
		return nil
	})
}

// buildEncryptedEnvelope builds a message around what encrypt writes, the armoured ciphertext of
// about size bytes. That is written once, with room for the head before it: a large message is
// never held twice.
func buildEncryptedEnvelope(envelope textproto.MIMEHeader, size int, encrypt func(armored io.Writer) error) ([]byte, error) {
	var head bytes.Buffer
	writeEnvelopeHeaders(&head, envelope)
	head.WriteString("MIME-Version: 1.0\r\n")

	room := head.Len() + 1<<10 // the rest of the head takes half of that
	var msg bytes.Buffer
	msg.Grow(room + size + size*3/8 + 8<<10) // base64 in lines takes 1.36 times the size
	msg.Write(make([]byte, room))
	if err := encrypt(&msg); err != nil {
		return nil, err
	}

	w := multipart.NewWriter(&head)
	head.WriteString(`Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary=` + w.Boundary() + "\r\n")
	head.WriteString("\r\n")

	control, _ := w.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/pgp-encrypted"}})
	_, _ = io.WriteString(control, "Version: 1\r\n")

	_, _ = w.CreatePart(textproto.MIMEHeader{
		"Content-Type":        {`application/octet-stream; name="encrypted.asc"`},
		"Content-Disposition": {`inline; filename="encrypted.asc"`},
	})
	start := room - head.Len()
	copy(msg.Bytes()[start:], head.Bytes())

	head.Reset()
	_ = w.Close()
	msg.Write(head.Bytes())
	return msg.Bytes()[start:], nil
}

// randomBoundary returns a MIME boundary with 128+ bits of entropy.
//
// crypto/rand.Text is used rather than rand.Read so there is no error to
// discard: it panics if the system CSPRNG fails, which is the contract this
// code wants — a boundary built from a failed read would be a constant, and a
// predictable boundary in a signed message is an attacker-chosen delimiter.
// Its alphabet (base32, A-Z2-7) is valid in a boundary unquoted.
func randomBoundary() string {
	return "pgpmail-" + rand.Text()
}

// Detached-signature verification lives in the BROWSER, not here — see
// api.markSignedOnlyMessageContent. An exported VerifyDetached used to sit at
// this spot and its only caller fed it go-imap's decoded body, which is not
// what a detached signature covers, so it reported every signed message as
// unverified. Recovering the bytes it would have needed is
// ExtractSignedParts's job (signed_parts.go), and by the time you have them
// the verification belongs on the client that fetched them.
