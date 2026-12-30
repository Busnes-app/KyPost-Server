package mailbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"slices"
)

// A job is stored as JSON, sealed, in an envelope that is JSON too, so its messages are base64
// twice. Made and read with encoding/json alone that takes five copies of the largest jobs at
// the same time. The functions here write the same bytes and read them with one buffer.

// inlineContent is the largest message that stays within the JSON encoding/json handles.
const inlineContent = 4 << 10

// The envelope is cryptutil.EncryptedPayload's JSON.
const (
	envelopeStart = `{"version":1,"nonce":"`
	envelopeNext  = `","ciphertext":"`
	envelopeEnd   = `"}`
	envelopeHead  = len(envelopeStart) + 16 + len(envelopeNext) // up to the ciphertext, with its nonce
)

var b64 = base64.StdEncoding

// jobPart is a piece of a job's JSON: as it is, or a message to be written as base64.
type jobPart struct {
	json, content []byte
}

// LargeJSON is the JSON of a value that holds whole messages, in pieces: it is measured and
// sealed without a copy of them.
type LargeJSON []jobPart

// NewLargeJSON is json.Marshal(v(lift)), where v puts lift(b) in the place of each b that can be
// large, in the order of the JSON.
func NewLargeJSON(v func(lift func([]byte) []byte) any) (LargeJSON, error) {
	var mark [24]byte // a string no other part of the JSON holds
	_, _ = rand.Read(mark[:])
	var contents [][]byte
	plain, err := json.Marshal(v(func(raw []byte) []byte {
		if len(raw) <= inlineContent {
			return raw
		}
		contents = append(contents, raw)
		return mark[:]
	}))
	if err != nil {
		return nil, err
	}
	var parts LargeJSON
	at := []byte(b64.EncodeToString(mark[:]))
	for _, content := range contents {
		before, after, found := bytes.Cut(plain, at)
		if !found {
			return nil, ErrOutbound
		}
		parts = append(parts, jobPart{json: before}, jobPart{content: content})
		plain = after
	}
	return append(parts, jobPart{json: plain}), nil
}

// Lift is job with lift's answer for each of its messages (NewLargeJSON).
func (job OutboundJob) Lift(lift func([]byte) []byte) OutboundJob {
	deliveries := make([]OutboundDelivery, len(job.Deliveries))
	for i, d := range job.Deliveries {
		d.Raw = lift(d.Raw)
		deliveries[i] = d
	}
	if job.Deliveries != nil {
		job.Deliveries = deliveries
	}
	job.Sent = lift(job.Sent)
	return job
}

// Put puts back what Lift took (ParseLargeJSON).
func (job *OutboundJob) Put(put func(*[]byte)) {
	for i := range job.Deliveries {
		put(&job.Deliveries[i].Raw)
	}
	put(&job.Sent)
}

// jobParts is json.Marshal(job) in pieces.
func jobParts(job OutboundJob) (LargeJSON, error) {
	return NewLargeJSON(func(lift func([]byte) []byte) any { return job.Lift(lift) })
}

func (parts LargeJSON) len() (n int) {
	for _, p := range parts {
		n += len(p.json) + b64.EncodedLen(len(p.content))
	}
	return n
}

// intentDigest is the SHA-256 of job as it was queued, which an exact replay repeats.
func intentDigest(job OutboundJob) ([]byte, error) {
	parts, err := jobParts(job.asQueued())
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	for _, p := range parts {
		sum.Write(p.json)
		w := base64.NewEncoder(b64, sum)
		_, _ = w.Write(p.content)
		_ = w.Close()
	}
	return sum.Sum(nil), nil
}

// OutboundSize is how long job is once it is stored.
func OutboundSize(job OutboundJob) (int64, error) {
	parts, err := jobParts(job)
	if err != nil {
		return 0, err
	}
	return parts.Size(), nil
}

// Size is how long Seal's envelope is.
func (parts LargeJSON) Size() int64 {
	return int64(envelopeHead + b64.EncodedLen(parts.len()+16) + len(envelopeEnd))
}

func outboundGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealJob is job's envelope under key.
func sealJob(key []byte, job OutboundJob) ([]byte, error) {
	parts, err := jobParts(job)
	if err != nil {
		return nil, err
	}
	return parts.Seal(key)
}

// Seal is the envelope of the JSON under key, made within the buffer it returns.
func (parts LargeJSON) Seal(key []byte) ([]byte, error) {
	gcm, err := outboundGCM(key)
	if err != nil {
		return nil, err
	}
	n, size := parts.len(), int(parts.Size())
	if size > maxOutboundBytes {
		return nil, ErrOutbound
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, size)
	// The JSON lies at the end, where it is sealed in place. Its base64 then grows from the
	// front and never reaches what is still to be encoded.
	sealed := out[size-len(envelopeEnd)-n-gcm.Overhead() : size-len(envelopeEnd)]
	at := sealed[:0]
	for _, p := range parts {
		at = append(at, p.json...)
		at = b64.AppendEncode(at, p.content)
	}
	sealed = gcm.Seal(sealed[:0], nonce[:], at, nil)
	head := append(out[:0], envelopeStart...)
	head = b64.AppendEncode(head, nonce[:])
	to := out[len(append(head, envelopeNext...)):]
	var piece [3 << 10]byte
	for len(sealed) > 0 {
		k := copy(piece[:], sealed)
		sealed = sealed[k:]
		b64.Encode(to, piece[:k])
		to = to[b64.EncodedLen(k):]
	}
	copy(to, envelopeEnd)
	return out, nil
}

// OpenLargeJSON opens an envelope of size bytes as pieces reads it, one after the other, and
// returns its JSON. The error is pieces' own, or ErrOutbound for what is no envelope under key.
func OpenLargeJSON(key []byte, size int64, pieces func(yield func([]byte) error) error) ([]byte, error) {
	n := size - int64(envelopeHead+len(envelopeEnd))
	if n <= 0 || n%4 != 0 || size > maxOutboundBytes {
		return nil, ErrOutbound
	}
	gcm, err := outboundGCM(key)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 0, envelopeHead)
	out := make([]byte, 0, b64.DecodedLen(int(n)))
	var rest []byte // less than four characters of the piece before
	left := n
	end := make([]byte, 0, len(envelopeEnd))
	err = pieces(func(p []byte) error {
		k := min(envelopeHead-len(head), len(p))
		head, p = append(head, p[:k]...), p[k:]
		k = int(min(left, int64(len(p))))
		text, tail := p[:k], p[k:]
		left -= int64(k)
		if len(tail) > len(envelopeEnd)-len(end) {
			return ErrOutbound
		}
		end = append(end, tail...)
		if len(rest) > 0 {
			k = min(4-len(rest), len(text))
			rest, text = append(rest, text[:k]...), text[k:]
			if len(rest) < 4 {
				return nil
			}
			if out, err = b64.AppendDecode(out, rest); err != nil {
				return ErrOutbound
			}
			rest = rest[:0]
		}
		k = len(text) &^ 3
		if out, err = b64.AppendDecode(out, text[:k]); err != nil {
			return ErrOutbound
		}
		rest = append(rest, text[k:]...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	nonce, ok := bytes.CutPrefix(head, []byte(envelopeStart))
	if !ok || left != 0 || len(rest) != 0 || string(end) != envelopeEnd {
		return nil, ErrOutbound
	}
	if nonce, ok = bytes.CutSuffix(nonce, []byte(envelopeNext)); !ok {
		return nil, ErrOutbound
	}
	if nonce, err = b64.AppendDecode(nil, nonce); err != nil || len(nonce) != gcm.NonceSize() {
		return nil, ErrOutbound
	}
	plain, err := gcm.Open(out[:0], nonce, out, nil)
	if err != nil {
		return nil, ErrOutbound
	}
	return plain, nil
}

// parseJob is json.Unmarshal(plain, &job) for what jobParts wrote. The messages of the job lie
// within plain, which is used up.
func parseJob(plain []byte) (job OutboundJob, err error) {
	err = ParseLargeJSON(plain, &job, []string{"Raw", "Sent"}, job.Put)
	if err != nil {
		return OutboundJob{}, err
	}
	return job, nil
}

// ParseLargeJSON is json.Unmarshal(plain, v) for what NewLargeJSON wrote. The large messages, the
// strings under keys, lie within plain, which is used up; places puts them into v, in the order
// of the JSON.
func ParseLargeJSON(plain []byte, v any, keys []string, places func(put func(*[]byte))) error {
	var slim, contents [][]byte
	key, from := "", 0
	for i := 0; i < len(plain); i++ {
		if plain[i] != '"' {
			continue
		}
		start := i + 1
		for i = start; i < len(plain) && plain[i] != '"'; i++ {
			if n := bytes.IndexByte(plain[i:], '"'); n < 0 {
				return io.ErrUnexpectedEOF
			} else if e := bytes.IndexByte(plain[i:i+n], '\\'); e >= 0 {
				i += e + 1 // the character after it belongs to the string
			} else {
				i += n - 1
			}
		}
		if i >= len(plain) {
			return io.ErrUnexpectedEOF
		}
		if i+1 < len(plain) && plain[i+1] == ':' {
			key = string(plain[start:min(i, start+16)])
			continue
		}
		if !slices.Contains(keys, key) {
			continue
		}
		if i-start <= inlineContent {
			contents = append(contents, nil) // stays where it is
			continue
		}
		slim = append(slim, plain[from:start])
		content, err := decodeInPlace(plain[start:i])
		if err != nil {
			return err
		}
		contents = append(contents, content)
		from = i
	}
	if err := json.Unmarshal(bytes.Join(append(slim, plain[from:]), nil), v); err != nil {
		return err
	}
	missing := false
	places(func(to *[]byte) {
		if *to == nil { // null, no string
			return
		}
		if len(contents) == 0 {
			missing = true
			return
		}
		if contents[0] != nil {
			*to = contents[0]
		}
		contents = contents[1:]
	})
	if missing || len(contents) > 0 {
		return ErrOutbound
	}
	return nil
}

// decodeInPlace decodes base64 into its own memory.
func decodeInPlace(text []byte) ([]byte, error) {
	var piece [4 << 10]byte
	out := text[:0]
	for len(text) > 0 {
		k := copy(piece[:], text)
		text = text[k:]
		n, err := b64.Decode(out[len(out):cap(out)], piece[:k])
		if err != nil {
			return nil, err
		}
		out = out[:len(out)+n]
	}
	return out[:len(out):len(out)], nil
}
