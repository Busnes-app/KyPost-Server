package mailcache

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// maxField is the longest subject, sender or address list that is kept as it is. A longer one
// is stored as a mark with its hash: enough to see whether it changed. Sync fills it again
// from the live list, so an answer always has the whole field.
const maxField = 2 << 10

const longMark = "\x00"

// stored is the form of a subject, sender or address list in the document.
func stored(field string) string {
	if len(field) <= maxField/6 || EncodedSize(field) <= maxField {
		return field
	}
	sum := sha256.Sum256([]byte(field))
	return longMark + hex.EncodeToString(sum[:])
}

// same compares two fields of which either may be stored already.
func same(a, b string) bool { return a == b || stored(a) == stored(b) }

func (e *Entry) longFields() [5]*string {
	return [5]*string{&e.Subject, &e.Sender, &e.SentTo, &e.CC, &e.BCC}
}

// Shortened reports whether a field of e is only its mark. Only Sync, which has the live
// list, returns entries without marks.
func (e *Entry) Shortened() bool {
	for _, f := range e.longFields() {
		if strings.HasPrefix(*f, longMark) {
			return true
		}
	}
	return false
}

// From reports whether e is a message of that sender and time: the guard against a UID that
// names another message now.
func (e *Entry) From(sender, atUTC string) bool {
	return e.AtUTC == atUTC && same(e.Sender, sender)
}

func (e *Entry) shorten() {
	for _, f := range e.longFields() {
		*f = stored(*f)
	}
}

// refill gives e its long fields back from the live list. The subject of a message that was
// just sealed is the sealed one, whatever the list said.
func (e *Entry) refill(live Overview, sealed string) {
	for i, whole := range [5]string{live.Subject, live.Sender, live.SentTo, live.CC, live.BCC} {
		f := e.longFields()[i]
		if !strings.HasPrefix(*f, longMark) {
			continue
		}
		for _, w := range [2]string{whole, sealed} {
			if stored(w) == *f {
				*f = w
				break
			}
		}
	}
}
