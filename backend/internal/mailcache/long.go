package mailcache

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// maxField is the longest subject, sender, address list or list of keywords that is kept as it
// is. A longer one is stored as a mark with its hash: enough to see whether it changed. Sync
// fills it again from the live list, so an answer always has the whole field.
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

// storedKeywords is stored for all keywords of a message together.
func storedKeywords(keywords []string) []string {
	size := 0
	for _, k := range keywords {
		size += EncodedSize(k) + 3
	}
	if size <= maxField {
		return keywords
	}
	sum := sha256.Sum256([]byte(strings.Join(keywords, "\x00")))
	return []string{longMark + hex.EncodeToString(sum[:])}
}

func sameKeywords(a, b []string) bool {
	return slices.Equal(a, b) || slices.Equal(storedKeywords(a), storedKeywords(b))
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
	return e.keywordsShortened()
}

func (e *Entry) keywordsShortened() bool {
	return len(e.Keywords) == 1 && strings.HasPrefix(e.Keywords[0], longMark)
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
	e.Keywords = storedKeywords(e.Keywords)
}

// refill gives e its long fields back from the live list. The subject of a message that was
// just sealed is the sealed one, whatever the list said.
func (e *Entry) refill(live Overview, sealed string) {
	if e.keywordsShortened() {
		e.Keywords = slices.Clone(live.Keywords)
	}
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
