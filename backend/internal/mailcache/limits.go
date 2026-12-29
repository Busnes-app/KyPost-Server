package mailcache

import (
	"cmp"
	"encoding/json"
	"slices"
	"unicode/utf8"
)

// What one person's cache document may hold. It is loaded, opened and decoded whole for every
// use, so its size is memory for each list that is being answered. Texts are counted as the
// document stores them (EncodedSize).
const (
	// MaxText is the largest single text that is kept.
	MaxText = 256 << 10
	// MaxTexts is all texts of the document together, in every folder.
	MaxTexts = 4 << 20
	// maxDocument is the whole document. One that is larger is not read (readDiskLocked).
	maxDocument = 16 << 20
)

// Warm reports whether e says everything a list needs: it was classified, and its text is
// here, too large to be here, not to be had (it can't be parsed), or never readable for the server.
func (e *Entry) Warm() bool {
	return e.PGPClassified && (e.Body != "" || e.BodyLarge || e.PGPBodyOmitted)
}

// MarkLarge replaces the text by the mark and the preview a list shows.
func (e *Entry) MarkLarge() {
	e.Preview = Preview(e.Body, e.BodyMode)
	e.Body, e.BodyLarge = "", true
}

// EncodedSize is the length of s inside a JSON string as encoding/json writes it.
func EncodedSize(s string) int {
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' || c == '\b' || c == '\f':
				n += 2
			case c < ' ' || c == '<' || c == '>' || c == '&':
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '\u2028' || r == '\u2029':
			n += 6
		case r == utf8.RuneError:
			n += 3 // an invalid byte becomes U+FFFD
		default:
			n += size
		}
		i += size
	}
	return n
}

// limitTexts marks every text over MaxText, then the largest ones, the older first among
// equals, until the rest is within MaxTexts.
func (s *Store) limitTexts() {
	type text struct {
		e    *Entry
		size int
	}
	var texts []text
	total := 0
	for _, win := range s.mailboxes {
		for i := range win.Entries {
			e := &win.Entries[i]
			if e.Body == "" {
				continue
			}
			size := EncodedSize(e.Body)
			if size > MaxText {
				e.MarkLarge()
				continue
			}
			e.BodyLarge, e.Preview = false, ""
			total += size
			texts = append(texts, text{e, size})
		}
	}
	if total <= MaxTexts {
		return
	}
	slices.SortFunc(texts, func(a, b text) int {
		return cmp.Or(cmp.Compare(b.size, a.size), cmp.Compare(a.e.UID, b.e.UID))
	})
	for _, t := range texts {
		if total <= MaxTexts {
			return
		}
		t.e.MarkLarge()
		total -= t.size
	}
}

// keptRows is what a folder keeps of its rows in a document that is too large otherwise:
// the largest list anybody asks for.
const keptRows = 500

// encodeLocked is the document within maxDocument. With its texts and fields limited, one
// folder with keptRows always fits. So first the older rows beyond that go, then folders, the
// least recently used first; their next list builds them again.
func (s *Store) encodeLocked() ([]byte, error) {
	for cut := false; ; cut = true {
		b, err := json.Marshal(mailCacheFile{ReferencePrefix: s.referencePrefix, SourceIdentity: s.sourceIdentity, Mailboxes: s.mailboxes, OmitBodies: s.omitBodies, Sealed: s.sealed})
		if err != nil || len(b) <= maxDocument || len(s.mailboxes) == 0 {
			return b, err
		}
		if !cut {
			for _, win := range s.mailboxes {
				win.Entries = win.Entries[max(0, len(win.Entries)-keptRows):]
			}
			continue
		}
		oldest := ""
		for key, win := range s.mailboxes {
			if oldest == "" || dropBefore(key, win, oldest, s.mailboxes[oldest]) < 0 {
				oldest = key
			}
		}
		delete(s.mailboxes, oldest)
	}
}

func dropBefore(a string, wa *mailboxWindow, b string, wb *mailboxWindow) int {
	return cmp.Or(cmp.Compare(wa.LastUsed, wb.LastUsed), cmp.Compare(a, b))
}
