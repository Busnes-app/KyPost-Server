package imap

import (
	"bytes"
	"io"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// pageText is what page says to a reader, for rules, the sorter and the scans of arriving mail: its
// text without tags, one line per block, with the address of a link behind it. It never holds the
// page as a tree, which is much larger than the page.
func pageText(page string) string {
	var text strings.Builder
	text.Grow(len(page))
	address, link, hidden := "", 0, false // link: where the text of the open link starts
	endLink := func() {
		if address != "" && strings.TrimSpace(text.String()[link:]) != address {
			text.WriteString(" ( " + address + " )")
		}
		address, link = "", text.Len()
	}
	for tokens := html.NewTokenizer(FullReader{strings.NewReader(page)}); ; {
		switch kind := tokens.Next(); kind {
		case html.ErrorToken:
			endLink()
			if out := strings.TrimSpace(text.String()); len(out) > len(page)/2 {
				return out
			} else {
				return strings.Clone(out) // the rest of the room isn't kept
			}
		case html.TextToken:
			if !hidden {
				writeSpaced(&text, tokens.Text())
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, more := tokens.TagName()
			tag := atom.Lookup(name)
			hidden = kind == html.StartTagToken && (tag == atom.Style || tag == atom.Script || tag == atom.Title)
			if tag == atom.A {
				endLink()
			}
			if lineTags[tag] {
				text.WriteByte('\n')
			}
			for more {
				var key, value []byte
				key, value, more = tokens.TagAttr()
				switch {
				case tag == atom.A && kind == html.StartTagToken && string(key) == "href":
					address = strings.TrimPrefix(strings.TrimSpace(string(value)), "mailto:")
				case tag == atom.Img && string(key) == "alt":
					writeSpaced(&text, value)
				}
			}
		}
	}
}

// FullReader fills what it is given and tells the end together with the last bytes. The tokenizer
// doubles a buffer that is over half full before it asks for more, so a reader that answers in
// parts, or tells the end by itself, makes it hold one long text twice over.
type FullReader struct{ io.Reader }

func (r FullReader) Read(p []byte) (int, error) {
	n, err := io.ReadFull(r.Reader, p)
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return n, err
}

// writeSpaced appends b with each run of white space as one space.
func writeSpaced(text *strings.Builder, b []byte) {
	for len(b) > 0 {
		end := bytes.IndexAny(b, " \t\r\n\f")
		if end < 0 {
			text.Write(b)
			return
		}
		text.Write(b[:end])
		text.WriteByte(' ')
		b = bytes.TrimLeft(b[end:], " \t\r\n\f")
	}
}

// lineTags end a line of the text.
var lineTags = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Blockquote: true, atom.Br: true, atom.Center: true, atom.Dd: true, atom.Div: true, atom.Dl: true, atom.Dt: true,
	atom.Footer: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true, atom.Header: true, atom.Hr: true, atom.Li: true,
	atom.Ol: true, atom.P: true, atom.Pre: true, atom.Section: true, atom.Table: true, atom.Td: true, atom.Th: true, atom.Tr: true, atom.Ul: true,
}
