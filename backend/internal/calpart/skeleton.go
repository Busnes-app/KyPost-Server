package calpart

import (
	"context"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type component struct {
	name     string
	props    []property
	children []*component
	loose    bool // its BEGIN or END has parameters, which no table looks at
}

type property struct {
	name   string
	params []param
	value  string
}

type param struct {
	name   string
	values []string // without their quotes
}

func (c *component) values(name string) []string {
	var out []string
	for _, p := range c.props {
		if p.name == name {
			out = append(out, p.value)
		}
	}
	return out
}

// parse reads one VCALENDAR in the form Find brings it into. It is strict: what it can't read for
// certain, the browser might read differently.
func parse(ctx context.Context, ics []byte) (*component, Code) {
	// Folds go first: one may lie inside a character.
	text := strings.NewReplacer("\r\n ", "", "\r\n\t", "").Replace(string(ics))
	if !utf8.ValidString(text) || strings.ContainsRune(text, utf8.RuneError) {
		return nil, Unreadable
	}
	var root *component
	var open []*component
	components := 0
	for line := range strings.SplitSeq(text, "\r\n") {
		if ctx.Err() != nil {
			return nil, Busy
		}
		if line == "" {
			continue
		}
		p, code := contentLine(line)
		if code != None {
			return nil, code
		}
		switch {
		case p.name == "BEGIN":
			c := &component{name: strings.ToUpper(p.value), loose: len(p.params) > 0}
			if components++; components > maxComponents || len(open) == maxLevels {
				return nil, TooLarge
			}
			switch {
			case len(open) > 0:
				parent := open[len(open)-1]
				parent.children = append(parent.children, c)
			case root != nil || c.name != "VCALENDAR":
				return nil, Unreadable
			default:
				root = c
			}
			open = append(open, c)
		case len(open) == 0:
			return nil, Unreadable
		case p.name == "END":
			if open[len(open)-1].name != strings.ToUpper(p.value) {
				return nil, Unreadable
			}
			open[len(open)-1].loose = open[len(open)-1].loose || len(p.params) > 0
			open = open[:len(open)-1]
		default:
			c := open[len(open)-1]
			c.props = append(c.props, p)
		}
	}
	if root == nil || len(open) != 0 {
		return nil, Unreadable
	}
	return root, None
}

// contentLine reads one unfolded line: NAME *(;PARAM=value *(,value)) : value.
func contentLine(line string) (property, Code) {
	end := strings.IndexAny(line, ":;")
	if end < 0 || !token(line[:end]) {
		return property{}, Unreadable
	}
	p := property{name: strings.ToUpper(line[:end])}
	rest := line[end:]
	for rest[0] == ';' {
		name, after, ok := strings.Cut(rest[1:], "=")
		if !ok || !token(name) {
			return property{}, Unreadable
		}
		q := param{name: strings.ToUpper(name)}
		for {
			var v string
			if strings.HasPrefix(after, `"`) {
				if v, after, ok = strings.Cut(after[1:], `"`); !ok {
					return property{}, Unreadable
				}
			} else {
				n := strings.IndexAny(after, `:;,"`)
				if n < 0 {
					return property{}, Unreadable
				}
				v, after = after[:n], after[n:]
			}
			if len(v) > maxParamValue {
				return property{}, TooLarge
			}
			q.values = append(q.values, v)
			if after == "" || after[0] == '"' {
				return property{}, Unreadable
			}
			if after[0] != ',' {
				break
			}
			after = after[1:]
		}
		p.params = append(p.params, q)
		if after[0] != ':' && after[0] != ';' {
			return property{}, Unreadable
		}
		rest = after
	}
	p.value = rest[1:]
	return p, None
}

func token(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
	})
}

// The readable set (contract 4.4). True means the property may stand several times.
var (
	replyEvent = map[string]bool{"UID": false, "ORGANIZER": false, "DTSTAMP": false, "SEQUENCE": false, "RECURRENCE-ID": false}
	wholeEvent = map[string]bool{"UID": false, "ORGANIZER": false, "DTSTAMP": false, "SEQUENCE": false, "RECURRENCE-ID": false,
		"DTSTART": false, "DTEND": false, "DURATION": false, "RRULE": false, "RDATE": true, "EXDATE": true, "STATUS": false,
		"TRANSP": false, "ATTENDEE": true}
	calendarSet = map[string]bool{"METHOD": false, "VERSION": false}
	zoneSet     = map[string]bool{"TZID": false}
	ruleSet     = map[string]bool{"DTSTART": false, "TZOFFSETFROM": false, "TZOFFSETTO": false, "RRULE": false, "RDATE": true}
)

// keptParams are the parameters that stay on a property; ORGANIZER keeps none.
func keptParams(prop string) []string {
	switch prop {
	case "DTSTART", "DTEND", "RECURRENCE-ID", "RDATE", "EXDATE":
		return []string{"TZID", "VALUE"}
	case "ATTENDEE":
		return []string{"CUTYPE", "PARTSTAT", "ROLE", "RSVP"}
	}
	return nil
}

// Recorded reports whether "this person got this invitation" is kept for a mail by from: only when
// the organizer signed it, so nobody can aim a person's answers at a third address (contract 4.6).
func (o *Object) Recorded(from string, proof Proof) bool {
	return o.Method == "REQUEST" && (proof == Sender || proof == SenderPartly) && o.Organizer == from
}

// Skeleton cuts the object down to what Calendar's server may read, in the one exact form that the
// recipient's browser builds again from the opened object and compares byte by byte.
func (o *Object) Skeleton(ctx context.Context) ([]byte, Code) {
	set := wholeEvent
	if o.Method == "REPLY" {
		set = replyEvent
	}
	out := &component{name: "VCALENDAR", props: []property{
		{name: "METHOD", value: o.root.values("METHOD")[0]}, {name: "VERSION", value: "2.0"}}}
	if _, code := o.root.cut(ctx, calendarSet); code != None {
		return nil, code
	}
	zones := map[string]bool{} // the names in use, as written: a parameter has no escapes
	cuts := map[*component]*component{}
	for _, c := range o.root.children {
		if c.name != "VEVENT" {
			continue
		}
		cut, code := c.cut(ctx, set)
		if code != None {
			return nil, code
		}
		cuts[c] = cut
		for _, p := range cut.props {
			for _, q := range p.params {
				if q.name == "TZID" {
					zones[strings.Join(q.values, ",")] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range o.root.children {
		if cut := cuts[c]; cut != nil {
			out.children = append(out.children, cut)
			continue
		}
		if o.Method == "REPLY" {
			continue
		}
		id := c.values("TZID")
		if len(id) > 1 {
			return nil, Unreadable // it names two zones
		}
		if len(id) == 0 || !zones[unescape(id[0])] {
			continue
		}
		if seen[unescape(id[0])] {
			return nil, Unreadable
		}
		seen[unescape(id[0])] = true
		zone, code := c.cut(ctx, zoneSet)
		if code != None {
			return nil, code
		}
		for _, r := range c.children {
			if r.name != "STANDARD" && r.name != "DAYLIGHT" {
				continue
			}
			rule, code := r.cut(ctx, ruleSet)
			if code != None {
				return nil, code
			}
			zone.children = append(zone.children, rule)
		}
		out.children = append(out.children, zone)
	}
	var b strings.Builder
	if !out.write(&b) {
		return nil, TooLarge
	}
	return []byte(b.String()), None
}

// cut keeps set's properties of c, by name, and of those only the parameters of the readable set.
func (c *component) cut(ctx context.Context, set map[string]bool) (*component, Code) {
	out := &component{name: c.name}
	seen := map[string]bool{}
	for _, p := range c.props {
		if ctx.Err() != nil {
			return nil, Busy
		}
		many, ok := set[p.name]
		if !ok {
			continue
		}
		if seen[p.name] && !many {
			return nil, Unreadable
		}
		seen[p.name] = true
		if hasControl(p.value) {
			return nil, Unreadable
		}
		kept := property{name: p.name, value: p.value}
		keep := keptParams(p.name)
		names := map[string]bool{}
		for _, q := range p.params {
			// Also those that go: a line with a doubled one is read differently by different programs.
			if names[q.name] || slices.ContainsFunc(q.values, hasControl) {
				return nil, Unreadable
			}
			names[q.name] = true
			if slices.Contains(keep, q.name) {
				kept.params = append(kept.params, q)
			}
		}
		if p.name == "ORGANIZER" || p.name == "ATTENDEE" {
			address := mailto(p.value)
			if address == "" {
				continue // a guest without a mail address, such as Exchange's rooms
			}
			kept.value = "mailto:" + address
		}
		slices.SortStableFunc(kept.params, func(a, b param) int { return strings.Compare(a.name, b.name) })
		out.props = append(out.props, kept)
	}
	slices.SortStableFunc(out.props, func(a, b property) int { return strings.Compare(a.name, b.name) })
	return out, None
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r != '\t' && unicode.IsControl(r) })
}

// unescape undoes the escapes of a TEXT value: a zone's own TZID has them, a TZID parameter doesn't.
func unescape(s string) string { return textEscapes.Replace(s) }

var textEscapes = strings.NewReplacer(`\\`, `\`, `\,`, `,`, `\;`, `;`, `\n`, "\n", `\N`, "\n")

// write reports false, and stops, as soon as b is over MaxSkeleton.
func (c *component) write(b *strings.Builder) bool {
	fold(b, "BEGIN:"+c.name)
	for _, p := range c.props {
		var line strings.Builder
		line.WriteString(p.name)
		for _, q := range p.params {
			line.WriteString(";" + q.name + "=")
			for i, v := range q.values {
				if i > 0 {
					line.WriteByte(',')
				}
				if strings.ContainsAny(v, ":;,") {
					v = `"` + v + `"`
				}
				line.WriteString(v)
			}
		}
		line.WriteString(":" + p.value)
		if b.Len()+line.Len() > MaxSkeleton {
			return false
		}
		fold(b, line.String())
	}
	for _, child := range c.children {
		if !child.write(b) {
			return false
		}
	}
	fold(b, "END:"+c.name)
	return b.Len() <= MaxSkeleton
}

// fold writes line in pieces of at most 75 bytes, never cutting a character; the space that starts
// a further piece counts.
func fold(b *strings.Builder, line string) {
	for limit := 75; len(line) > limit; limit = 74 {
		n := limit
		for !utf8.RuneStart(line[n]) {
			n--
		}
		b.WriteString(line[:n] + "\r\n ")
		line = line[n:]
	}
	b.WriteString(line + "\r\n")
}
