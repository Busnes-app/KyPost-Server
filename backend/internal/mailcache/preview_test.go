package mailcache

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPreview(t *testing.T) {
	cases := []struct{ name, body, mode, want string }{
		{"html drops style and tags", `<html><head><style>p{color:red}</style></head><body><p>Hello <span>there</span></p><script>evil()</script></body></html>`, "html", "Hello there"},
		{"plain keeps angle-bracket address", "Mail <user@example.com>\r\nnext\tline", "plain", "Mail <user@example.com> next line"},
		{"control characters become spaces", "a\x00b\x1bc", "plain", "a b c"},
		{"one-time link keeps no key", "see https://mail.example.org/pickup/a?t=1#KEY now", "plain", "see https://mail.example.org/pickup/a?t=1#[redacted] now"},
		{"nor in html, however it is written", `<p>https://mail.example.org/pickup/a&#35;KEY</p>`, "html", "https://mail.example.org/pickup/a#[redacted]"},
		{"invalid UTF-8 dropped", "ok\xff\xfeok", "plain", "okok"},
	}
	for _, c := range cases {
		if got := Preview(c.body, c.mode); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	long := Preview(strings.Repeat("é", 1000), "plain")
	if utf8.RuneCountInString(long) != maxPreviewRunes || !utf8.ValidString(long) {
		t.Fatalf("long preview: %d runes, valid=%v", utf8.RuneCountInString(long), utf8.ValidString(long))
	}
	for _, n := range []int{198, 199, 200, 201} {
		body := strings.Repeat("a", n) + "  b"
		want := strings.Repeat("a", n) + " b"
		if got := Preview(body, "plain"); got != want[:maxPreviewRunes] {
			t.Errorf("a gap after %d runes: %d bytes, %q", n, len(got), got[190:])
		}
	}
	// Work is bounded by the input cap, not by the body.
	huge := strings.Repeat(" ", previewInputBytes) + "tail"
	if got := Preview(huge, "plain"); got != "" {
		t.Fatalf("text past the input cap leaked into the preview: %q", got)
	}
}
