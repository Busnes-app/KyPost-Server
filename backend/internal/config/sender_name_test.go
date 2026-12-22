package config

import (
	"strings"
	"testing"
)

func TestCleanSenderName(t *testing.T) {
	ok := map[string]string{
		"  Leo   Brandt ":                       "Leo Brandt",
		"":                                      "",
		" \t ":                                  "",
		"Zoë O'Brien-Smith":                     "Zoë O'Brien-Smith",
		"Zoe\u0308":                             "Zoë",            // NFC
		"علی\u200cرضا":                          "علی\u200cرضا",   // Persian ZWNJ inside a word
		"क\u094d\u200dष":                        "क\u094d\u200dष", // Devanagari: virama, ZWJ, letter
		"Léa\u00a0Martin":                       "Léa Martin",     // no-break space is whitespace
		"山田 太郎":                                 "山田 太郎",
		"Dr. Jane \"JJ\" Doe":                   "Dr. Jane \"JJ\" Doe",
		strings.Repeat("a", MaxSenderNameRunes): strings.Repeat("a", MaxSenderNameRunes),
		"Leo\r\nBrandt":                         "Leo Brandt", // line breaks fold to a space
		"Leo\u2028Brandt":                       "Leo Brandt",
	}
	for raw, want := range ok {
		got, err := CleanSenderName(raw)
		if err != nil || got != want {
			t.Errorf("CleanSenderName(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	refused := []string{
		strings.Repeat("a", MaxSenderNameRunes+1),
		"leo@krotrimail.com",
		"Support ＠ Krotri", // fullwidth at sign
		"Leo <leo@example.com>",
		"Leo\u202eodnarB",  // right-to-left override
		"Leo\u2067Brandt",  // isolate
		"Leo\u200eBrandt",  // left-to-right mark
		"Leo\u200bBrandt",  // zero-width space
		"Leo\ufeffBrandt",  // byte order mark
		"Leo\u00adBrandt",  // soft hyphen
		"\u200cLeo",        // ZWNJ at the edge
		"Leo \u200dBrandt", // ZWJ next to a space
		"👨\u200d👩",         // ZWJ between symbols
		"Leo\ue000",        // private use
		"\u0301\u0301",     // only marks
		"\u3164\u3164",     // Hangul fillers
		"\u2800",           // blank Braille
		"Leo\x00",
		"\xff",
	}
	for _, raw := range refused {
		if got, err := CleanSenderName(raw); err == nil {
			t.Errorf("CleanSenderName(%q) = %q, want an error", raw, got)
		}
	}
}

func TestEffectiveSenderName(t *testing.T) {
	name := func(s string) *string { return &s }
	cases := []struct {
		settings UserSettings
		want     string
	}{
		{UserSettings{IdentityName: "Leo Brandt"}, "Leo Brandt"},
		{UserSettings{IdentityName: "Leo Brandt", SenderName: name("Leo B.")}, "Leo B."},
		{UserSettings{IdentityName: "Leo Brandt", SenderName: name("")}, ""},
		{UserSettings{IdentityName: "Leo Brandt", SenderName: name("Leo B."), SenderNameRefused: true}, ""},
		{UserSettings{IdentityClaim: "Leo Brandt"}, ""},
		{UserSettings{IdentityName: "leo@krotrimail.com"}, ""},
		{UserSettings{SenderName: name("Leo\u202eodnarB")}, ""},
		{UserSettings{}, ""},
	}
	for _, c := range cases {
		if got := c.settings.EffectiveSenderName(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.settings, got, c.want)
		}
	}
}
