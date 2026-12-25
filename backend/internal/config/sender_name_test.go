package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		{UserSettings{IdentityName: "Leo Brandt", SenderName: name("Leo B."), RefusedNames: []string{"Leo B."}}, ""},
		{UserSettings{IdentityName: "Leo Brandt", SenderName: name("Leo B."), RefusedNames: []string{"Leo Brandt"}}, "Leo B."},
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

func TestRecordNameCheck(t *testing.T) {
	var st UserSettings
	st.RecordNameCheck("Ada", false)
	st.RecordNameCheck("Ada", false)
	if !st.NameRefused("Ada") || len(st.RefusedNames) != 1 {
		t.Fatalf("refused: %q", st.RefusedNames)
	}
	st.RecordNameCheck("Ada", true)
	if st.NameRefused("Ada") || st.RefusedNames != nil {
		t.Fatalf("approved again: %q", st.RefusedNames)
	}
	for i := range MaxRefusedNames + 1 {
		st.RecordNameCheck(strings.Repeat("n", i+1), false)
	}
	if len(st.RefusedNames) != MaxRefusedNames || st.NameRefused("n") || !st.NameRefused(strings.Repeat("n", MaxRefusedNames+1)) {
		t.Fatalf("bounded, oldest dropped: %q", st.RefusedNames)
	}
	if st.NameRefused("") {
		t.Fatal("no name is never refused")
	}
}

// UpdateExistingUserSettings never brings an erased account back: not when
// it was never written, and not when the erasure lands between the update's
// check and its write (check, erase, write): the erasure holds the settings
// lock, so the update, waiting on it, then finds the account gone.
func TestUpdateExistingUserSettingsNeverRecreatesAnErasedAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users", "u1")
	path := filepath.Join(dir, "config.yaml")
	name := func(st *UserSettings) error {
		st.IdentityName = "Ada"
		return nil
	}
	gone := func(label string) {
		t.Helper()
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the erased account's directory is back: %v", label, err)
		}
	}
	if err := UpdateExistingUserSettings(path, name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("never written:", err)
	}
	gone("never written")

	if err := UpdateUserSettings(path, func(*UserSettings) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := UpdateExistingUserSettings(path, name); err != nil {
		t.Fatal("a live account:", err)
	}
	_, release, err := LockUserSettings(t.Context(), path) // the erasure, as api.PurgeStorage takes it
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- UpdateExistingUserSettings(path, name) }()
	time.Sleep(50 * time.Millisecond) // the update is waiting for the lock (either order ends the same)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-done; !errors.Is(err, os.ErrNotExist) {
		t.Fatal("erased while the update waited:", err)
	}
	gone("erased while the update waited")
}
