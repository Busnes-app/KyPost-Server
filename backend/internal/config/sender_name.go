package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxSenderNameRunes caps the name beside the user's address on mail they send.
const MaxSenderNameRunes = 64

// CleanSenderName returns raw as the name mail may carry, or an error naming
// the rule it breaks. "" (or only whitespace) is valid: address only.
//
// The name is shown to recipients next to the address, so it must not be able
// to pass for something else: no address characters, no characters that are
// invisible or reorder the text around them, and at least one that shows.
// ZWNJ and ZWJ, which Persian and Indic names need, are allowed only inside a
// word (a letter or mark on both sides). Whitespace runs become one space.
func CleanSenderName(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("the name is not valid text")
	}
	name := strings.Join(strings.Fields(norm.NFC.String(raw)), " ")
	if name == "" {
		return "", nil
	}
	if utf8.RuneCountInString(name) > MaxSenderNameRunes {
		return "", fmt.Errorf("the name can be at most %d characters", MaxSenderNameRunes)
	}
	// NFKC folds look-alikes such as the fullwidth ＠ onto the characters they imitate.
	if strings.ContainsAny(norm.NFKC.String(name), "@<>") {
		return "", errors.New("the name can't contain @, < or >, so it can't look like an email address")
	}
	runes := []rune(name)
	visible := false
	for i, r := range runes {
		switch {
		case r == '\u200c' || r == '\u200d':
			if i == 0 || i == len(runes)-1 || !inWord(runes[i-1]) || !inWord(runes[i+1]) {
				return "", errors.New("the name has a joining character outside a word")
			}
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp) || isBidiControl(r):
			return "", errors.New("the name contains hidden or control characters")
		case !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs):
			return "", errors.New("the name contains a character that isn't assigned")
		case unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) && !blankLetter(r):
			visible = true
		}
	}
	if !visible {
		return "", errors.New("the name needs at least one visible character")
	}
	return name, nil
}

func inWord(r rune) bool { return unicode.In(r, unicode.L, unicode.M) }

// blankLetter reports letters and symbols that render as nothing (the Hangul
// fillers and the blank Braille pattern), so a name made of them is empty.
func blankLetter(r rune) bool {
	switch r {
	case '\u115f', '\u1160', '\u3164', '\uffa0', '\u2800':
		return true
	}
	return false
}

// EffectiveSenderName is the name the user's mail carries beside their own
// primary address: their own choice when they made one ("" is address only),
// else KyIdentity's approved name for them. A stored value that no longer
// passes CleanSenderName (edited on disk, or a rule tightened since), or a
// choice a later check refused, is not used.
func (s UserSettings) EffectiveSenderName() string {
	raw := s.IdentityName
	if s.SenderName != nil {
		if s.NameRefused(*s.SenderName) {
			return ""
		}
		raw = *s.SenderName
	}
	name, err := CleanSenderName(raw)
	if err != nil {
		return ""
	}
	return name
}

// MaxRefusedNames bounds RefusedNames.
const MaxRefusedNames = 16

// NameRefused reports whether a reserved-name check refused name, as last
// recorded (RecordNameCheck).
func (s UserSettings) NameRefused(name string) bool {
	return name != "" && slices.Contains(s.RefusedNames, name)
}

// RecordNameCheck keeps RefusedNames in step with a reserved-name check's
// answer about name: refused adds it (newest last), allowed removes it.
// ponytail: only the newest MaxRefusedNames refusals are kept, so held or
// scheduled mail carrying an older one goes out; a per-message verdict
// stored at queue time would be the upgrade if accounts collect more.
func (s *UserSettings) RecordNameCheck(name string, allowed bool) {
	s.RefusedNames = slices.DeleteFunc(s.RefusedNames, func(n string) bool { return n == name })
	if !allowed && name != "" {
		s.RefusedNames = append(s.RefusedNames, name)
		s.RefusedNames = s.RefusedNames[max(0, len(s.RefusedNames)-MaxRefusedNames):]
	}
	if len(s.RefusedNames) == 0 {
		s.RefusedNames = nil
	}
}
