package tenancy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// releasedRelayCodes is every entry any release has carried. relayCodes must start with it,
// unchanged: a released code stays its cell's forever. Append here when you append there.
var releasedRelayCodes = []relayCode{
	{"a", "eu-central-1"},
	{"7z", "uat-1"},
}

func TestUATRelayCodeRoundTrip(t *testing.T) {
	if err := CheckRelayCodes([]string{"uat-1"}); err != nil {
		t.Fatal(err)
	}
	code, ok := RelayCode("uat-1")
	if !ok || code != "7z" {
		t.Fatalf("RelayCode(uat-1) = (%q, %v), want (\"7z\", true)", code, ok)
	}
	parsed, ok := ParseRelayCode(code + "k7q2xm")
	if !ok || parsed != code {
		t.Fatalf("ParseRelayCode(%q + random) = (%q, %v), want (%q, true)", code, parsed, ok, code)
	}
	if cell, ok := RelayCell(parsed); !ok || cell != "uat-1" {
		t.Fatalf("RelayCell(%q) = (%q, %v), want (\"uat-1\", true)", parsed, cell, ok)
	}
}

func TestRelayCodeTableIsStableAndUnique(t *testing.T) {
	if err := checkRelayTable(relayCodes); err != nil {
		t.Fatal(err)
	}
	if len(relayCodes) < len(releasedRelayCodes) || !slices.Equal(relayCodes[:len(releasedRelayCodes)], releasedRelayCodes) {
		t.Fatalf("a released masked relay code was changed or removed: %v, released %v", relayCodes, releasedRelayCodes)
	}
	// A full table: every valid 1-char code ([a-z2-6]) and 2-char extended code (7[a-z2-6]),
	// 62 cells total, leaving bare "7" and "77" reserved as extension markers.
	var full []relayCode
	for i := range len(RelayAlphabet) {
		c := RelayAlphabet[i]
		if c == RelayExtendMarker {
			continue
		}
		full = append(full,
			relayCode{string(c), "cell-" + string(c)},
			relayCode{string([]byte{RelayExtendMarker, c}), "cell-ext-" + string(c)},
		)
	}
	if len(full) != 62 {
		t.Fatalf("full table size = %d, want 62 (31 single + 31 extended)", len(full))
	}
	if err := checkRelayTable(full); err != nil {
		t.Fatalf("a full table: %v", err)
	}
	for _, e := range full {
		if err := checkCellCodes(full, []string{e.cell}); err != nil {
			t.Fatalf("%s: %v", e.cell, err)
		}
		if got, ok := ParseRelayCode(e.code + "k7q2xm"); !ok || got != e.code {
			t.Fatalf("ParseRelayCode(%q + random) = (%q, %v), want (%q, true)", e.code, got, ok, e.code)
		}
		// Prefix-free across every pair in the full table.
		for _, other := range full {
			if e.code != other.code && strings.HasPrefix(other.code, e.code) {
				t.Fatalf("code %q is a prefix of %q", e.code, other.code)
			}
		}
	}
}

// Invalid codes (including bare '7' and reserved '77'), malformed cells, duplicate codes or
// cells, and unassigned cells are refused.
func TestRelayCodeTableRefuses(t *testing.T) {
	ok := relayCode{"a", "us-east-1"}
	for name, table := range map[string][]relayCode{
		"bare 7 marker":     {{"7", "us-east-1"}},
		"reserved 77":       {{"77", "us-east-1"}},
		"unopened 77a":      {{"77a", "us-east-1"}},
		"two char no 7":     {{"aa", "us-east-1"}},
		"trailing 7":        {{"a7", "us-east-1"}},
		"uppercase":         {{"A", "us-east-1"}},
		"uppercase ext":     {{"7A", "us-east-1"}},
		"digit 1":           {{"1", "us-east-1"}},
		"digit 8":           {{"8", "us-east-1"}},
		"digit 0":           {{"0", "us-east-1"}},
		"ext digit 1":       {{"71", "us-east-1"}},
		"ext digit 8":       {{"78", "us-east-1"}},
		"hyphen":            {{"-", "us-east-1"}},
		"dot":               {{".", "us-east-1"}},
		"empty code":        {{"", "us-east-1"}},
		"high byte":         {{"\xe9", "us-east-1"}},
		"bad cell":          {{"a", "US-EAST-1"}},
		"empty cell":        {{"a", ""}},
		"code twice":        {ok, {"a", "us-east-2"}},
		"ext code twice":    {{"7a", "us-east-1"}, {"7a", "us-east-2"}},
		"cell twice":        {ok, {"b", "us-east-1"}},
		"cell twice ext":    {ok, {"7b", "us-east-1"}},
		"bare 7 with valid": {ok, {"7", "eu-central-1"}},
	} {
		if err := checkRelayTable(table); err == nil {
			t.Errorf("%s: accepted %v", name, table)
		}
		if err := checkCellCodes(table, []string{"us-east-1"}); err == nil {
			t.Errorf("%s: start check accepted %v", name, table)
		}
	}
	table := []relayCode{ok, {"7a", "eu-central-1"}}
	if err := checkCellCodes(table, []string{"eu-central-1", "us-east-1"}); err != nil {
		t.Fatal(err)
	}
	if err := checkCellCodes(table, []string{"us-east-1", "us-east-2"}); !errors.Is(err, ErrNoRelayCode) {
		t.Fatalf("a cell with no code: %v", err)
	}
	if err := CheckRelayCodes([]string{"unassigned-1"}); !errors.Is(err, ErrNoRelayCode) {
		t.Fatalf("an unassigned cell started: %v", err)
	}
}

func TestParseRelayCode(t *testing.T) {
	for seg, want := range map[string]string{
		"ak7q2xm":  "a",
		"6k7q2xm":  "6",
		"a777777":  "a",  // 6 random chars may contain '7'
		"7ak7q2xm": "7a", // extended 2-char code + 6 random
		"76k7q2xm": "76",
		"7a777777": "7a",
	} {
		if got, ok := ParseRelayCode(seg); !ok || got != want {
			t.Errorf("ParseRelayCode(%q) = (%q, %v), want (%q, true)", seg, got, ok, want)
		}
	}
	for name, seg := range map[string]string{
		"empty":              "",
		"code only":          "a",
		"bare 7 only":        "7",
		"ext code only":      "7a",
		"4 digits":           "4821",
		"bare 7 + 6 random":  "7k7q2xm",
		"reserved 77 + 6":    "77k7q2xm",
		"unopened 77a + 6":   "77ak7q2xm",
		"all 7s len 7":       "7777777",
		"all 7s len 8":       "77777777",
		"1-char + 5 random":  "ak7q2x",
		"1-char + 7 random":  "ak7q2xm4",
		"2-char + 5 random":  "7ak7q2x",
		"2-char + 7 random":  "7ak7q2xm4",
		"uppercase code":     "Ak7q2xm",
		"uppercase ext":      "7Ak7q2xm",
		"uppercase random":   "aK7q2xm",
		"non-base32 code":    "1k7q2xm",
		"non-base32 ext":     "71k7q2xm",
		"non-base32 random":  "ak7q2x8",
		"non-base32 random0": "7ak7q2x0",
	} {
		if got, ok := ParseRelayCode(seg); ok || got != "" {
			t.Errorf("%s: ParseRelayCode(%q) = (%q, %v), want (\"\", false)", name, seg, got, ok)
		}
	}
}

func TestRelayCodeTableBuildGate(t *testing.T) {
	// Live entry eu-central-1 = "a" is present in every build.
	if err := CheckRelayCodes([]string{"eu-central-1"}); err != nil {
		t.Fatalf("CheckRelayCodes(eu-central-1): %v", err)
	}
	if code, ok := RelayCode("eu-central-1"); !ok || code != "a" {
		t.Fatalf("RelayCode(eu-central-1) = (%q, %v), want (\"a\", true)", code, ok)
	}
	if cell, ok := RelayCell("a"); !ok || cell != "eu-central-1" {
		t.Fatalf("RelayCell(\"a\") = (%q, %v), want (\"eu-central-1\", true)", cell, ok)
	}
	// Bare '7' is reserved as the extension marker and never maps to a cell.
	if cell, ok := RelayCell("7"); ok || cell != "" {
		t.Fatalf("RelayCell(\"7\") = (%q, %v), want (\"\", false)", cell, ok)
	}
	if taggedBuild {
		if err := CheckRelayCodes([]string{"eu-central-1", "e2e-1", "e2e-2"}); err != nil {
			t.Fatalf("tagged build CheckRelayCodes(eu-central-1, e2e-1, e2e-2): %v", err)
		}
		if cell, ok := RelayCell("76"); !ok || cell != "e2e-1" {
			t.Fatalf("tagged build RelayCell(\"76\") = (%q, %v), want (\"e2e-1\", true)", cell, ok)
		}
		if cell, ok := RelayCell("75"); !ok || cell != "e2e-2" {
			t.Fatalf("tagged build RelayCell(\"75\") = (%q, %v), want (\"e2e-2\", true)", cell, ok)
		}
		if code, ok := RelayCode("e2e-1"); !ok || code != "76" {
			t.Fatalf("tagged build RelayCode(e2e-1) = (%q, %v), want \"76\"", code, ok)
		}
		if code, ok := RelayCode("e2e-2"); !ok || code != "75" {
			t.Fatalf("tagged build RelayCode(e2e-2) = (%q, %v), want \"75\"", code, ok)
		}
		if err := CheckRelayCodes([]string{"unassigned-1"}); !errors.Is(err, ErrNoRelayCode) {
			t.Fatalf("tagged build unassigned cell: %v, want ErrNoRelayCode", err)
		}
		return
	}
	if !slices.Equal(relayCodes, releasedRelayCodes) {
		t.Fatalf("release build relayCodes = %v, want only released %v", relayCodes, releasedRelayCodes)
	}
	if err := CheckRelayCodes([]string{"e2e-1"}); !errors.Is(err, ErrNoRelayCode) {
		t.Fatalf("release build CheckRelayCodes(e2e-1): %v, want ErrNoRelayCode", err)
	}
	if code, ok := RelayCode("e2e-1"); ok || code != "" {
		t.Fatalf("release build RelayCode(e2e-1) = (%q, %v), want none", code, ok)
	}
	if cell, ok := RelayCell("76"); ok || cell != "" {
		t.Fatalf("release build RelayCell(\"76\") = (%q, %v), want (\"\", false)", cell, ok)
	}
	if cell, ok := RelayCell("75"); ok || cell != "" {
		t.Fatalf("release build RelayCell(\"75\") = (%q, %v), want (\"\", false)", cell, ok)
	}
}
