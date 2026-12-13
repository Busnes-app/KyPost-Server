package tenancy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// RelayAlphabet is RFC 4648 base32, lowercase (masked addresses spec D3).
const RelayAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

// RelayExtendMarker is reserved as the prefix for extended masked relay region codes
// (owner decision, 2026-12-07). A code is zero or more RelayExtendMarker bytes followed by
// one non-marker character from RelayAlphabet (currently 1 or 2 characters: [a-z2-6] or
// 7[a-z2-6]), so codes stay prefix-free. The planned third tier, 77[a-z2-6]{2},
// requires a future parser change; 777-prefixed codes stay reserved for later tiers.
const RelayExtendMarker byte = '7'

// RelayRandomLen is the number of random base32 characters after the region code (M D3).
const RelayRandomLen = 6

// maxRelayCodeLen is the maximum length of a currently-opened relay code tier (1 = [a-z2-6],
// 2 = 7[a-z2-6]). The planned 4-character third tier requires a future parser change,
// not just raising this constant.
const maxRelayCodeLen = 2

// relayCode is one cell's masked relay region code (multi-host spec, "Mail per region", MH9):
// the prefix-free code right after `adjective.animal.` and before the 6 random base32
// characters in a relay-domain masked address.
type relayCode struct {
	code string
	cell string
}

// relayCodes is the masked relay region code table, and the one place the live allocation
// goes. Append only: an entry, once released, is never changed, removed or reused, because
// every address allocated under it keeps the code. A closed cell keeps its entry. The
// suite end-to-end test codes are in the package's end-to-end build file, never here.
var relayCodes = []relayCode{
	{"a", "eu-central-1"},
	// Throwaway UAT cell: retire after UAT, retain the allocation forever; never reassign.
	{"7z", "uat-1"},
}

var cellSlug = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// ValidRelayCode reports whether code is a valid prefix-free masked relay region code:
// one lowercase base32 character other than RelayExtendMarker ('7'), or RelayExtendMarker
// followed by one non-marker character from RelayAlphabet. Refusing bare "7" and "77" keeps
// codes prefix-free and leaves the planned 77[a-z2-6]{2} third tier closed.
func ValidRelayCode(code string) bool {
	if len(code) < 1 || len(code) > maxRelayCodeLen {
		return false
	}
	for i := range len(code) - 1 {
		if code[i] != RelayExtendMarker {
			return false
		}
	}
	last := code[len(code)-1]
	return last != RelayExtendMarker && strings.IndexByte(RelayAlphabet, last) >= 0
}

// ParseRelayCode reads the prefix-free masked relay region code from segment, the part of a
// relay-domain local part after "adjective.animal." ("<code><6 base32>"). Leading
// RelayExtendMarker bytes extend the code until the first non-marker character, and exactly
// RelayRandomLen lowercase base32 characters must follow.
func ParseRelayCode(segment string) (string, bool) {
	if len(segment) < 1+RelayRandomLen || len(segment) > maxRelayCodeLen+RelayRandomLen {
		return "", false
	}
	for i := range len(segment) {
		if strings.IndexByte(RelayAlphabet, segment[i]) < 0 {
			return "", false
		}
	}
	codeLen := 1
	for codeLen < len(segment) && segment[codeLen-1] == RelayExtendMarker {
		codeLen++
	}
	if len(segment) != codeLen+RelayRandomLen {
		return "", false
	}
	code := segment[:codeLen]
	if !ValidRelayCode(code) {
		return "", false
	}
	return code, true
}

// checkRelayTable refuses a table with an invalid or non-prefix-free code, a cell that is
// not a KyIdentity home region slug, or a code or cell listed twice.
func checkRelayTable(table []relayCode) error {
	codes, cells := map[string]bool{}, map[string]bool{}
	for _, e := range table {
		switch {
		case !ValidRelayCode(e.code):
			return fmt.Errorf("tenancy: masked relay code %q for %s is not a valid prefix-free base32 region code", e.code, e.cell)
		case !cellSlug.MatchString(e.cell):
			return fmt.Errorf("tenancy: masked relay code %q names %q, not a KyIdentity home region slug", e.code, e.cell)
		case codes[e.code]:
			return fmt.Errorf("tenancy: masked relay code %q is assigned twice", e.code)
		case cells[e.cell]:
			return fmt.Errorf("tenancy: cell %s has two masked relay codes", e.cell)
		}
		for seen := range codes {
			if strings.HasPrefix(e.code, seen) || strings.HasPrefix(seen, e.code) {
				return fmt.Errorf("tenancy: masked relay code %q conflicts with prefix %q", e.code, seen)
			}
		}
		codes[e.code], cells[e.cell] = true, true
	}
	return nil
}

// ErrNoRelayCode refuses a multi start serving a cell that has no masked relay region code.
var ErrNoRelayCode = errors.New("KY_CELLS names a cell with no masked relay region code")

// CheckRelayCodes is the multi start check: the table is well formed and every cell this
// deployment serves has a code, so a masked relay address is never allocated without one.
func CheckRelayCodes(cells []string) error {
	return checkCellCodes(relayCodes, cells)
}

func checkCellCodes(table []relayCode, cells []string) error {
	if err := checkRelayTable(table); err != nil {
		return err
	}
	for _, c := range cells {
		found := false
		for _, e := range table {
			found = found || e.cell == c
		}
		if !found {
			return fmt.Errorf("%w: %s; see docs/CELL-RECOVERY.md, \"Region codes\"", ErrNoRelayCode, c)
		}
	}
	return nil
}

// RelayCell is the cell whose masked relay region code is code, if the table has one. An MX
// host sends a relay address with no such cell to its own cell, which answers it as unknown
// (MH10).
func RelayCell(code string) (string, bool) {
	for _, e := range relayCodes {
		if e.code == code {
			return e.cell, true
		}
	}
	return "", false
}

// RelayCode is cell's masked relay region code, if the table has one.
func RelayCode(cell string) (string, bool) {
	for _, e := range relayCodes {
		if e.cell == cell {
			return e.code, true
		}
	}
	return "", false
}
