//go:build kye2e

package tenancy

// TEST-ONLY, throwaway: the suite end-to-end cells' relay codes, in kye2e builds only.
// Never copy these into relayCodes (the live table, relaycodes.go): they sit at the end of
// the 2-character extended range (76, 75; 77 stays reserved for further extension) so live
// allocation from "a" never collides with them, and release/hosted builds have neither entry.
func init() {
	relayCodes = append(relayCodes,
		relayCode{"76", "e2e-1"},
		relayCode{"75", "e2e-2"},
	)
}
