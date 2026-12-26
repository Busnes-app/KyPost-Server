package dbbackend

import (
	"path"
	"strings"
	"testing"
)

// SetCopyHookForTest drops or alters rows on their way into a copy until the test ends.
func SetCopyHookForTest(t testing.TB, hook func(table string, row []any) bool) {
	copyHook = hook
	t.Cleanup(func() { copyHook = nil })
}

// FixedDDLForTest is every install-wide schema's DDL, and its digests that releases ran.
func FixedDDLForTest() (ddl map[string]string, known map[string][]string) {
	ddl, known = map[string]string{}, map[string][]string{}
	for rel, schema := range rootSchemas {
		k, _ := KindOf(path.Base(rel))
		ddl[schema] = k.DDL
	}
	for line := range strings.Lines(fixedDDL) {
		if schema, digest, ok := strings.Cut(strings.TrimSpace(line), " "); ok && schema != "#" {
			known[schema] = append(known[schema], digest)
		}
	}
	return ddl, known
}

// CatalogDDLForTest is what provisioning runs before any store's DDL.
const CatalogDDLForTest = catalogDDL

var DDLDigestForTest = ddlDigest
