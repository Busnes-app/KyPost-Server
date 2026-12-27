package sharedv2_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/sharedv2"
)

// Spec §4.1 Layer 4 lint: only this package and the shared-layout files may
// name the shared schemas (internal/mailbox/shared*.go since PR 2,
// internal/state/shared*.go since PR 3, internal/api/sharedv2_*.go and
// internal/sso/sharedv2_*.go since PR 3b, internal/processor/sharedv2_*.go and
// internal/app/sharedv2_*.go since PR 3c), so no other path reaches shared_v2 tables.
// sharedLayoutFiles is the file-name prefix that marks a shared-layout file, by directory.
var sharedLayoutFiles = map[string]string{"mailbox": "shared", "state": "shared", "api": "sharedv2_", "sso": "sharedv2_", "processor": "sharedv2_", "app": "sharedv2_"}

func TestNoSharedSchemaLiteralsOutsideSharedV2(t *testing.T) {
	root, err := filepath.Abs("../../..") // backend/
	if err != nil {
		t.Fatal(err)
	}
	self, _ := filepath.Abs(".")
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == self || d.Name() == "node_modules" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if dir := filepath.Base(filepath.Dir(path)); !strings.HasSuffix(path, ".go") || sharedLayoutFiles[dir] != "" && strings.HasPrefix(d.Name(), sharedLayoutFiles[dir]) {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING &&
				(strings.Contains(lit.Value, "kypost_mail.") || strings.Contains(lit.Value, "kypost_user_state.")) {
				t.Errorf("%s names a shared_v2 schema outside internal/dbbackend/sharedv2 and the ScopedTx stores", fset.Position(lit.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestParsePurgeKeys(t *testing.T) {
	pub := strings.Repeat("ab", 32) + " " + strings.Repeat("cd", 48)
	keys, err := sharedv2.ParsePurgeKeys([]byte("# authority\n1 cell-a " + pub + "\n\n2 cell-a " + pub + "\n"))
	if err != nil || len(keys) != 2 || keys[1].ID != 2 || keys[1].Cell != "cell-a" || len(keys[0].Ed25519) != 32 || len(keys[0].SLHDSA) != 48 {
		t.Fatalf("ParsePurgeKeys: %+v, %v", keys, err)
	}
	for _, bad := range []string{"", "1 cell", "0 cell " + pub, "1 c " + pub + "\n1 c " + pub, "1 cell abcd", "1 cell " + pub[:64], "1 cell " + pub[:len(pub)-2], "1 cell " + pub + " extra", "1 cell-a " + pub + "\n2 cell-b " + pub} {
		if _, err := sharedv2.ParsePurgeKeys([]byte(bad)); err == nil {
			t.Errorf("ParsePurgeKeys accepted %q", bad)
		}
	}
}
