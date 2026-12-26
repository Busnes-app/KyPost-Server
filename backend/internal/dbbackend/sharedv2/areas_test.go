package sharedv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// storeSchemas is where a package's unqualified table names resolve: its store's search_path.
var storeSchemas = map[string]string{"state": "kypost_state", "ingress": "kypost_ingress", "tenancy": "kypost_tenancy", "volumes": "kypost_volumes",
	"vol": "kypost_volumes", "sso": "kypost_native_authority", "cfreceiving": "kypost_cloudflare"}

// elsewhere resolves the names two stores share, for a package that opens others' stores.
var elsewhere = map[string]string{"meta": "kypost_state.meta", "accounts": "kypost_volumes.accounts"}

// perStore are the tables only today's layout uses, beside the 'clone' ones of 08_fixed.sql:
// they find a phone by its account's own schema, which the shared layout doesn't have.
var perStore = map[string]bool{"kypost_catalog.devices": true, "kypost_catalog.devices_unlisted": true}

var (
	fixedTable = regexp.MustCompile(`\('(kypost_\w+)', '(\w+)', '(\w+)', `)

	sqlVerb  = regexp.MustCompile(`\b(SELECT|INSERT|UPDATE|DELETE|FROM|JOIN)\b`)
	sqlTable = regexp.MustCompile(`(?i)(\b(?:FROM|JOIN|INTO|UPDATE)\s+(?:ONLY\s+)?|,\s*)(?:"?(\w+)"?\.)?"?(\w+)"?`)
)

// TestSystemAreasAreComplete fails when code uses an install-wide table of system_areas.txt
// and is not listed under it, or is listed and no longer does. New code belongs on the
// tenant-scoped role (dbbackend.ScopedTx), not here; an area's entries go when it has moved.
// It also fails for a table in use that no area has: the server would be refused there.
//
// ponytail: it reads the table names in string literals. The shared layout's own files
// (shared*.go) are left out: they run under a tenant's scope. A name put together at run time
// is found only where the literal is a table name (the native authority's table lists).
func TestSystemAreasAreComplete(t *testing.T) {
	granted, err := systemTables()
	if err != nil {
		t.Fatal(err)
	}
	listed, table := map[string]bool{}, ""
	for line := range strings.Lines(systemAreas) {
		line = strings.TrimRight(line, "\n")
		if code, ok := strings.CutPrefix(line, "\t"); ok {
			listed[table+" "+code] = true
		} else {
			table, _, _ = strings.Cut(line, " ")
		}
	}
	b, err := sqlFiles.ReadFile("sql/08_fixed.sql")
	if err != nil {
		t.Fatal(err)
	}
	old := maps.Clone(perStore)
	for _, m := range fixedTable.FindAllStringSubmatch(string(b), -1) {
		if m[3] == "clone" {
			old[m[1]+"."+m[2]] = true
		}
	}
	used := scanFixed(t)
	for use := range used {
		table, code, _ := strings.Cut(use, " ")
		if granted[table] == "" && !old[table] {
			t.Errorf("%s uses %s, which has no area in system_areas.txt: a store's own connection is refused there", code, table)
		}
		if granted[table] != "" && !listed[use] {
			t.Errorf("%s uses %s, which system_areas.txt does not list: a tenant's rows are for code under its scope (dbbackend.ScopedTx); list only what the platform needs, or a change inside an area that has not moved", code, table)
		}
	}
	for use := range listed {
		if !used[use] {
			t.Errorf("system_areas.txt lists %q, which no longer uses it: remove it", use)
		}
	}
	if len(listed) < 100 {
		t.Fatalf("only %d uses listed: the scan or the list is broken", len(listed))
	}
}

// scanFixed returns "<table> <package>.<function, constant or variable>" for every
// declaration in internal/ whose SQL names a table of 08_fixed.sql.
func scanFixed(t *testing.T) map[string]bool {
	t.Helper()
	b, err := sqlFiles.ReadFile("sql/08_fixed.sql")
	if err != nil {
		t.Fatal(err)
	}
	byName, tables := map[string][]string{}, map[string]bool{}
	for _, m := range fixedTable.FindAllStringSubmatch(string(b), -1) {
		tables[m[1]+"."+m[2]] = true
		byName[m[2]] = append(byName[m[2]], m[1]+"."+m[2])
	}
	found := map[string]bool{}
	scan := func(pkg, where string, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			if q := storeSchemas[pkg] + "." + s; tables[q] && strings.HasSuffix(where, "TablesV3") {
				found[q+" "+where] = true
			}
			if !sqlVerb.MatchString(s) || strings.Contains(s, "CREATE TABLE") {
				return true
			}
			for _, m := range sqlTable.FindAllStringSubmatch(s, -1) {
				q := m[2] + "." + m[3]
				if m[2] == "" {
					q = storeSchemas[pkg] + "." + m[3]
				}
				if at := byName[m[3]]; m[2] == "" && !tables[q] && len(at) > 0 && !strings.HasPrefix(m[1], ",") {
					if q = at[0]; len(at) > 1 {
						if q = elsewhere[m[3]]; q == "" {
							t.Errorf("%s.%s names %s, a table of %v: write its schema", pkg, where, m[3], at)
						}
					}
				}
				if tables[q] {
					found[q+" "+where] = true
				}
			}
			return true
		})
	}
	if err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), "sharedv2") || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(d.Name(), "shared") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		pkg := f.Name.Name
		for _, decl := range f.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				where := pkg + "."
				if decl.Recv != nil {
					recv := decl.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					if id, ok := recv.(*ast.Ident); ok {
						where += id.Name + "."
					}
				}
				scan(pkg, where+decl.Name.Name, decl)
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for i, name := range v.Names {
							if i < len(v.Values) {
								scan(pkg, pkg+"."+name.Name, v.Values[i])
							}
						}
					}
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}

// TestReleaseIsNumbered: provisioning refuses a database of a newer release by this number.
func TestReleaseIsNumbered(t *testing.T) {
	release, err := Release()
	if err != nil {
		t.Fatal(err)
	}
	if _, pinned, _ := strings.Cut(strings.TrimSpace(releaseLine), " "); pinned != release {
		t.Fatalf("the shared layout's definitions changed: write the next number and %s into release.txt", release)
	}
}
