package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// A role change keeps paired devices and CardDAV (cleanUpCredentials). That is
// sound only while no route they reach asks for the administrator role or gives an
// administrator more, which the tests here walk the route table to prove.

// deviceMarkers are the wrappers whose routes accept a paired device's credential.
var deviceMarkers = map[string]bool{"withMailAuth": true, "withDeviceAuth": true, "withNativeBookMember": true}

// deviceRoleChecks is every function a device route reaches that looks at the
// administrator role, and why it gives an administrator nothing more. A new one
// fails the test until it is read and listed.
var deviceRoleChecks = map[string]string{
	"withNativeBookMember": "refuses an administrator the contact book",
	"driveUser":            "refuses a native administrator identity KyDrive",
	"chatUser":             "refuses a native administrator identity chat",
	"handleOutOfOffice":    "refuses a native administrator identity automatic replies",
	"noMailboxReason":      "says why there is no mailbox: administrators get none",
}

type tableRoute struct {
	method, path string
	device       bool
	handlers     []string // the functions named in the registration, wrappers included
}

func routeTable(t *testing.T) []tableRoute {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []tableRoute
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		method, path, found := strings.Cut(strings.Trim(lit.Value, "`\""), " ")
		if !found {
			method, path = "", method
		}
		r := tableRoute{method: method, path: path}
		ast.Inspect(call.Args[1], func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				r.device = r.device || deviceMarkers[id.Name]
				r.handlers = append(r.handlers, id.Name)
			}
			return true
		})
		out = append(out, r)
		return true
	})
	if len(out) < 100 {
		t.Fatalf("read only %d routes; the route table moved", len(out))
	}
	return out
}

func onServer(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List[0].Names) == 0 {
		return false
	}
	star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "Server"
}

// TestDeviceRoutesLookAtNoAdminRole follows every device route through the
// functions of this package it can reach and fails on one that mentions RoleAdmin
// or isStaff and is not in deviceRoleChecks. A function is reached when a body
// names it: a plain function by its name, a Server method through the receiver or a
// variable or field that holds the server (s, srv), another type's method by name.
func TestDeviceRoutesLookAtNoAdminRole(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var decls []*ast.FuncDecl
	server, other, funcs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				decls = append(decls, fn)
				switch {
				case fn.Recv == nil:
					funcs[fn.Name.Name] = true
				case onServer(fn):
					server[fn.Name.Name] = true
				default:
					other[fn.Name.Name] = true
				}
			}
		}
	}
	calls, checks := map[string][]string{}, map[string]bool{}
	for _, fn := range decls {
		name := fn.Name.Name
		calls[name] = append(calls[name], "")
		selected := map[*ast.Ident]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				selected[x.Sel] = true
				checks[name] = checks[name] || x.Sel.Name == "RoleAdmin" || x.Sel.Name == "isStaff"
				holder, nested := x.X.(*ast.SelectorExpr)
				v, plain := x.X.(*ast.Ident)
				holds := nested && (holder.Sel.Name == "s" || holder.Sel.Name == "srv") ||
					plain && (v.Name == "srv" || v.Name == "server" || onServer(fn) && v.Name == fn.Recv.List[0].Names[0].Name)
				if holds && server[x.Sel.Name] || !holds && plain && other[x.Sel.Name] && !server[x.Sel.Name] {
					calls[name] = append(calls[name], x.Sel.Name)
				}
			case *ast.Ident:
				if !selected[x] && funcs[x.Name] {
					calls[name] = append(calls[name], x.Name)
				}
			}
			return true
		})
	}
	devices, reached := 0, map[string]string{}
	for _, r := range routeTable(t) {
		if !r.device {
			continue
		}
		devices++
		for _, h := range r.handlers {
			if adminRouteClasses[h] != "" || h == "withAdmin" || h == "withAdminStepUp" {
				t.Errorf("%s %s accepts a device credential and is gated by %s", r.method, r.path, h)
			}
		}
		seen, queue := map[string]bool{}, slices.Clone(r.handlers)
		for len(queue) > 0 {
			fn := queue[0]
			queue = queue[1:]
			// currentUser is the session half of withMailAuth: no device passes it.
			if seen[fn] || calls[fn] == nil || fn == "currentUser" {
				continue
			}
			seen[fn] = true
			if checks[fn] && reached[fn] == "" {
				reached[fn] = r.method + " " + r.path
			}
			queue = append(queue, calls[fn]...)
		}
	}
	if devices < 40 {
		t.Fatalf("found only %d device routes", devices)
	}
	names := make([]string, 0, len(reached))
	for fn := range reached {
		names = append(names, fn)
	}
	sort.Strings(names)
	for _, fn := range names {
		if deviceRoleChecks[fn] == "" {
			t.Errorf("%s looks at the administrator role and a device reaches it through %s", fn, reached[fn])
		}
	}
	for fn := range deviceRoleChecks {
		if reached[fn] == "" {
			t.Errorf("deviceRoleChecks lists %s, which no device route reaches any more", fn)
		}
	}
}

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// TestAdministratorsDeviceGetsNothingMore presents one device to the running
// server, first while its owner is a user, then as an administrator. Every route
// outside deviceMarkers refuses it both times, and no device route answers the
// administrator's device with success where it refused the user's.
func TestAdministratorsDeviceGetsNothingMore(t *testing.T) {
	srv := newTestServer(t)
	u, err := srv.users.Create(context.Background(), "device-owner", "device-owner-password", users.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	id, secret := pairNativeDevice(t, srv, u.ID, "walks-the-table")
	mux := srv.routes()
	ask := func(method, path string) int {
		req := httptest.NewRequest(method, pathParam.ReplaceAllString(path, "x"), strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		setDeviceHeaders(req, id, secret)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	ac, err := srv.resolveMailAuthContext(deviceRequest(id, secret))
	if err != nil || ac.UserID != u.ID {
		t.Fatalf("test setup: the device does not authenticate: %v", err)
	}
	type answer struct{ user, admin int }
	answers := map[string]*answer{}
	var routes []tableRoute
	for _, r := range routeTable(t) {
		// A device route is asked only with GET: the rest would change the account
		// under test, and they share the same authentication.
		if r.method == "" || r.device && r.method != http.MethodGet {
			continue
		}
		if !r.device && !slices.ContainsFunc(r.handlers, func(h string) bool {
			return h == "withAuth" || h == "withBookMember" || h == "withAdmin" || adminRouteClasses[h] != ""
		}) {
			continue // public, token, self and agent routes take no device
		}
		routes = append(routes, r)
	}
	for _, r := range routes {
		answers[r.method+" "+r.path] = &answer{user: ask(r.method, r.path)}
	}
	if _, err := srv.users.SetRole(u.ID, users.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if ac, err := srv.resolveMailAuthContext(deviceRequest(id, secret)); err != nil || ac.Role != "" {
		t.Fatalf("an administrator's device carries role %q (%v)", ac.Role, err)
	}
	gated := 0
	for _, r := range routes {
		key := r.method + " " + r.path
		a := answers[key]
		a.admin = ask(r.method, r.path)
		if !r.device {
			gated++
			for _, code := range []int{a.user, a.admin} {
				if code != http.StatusUnauthorized && code != http.StatusForbidden && code != http.StatusNotFound {
					t.Errorf("%s answered a device %d", key, code)
				}
			}
		} else if a.admin < 300 && a.user >= 400 {
			t.Errorf("%s: %d for a user's device, %d once its owner is an administrator", key, a.user, a.admin)
		}
	}
	if gated < 60 {
		t.Fatalf("asked only %d gated routes", gated)
	}
}
