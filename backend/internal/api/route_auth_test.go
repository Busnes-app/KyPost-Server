package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// authMarkers is every wrapper that constitutes a declaration of a route's
// auth model — the real middlewares, plus the four no-op markers in
// route_auth_markers.go for the routes that authenticate some other way.
//
// Adding a name here exempts a route from the check below, so it needs a reason
// attached — it is not a way to green a failing test.
var authMarkers = map[string]bool{
	// Real middleware: rejects the request when the check fails.
	"withAuth":     true,
	"withMailAuth": true,
	// The admin route classes (tenancy_staff.go); a bare withAdmin route fails
	// TestEveryAdminRouteHasAClass.
	"withAdmin":         true,
	"withPlatformAdmin": true,
	"withOrgAdmin":      true,
	"withRefusedAdmin":  true,
	"withBookMember":    true,
	// Requires device-only mail auth, a delivered keyring and current subject/org membership.
	"withNativeBookMember": true,
	"withMCPAuth":          true,
	// Declarations that the handler is reached another way. See
	// route_auth_markers.go.
	"withPublicRoute": true,
	"withSelfAuth":    true,
	"withTokenAuth":   true,
	"withDeviceAuth":  true,
}

// TestEveryRouteDeclaresItsAuthModel reads the route table and fails on any
// route registered with a bare handler.
//
// It catches a forgotten wrapper on a new route. Across ~120 routes and five
// auth mechanisms, an unwrapped registration looks like the dozen that are
// unwrapped on purpose — /api/contacts/sync authenticates a paired device inside
// the handler, /pickup/{id} validates a signed token, /api/health is public.
//
// Reads the source rather than the mux: http.ServeMux gives no way to ask what a
// pattern resolves to, and a handler that has lost its wrapper is still a valid
// http.HandlerFunc at runtime.
func TestEveryRouteDeclaresItsAuthModel(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server.go: %v", err)
	}

	registrations := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle" {
			return true
		}
		if ident, ok := sel.X.(*ast.Ident); !ok || ident.Name != "mux" {
			return true
		}

		pattern := "<non-literal>"
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(lit.Value); err == nil {
				pattern = unquoted
			}
		}
		registrations++

		// Any marker anywhere in the handler expression counts, so nesting
		// order does not matter: withUploadDeadline(s.withMailAuth(h)) and
		// s.withMailAuth(withUploadDeadline(h)) are both fine.
		if !mentionsAuthMarker(call.Args[1]) {
			t.Errorf("route %q is registered with no auth marker.\n"+
				"Wrap it in the middleware that gates it (withAuth/withMailAuth/withAdmin/"+
				"withBookMember), or — if it authenticates another way — in the marker that "+
				"says so (withPublicRoute/withSelfAuth/withTokenAuth/withDeviceAuth). "+
				"See route_auth_markers.go.", pattern)
		}
		return true
	})

	// Guards against the check passing because it found no routes at all: a
	// refactor that moves registration out of server.go, or renames the mux
	// variable, would otherwise turn this into a no-op that reports success.
	if registrations < 100 {
		t.Fatalf("found only %d route registrations in server.go; the route table moved and this test is no longer looking at it", registrations)
	}
}

func mentionsAuthMarker(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok && authMarkers[ident.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

// markerRequiresCall maps each inert marker to the call its handler must
// actually make.
//
// TestEveryRouteDeclaresItsAuthModel above only asks whether one of eight names
// appears in the expression, so on its own the fastest way to green a forgotten
// withAuth is to type withPublicRoute instead — and a marker that lies launders
// "somebody forgot" into "documented decision".
//
// withPublicRoute is absent on purpose: "authenticates nothing" has no call to
// look for. It is constrained by publicRoutes below instead.
var markerRequiresCall = map[string][]string{
	// Resolves the acting user from a paired device's credentials.
	"withDeviceAuth": {"deviceAuthFromRequest"},
	// The whole credential is a signed token presented in the request — in the
	// URL for pickup/QR, in the body for native device registration (mints the
	// device) and native sign-on (mints a pairing token, precedes any session).
	"withTokenAuth": {"validatePairingToken", "consumeQRToken", "decodeAndVerifyPairingToken", "verifyNativeSignOnToken", "verifySyncEvent",
		// A KyPulse confirmation link: it calls decodeAndVerifyPairingToken.
		"kypulseLink",
		// The SES feedback endpoint: the SNS message signature (sesfeedback.Verifier).
		"VerifySNS", "verifyForwardReporter", "ProcessDirectFeedback"},
	// Inspects the session itself and answers differently when anonymous.
	"withSelfAuth": {"currentUser"},
}

// publicRoutes is every route allowed to carry withPublicRoute, with the reason
// it is reachable by an anonymous caller on the open internet.
//
// An allowlist because withPublicRoute is the one marker with nothing to verify
// against the handler, which makes it the path of least resistance for a route
// that lost its withAuth. Adding an entry is a second, deliberate edit with a
// written justification.
//
// The bar for adding one: the route returns nothing that is not already public,
// or the caller cannot have a session yet because obtaining one is what the
// route is for.
var publicRoutes = map[string]string{
	"GET /forwarding/confirm":                "static destination confirmation page; no account or challenge data and no state change",
	"POST /api/forwarding/confirm":           "destination may have no account; a one-use challenge authorizes verification only, not activation or a session",
	"GET /api/installer/network":             "anonymous edge self-check; only this request client IP, proxy trust and effective security scheme, no settings or account data",
	"POST /api/auth/login":                   "issues the session; by definition has none yet",
	"POST /api/notifications/review-pairing": "Play reviewer has no session; handler is disabled by default and verifies only the operator-named demo account or prefix",
	"GET /api/auth/captcha-config":           "tells an anonymous browser which CAPTCHA widget to render",
	"POST /api/auth/login-route":             "chooses a sign-in method before a session, from suite domain policy only",
	"POST /api/auth/oidc/login":              "same-origin browser start for an explicit SSO choice or retry; has no session yet",
	"GET /api/auth/sso-config":               "tells an anonymous browser whether SSO login is enabled",
	"GET /api/notifications/native/tls-pin":  "a device whose pinned leaf rotated has no trusted channel yet; returns only a signature over the relay's own served leaf, per-IP metered",
	"GET /api/auth/oidc/login":               "initiates OIDC authorization flow before user is authenticated",
	"POST /api/auth/oidc/backchannel-logout": "receives a signed logout token from the identity provider; the token is the credential",
	"GET /auth/sso/login":                    "alias for OIDC authorization flow initialization",
	"GET /api/auth/oidc/callback":            "redeems OIDC authorization code for a session",
	"GET /api/auth/oidc/wait":                "tells a browser that has no account yet whether signing in again is worth it; one of three words, only for the person a verified sign-in sealed into its cookie, names nobody and grants nothing",
	"POST /api/auth/native/oidc/start":       "starts hosted native Android or iPhone OIDC + keyring_pk authorization flow before any credential exists; per-prefix rate limited and quota-bounded",
	"POST /api/auth/native/oidc/exchange":    "exchanges hosted native Android or iPhone OIDC authorization code + PKCE verifier for a paired device credential and narrow setup token",
	"GET /auth/android/callback":             "fail-closed hosted fallback page when Android App Link verification did not intercept the redirect; clears #kh= and sets no session",
	"GET /auth/ios/callback":                 "the same fallback page for iPhones, when iOS did not hand the callback to the app",
	"GET /.well-known/assetlinks.json":       "publishes operator-configured Android Digital Asset Links JSON for App Link verification in hosted multi-tenant mode; 404 otherwise",
	"GET /auth/sso/callback":                 "alias for OIDC authorization code callback",
	"POST /api/calendar/itip/send":           "receives signed send requests from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/enrolled":            "receives signed enrollment notices from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/itip/sealed":         "receives signed sealed-send requests from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/recipients":          "receives signed questions about guests from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/itip/states":         "receives signed questions about calendar mail from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/booking/sealed":      "receives signed booking-mail requests from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/calendar/tasks/state":         "receives signed flagged-mail task state from the paired KyCalendar; the syncauth signature is the credential",
	"POST /api/suite/kypulse/alert":          "receives signed alert requests from the paired KyPulse; the syncauth signature is the credential",
	"GET /api/auth/login-params":             "pre-login KDF parameters; login_params.go covers why it cannot reveal account existence",
	"GET /api/auth/pow-challenge":            "issues the proof-of-work challenge required to attempt a login",
	"POST /api/auth/mfa/totp":                "second factor; the challenge id is the credential and no session exists until it passes",
	"POST /api/auth/mfa/recovery-code":       "as above, for the recovery-code branch",
	"POST /api/auth/mfa/push/poll":           "as above; polls the pending push approval by challenge id",
	"POST /api/auth/mfa/push/finish":         "as above; redeems an approved push challenge for a session, on the finishSecret the login response handed the browser (not the challenge id, which travels in the notification)",
	"/api/health":                            "liveness for orchestrators; health.Status carries no per-user data",
	"GET /healthz":                           "public suite monitor receives only a coarse service status",
	"GET /livez":                             "replica liveness for the proxy and orchestrator: one status word, never touches the database",
	"GET /readyz":                            "replica readiness for the proxy: one status word from a cached store ping",
	"GET /api/setup":                         "pre-login hint for a fresh install with no accounts to authenticate against",
	"GET /.well-known/openpgpkey/":           "Web Key Directory is public by protocol; any sender's client must fetch published keys uncredentialed",
	"GET /agent/skills/kypost/SKILL.md":      "the AI agent skill; the same text on every instance, no user or instance data",
	"/":                                      "SPA shell and static assets",

	"GET /.well-known/apple-app-site-association": "names the one Krotri Apple app that may receive this host's sign-in callback, in hosted multi-tenant mode; 404 otherwise",
}

// TestAuthMarkersMatchTheirHandlers checks that a route's declared auth model is
// the one its handler actually implements.
//
// Without it, route_auth_markers.go is documentation nothing checks, sitting on
// the security boundary of ~120 routes.
func TestAuthMarkersMatchTheirHandlers(t *testing.T) {
	handlers := packageFuncDecls(t)

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server.go: %v", err)
	}

	checked := 0
	forEachRoute(file, func(pattern string, handlerExpr ast.Expr) {
		marker := inertMarkerUsed(handlerExpr)
		if marker == "" {
			return
		}
		checked++

		if marker == "withPublicRoute" {
			if _, ok := publicRoutes[pattern]; !ok {
				t.Errorf("route %q is marked withPublicRoute but is not in publicRoutes.\n"+
					"withPublicRoute means ANY anonymous caller on the internet may reach this handler. "+
					"If that is intended, add the pattern to publicRoutes with the reason. If it is not, "+
					"this route is missing its real auth wrapper.", pattern)
			}
			return
		}

		wanted := markerRequiresCall[marker]
		if len(wanted) == 0 {
			return
		}
		name := handlerFuncName(handlerExpr)
		if name == "" {
			t.Errorf("route %q: could not identify the handler behind %s", pattern, marker)
			return
		}
		decl, ok := handlers[name]
		if !ok {
			t.Errorf("route %q: handler %s not found in this package", pattern, name)
			return
		}
		if !bodyCallsAny(decl, wanted) {
			t.Errorf("route %q is marked %s, but %s never calls any of %v.\n"+
				"The marker asserts the handler authenticates the caller itself. Either it does not "+
				"(in which case this route is unauthenticated and the marker is hiding it), or the "+
				"check moved and markerRequiresCall needs updating.",
				pattern, marker, name, wanted)
		}
	})

	if checked < 15 {
		t.Fatalf("only %d marked routes found; this test is no longer reading the route table", checked)
	}
}

// authPrimitives are the calls that constitute authenticating a caller. A
// handler that makes one of them is, by definition, not public.
var authPrimitives = map[string][]string{
	"verifySyncEvent":             {"withTokenAuth"},
	"deviceAuthFromRequest":       {"withDeviceAuth"},
	"validatePairingToken":        {"withTokenAuth"},
	"decodeAndVerifyPairingToken": {"withTokenAuth"},
	"kypulseLink":                 {"withTokenAuth"},
	"consumeQRToken":              {"withTokenAuth"},
	"verifyNativeSignOnToken":     {"withTokenAuth"},
}

// TestPublicRoutesDoNotAuthenticate is the check publicRoutes could not make for
// itself.
//
// The other three markers are verified against their handlers by
// markerRequiresCall. withPublicRoute has no such anchor — "authenticates
// nothing" has no call to look for — so its allowlist accepts a free-text
// reason and takes it at face value. POST /api/mfa/push/respond sat in it for
// exactly that reason, justified as authenticating "with the signed push nonce",
// a mechanism that does not exist anywhere in this codebase; the handler's first
// act is deviceAuthFromRequest. Nothing failed, because prose is not checkable.
//
// The negative IS checkable. A public handler must not call an auth primitive,
// and if it does, the route has a real auth model that the marker is hiding.
func TestPublicRoutesDoNotAuthenticate(t *testing.T) {
	handlers := packageFuncDecls(t)

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server.go: %v", err)
	}

	checked := 0
	forEachRoute(file, func(pattern string, handlerExpr ast.Expr) {
		if inertMarkerUsed(handlerExpr) != "withPublicRoute" {
			return
		}
		name := handlerFuncName(handlerExpr)
		decl, ok := handlers[name]
		if !ok {
			return // handleFrontend and friends; the marker check above covers naming
		}
		checked++
		for primitive, markers := range authPrimitives {
			if bodyCallsAny(decl, []string{primitive}) {
				t.Errorf("route %q is marked withPublicRoute, but %s calls %s.\n"+
					"A handler that authenticates its caller is not public, whatever the "+
					"publicRoutes reason says. Mark it %v instead and delete the publicRoutes entry.",
					pattern, name, primitive, markers)
			}
		}
	})

	if checked < 8 {
		t.Fatalf("only %d public handlers resolved; this test is no longer reading the route table", checked)
	}
}

// TestPublicRoutesAllowlistHasNoStaleEntries keeps publicRoutes from
// accumulating permissions for routes that no longer exist — a stale entry
// silently pre-approves the next route that reuses the pattern.
func TestPublicRoutesAllowlistHasNoStaleEntries(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server.go: %v", err)
	}
	live := map[string]bool{}
	forEachRoute(file, func(pattern string, handlerExpr ast.Expr) {
		if inertMarkerUsed(handlerExpr) == "withPublicRoute" {
			live[pattern] = true
		}
	})
	for pattern := range publicRoutes {
		if !live[pattern] {
			t.Errorf("publicRoutes has an entry for %q, which is no longer registered as a public route. "+
				"Remove it: a stale entry pre-approves whatever claims that pattern next.", pattern)
		}
	}
}

// forEachRoute calls fn for every mux registration in server.go.
func forEachRoute(file *ast.File, fn func(pattern string, handler ast.Expr)) {
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle" {
			return true
		}
		if ident, ok := sel.X.(*ast.Ident); !ok || ident.Name != "mux" {
			return true
		}
		pattern := "<non-literal>"
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(lit.Value); err == nil {
				pattern = unquoted
			}
		}
		fn(pattern, call.Args[1])
		return true
	})
}

// inertMarkerUsed returns the no-op marker wrapping this handler, or "" if the
// route is gated by a real middleware instead.
func inertMarkerUsed(expr ast.Expr) string {
	found := ""
	ast.Inspect(expr, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		switch ident.Name {
		case "withPublicRoute", "withSelfAuth", "withTokenAuth", "withDeviceAuth":
			found = ident.Name
			return false
		}
		return true
	})
	return found
}

// handlerFuncName pulls the s.handleX method name out of a route expression,
// through any number of wrappers.
func handlerFuncName(expr ast.Expr) string {
	name := ""
	ast.Inspect(expr, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && strings.HasPrefix(sel.Sel.Name, "handle") {
			name = sel.Sel.Name
			return false
		}
		return true
	})
	return name
}

// packageFuncDecls indexes every method declared in this package's non-test
// files by name, so a route's handler body can be inspected.
func packageFuncDecls(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	out := map[string]*ast.FuncDecl{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				out[fn.Name.Name] = fn
			}
		}
	}
	return out
}

// bodyCallsAny reports whether fn's body mentions any of the given identifiers.
func bodyCallsAny(fn *ast.FuncDecl, names []string) bool {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if want[node.Name] {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if want[node.Sel.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// TestAuthMarkersAreInert pins the property the no-op markers must keep: they
// declare, they do not gate. A marker that grew a check would be a second,
// invisible auth path that the route table claims is something else.
func TestAuthMarkersAreInert(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "route_auth_markers.go", nil, 0)
	if err != nil {
		t.Fatalf("parse route_auth_markers.go: %v", err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if len(fn.Body.List) != 1 {
			t.Errorf("%s has %d statements; the markers must stay no-ops that return their argument unchanged",
				fn.Name.Name, len(fn.Body.List))
			continue
		}
		ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			t.Errorf("%s does not consist of a single return statement", fn.Name.Name)
			continue
		}
		ident, ok := ret.Results[0].(*ast.Ident)
		if !ok || ident.Name != "next" {
			t.Errorf("%s returns something other than its `next` argument", fn.Name.Name)
		}
	}
}
