package api

import (
	"net/http"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/captcha"
)

// buildContentSecurityPolicy returns the app-wide CSP for the CAPTCHA provider
// this instance is actually running.
//
// This is the second line of defense for the riskiest thing the app does —
// rendering sender-controlled HTML email — so a DOMPurify bypass still lands
// on a page that cannot run injected script. Every allowance is tied to a
// concrete feature, and third-party origins are emitted ONLY for the provider
// actually configured: jsDelivr serves arbitrary npm and GitHub content, so
// naming it unconditionally would hand script execution on this origin to
// anything publishable there, on installs that never enabled the widget.
//
//   - challenges.cloudflare.com (script + frame): Turnstile
//   - cdn.jsdelivr.net (script + connect), 'wasm-unsafe-eval', blob: workers:
//     the Friendly Captcha widget and its WASM proof-of-work
//   - the self-hosted 'pow' provider needs nothing: same-origin fetch plus
//     crypto.subtle. Pinned by TestCSPAddsNothingForSelfHostedPoW.
//   - no font or stylesheet origin at all: Space Grotesk and IBM Plex Mono are
//     served from this origin out of the Vite bundle. fonts.googleapis.com and
//     fonts.gstatic.com used to be named here, which meant every session
//     disclosed its IP and User-Agent to Google before login. Do not put them
//     back — TestCSPNamesNoThirdPartyFontOrigin fails if you do.
//   - style-src 'unsafe-inline': the Quill compose editor's inline style
//     attributes, and the allowlisted ones a message keeps inside its own
//     sandboxed frame (emailCss.ts). That frame adds a narrower policy of its
//     own, EmailBodyFrame.tsx frameCsp.
//   - img-src/media-src https: http: data:: remote email content, shown only
//     after the user opts in per message
//   - driveOrigin (connect): the paired KyDrive, which compose uploads to
//     with a ticket; named only while paired (docs/KYDRIVE.md)
//
// Never add 'unsafe-inline'/'unsafe-eval' to script-src, or a wildcard script
// or connect source.
func buildContentSecurityPolicy(provider captcha.Provider, driveOrigin string) string {
	scriptSrc := []string{"'self'"}
	connectSrc := []string{"'self'"}
	if driveOrigin != "" {
		connectSrc = append(connectSrc, driveOrigin)
	}
	workerSrc := []string{"'self'"}
	var frameSrc []string

	switch provider {
	case captcha.ProviderTurnstile:
		scriptSrc = append(scriptSrc, "https://challenges.cloudflare.com")
		frameSrc = append(frameSrc, "https://challenges.cloudflare.com")
	case captcha.ProviderFriendly:
		// 'wasm-unsafe-eval' and the blob: worker are the widget's WASM
		// proof-of-work; they are not needed by anything else here.
		scriptSrc = append(scriptSrc, "'wasm-unsafe-eval'", "https://cdn.jsdelivr.net")
		connectSrc = append(connectSrc, "https://cdn.jsdelivr.net")
		workerSrc = append(workerSrc, "blob:")
	}

	directives := []string{
		"default-src 'self'",
		"script-src " + strings.Join(scriptSrc, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: https: http:",
		"media-src 'self' data: https: http:",
		"font-src 'self' data:",
		"connect-src " + strings.Join(connectSrc, " "),
	}
	if len(frameSrc) > 0 {
		directives = append(directives, "frame-src "+strings.Join(frameSrc, " "))
	}
	directives = append(directives,
		"worker-src "+strings.Join(workerSrc, " "),
		"object-src 'none'",
		"frame-ancestors 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	)
	return strings.Join(directives, "; ")
}

// permissionsPolicy denies the powerful features this app never uses.
//
// An empty allowlist is a denial, and it applies to embedded content too — so a
// sender's HTML that survives DOMPurify still cannot reach for the camera,
// microphone or location from inside EmailBodyFrame. Nothing here is a
// capability the app wants: it composes and reads mail.
const permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), display-capture=(), " +
	"encrypted-media=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), " +
	"midi=(), payment=(), usb=(), xr-spatial-tracking=()"

// withSecurityHeaders stamps defense-in-depth headers on every response the
// server produces — API JSON, frontend assets, attachment downloads, the
// CardDAV surface, and the unauthenticated pickup page alike. HSTS is only
// meaningful (and only safe to assert) once the request demonstrably arrived
// over TLS, so it keys off isRequestSecure rather than being unconditional.
//
// Cross-Origin-Opener-Policy matters more here than in a typical app: for a
// client-protected account this origin holds an UNLOCKED OpenPGP private key in
// module memory (lib/keyVault.ts). same-origin severs window.opener for anything
// this page opens or is opened by, which is the link EmailBodyFrame's
// allow-popups-to-escape-sandbox plus <base target="_blank"> otherwise creates
// for every link in every message.
//
// Cross-Origin-Embedder-Policy is deliberately NOT set. require-corp would give
// full cross-origin isolation, and it would also break every third-party
// subresource the CSP allows on purpose — the Turnstile frame and the Friendly
// Captcha WASM bundle from jsDelivr. (Google Fonts was on that list until the
// fonts moved into the bundle, so an install running the self-hosted 'pow'
// provider now loads nothing cross-origin at all.) Buying isolation by breaking
// the CAPTCHA that guards the login form is the wrong trade; revisit if those
// origins ever serve CORP headers.
//
// While KyDrive is paired COOP is same-origin-allow-popups instead: compose's
// KyDrive picker is a popup that answers through window.opener.postMessage
// (docs/KYDRIVE.md "Picker"), which same-origin severs. Being opened by
// another origin still severs, and the links this app opens carry noopener
// (emailHtml.ts overwrites target and rel on every <a> and <area>, SVG's
// included; step-up nulls its popup's opener), so only the picker keeps a
// handle on this window.
func withSecurityHeaders(next http.Handler, policy func() string, driveOrigin func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy())
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", permissionsPolicy)
		if driveOrigin() != "" {
			h.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
		} else {
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
		}
		if isRequestSecure(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// contentSecurityPolicy is the policy for this instance's CAPTCHA provider
// and paired KyDrive, which can change at run time.
func (s *Server) contentSecurityPolicy() string {
	return buildContentSecurityPolicy(s.captchaProvider, s.kydrive.Origin())
}

// appShellPolicy adds 'wasm-unsafe-eval' to script-src for the app shell
// document only: the browser's OpenPGP engine is gopenpgp compiled to
// WebAssembly (frontend/src/lib/pgpEngineWasm.ts), and compiling it needs
// that source. It allows WebAssembly compilation and nothing else; it never
// becomes 'unsafe-eval'. Every other response keeps the base policy.
//
// handleFrontend sets it itself: withDeadline gives handlers a fresh header
// map, so the middleware's policy is not there to edit, and this one replaces
// it when the buffered headers are copied out.
func appShellPolicy(policy string) string {
	directives := strings.Split(policy, "; ")
	for i, d := range directives {
		if strings.HasPrefix(d, "script-src ") && !strings.Contains(d, "'wasm-unsafe-eval'") {
			directives[i] = d + " 'wasm-unsafe-eval'"
		}
	}
	return strings.Join(directives, "; ")
}
