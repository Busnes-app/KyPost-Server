// What the server is willing to believe about an inbound request: whether
// X-Forwarded-* may be trusted at all (proxyHeadersTrusted), and the three
// answers that depend on it — the caller's IP for lockout keying and logging,
// the externally-reachable base URL, and whether the connection was really TLS
// (which decides the session cookie's Secure flag).
//
// Collected here because every one of these is a trust decision and clientIP in
// particular is a lockout key. Scattered through a 4,500-line file, the
// left-most vs right-most X-Forwarded-For hop question gets answered twice,
// differently. All three now go through lastForwardedValue.
package api

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// trustedProxyNets are the peers whose forwarded headers may be believed, and
// clientIPHeader the one header clientIP reads from them. Empty trusts nothing.
// Set once at startup by SetTrustedProxies.
var (
	trustedProxyNets []*net.IPNet
	clientIPHeader   = "X-Forwarded-For"
)

// SetTrustedProxies applies TRUSTED_PROXY_CIDRS and TRUSTED_PROXY_HEADER.
// Startup-only, before any request goroutine.
func SetTrustedProxies(p config.TrustedProxies) {
	trustedProxyNets, clientIPHeader = p.Nets, p.Header
}

// proxyHeadersTrusted reports whether r's X-Forwarded-* headers may be believed,
// which is true only when the request's own peer address is inside
// trustedProxyNets — the one thing about a request a client cannot forge.
func proxyHeadersTrusted(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return isTrustedProxy(host)
}

// isTrustedProxy reports whether addr is inside trustedProxyNets.
func isTrustedProxy(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, n := range trustedProxyNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// lastForwardedValue returns the RIGHT-most value of a comma-separated
// X-Forwarded-* header, or "" if absent.
//
// Right-most, always, for every one of these headers. An appending proxy
// (nginx's $proxy_add_x_forwarded_for) turns a client-sent "a" into
// "a, <realip>", so the left-most element is whatever the client chose to
// prepend and the right-most is what the nearest trusted hop actually observed.
// Reading the left-most for the scheme while reading the right-most for the
// address is how the session cookie's Secure flag ended up decided by a
// client-supplied value.
//
// Every header line counts: a proxy that adds its own line after the client's
// would otherwise leave the client's value first. The client address walks the
// chain instead (forwardedClient).
func lastForwardedValue(r *http.Request, header string) string {
	raw := strings.Join(r.Header.Values(header), ",")
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	parts := strings.Split(raw, ",")
	return strings.TrimSpace(parts[len(parts)-1])
}

// forwardedClient is the right-most address in the forwarded chain that is not
// a trusted proxy: the client the outermost trusted hop saw, behind a chain such
// as a TLS edge then the replicas' HAProxy. Values left of it are the client's
// own. "" when a value does not parse or every hop is trusted (the peer is used).
func forwardedClient(r *http.Request, header string) string {
	parts := strings.Split(strings.Join(r.Header.Values(header), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := parseClientAddr(strings.TrimSpace(parts[i]))
		if ip == "" {
			return ""
		}
		if !isTrustedProxy(ip) {
			return ip
		}
	}
	return ""
}

// There is deliberately no externalBaseURL here. Every URL this server hands
// out — pickup links, PGP QR key exchange, native and desktop pairing — carries
// a bearer credential to the address it names, and the only address a request
// can offer is one the caller chose: an untrusted peer's Host header, or a
// trusted proxy's X-Forwarded-Host. Deriving a credential's destination from
// either lets whoever picked that hostname receive the credential. SERVER_BASE_URL
// is the operator's own statement of the address, and it is the only source:
// see pickupBaseURL and pairingBaseURL in pickup_handlers.go.

// clientIP is the caller's address: from clientIPHeader when the peer is a
// trusted proxy, else the peer itself. The other header is never read, since a
// proxy passes unknown headers through from the client. Lockout callers must
// use limiterAddr instead.
func clientIP(r *http.Request) string {
	if proxyHeadersTrusted(r) {
		if ip := forwardedClient(r, clientIPHeader); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

// limiterAddr is the client's part of every per-address lockout and rate-limit key: the
// ky-primitives iphash bucket token of clientIP (IPv4 as is, IPv6 by its /64) under this
// server's in-memory key, which rotates every 24 hours. No raw address, and no plain hash
// of one, reaches a limiter map or the shared security_windows table: a SHA-256 of an
// IPv4 address is reversed by hashing all 2^32 of them.
//
// Every key in this package is a budget of N attempts per window, which bounds an
// attacker only if acquiring the next key costs something. For IPv4 it does; for IPv6 it
// costs nothing — the smallest allocation a residential ISP hands out is a /64, so one
// visitor holds 2^64 addresses and SLAAC privacy extensions already rotate through them.
// /64 and not /56 or /48: a /64 is the one length guaranteed to belong to a single
// subscriber (RFC 6177); a /48 key puts unrelated people in one bucket.
//
// ponytail: each replica hashes under its own key, so on PostgreSQL every per-address
// window (and every account+address window) binds per replica: N replicas give an address
// N× its budget, and a key rotation starts fresh windows. Address-free limits (the
// instance login budget, per-account lockouts, office budgets) stay shared. Upgrade path:
// a replica-shared ephemeral key that is never written down.
//
// Deliberately NOT applied where the caller's real address is wanted in memory: the MFA
// push's ipAddress, /api/status's clientIp, the address handed to a CAPTCHA provider, the
// proof-of-work challenge binding and office-network matching.
//
// The hasher lives as long as the server: NewServer builds it and Shutdown closes it only
// after the HTTP server has drained, and net/http always sets RemoteAddr to an address.
// So unknownLimiterAddr is reached only by a handler still running past a Shutdown
// deadline, or by a hand-built test Server. It fails closed and visibly: one shared,
// non-empty key (stricter, never a bypass; "" would skip lockout refunds) and one log
// line, never the raw address.
//
// Availability caveat: while it is in use, every address shares that one key, so 50 failed
// sign-ins from anyone lock every address out of password sign-in (and the other per-address
// windows fill as one) until the window passes. That is accepted because it only happens in
// a process that is shutting down; the log line names it if it ever shows up elsewhere.
func (s *Server) limiterAddr(r *http.Request) string {
	if s.ipHasher != nil {
		if token := s.ipHasher.HashBucket(clientIP(r)); token != "" {
			return token
		}
	}
	if s.logger != nil {
		unknownLimiterAddrOnce.Do(func() {
			s.logger.Error("limiter: no address token (hasher closed or missing); per-address limits share one bucket")
		})
	}
	return unknownLimiterAddr
}

const unknownLimiterAddr = "iph_unknown"

var unknownLimiterAddrOnce sync.Once

// parseClientAddr normalizes a proxy-supplied address, returning "" if it is not
// one.
//
// Validated rather than passed through, because the result becomes a lockout map
// key: an unvalidated header lets a misconfigured or buggy proxy turn "unknown",
// an empty element from a trailing comma, or arbitrary text into keys —
// unbounded cardinality in a table this codebase works to keep bounded.
//
// Accepts a bare IP and an ip:port pair, because proxies in the wild send both.
func parseClientAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
			return ip.String()
		}
	}
	return ""
}

// isRequestSecure reports whether r was received over HTTPS, either
// directly or (per X-Forwarded-Proto) via a TLS-terminating reverse proxy.
// Used to decide whether the session cookie can carry the Secure attribute
// without breaking plain-HTTP local/dev deployments.
func isRequestSecure(r *http.Request) bool {
	if proxyHeadersTrusted(r) {
		if proto := lastForwardedValue(r, "X-Forwarded-Proto"); proto != "" {
			return strings.EqualFold(proto, "https")
		}
	}
	if r.TLS != nil {
		return true
	}
	// SERVER_BASE_URL is the operator's own statement of the scheme users reach them
	// on, and is already trusted to mint pickup and pairing links. With TLS
	// terminated at a proxy and TRUSTED_PROXY_CIDRS unset, this predicate is
	// otherwise false, so the session cookie and the CSRF double-submit value both
	// ship without Secure and no HSTS is sent. Users on https cannot be locked out
	// by honouring it: their browser is already on TLS.
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(os.Getenv("SERVER_BASE_URL"))), "https://")
}

// uploadReadDeadline is how long a request that carries a multi-megabyte body
// gets to finish sending it.
const uploadReadDeadline = 10 * time.Minute

// withUploadDeadline extends this request's read deadline past the server-wide
// ReadTimeout, for the routes that accept a real upload.
//
// http.Server's ReadTimeout covers the entire request including the body, so one
// global value has to serve both a 200-byte login and a 25 MiB attachment. At
// 60 s a 25 MiB body needs a sustained 3.5 Mbit/s upload, which residential DSL
// and mobile networks do not provide, so large attachments failed with a
// connection reset the frontend could not tell from a network blip. Raising the
// global value would hand every other route the same generosity, and those
// routes are exactly where a dribbling body should be cut off.
//
// Only the READ deadline moves. WriteTimeout (10 min) already covers the
// response and ReadHeaderTimeout (10 s) is unaffected, so header slowloris is
// still refused on these routes.
func withUploadDeadline(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Ignored on purpose: a failure here means the connection does not
		// support deadlines (a test's in-memory pipe, say), and the caller's
		// upload is not less valid because the deadline could not be moved.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(uploadReadDeadline))
		next(w, r)
	}
}

// warnOnRetiredProxyEnv complains loudly if the operator still has the retired
// TRUST_PROXY_HEADERS set without configuring its replacement. Ignoring it
// silently would be a security regression delivered by an upgrade: the operator
// believes forwarded headers are trusted, so believes their session cookies
// carry Secure and their lockouts key off the real caller.
func warnOnRetiredProxyEnv(logger *logging.Logger) {
	if logger == nil {
		return
	}
	if strings.TrimSpace(os.Getenv("TRUST_PROXY_HEADERS")) == "" {
		return
	}
	if len(trustedProxyNets) > 0 {
		logger.Info("TRUST_PROXY_HEADERS is retired and ignored; TRUSTED_PROXY_CIDRS is configured, which is what now controls proxy trust")
		return
	}
	logger.Error("TRUST_PROXY_HEADERS is set but is RETIRED and ignored, and TRUSTED_PROXY_CIDRS is empty: " +
		"forwarded headers are NOT being trusted. Session cookies will not be marked Secure and the login and " +
		"device lockouts are keying off your proxy's address instead of the caller's. " +
		"Set TRUSTED_PROXY_CIDRS to your reverse proxy's address (see docs/Reverse_Proxy_Networking.md) to restore the previous behaviour.")
}

// unusedProxyHeaderWarning fires warnOnUnusedProxyHeaders' message at most once
// per process. This is a standing misconfiguration, not an event: repeating it on
// every request would bury the log it is trying to be found in.
var unusedProxyHeaderWarning, proxySelfHeaderWarning sync.Once

// warnOnUnusedProxyHeaders complains, once, when requests demonstrably arrive
// through a proxy whose forwarding headers this server is discarding.
//
// warnOnRetiredProxyEnv above covers the operator who upgraded from
// TRUST_PROXY_HEADERS. This covers the far more common case: a fresh deployment
// that puts Cloudflare or nginx in front and never sets TRUSTED_PROXY_CIDRS,
// because nothing asks them to. Failing closed is right, but failing closed
// silently means clientIP returns the proxy's address for every caller — not
// merely wrong but CONSTANT, collapsing every control keyed on it into one
// shared bucket.
//
// The trigger is a forwarding header present while trust is unconfigured, which
// is unambiguous: something upstream is telling us who the caller is and we are
// throwing it away. A directly-exposed server sees no such header and stays
// quiet.
func (s *Server) warnOnUnusedProxyHeaders(r *http.Request) {
	if s.logger == nil {
		return
	}
	if len(trustedProxyNets) != 0 {
		// The selected header is missing or names a proxy (e.g. cloudflared's own
		// appended X-Forwarded-For hop): every caller shares that one key.
		if proxyHeadersTrusted(r) && isTrustedProxy(clientIP(r)) {
			proxySelfHeaderWarning.Do(func() {
				s.logger.Error("TRUSTED_PROXY_HEADER is missing or names a trusted proxy's own address, so every caller "+
					"shares one lockout key. Behind cloudflared set TRUSTED_PROXY_HEADER=cf-connecting-ip; see "+
					"docs/Reverse_Proxy_Networking.md.",
					"header", clientIPHeader, "ip_hash", s.hashIP(clientIP(r)))
			})
		}
		return
	}
	header := "CF-Connecting-IP"
	forwarded := parseClientAddr(r.Header.Get(header))
	if forwarded == "" {
		header = "X-Forwarded-For"
		forwarded = parseClientAddr(lastForwardedValue(r, header))
	}
	if forwarded == "" {
		return
	}
	unusedProxyHeaderWarning.Do(func() {
		s.logger.Error("TRUSTED_PROXY_CIDRS is empty but requests are arriving with forwarding headers, so they "+
			"are being ignored: every caller is being keyed as the proxy's own address. The login, "+
			"device and proof-of-work lockouts and the WKD rate limit therefore share ONE bucket for all "+
			"callers (enough failures from anyone locks out everyone), and the MFA sign-in approval push "+
			"reports the proxy's address rather than the person signing in. Set TRUSTED_PROXY_CIDRS to your "+
			"proxy's address, and narrow KYPOST_BIND so the port cannot be reached around it.",
			"ip_hash", s.hashIP(clientIP(r)),
			"header", header)
	})
}
