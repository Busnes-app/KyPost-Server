package api

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Hosted keyring handoff (App Keyring Integration design, row 7). The browser holds the
// key; this server only records a single-use binding of the sign-in's coordinates, claims
// it once, and grants a 60-second allowance for the first key's two writes.

const (
	// keyringFlowTTL is the flow cookie's life for a keyring_pk sign-in: KyIdentity's
	// handoff TTL, longer than the 5-minute default.
	keyringFlowTTL = 10 * time.Minute
	// keyringEnvelopePrefix marks a keyring/1 envelope in the opaque wrapped fields.
	keyringEnvelopePrefix = "keyring/1:"
	initialKeyTTL         = keyringhandoff.BindingTTL
)

// keyringEnvelopeOK checks only the framing of a keyring/1 envelope (version byte, key
// version, nonce and tag); the server can never open it.
func keyringEnvelopeOK(e string) bool {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(e, keyringEnvelopePrefix))
	return strings.HasPrefix(e, keyringEnvelopePrefix) && err == nil && len(raw) >= 1+4+12+16 && raw[0] == 0x01
}

// keyringReturnOK is the same-origin relative path a keyring_pk flow may return to: #kh=
// follows any fragment-free Location, so an absolute, protocol-relative or backslash form
// would hand the key to another origin.
func keyringReturnOK(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) || strings.ContainsAny(raw, "\\#") {
		return false
	}
	for _, c := range raw {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return validSSOReturn(raw)
}

// keyringSessionToken returns the credential backing a keyring binding claim or initial
// key write: either a narrow native setup bearer token (withNativeSetupAuth) or the browser
// session cookie (rejecting kyp_setup_ cookies).
func keyringSessionToken(r *http.Request) (token string, native bool) {
	if tok, ok := nativeSetupTokenFromContext(r); ok {
		return tok, true
	}
	c, err := r.Cookie("kypost_session")
	if err != nil || c.Value == "" || strings.HasPrefix(c.Value, nativeSetupTokenPrefix) {
		return "", false
	}
	return c.Value, false
}

// handleKeyringBinding hands the signed-in browser or native setup token the sign-in
// coordinates its seed needs. One claim per sign-in: the row is cleared whether or not it
// is still fresh, so a replay or a late claim gets 404, and a fresh claim of a delivered
// handoff opens the allowance.
func (s *Server) handleKeyringBinding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, _ := keyringSessionToken(r)
	if token == "" {
		http.NotFound(w, r)
		return
	}
	if s.keyringBindingLimiter != nil {
		if ok, wait := s.keyringBindingLimiter.allow(sessionHash(token)); !ok {
			writeRetryAfterRateLimit(w, wait)
			return
		}
	}
	var binding *keyringhandoff.Binding
	claimed, err := s.changeSession(r.Context(), token, func(sess *Session) bool {
		binding = nil
		if sess.KeyringBinding == nil {
			return false
		}
		b, at, delivered := sess.KeyringBinding, sess.KeyringBindingAt, sess.KeyringDelivered
		sess.KeyringBinding, sess.KeyringBindingAt, sess.KeyringDelivered = nil, time.Time{}, false
		if time.Since(at) >= keyringhandoff.BindingTTL {
			return true // spent, not returned
		}
		binding = b
		if delivered && b.HandoffExpected {
			sess.InitialKeyUntil, sess.InitialKeyFP, sess.InitialKeyRev = time.Now().Add(initialKeyTTL), "", 0
		}
		return true
	})
	if err != nil {
		writeUnavailable(w)
		return
	}
	if !claimed || binding == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, binding)
}

// initialKeyWrite reports whether the session's allowance covers this write, so the usual
// step-up is skipped. Stage 0 is the v4 identity write, only for an account with no key;
// stage 1 is the v6 write, only against the fingerprint and revision stage 0 created. Both
// need keyring/1 envelopes, so the allowance never installs a password-wrapped or imported key.
func (s *Server) initialKeyWrite(r *http.Request, u users.User, stage int, source string, revision *uint64, envelopes ...string) bool {
	var sess Session
	var ok bool
	if tok, isNative := keyringSessionToken(r); isNative {
		var err error
		sess, ok, err = s.lookupSession(r.Context(), tok)
		ok = ok && err == nil && sess.NativeSetupOnly
	} else {
		sess, _, ok = s.sessionOf(r)
	}
	if !ok || !time.Now().Before(sess.InitialKeyUntil) || source == "imported" {
		return false
	}
	for _, e := range envelopes {
		if !keyringEnvelopeOK(e) {
			return false
		}
	}
	// Both stages need the client's expectedRevision to equal the revision just read: the store
	// re-checks it at the write, so "no key yet" holds at the moment of writing, not only when read.
	if revision == nil || *revision != u.PGPRevision {
		return false
	}
	if stage == 0 {
		return u.PGPFingerprint == "" && u.PGPPrivateKeyWrapped == ""
	}
	return sess.InitialKeyFP != "" && strings.EqualFold(u.PGPFingerprint, sess.InitialKeyFP) &&
		u.PGPRevision == sess.InitialKeyRev && u.PGPPublicKeyV6 == ""
}

// advanceInitialKey records the first write (bound to what it created) or, with
// done, spends the allowance. Best effort: a failure leaves a normal step-up.
func (s *Server) advanceInitialKey(r *http.Request, u users.User, done bool) {
	token, _ := keyringSessionToken(r)
	if token == "" {
		return
	}
	_, _ = s.changeSession(r.Context(), token, func(sess *Session) bool {
		if done {
			sess.InitialKeyUntil, sess.InitialKeyFP, sess.InitialKeyRev = time.Time{}, "", 0
		} else {
			sess.InitialKeyFP, sess.InitialKeyRev = u.PGPFingerprint, u.PGPRevision
		}
		return true
	})
}
