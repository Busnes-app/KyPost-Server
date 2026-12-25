package api

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

const (
	ssoBrowserMode  = "web:"
	ssoRecentCookie = "__Host-kypost_sso_recent"
)

func (s *Server) ssoLoginDomains(ctx context.Context, settings sso.SSOSettings) []string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !settings.KySignOn {
		if ok, _ := s.detectKySignOn(ctx, settings); !ok {
			return nil
		}
	}
	domains, err := settings.SuiteEmailDomains(ctx)
	if err != nil {
		return nil
	}
	return domains
}

func (s *Server) handleSSOLoginRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.ssoStartLimited(w, r, "sso-route") {
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	domains := s.ssoLoginDomains(r.Context(), settings)
	method := "password"
	if ssoroute.Decide(strings.TrimSpace(req.Email), domains) == ssoroute.SSO {
		method = "sso"
	}
	writeJSON(w, http.StatusOK, map[string]any{"method": method, "manualSSO": len(domains) == 0})
}

func validSSOReturn(raw string) bool {
	if _, ok := ssoroute.SafeReturnPath(raw); !ok {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	// Auth endpoints can re-enter OIDC even after successful sign-in.
	p := strings.ToLower(path.Clean(u.Path)) + "/"
	return !strings.HasPrefix(p, "/login/") && !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/auth/")
}

func (s *Server) ssoLoopKey() []byte {
	if s.pairingSecret == "" {
		return nil
	}
	// Derive a separate purpose key from the installation secret shared by replicas.
	mac := hmac.New(sha256.New, []byte(s.pairingSecret))
	_, _ = mac.Write([]byte("kypost:sso-loop:v1"))
	return mac.Sum(nil)
}

func writeSSOLoopCookie(w http.ResponseWriter, marker string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: ssoRecentCookie, Value: marker, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func browserSSOReturn(mode string) (string, bool) {
	encoded, ok := strings.CutPrefix(mode, ssoBrowserMode)
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || !validSSOReturn(string(raw)) {
		return "/read", true
	}
	return string(raw), true
}

// Turn browser sign-in failures into a stopped login screen, without changing
// the status/body contract for direct clients, linking or action step-up.
func ssoBrowserWriter(w http.ResponseWriter, r *http.Request, returnTo string) http.ResponseWriter {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	return &ssoBrowserResponse{ResponseWriter: w, request: r, returnTo: returnTo}
}

type ssoBrowserResponse struct {
	http.ResponseWriter
	request  *http.Request
	returnTo string
	reason   string // what the page says; empty is only that it did not complete
	failed   bool
}

// writeNoMailbox refuses the sign-in of somebody who has no mailbox here: none was assigned to
// them, or it is still being set up. A phone reads the code, a browser gets the page that says so.
func writeNoMailbox(w http.ResponseWriter) {
	if b, ok := w.(*ssoBrowserResponse); ok {
		b.reason = "no_mailbox"
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"code": "no_mailbox", "error": "This account has no mailbox yet. Your administrator can add one. If they have just done so, wait a minute and sign in again."})
}

func (w *ssoBrowserResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *ssoBrowserResponse) WriteHeader(status int) {
	if status < http.StatusBadRequest {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.failed = true
	params := url.Values{"ssoError": {cmp.Or(w.reason, "1")}, "returnTo": {w.returnTo}}
	http.Redirect(w.ResponseWriter, w.request, "/login?"+params.Encode(), http.StatusSeeOther)
}

func (w *ssoBrowserResponse) Write(p []byte) (int, error) {
	if w.failed {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
