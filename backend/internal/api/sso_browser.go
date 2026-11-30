package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

const (
	ssoBrowserMode  = "web:"
	ssoRecentCookie = "kypost_sso_recent"
)

func validSSOEmail(email string) bool {
	if len(email) > 254 {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email
}

func (s *Server) handleSSOLoginRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.ssoRateLimited(w, r) {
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
	email := strings.TrimSpace(req.Email)
	if !validSSOEmail(email) {
		http.Error(w, "enter a valid email address", http.StatusBadRequest)
		return
	}

	// Older settings may not have a recorded provider capability. Generic OIDC
	// still supports manual SSO, but does not supply a suite domain policy.
	kySignOn := settings.KySignOn
	if !kySignOn {
		var err error
		kySignOn, err = s.detectKySignOn(r.Context(), settings)
		if err != nil {
			writeUnavailable(w)
			return
		}
	}
	method := "password"
	if kySignOn {
		domains, err := settings.SuiteEmailDomains(r.Context())
		if err != nil {
			writeUnavailable(w)
			return
		}
		if slices.Contains(domains, sso.AddressDomain(email)) {
			method = "sso"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"method": method, "manualSSO": !kySignOn})
}

func validSSOReturn(raw string) bool {
	if len(raw) > 1536 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host != "" || u.IsAbs() || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\x00\t\r\n") {
		return false
	}
	// An auth endpoint is not a landing page: it could re-enter OIDC even
	// after a successful sign-in. Check the normalized, decoded path.
	p := strings.ToLower(path.Clean(u.Path)) + "/"
	return !strings.HasPrefix(p, "/login/") && !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/auth/")
}

func setRecentSSORedirect(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: ssoRecentCookie, Value: "1", Path: "/api/auth/oidc/login", MaxAge: 30,
		HttpOnly: true, Secure: isRequestSecure(r), SameSite: http.SameSiteLaxMode,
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
	failed   bool
}

func (w *ssoBrowserResponse) WriteHeader(status int) {
	if status < http.StatusBadRequest {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.failed = true
	params := url.Values{"ssoError": {"1"}, "returnTo": {w.returnTo}}
	http.Redirect(w.ResponseWriter, w.request, "/login?"+params.Encode(), http.StatusSeeOther)
}

func (w *ssoBrowserResponse) Write(p []byte) (int, error) {
	if w.failed {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
