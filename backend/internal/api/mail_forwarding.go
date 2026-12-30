package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type forwardingConfirmation struct {
	key           [32]byte
	from          string
	send          func(ctx context.Context, owner, from, recipient string, raw []byte) error
	feedbackToken string
	feedback      func(context.Context, *ingress.Store, string, string, string, []byte) error
}

// UseForwardingRelay is set at startup only, for a dedicated self-hosted install.
func (s *Server) UseForwardingRelay(key [32]byte, from, token string, send func(context.Context, string, string, string, []byte) error,
	feedback func(context.Context, *ingress.Store, string, string, string, []byte) error) {
	s.forwardConfirmation = &forwardingConfirmation{key: key, from: from, send: send, feedbackToken: token, feedback: feedback}
}

func (s *Server) verifyForwardReporter(r *http.Request) bool {
	c := s.forwardConfirmation
	if c == nil || c.feedback == nil || c.feedbackToken == "" || s.forwardingOrigin() == "" || !isRequestSecure(r) {
		return false
	}
	return len(r.Header.Values("Authorization")) == 1 &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.feedbackToken)) == 1
}

func (s *Server) handleForwardFeedback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.verifyForwardReporter(r) {
		http.NotFound(w, r)
		return
	}
	if ok, _ := s.forwardConfirmLimiter.allow("forward-relay-feedback"); !ok {
		http.Error(w, "feedback rate limited", http.StatusTooManyRequests)
		return
	}
	var body struct {
		From, To, Recipient string
		Report              []byte
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 360<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || len(body.Report) > 256<<10 {
		http.Error(w, "invalid feedback", http.StatusBadRequest)
		return
	}
	defer clear(body.Report)
	holding, err := s.openHolding()
	if err != nil || holding == nil {
		writeUnavailable(w)
		return
	}
	defer holding.Close()
	if s.forwardConfirmation.feedback(r.Context(), holding, body.From, body.To, body.Recipient, body.Report) != nil {
		writeUnavailable(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) forwardingOrigin() string {
	origin := canonicalOrigin(s.serverBaseURL)
	if s.multiTenant() || !s.nativeMail || s.forwardConfirmation == nil || s.forwardConfirmation.send == nil || !strings.HasPrefix(origin, "https://") {
		return ""
	}
	if from, err := ingress.CanonicalForwardAddress(s.forwardConfirmation.from); err != nil || from != s.forwardConfirmation.from {
		return ""
	}
	return origin
}

func (s *Server) handleMailForwarding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	if refuseOtherSession(w, r, ac) {
		return
	}
	if s.multiTenant() || !s.nativeMail || ac.ExportOnly {
		http.NotFound(w, r)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil || u.NativeMailboxSource == "" || !s.orgAdmit(ac, u) {
		http.NotFound(w, r)
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	id := r.PathValue("id")
	origin := s.forwardingOrigin()
	var change forwardChange
	if !read {
		if !readForwardJSON(r.Body, &change) || !change.valid(r.Method, id) {
			http.Error(w, "invalid forwarding request", http.StatusBadRequest)
			return
		}
		if origin == "" && (r.Method == http.MethodPost || r.Method == http.MethodPut && *change.Enabled) {
			http.Error(w, "forwarding is unavailable", http.StatusServiceUnavailable)
			return
		}
		if !s.confirmForwardingActor(w, r, u, change) {
			return
		}
	}
	holding, err := s.openHolding()
	if err != nil {
		writeUnavailable(w)
		return
	}
	if holding == nil {
		if read {
			writeJSON(w, http.StatusOK, forwardingView(ingress.ForwardSettings{KeepCopy: true, Destinations: []ingress.ForwardDestination{}}, ingress.ForwardOutcomes{}, false))
		} else {
			writeUnavailable(w)
		}
		return
	}
	defer holding.Close()

	var confirmation ingress.ForwardConfirmation
	var settings ingress.ForwardSettings
	var outcomes ingress.ForwardOutcomes
	address := change.Address
	if r.Method == http.MethodPost && id != "" || r.Method == http.MethodPut && *change.Enabled {
		if r.Method == http.MethodPut {
			id = change.DestinationID
		}
		address, err = holding.ForwardDestination(r.Context(), u.ID, id)
	}
	if err == nil {
		err = s.withForwardingAuthority(r.Context(), u.ID, address, func(ctx context.Context, stamp string) error {
			switch {
			case read:
				settings, err = holding.ForwardSettings(ctx, u.ID)
				if err == nil {
					outcomes, err = holding.ForwardOutcomes(ctx, u.ID)
				}
				return err
			case r.Method == http.MethodDelete:
				return holding.RemoveForwardDestination(ctx, u.ID, id)
			case r.Method == http.MethodPut:
				return holding.UpdateForwardConsent(ctx, u.ID, id, stamp, *change.Enabled, *change.KeepCopy, *change.Revision)
			default:
				confirmation, err = holding.RequestForwardConfirmation(ctx, u.ID, id, address, stamp, s.forwardConfirmation.key[:])
				return err
			}
		})
	}
	if err == nil && confirmation.Token != "" {
		err = s.forwardConfirmation.deliver(r.Context(), u.ID, origin, confirmation)
	}
	switch {
	case sso.Temporary(err): // a failed read is also a provisioning error
		writeUnavailable(w)
	case errors.Is(err, ingress.ErrForwardDestination), errors.Is(err, sso.ErrNativeProvisioning):
		http.NotFound(w, r)
	case errors.Is(err, ingress.ErrCapacity), errors.Is(err, ingress.ErrForwardRevision):
		http.Error(w, "forwarding limit or revision conflict", http.StatusConflict)
	case err != nil:
		writeUnavailable(w)
	case read:
		writeJSON(w, http.StatusOK, forwardingView(settings, outcomes, origin != ""))
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (c *forwardingConfirmation) deliver(ctx context.Context, owner, origin string, confirmation ingress.ForwardConfirmation) error {
	link := origin + "/forwarding/confirm#" + confirmation.Token
	raw := mailmsg.Message{
		From: c.from, To: []string{confirmation.Address}, Subject: "Confirm a " + brand.Name() + " forwarding address",
		Body: "Confirm that this address may receive forwarded mail:\r\n\r\n" + link +
			"\r\n\r\nThis link expires in 30 minutes. Confirming does not turn on forwarding.\r\n" +
			"If you did not expect this request, ignore this message. For help, visit " + origin + "/\r\n",
		AutoSource: "forwarding-confirmation",
	}.Build()
	defer clear(raw)
	// Transport errors must not expose relay diagnostics or the recipient.
	if err := c.send(ctx, owner, c.from, confirmation.Address, raw); err != nil {
		return errForwardConfirmationDelivery
	}
	return nil
}

var errForwardConfirmationDelivery = errors.New("confirmation relay unavailable")

type forwardChange struct {
	Address        string `json:"address"`
	DestinationID  string `json:"destinationId"`
	Enabled        *bool  `json:"enabled"`
	KeepCopy       *bool  `json:"keepCopy"`
	Revision       *int64 `json:"revision"`
	ConsentVersion int    `json:"consentVersion"`
	AuthSecret     string `json:"authSecret"`
	Code           string `json:"code"`
}

func (c *forwardChange) valid(method, id string) bool {
	if method == http.MethodPut {
		return c.Address == "" && c.Enabled != nil && c.KeepCopy != nil && c.Revision != nil && *c.Revision >= 0 &&
			(!*c.Enabled || c.ConsentVersion == 1 && c.DestinationID != "")
	}
	if c.Enabled != nil || c.KeepCopy != nil || c.Revision != nil || c.ConsentVersion != 0 || c.DestinationID != "" {
		return false
	}
	if method == http.MethodPost && id == "" {
		address, err := ingress.CanonicalForwardAddress(c.Address)
		c.Address = address
		return err == nil
	}
	return c.Address == ""
}

func readForwardJSON(body io.Reader, out any) bool {
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	return d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}

func forwardingView(settings ingress.ForwardSettings, outcomes ingress.ForwardOutcomes, available bool) any {
	result := struct {
		ingress.ForwardSettings
		Outcomes  ingress.ForwardOutcomes `json:"outcomes"`
		Available bool                    `json:"available"`
		Reason    string                  `json:"reason,omitempty"`
	}{ForwardSettings: settings, Outcomes: outcomes, Available: available}
	if !available {
		result.Reason = "Automatic forwarding requires a qualified self-hosted receiving and relay configuration."
	}
	return result
}

func (s *Server) confirmForwardingActor(w http.ResponseWriter, r *http.Request, u users.User, c forwardChange) bool {
	sess, token, ok := s.sessionOf(r)
	if !ok || sess.UserID != u.ID {
		http.Error(w, "browser session required", http.StatusUnauthorized)
		return false
	}
	if sess.SSOKySignOn {
		return s.confirmSSOStepUp(w, r, u.ID, token)
	}
	if !s.confirmAccountCredentialNoRecord(w, r, u.ID, c.AuthSecret) || u.TOTPEnabled && !s.confirmSecondFactor(w, r, u, strings.TrimSpace(c.Code)) {
		return false
	}
	s.passwordChangeLockout.recordSuccess(s.stepUpLockoutKey(u.ID, r))
	s.mfaLockout.recordSuccess(u.ID)
	return true
}

func (s *Server) withForwardingAuthority(ctx context.Context, owner, destination string, action func(context.Context, string) error) error {
	return s.ssoLifecycle.WithNativeForwardingAccess(ctx, s.stateDir, s.configDir, s.ssoStore, s.nativeDomains, s.users, owner, destination, action)
}

const forwardingPageScript = `"use strict";
const token = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const button = document.querySelector("button");
const status = document.querySelector("#status");
if (/^[A-Za-z0-9_-]{43}$/.test(token)) button.disabled = false;
else status.textContent = "This confirmation link is invalid or expired.";
button.addEventListener("click", async () => {
  button.disabled = true;
  try {
    const result = await fetch("/api/forwarding/confirm", {method: "POST", credentials: "omit", redirect: "error", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token})});
    status.textContent = result.status === 204 ? "Address verified. This does not turn on forwarding." : "This confirmation link is invalid or expired.";
  } catch {
    status.textContent = "Could not confirm the address. Open the link again to retry.";
  }
});`

func (s *Server) handleForwardingPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.forwardingOrigin() == "" {
		http.NotFound(w, r)
		return
	}
	hash := sha256.Sum256([]byte(forwardingPageScript))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Confirm forwarding address</title><body><main><h1>Confirm forwarding address</h1><p>Confirm only if you expect `+html.EscapeString(brand.Name())+` to verify this address.</p><button type="button" disabled>Confirm address</button><p id="status" role="status"></p></main><script>`+forwardingPageScript+`</script></body></html>`)
}

func (s *Server) handleForwardingConfirm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	invalid := func() { http.Error(w, "invalid or expired confirmation link", http.StatusBadRequest) }
	origin := s.forwardingOrigin()
	if origin == "" || r.Header.Get("Origin") != origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
		invalid()
		return
	}
	if ok, _ := s.forwardConfirmLimiter.allow(s.limiterAddr(r)); !ok {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !readForwardJSON(http.MaxBytesReader(w, r.Body, 512), &body) {
		invalid()
		return
	}
	holding, err := s.openHolding()
	if err != nil || holding == nil {
		invalid()
		return
	}
	defer holding.Close()
	challenge, err := holding.ForwardChallenge(r.Context(), body.Token)
	if err == nil {
		err = s.withForwardingAuthority(r.Context(), challenge.Owner, challenge.Address, func(ctx context.Context, stamp string) error {
			return holding.ConfirmForwardDestination(ctx, body.Token, challenge, stamp)
		})
	}
	if err != nil {
		invalid()
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
