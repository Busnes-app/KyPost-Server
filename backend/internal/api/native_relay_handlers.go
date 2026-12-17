package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// relayStatus is the GET /api/admin/mail-relay body. Neither relay
// authentication username nor password nor a DKIM private key is a field.
// Records are computed locally, without DNS.
func (s *Server) relayStatus(c mailmsg.DomainRelay, exists bool) map[string]any {
	// "domain" is the founding domain the single-domain UI pairs with its claim.
	domain := ""
	if exists {
		domain = c.Domains[0]
		if founding, err := s.nativeDomains.Read(); err == nil && c.Sends(founding.Domain) {
			domain = founding.Domain
		}
	}
	status := map[string]any{
		"configured": exists, "domain": domain, "domains": append([]string{}, c.Domains...),
		"retiredDomains": append([]string{}, c.RetiredDomains...), "issuer": c.Issuer,
		"host": c.Host, "sourceIP": c.SourceIP, "feedbackDomain": c.FeedbackDomain, "port": c.Port, "generation": c.Generation, "mode": c.Mode,
		"transport": map[bool]string{true: "mx-starttls", false: "implicit-tls"}[c.Mode == "direct"], "authRequired": c.Mode != "direct", "sendingEnabled": s.nativeMail && exists,
		"dkim": c.DKIMRecords(s.dkimNow()), "dkimSigning": exists && c.Signs(),
	}
	if c.Mode == "direct" {
		status["recommended"] = c.RecommendedRecords()
	}
	return status
}

func (s *Server) handleNativeMailRelay(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := filepath.Join(s.configDir, "native-relay.json")
	keyPath := filepath.Join(config.SecretDir(), "native-relay.key")
	respond := func(c mailmsg.DomainRelay, exists bool) { writeJSON(w, http.StatusOK, s.relayStatus(c, exists)) }
	if r.Method == http.MethodGet {
		c, exists, err := mailmsg.ReadDomainRelay(path, keyPath)
		if err != nil {
			http.Error(w, mailmsg.ErrDomainRelay.Error(), http.StatusServiceUnavailable)
			return
		}
		respond(c, exists)
		return
	}
	var body struct {
		Mode           string   `json:"mode"`
		Host           string   `json:"host"`
		SourceIP       string   `json:"sourceIP"`
		FeedbackDomain string   `json:"feedbackDomain"`
		Port           int      `json:"port"`
		SMTPUsername   string   `json:"smtpUsername"`
		SMTPPassword   string   `json:"smtpPassword"`
		Domains        []string `json:"domains"`
		Password       string   `json:"password"`
		AuthSecret     string   `json:"authSecret"`
		// SignDKIM makes KyPost sign relay mail. Hosted cells always sign:
		// omitted means on there, and false is refused.
		SignDKIM *bool `json:"signDKIM"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	signRelay := body.SignDKIM != nil && *body.SignDKIM
	switch {
	case body.SignDKIM != nil && body.Mode == "direct":
		http.Error(w, "direct delivery always signs; omit signDKIM", http.StatusBadRequest)
		return
	case body.Mode != "direct" && config.HostedCell():
		if body.SignDKIM != nil && !*body.SignDKIM {
			http.Error(w, "hosted cells always sign relay mail with their own DKIM keys; omit signDKIM", http.StatusBadRequest)
			return
		}
		signRelay = true
	}
	if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL == "" {
		http.Error(w, "enable KyIdentity and prove the mail domain before configuring a relay", http.StatusConflict)
		return
	}
	// Domains alone change only the set and keep the relay generation.
	domainsOnly := body.Mode == "" && body.Domains != nil && body.Host == "" && body.SourceIP == "" && body.FeedbackDomain == "" && body.Port == 0 && body.SMTPUsername == "" && body.SMTPPassword == "" && body.SignDKIM == nil
	prior, exists, err := mailmsg.ReadDomainRelay(path, keyPath)
	if err != nil {
		http.Error(w, mailmsg.ErrDomainRelay.Error(), http.StatusConflict)
		return
	}
	domains := body.Domains
	if domains == nil && exists {
		domains = prior.Domains
	} else if domains == nil {
		founding, err := s.nativeDomains.Read()
		if nativeMigrationRefused(w, err) {
			return
		}
		domains = []string{founding.Domain}
	}
	domains = slices.Compact(slices.Sorted(slices.Values(domains)))
	if len(domains) == 0 {
		http.Error(w, "select at least one verified relay domain", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	// New domains need fresh proof; retained ones prove if they can, so one
	// lapsed domain never blocks the others. At least one proof is required.
	proofs := make([]sso.NativeDomain, 0, len(domains))
	for _, domain := range domains {
		proof, err := s.nativeDomains.VerifyDomain(ctx, domain) // DNS precedes all disk fences.
		if nativeMigrationRefused(w, err) {
			return
		}
		if err == nil && proof.Issuer == settings.IssuerURL {
			proofs = append(proofs, proof)
		} else if !slices.Contains(prior.Domains, domain) {
			http.Error(w, "a new relay domain needs fresh issuer-bound proof; verify its current TXT record", http.StatusConflict)
			return
		}
	}
	if len(proofs) == 0 {
		http.Error(w, "relay setup requires fresh issuer-bound proof of at least one relay domain; verify the current TXT records", http.StatusConflict)
		return
	}
	ctx, release, err := vol.Lock(ctx, filepath.Join(s.configDir, sso.NativeDomainsFile), vol.FenceNativeDomains, vol.Gated)
	if err != nil {
		http.Error(w, "relay setup busy or cancelled; retry without deleting configuration", http.StatusServiceUnavailable)
		return
	}
	defer release()
	current, err := s.nativeDomains.ReadSet()
	currentSettings := s.ssoStore.Load()
	again, againExists, againErr := mailmsg.ReadDomainRelay(path, keyPath)
	changed := err != nil || againErr != nil || againExists != exists || !again.Equal(prior) || !currentSettings.Enabled || currentSettings.IssuerURL != settings.IssuerURL
	for _, proof := range proofs {
		changed = changed || !current.CurrentProof(proof)
	}
	for _, domain := range domains {
		_, configured := current.Domains[domain]
		changed = changed || !configured
	}
	if changed {
		http.Error(w, "mail-domain authority or relay changed during relay setup; reverify and retry", http.StatusConflict)
		return
	}
	if slices.ContainsFunc(prior.Domains, func(d string) bool { return !slices.Contains(domains, d) }) {
		queued, err := sso.NativeQueuedFromDomains(ctx, s.configDir, s.stateDir, keyPath)
		if err != nil {
			http.Error(w, "outbox unavailable; preserve queued mail and retry removing the relay domain", http.StatusServiceUnavailable)
			return
		}
		if slices.ContainsFunc(prior.Domains, func(d string) bool { return queued[d] && !slices.Contains(domains, d) }) {
			http.Error(w, "a relay domain still has queued or retryable outbox jobs; let them finish before removing it", http.StatusConflict)
			return
		}
	}
	if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var c mailmsg.DomainRelay
	if domainsOnly {
		c, err = mailmsg.SetDomainRelayDomains(ctx, path, keyPath, domains, signRelay)
	} else {
		if body.Port == 0 && body.Mode != "direct" {
			body.Port = 465
		}
		c, err = mailmsg.SaveDomainRelay(ctx, path, keyPath, mailmsg.DomainRelay{
			Mode: body.Mode, Domains: domains, Issuer: settings.IssuerURL, Host: body.Host, SourceIP: body.SourceIP, FeedbackDomain: body.FeedbackDomain, Port: body.Port, Username: body.SMTPUsername, Password: body.SMTPPassword, SignRelay: signRelay,
		})
	}
	if err != nil {
		http.Error(w, mailmsg.ErrDomainRelay.Error(), http.StatusConflict)
		return
	}
	respond(c, true)
}

// handleNativeMailDeliverability reads public DNS for the saved direct
// profile. It is read-only (admin session, no step-up), creates no mail,
// outbox or audit state, and is rate limited instance-wide.
func (s *Server) handleNativeMailDeliverability(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c, exists, err := mailmsg.ReadDomainRelay(filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"))
	if err != nil {
		http.Error(w, mailmsg.ErrDomainRelay.Error(), http.StatusServiceUnavailable)
		return
	}
	if !exists || c.Mode != "direct" {
		http.Error(w, "DNS checks apply to direct delivery only; with a relay, the provider is responsible for SPF, DKIM and DMARC. Save a direct profile first.", http.StatusConflict)
		return
	}
	// ponytail: one profile per instance, so one fixed key bounds DNS load.
	if ok, wait := s.deliverabilityCooldown.allow("deliverability"); !ok {
		seconds := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		http.Error(w, fmt.Sprintf("DNS check ran recently; wait %d seconds before retrying", seconds), http.StatusTooManyRequests)
		return
	}
	result, err := c.CheckDeliverability(r.Context(), s.dnsResolver)
	if err != nil {
		http.Error(w, mailmsg.ErrDomainRelay.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// A check uses only the saved profile and never creates mail or outbox state.
func (s *Server) handleNativeMailRelayTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		ExpectedGeneration string `json:"expectedGeneration"`
		Password           string `json:"password"`
		AuthSecret         string `json:"authSecret"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	if len(body.ExpectedGeneration) != 36 || !fsutil.SafePathComponent(body.ExpectedGeneration) {
		http.Error(w, "select a saved relay generation before checking it", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	profile, proofs, err := s.nativeRelayCheckProfile(ctx, body.ExpectedGeneration, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	// ponytail: one profile per instance, so one fixed cooldown key bounds probes.
	if ok, _ := s.nativeRelayCheckCooldown.allow("native-relay"); !ok {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "relay check cooling down; wait 30 seconds before retrying", http.StatusTooManyRequests)
		return
	}
	// All authority fences have been released before contacting the provider.
	if err := profile.Check(ctx); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if _, _, err := s.nativeRelayCheckProfile(ctx, body.ExpectedGeneration, proofs); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generation": profile.Generation, "host": profile.Host, "port": profile.Port,
		"tls": true, "authenticated": true, "deliveryTested": false,
	})
}

// DNS runs before domain -> settings -> relay disk fences. Every relay domain
// that can prove does; at least one must. After network I/O, the stable
// challenge identity of each proven domain must still match even though Verify
// renews its cache.
func (s *Server) nativeRelayCheckProfile(ctx context.Context, generation string, prior []sso.NativeDomain) (mailmsg.DomainRelay, []sso.NativeDomain, error) {
	refused := errors.New("relay check authority or saved profile changed; verify the current TXT record, issuer and restore status, then reload the saved relay")
	path, keyPath := filepath.Join(s.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key")
	profile, exists, err := mailmsg.ReadDomainRelay(path, keyPath)
	if err != nil {
		return mailmsg.DomainRelay{}, nil, mailmsg.ErrDomainRelay
	}
	if !exists || profile.Generation != generation || sso.RequireNativeRestoreReleased(s.stateDir) != nil {
		return mailmsg.DomainRelay{}, nil, refused
	}
	before := map[string]sso.NativeDomain{}
	for _, p := range prior {
		before[p.Domain] = p
	}
	proofs := make([]sso.NativeDomain, 0, len(profile.Domains))
	for _, domain := range profile.Domains {
		proof, err := s.nativeDomains.VerifyDomain(ctx, domain)
		if err != nil || !proof.Established || proof.Issuer != profile.Issuer {
			continue
		}
		if p, ok := before[domain]; prior != nil && (!ok || proof.Issuer != p.Issuer || proof.Token != p.Token || proof.ExpiresAt != p.ExpiresAt) {
			return mailmsg.DomainRelay{}, nil, refused
		}
		proofs = append(proofs, proof)
	}
	if len(proofs) == 0 {
		return mailmsg.DomainRelay{}, nil, refused
	}
	ctx, release, err := vol.Lock(ctx, filepath.Join(s.configDir, sso.NativeDomainsFile), vol.FenceNativeDomains, vol.Gated)
	if err != nil {
		return mailmsg.DomainRelay{}, nil, refused
	}
	defer release()
	err = s.ssoStore.WithCurrentSettings(ctx, func(ctx context.Context, settings sso.SSOSettings) error {
		if !settings.Enabled || settings.IssuerURL != profile.Issuer {
			return refused
		}
		releaseRelay, err := fsutil.LockFileContext(ctx, path)
		if err != nil {
			return refused
		}
		defer releaseRelay()
		current, err := s.nativeDomains.ReadSet()
		if err != nil {
			return refused
		}
		for _, proof := range proofs {
			if !current.CurrentProof(proof) {
				return refused
			}
		}
		for _, domain := range profile.Domains {
			if _, configured := current.Domains[domain]; !configured {
				return refused
			}
		}
		currentProfile, exists, err := mailmsg.ReadDomainRelay(path, keyPath)
		if err != nil {
			return mailmsg.ErrDomainRelay
		}
		if !exists || !currentProfile.Equal(profile) || ctx.Err() != nil || sso.RequireNativeRestoreReleased(s.stateDir) != nil {
			return refused
		}
		return nil
	})
	if err != nil {
		return mailmsg.DomainRelay{}, nil, err
	}
	return profile, proofs, nil
}
