package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

type ruleForwardConsent struct {
	Revision   *int64 `json:"revision"`
	Version    int    `json:"version"`
	AuthSecret string `json:"authSecret"`
	Code       string `json:"code"`
}

var (
	errRuleConsent = errors.New("reload filters and confirm the forwarding change")
	errRuleProof   = errors.New("forwarding confirmation response already written")
)

func (s *Server) ruleForwardGuard(w http.ResponseWriter, r *http.Request, consent *ruleForwardConsent) rules.EditGuard {
	return func(before, after []rules.Rule, revision, next int64, persist func() error) error {
		ids := rules.RedirectDestinations(after)
		if len(ids) == 0 && len(rules.RedirectDestinations(before)) == 0 {
			return persist()
		}
		hash := rules.ForwardRoutingHash(after)
		if consent == nil && hash == rules.ForwardRoutingHash(before) {
			return persist()
		}
		if consent == nil || consent.Revision == nil || *consent.Revision != revision || consent.Version != 1 {
			return errRuleConsent
		}
		ac, _ := authFromContext(r)
		if refuseOtherSession(w, r, ac) {
			return errRuleProof
		}
		u, err := s.users.Get(ac.UserID)
		if err != nil || !s.nativeMail || s.multiTenant() || ac.ExportOnly || u.NativeMailboxSource == "" || !s.orgAdmit(ac, u) {
			return ingress.ErrForwardDestination
		}
		if len(ids) != 0 && s.forwardingOrigin() == "" {
			return ingress.ErrForwardDestination
		}
		if !s.confirmForwardingActor(w, r, u, forwardChange{AuthSecret: consent.AuthSecret, Code: consent.Code}) {
			return errRuleProof
		}
		holding, err := s.openHolding()
		if err != nil {
			return err
		}
		if holding == nil {
			if len(ids) == 0 {
				return persist()
			}
			return ingress.ErrForwardDestination
		}
		defer holding.Close()
		authority := make(map[string]string, len(ids))
		for _, id := range ids {
			address, err := holding.ForwardDestination(r.Context(), u.ID, id)
			if err != nil {
				return err
			}
			if err := s.withForwardingAuthority(r.Context(), u.ID, address, func(_ context.Context, stamp string) error {
				authority[id] = stamp
				return nil
			}); err != nil {
				return err
			}
		}
		return holding.SetForwardRedirects(r.Context(), u.ID, next, hash, authority, persist)
	}
}

func writeRuleEditError(w http.ResponseWriter, err error, reason string) {
	switch {
	case errors.Is(err, errRuleProof):
	case errors.Is(err, errRuleConsent):
		http.Error(w, errRuleConsent.Error(), http.StatusConflict)
	case errors.Is(err, ingress.ErrForwardDestination), errors.Is(err, sso.ErrNativeProvisioning):
		http.Error(w, "verified forwarding destination unavailable", http.StatusNotFound)
	default:
		http.Error(w, reason, documentStatus(err, http.StatusInternalServerError))
	}
}

// Sieve uses addresses; the stored ruleset uses only account-owned destination IDs.
func (s *Server) resolveSieveRedirects(r *http.Request, rule *rules.Rule, toIDs bool) error {
	if len(rules.RedirectDestinations([]rules.Rule{*rule})) == 0 {
		return nil
	}
	ac, _ := authFromContext(r)
	if s.multiTenant() || !s.nativeMail || ac.ExportOnly {
		return ingress.ErrForwardDestination
	}
	sess, _, ok := s.sessionOf(r)
	if !ok || sess.UserID != ac.UserID {
		return ingress.ErrForwardDestination
	}
	holding, err := s.openHolding()
	if err != nil {
		return err
	}
	if holding == nil {
		return ingress.ErrForwardDestination
	}
	defer holding.Close()
	settings, err := holding.ForwardSettings(r.Context(), ac.UserID)
	if err != nil {
		return err
	}
	for i, a := range rule.Actions {
		if a.Type != "redirect" {
			continue
		}
		var result string
		if toIDs {
			address, err := ingress.CanonicalForwardAddress(a.Value)
			if err != nil {
				return ingress.ErrForwardDestination
			}
			for _, d := range settings.Destinations {
				if d.Verified && d.Address == address {
					result = d.ID
				}
			}
		} else {
			for _, d := range settings.Destinations {
				if d.ID == a.Value {
					result = d.Address
				}
			}
		}
		if result == "" {
			return ingress.ErrForwardDestination
		}
		rule.Actions[i].Value = result
	}
	return nil
}
