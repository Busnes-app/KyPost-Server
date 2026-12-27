package api

import (
	"context"
	"maps"
	"net/http"
	"slices"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The account holder's page for the addresses on the organisation's own mail domains
// (KyIdentity-server docs/superpowers/specs/2026-12-02-hosted-custom-domains-design.md,
// "Addresses"). It uses the staff handlers, narrowed to the caller's own organisation and
// those domains: a colleague's other addresses are neither shown nor changed.

type holderDomainsKey struct{}

// withAccountHolder admits only the account holder of the caller's organisation, and only
// where customers' domains are on. KyIdentity names the holder; no request does.
func (s *Server) withAccountHolder(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.multiTenant() || s.ssoLifecycle == nil || s.ssoLifecycle.Custom == nil {
			http.NotFound(w, r)
			return
		}
		ac, _ := authFromContext(r)
		holder, err := tenancy.AccountHolder(r.Context(), s.tenancy, ac.OrgID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		u, err := s.users.Get(ac.UserID)
		if err != nil {
			writeUserStoreError(w, err)
			return
		}
		if ac.OrgID == "" || holder == "" || u.OrgID != ac.OrgID || u.SSOSub != holder || u.SSOIssuer != s.ssoStore.Load().IssuerURL {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "account_holder_only"})
			return
		}
		domains, err := s.ssoLifecycle.Custom.Live(r.Context(), "")
		if err != nil {
			writeUnavailable(w)
			return
		}
		own := map[string]string{} // domain -> scope
		for name, d := range domains {
			if d.Org == ac.OrgID {
				own[name] = d.Scope
			}
		}
		ctx := context.WithValue(r.Context(), staffOrgKey{}, ac.OrgID)
		// The ledger asks again when it writes: the holder can change in between.
		ctx = sso.WithAccountHolder(ctx, sso.AccountHolder{Org: ac.OrgID, Issuer: u.SSOIssuer, Subject: u.SSOSub})
		next(w, r.WithContext(context.WithValue(ctx, holderDomainsKey{}, own)))
	}
}

// byHolder reports whether withAccountHolder admitted the request; else it is staff's.
func byHolder(r *http.Request) bool {
	_, holder := r.Context().Value(holderDomainsKey{}).(map[string]string)
	return holder
}

// holderNames reports whether the request may name address: an account holder's only one on
// the organisation's own domains. Staff may name any here; the ledger refuses them those.
func holderNames(r *http.Request, address string) bool {
	own, holder := r.Context().Value(holderDomainsKey{}).(map[string]string)
	canonical, err := sso.CanonicalNativeAddress(address)
	return !holder || err == nil && own[sso.AddressDomain(canonical)] != ""
}

// domainMailbox is a mailbox of the organisation as its account holder sees it.
type domainMailbox struct {
	Mailbox   string              `json:"mailbox"`
	Kind      string              `json:"kind"`
	Name      string              `json:"name"`
	Address   string              `json:"address"` // its own one, "" for an extra mailbox
	Addresses []sso.NativeAddress `json:"addresses"`
}

// handleDomainAddresses lists the organisation's own domains, its mailboxes and their
// addresses on those domains.
func (s *Server) handleDomainAddresses(w http.ResponseWriter, r *http.Request) {
	own, _ := r.Context().Value(holderDomainsKey{}).(map[string]string)
	all, err := s.ssoLifecycle.NativeMailboxes()
	if err != nil {
		writeUnavailable(w)
		return
	}
	if all, err = s.staffOrgMailboxes(r, all); err != nil {
		writeUserStoreError(w, err)
		return
	}
	people, err := s.users.List()
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	names := map[string]string{}
	for _, u := range people {
		if s.staffOrgAdmit(r, u) {
			names[u.ID] = u.Username
		}
	}
	boxes := []domainMailbox{}
	for _, m := range all {
		box := domainMailbox{Mailbox: m.ID, Kind: m.Kind, Name: names[m.User], Addresses: []sso.NativeAddress{}}
		for _, x := range m.Addresses {
			switch {
			case x.Kind == "primary":
				box.Address = x.Address
			case x.Scope() != "" && own[sso.AddressDomain(x.Address)] == x.Scope():
				box.Addresses = append(box.Addresses, x)
			}
		}
		boxes = append(boxes, box)
	}
	domains := slices.AppendSeq([]string{}, maps.Keys(own))
	slices.Sort(domains)
	writeJSON(w, http.StatusOK, map[string]any{"domains": domains, "mailboxes": boxes})
}
