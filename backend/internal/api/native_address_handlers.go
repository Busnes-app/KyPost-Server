package api

import (
	"cmp"
	"errors"
	"net/http"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handleNativeMailAddresses lists mailboxes and their addresses (GET, with an
// optional ?user=<id> filter) or adds an alias (POST {mailbox, address}).
func (s *Server) handleNativeMailAddresses(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		mailboxes, err := s.ssoLifecycle.NativeMailboxes()
		if nativeMigrationRefused(w, err) {
			return
		}
		if err != nil {
			http.Error(w, "mail address state unreadable; preserve configuration and restore it", http.StatusServiceUnavailable)
			return
		}
		user := r.URL.Query().Get("user")
		if user != "" {
			if u, err := s.users.Get(user); errors.Is(err, users.ErrNotFound) || err == nil && !s.staffOrgAdmit(r, u) {
				http.Error(w, "user not found", http.StatusNotFound)
				return
			} else if err != nil {
				writeUserStoreError(w, err)
				return
			}
		}
		if mailboxes, err = s.staffOrgMailboxes(r, mailboxes); err != nil {
			writeUserStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.mailboxStorage(mailboxes, user))
		return
	}
	var body struct {
		Mailbox string `json:"mailbox"`
		Address string `json:"address"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	if ok, err := s.staffMailboxAdmit(r, body.Mailbox); !ok {
		s.answerNativeAddress(w, r, "add_alias", "", sso.NativeAddress{}, cmp.Or(err, sso.ErrNativeAddressUnknown))
		return
	}
	if !holderNames(r, body.Address) {
		s.answerNativeAddress(w, r, "add_alias", body.Mailbox, sso.NativeAddress{}, sso.ErrNativeAddressDomain)
		return
	}
	if s.multiTenant() && sso.PlusBase(body.Address) != body.Address {
		s.answerNativeAddress(w, r, "add_alias", body.Mailbox, sso.NativeAddress{}, sso.ErrNativeAddressInvalid)
		return
	}
	org, _ := r.Context().Value(staffOrgKey{}).(string)
	decision, err := s.checkNativeName(r.Context(), org, body.Address)
	var x sso.NativeAddress
	if err == nil {
		x, err = s.ssoLifecycle.AddNativeAlias(r.Context(), s.stateDir, body.Mailbox, body.Address)
		if err == nil || errors.Is(err, sso.ErrNativeRoutesPending) {
			s.auditNameDecision(decision, "add_alias", body.Mailbox)
		}
	}
	s.answerNativeAddress(w, r, "add_alias", body.Mailbox, x, err)
}

// handleNativeMailAddressRelease reserves an alias; the record is never deleted. The
// account holder's route (byHolder) must name the mailbox and generation its page showed.
func (s *Server) handleNativeMailAddressRelease(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if ok, err := s.staffAddressAdmit(r, r.PathValue("address")); !ok {
		s.answerNativeAddress(w, r, "release_alias", "", sso.NativeAddress{}, cmp.Or(err, sso.ErrNativeAddressUnknown))
		return
	}
	if s.refuseMasked(w, r.PathValue("address")) {
		return
	}
	var body struct {
		Mailbox    string `json:"mailbox"`
		Generation int64  `json:"generation"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	// The audit names the mailbox that held the address, never the address.
	held := ""
	if x, err := s.ssoLifecycle.NativeAddress(strings.ToLower(r.PathValue("address"))); err == nil {
		held = x.Mailbox
	}
	var x sso.NativeAddress
	var err error
	if !byHolder(r) {
		x, err = s.ssoLifecycle.ReleaseNativeAlias(r.Context(), s.stateDir, r.PathValue("address"))
	} else if body.Mailbox == "" || body.Generation < 1 {
		http.Error(w, "name the mailbox and the generation of the address to release", http.StatusBadRequest)
		return
	} else {
		x, err = s.ssoLifecycle.ReleaseNativeAliasFrom(r.Context(), s.stateDir, r.PathValue("address"), body.Mailbox, body.Generation)
	}
	s.answerNativeAddress(w, r, "release_alias", held, x, err)
}

func (s *Server) handleNativeMailAddressReassign(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if ok, err := s.staffAddressAdmit(r, r.PathValue("address")); !ok {
		s.answerNativeAddress(w, r, "reassign_alias", "", sso.NativeAddress{}, cmp.Or(err, sso.ErrNativeAddressUnknown))
		return
	}
	if s.refuseMasked(w, r.PathValue("address")) {
		return
	}
	var body struct {
		Mailbox string `json:"mailbox"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	// Multi mode: a target in another org than the address's holders answers like an
	// unknown mailbox. ponytail: checked before the ledger lock; every reassign makes the
	// same check, so history cannot gain another org in between.
	ok, err := s.addressOneOrg(r.PathValue("address"), body.Mailbox)
	if err == nil && ok {
		ok, err = s.staffMailboxAdmit(r, body.Mailbox)
	}
	if err == nil && !ok {
		err = sso.ErrNativeAddressUnknown
	}
	if err != nil {
		s.answerNativeAddress(w, r, "reassign_alias", body.Mailbox, sso.NativeAddress{}, err)
		return
	}
	org, _ := r.Context().Value(staffOrgKey{}).(string)
	decision, err := s.checkNativeName(r.Context(), org, r.PathValue("address"))
	var x sso.NativeAddress
	if err == nil {
		x, err = s.ssoLifecycle.ReassignNativeAddress(r.Context(), s.stateDir, r.PathValue("address"), body.Mailbox)
		if err == nil || errors.Is(err, sso.ErrNativeRoutesPending) {
			s.auditNameDecision(decision, "reassign_alias", body.Mailbox)
		}
	}
	s.answerNativeAddress(w, r, "reassign_alias", body.Mailbox, x, err)
}

// refuseMasked answers 409 for a user's masked address, before any step-up:
// its owner pauses or deletes it, and a deleted one is never reissued. It
// reports whether it wrote.
func (s *Server) refuseMasked(w http.ResponseWriter, address string) bool {
	held, err := s.maskedHeld(address)
	if err != nil {
		http.Error(w, "mail address state unreadable; preserve configuration and restore it", http.StatusServiceUnavailable)
		return true
	}
	if held {
		http.Error(w, "this is a user's masked address: only its owner can pause or delete it, and it is never reassigned", http.StatusConflict)
	}
	return held
}

// answerNativeAddress maps the ledger's fixed errors and audits the outcome
// against target, the requested or holding mailbox; never the address. A
// committed change whose route write is still pending is a success with a
// warning: the ledger already decides routing.
func (s *Server) answerNativeAddress(w http.ResponseWriter, r *http.Request, action, target string, x sso.NativeAddress, err error) {
	ac, _ := authFromContext(r)
	result := "committed"
	defer func() {
		s.logger.Info("native mail address change", "actor", ac.UserID, "action", action, "target", target, "result", result)
	}()
	if err == nil {
		writeJSON(w, http.StatusOK, x)
		return
	}
	if errors.Is(err, sso.ErrNativeRoutesPending) {
		result = "committed_routes_pending"
		writeJSON(w, http.StatusOK, map[string]any{"address": x.Address, "mailbox": x.Mailbox, "kind": x.Kind, "state": x.State, "generation": x.Generation, "warning": sso.ErrNativeRoutesPending.Error()})
		return
	}
	result = "refused"
	if s.multiTenant() && (errors.Is(err, sso.ErrNativeAddressConflict) || errors.Is(err, sso.ErrNativeAddressDirectory)) && (action == "add_alias" || action == "reassign_alias") {
		err = tenancy.ErrNameUnavailable
	}
	if writeNameRefusal(w, err) || nativeMigrationRefused(w, err) {
		return
	}
	switch {
	case errors.Is(err, sso.ErrAccountHolder):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "account_holder_only"})
	case errors.Is(err, sso.ErrNativeAddressInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, sso.ErrNativeAddressUnknown):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, sso.ErrNativeAddressConflict), errors.Is(err, sso.ErrNativeAddressAdministrator), errors.Is(err, sso.ErrNativeAddressDomain), errors.Is(err, sso.ErrNativeAddressDirectory), errors.Is(err, sso.ErrNativeAddressLimit), errors.Is(err, sso.ErrNativeRestoreHold):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "mail address change refused; storage must be readable and the receiving store consistent", http.StatusServiceUnavailable)
	}
}

type adminMailbox struct {
	sso.NativeMailbox
	UsedBytes *int64 `json:"usedBytes,omitempty"`
}

// storageSummary sets the quotas against the state filesystem. Quota
// headroom (quotas not yet used) above 80% of the space free beyond the
// drive reserve is a warning, never a refusal.
type storageSummary struct {
	QuotaBytes   int64  `json:"quotaBytes"`
	UsedBytes    int64  `json:"usedBytes"`
	FreeBytes    uint64 `json:"freeBytes"`
	TotalBytes   uint64 `json:"totalBytes"`
	ReserveBytes uint64 `json:"reserveBytes"`
	Overcommit   bool   `json:"overcommitted"`
}

// mailboxStorage lists the mailboxes of user ("" for all); the summary always
// covers the whole deployment, since the drive is shared.
func (s *Server) mailboxStorage(mailboxes []sso.NativeMailbox, user string) map[string]any {
	out := []adminMailbox{}
	var sum storageSummary
	var headroom uint64
	for _, m := range mailboxes {
		used := usedBytes(m)
		if user == "" || m.User == user {
			out = append(out, adminMailbox{m, used})
		}
		sum.QuotaBytes += m.QuotaBytes
		if used != nil {
			sum.UsedBytes += *used
			headroom += uint64(max(m.QuotaBytes-*used, 0))
		} else {
			headroom += uint64(m.QuotaBytes)
		}
	}
	answer := map[string]any{"mailboxes": out}
	if free, total, err := fsutil.DiskSpace(s.stateDir); err == nil {
		sum.FreeBytes, sum.TotalBytes, sum.ReserveBytes = free, total, fsutil.DriveReserve(total)
		sum.Overcommit = headroom > (max(free, sum.ReserveBytes)-sum.ReserveBytes)/10*8
		answer["storage"] = sum
	}
	return answer
}
