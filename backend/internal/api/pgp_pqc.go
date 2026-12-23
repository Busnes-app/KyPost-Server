package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// This is an additive conversion only. Retirement, publication and history
// merging deliberately have no HTTP writer here.
func (s *Server) handlePGPUpgradePQC(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		ExpectedRevision    *uint64               `json:"expectedRevision"`
		ExpectedFingerprint string                `json:"expectedFingerprint"`
		PublicKeyV6         string                `json:"publicKeyV6"`
		Wrapped             string                `json:"wrapped"`
		RecoveryEnvelope    string                `json:"recoveryEnvelope"`
		Keyring             users.PGPKeyringState `json:"keyring"`
		AuthSecret          string                `json:"authSecret,omitempty"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	allowance := s.initialKeyWrite(r, u, 1, "generated", req.ExpectedRevision, req.Wrapped, req.RecoveryEnvelope)
	if !allowance {
		if isNativeSetupRequest(r) {
			writeNativeError(w, http.StatusForbidden, "step_up_required")
			return
		}
		if !s.requirePGPStepUp(w, r, ac.UserID, req.AuthSecret) {
			return
		}
	}
	if req.ExpectedRevision == nil || req.Keyring.Version != 2 || req.PublicKeyV6 == "" ||
		!strings.EqualFold(req.ExpectedFingerprint, u.PGPFingerprint) {
		http.Error(w, "v2 keyring, v6 certificate, expected revision and fingerprint required", http.StatusBadRequest)
		return
	}
	// One UID per current account address; never accept someone else's address
	// in the internal certificate. The store independently enforces the profile.
	key, err := crypto.NewKeyFromArmored(req.PublicKeyV6)
	if err != nil {
		http.Error(w, "invalid v6 public key", http.StatusBadRequest)
		return
	}
	addresses := s.suggestedKeyUserIDs(u.ID)
	ids := key.GetEntity().Identities
	if len(addresses) == 0 || len(ids) != len(addresses) {
		http.Error(w, "certificate must carry every account address exactly once", http.StatusBadRequest)
		return
	}
	seen := map[string]bool{}
	for _, id := range ids {
		address := strings.ToLower(id.UserId.Email)
		owned := false
		for _, addr := range addresses {
			if strings.EqualFold(addr, address) {
				owned = true
			}
		}
		if !owned || seen[address] {
			http.Error(w, "certificate must carry every account address exactly once", http.StatusBadRequest)
			return
		}
		seen[address] = true
	}
	update := users.PGPKeyringUpdate{
		ExpectedRevision: *req.ExpectedRevision, MaterialGeneration: req.Keyring.MaterialGeneration,
		PrimaryFingerprints: req.Keyring.PrimaryFingerprints, KeyFingerprints: req.Keyring.KeyFingerprints,
		PublicKey: u.PGPPublicKey, PublicKeyV6: req.PublicKeyV6, PasswordEnvelope: req.Wrapped,
		RecoveryEnvelope: req.RecoveryEnvelope, Source: "generated",
	}
	u, err = s.writeAccountKeys(r, u, func() (users.User, error) { return s.users.CommitPGPKeyring(r.Context(), ac.UserID, update) })
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if allowance {
		s.advanceInitialKey(r, u, true)
	}
	// Keep previous device records until they acknowledge their replacement ring.
	// The material-generation comparison closes their gates immediately.
	s.logger.Info("pgp PQ certificate added", "user_id", u.ID, "fingerprint", u.PGPFingerprintV6)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pgpRevision": u.PGPRevision})
}

func (s *Server) pgpV6Ready(u users.User) bool {
	if u.PGPPublicKeyV6 == "" || u.PGPKeyring == nil || u.PGPKeyring.Version != 2 || !pgpmail.EncryptsNow(u.PGPPublicKeyV6) {
		return false
	}
	store, err := s.userStore(u.ID)
	if err != nil {
		return false
	}
	ready, err := store.PGPV6Ready(u.PGPKeyring.MaterialGeneration, u.PGPFingerprint, u.OrgID != "")
	return err == nil && ready
}

// preferV6 is false only for a signed send when the sender has no currently
// usable v6 signing certificate (either the additive PGPPublicKeyV6 or an
// imported v6-only primary PGPPublicKey): a v6 delivery needs a valid v6
// signing certificate, so a v4-only sender keeps the recipient's v4 key.
func preferV6(sender users.User, sign bool) bool {
	if !sign {
		return true
	}
	if sender.PGPPublicKeyV6 != "" && pgpmail.SignsNow(sender.PGPPublicKeyV6) {
		return true
	}
	if sender.PGPPublicKey != "" && pgpmail.SignsNow(sender.PGPPublicKey) {
		if key, err := crypto.NewKeyFromArmored(sender.PGPPublicKey); err == nil && key.GetEntity().PrimaryKey.Version == 6 {
			return true
		}
	}
	return false
}

// resolveRecipient is the contact/WKD ladder, then internal PQ discovery when
// the resolver may choose v6. A broken pin is never overridden.
func (s *Server) resolveRecipient(ctx context.Context, sender users.User, address string, resolver *keyResolver) (resolvedKey, error) {
	rk := resolver.resolve(ctx, address)
	if rk.Err != nil || rk.Tier == tierKeyChanged || !resolver.preferV6 {
		return rk, rk.Err
	}
	if rk.Usable && rk.Tier == tierContactVerified && rk.SelectedCapability == "pq" {
		return rk, nil
	}
	local, found, err := s.localPQRecipient(sender, address, resolver)
	if err != nil {
		return resolvedKey{}, err
	}
	if found {
		return local, nil
	}
	return rk, nil
}

// internalPQIndex caches proven org-internal address ownership for one
// request's keyResolver so multi-recipient checks and sends scan org accounts
// and address stores once instead of once per recipient.
type internalPQIndex struct {
	failed    bool
	owners    map[string]users.User
	ambiguous map[string]bool
	scans     int
}

func (s *Server) internalPQIndexFor(sender users.User, resolver *keyResolver) (*internalPQIndex, error) {
	if resolver != nil && resolver.internalPQ != nil {
		return resolver.internalPQ, nil
	}
	accounts, err := s.users.List()
	if err != nil {
		return nil, err
	}
	idx := &internalPQIndex{
		owners:    make(map[string]users.User),
		ambiguous: make(map[string]bool),
		scans:     1,
	}
	claims := make(map[string]int)
	for _, u := range accounts {
		if !u.Active || u.OrgID != sender.OrgID || !s.orgAdmit(AuthContext{OrgID: sender.OrgID}, u) {
			continue
		}
		addresses, err := s.provenAddresses(u.ID)
		if err != nil {
			// Unknown ownership closes internal discovery, not the whole resolve.
			s.logger.Error("internal PQ discovery could not read proven addresses", "user_id", u.ID, "error", err.Error())
			idx.failed = true
			if resolver != nil {
				resolver.internalPQ = idx
			}
			return idx, nil
		}
		seenForUser := make(map[string]bool, len(addresses))
		pqReady := u.PGPProtection() == users.PGPProtectionClient && s.pgpV6Ready(u)
		for _, a := range addresses {
			norm := strings.ToLower(strings.TrimSpace(a))
			if norm == "" || seenForUser[norm] {
				continue
			}
			seenForUser[norm] = true
			claims[norm]++
			if claims[norm] > 1 {
				idx.ambiguous[norm] = true
				delete(idx.owners, norm)
				continue
			}
			if pqReady {
				idx.owners[norm] = u
			}
		}
	}
	if resolver != nil {
		resolver.internalPQ = idx
	}
	return idx, nil
}

// provenAddresses are the addresses that stand for this account to other
// accounts: for native accounts, all active addresses across the primary
// mailbox and active prepared extra mailboxes (hasOwnKey says which of them have
// a key); otherwise, DKIM domain-proven send-as aliases. The IMAP login and
// code-confirmed aliases are self-declared and never count.
func (s *Server) provenAddresses(userID string) ([]string, error) {
	a, native, err := s.nativeMailAssignment(context.Background(), userID)
	if err != nil {
		return nil, err
	}
	if native {
		out := []string{a.Address}
		if s.ssoLifecycle != nil {
			all, err := s.ssoLifecycle.NativeMailboxesOf(userID)
			if err != nil {
				return nil, err
			}
			for _, m := range all {
				if m.User != userID || (m.Kind == "extra" && (m.State != "active" || !m.Prepared)) {
					continue
				}
				for _, x := range m.Addresses {
					if x.State == "active" {
						out = append(out, strings.TrimSpace(x.Address))
					}
				}
			}
		}
		return out, nil
	}
	store, err := s.userSendAsStore(userID)
	if err != nil {
		return nil, err
	}
	verified, err := store.ListVerified()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, alias := range verified {
		if alias.DomainProven() {
			out = append(out, strings.TrimSpace(alias.Email))
		}
	}
	return out, nil
}

// hasOwnKey reports whether address, one of u's, has u's key as its own: the one
// answer for key lookup, WKD and Autocrypt. An error means unknown, never "no".
func (s *Server) hasOwnKey(ctx context.Context, u users.User, address string) (bool, error) {
	if u.NativeMailboxIssuer == "" {
		return true, nil
	}
	hosted, owner, err := s.keyOwnerOf(ctx, address)
	return err == nil && (!hosted || owner == u.ID), err // not hosted: a send-as alias elsewhere
}

// keyOwnerOf is the account whose key address has as its own, for an address in this
// server's ledger (hosted). A masked, refused or inactive one has none, and neither has a
// shared mailbox's. It reads the current state on every call.
func (s *Server) keyOwnerOf(ctx context.Context, address string) (hosted bool, owner string, err error) {
	if s.ssoLifecycle == nil {
		return false, "", nil
	}
	x, tagged, err := s.ssoLifecycle.NativeAddressForContext(ctx, strings.ToLower(strings.TrimSpace(address)))
	if err != nil || x.Address == "" {
		return false, "", err
	}
	if x.State != "active" || x.Mailbox == "" {
		return true, "", nil
	}
	box, ok, err := s.ssoLifecycle.NativeMailboxAssignment(x.Mailbox)
	if err != nil || !ok {
		return true, "", err
	}
	owner = box.UserID()
	boxes, err := s.ssoLifecycle.NativeMailboxesOf(owner)
	if err != nil {
		return true, "", err
	}
	i := slices.IndexFunc(boxes, func(m sso.NativeMailbox) bool { return m.ID == x.Mailbox })
	if i < 0 || boxes[i].Kind == "extra" && (boxes[i].State != "active" || !boxes[i].Prepared) {
		return true, "", nil
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(owner))
	if err != nil {
		return true, "", err
	}
	if _, masked := settings.Masked(x.Address); masked || settings.RefusesAddress(x.Address, tagged, time.Now()) {
		return true, "", nil
	}
	if boxes[i].Kind == "extra" && s.multiTenant() { // only a hosted server shares mailboxes
		if members, err := tenancy.MailboxMembers(ctx, s.tenancy, x.Mailbox); err != nil || len(members) > 0 {
			return true, "", err
		}
	}
	return true, owner, nil
}

// keyless reports whether address is hosted here and has no key of its own, so that no
// contact, WKD or pinned key may stand in for it.
func (s *Server) keyless(ctx context.Context, address string) (bool, error) {
	if parsed, err := mail.ParseAddress(address); err == nil {
		address = parsed.Address
	}
	hosted, owner, err := s.keyOwnerOf(ctx, address)
	if err != nil {
		s.logger.Error("recipient key lookup could not read an address's state", "error", err.Error())
	}
	return hosted && owner == "", err
}

// Internal discovery uses only the sender's own organization and only proven
// address bindings; an address two accounts prove is ambiguous and yields no
// internal key. Existing contact pins still veto a changed certificate;
// adding v6 never replaces the v4 pin.
func (s *Server) localPQRecipient(sender users.User, address string, resolver *keyResolver) (resolvedKey, bool, error) {
	idx, err := s.internalPQIndexFor(sender, resolver)
	if err != nil {
		return resolvedKey{}, false, err
	}
	if idx.failed {
		// Of an address hosted here it is known that somebody has a key for it.
		hosted, _, err := s.keyOwnerOf(context.Background(), address)
		if err == nil && hosted {
			err = errors.New("internal discovery could not read who owns a hosted address")
		}
		return resolvedKey{}, false, err
	}
	norm := strings.ToLower(strings.TrimSpace(address))
	if idx.ambiguous[norm] {
		s.logger.Warn("internal PQ discovery refused an address proven by two accounts", "user_id", sender.ID)
		return resolvedKey{}, false, nil
	}
	u, ok := idx.owners[norm]
	if !ok {
		return resolvedKey{}, false, nil
	}
	if own, err := s.hasOwnKey(context.Background(), u, address); err != nil || !own {
		return resolvedKey{}, false, err
	}
	c, found, err := findContact(resolver.store, address)
	if err != nil {
		return resolvedKey{}, false, err
	}
	v4Pin := u.PGPFingerprint
	if keyVersionOf(c.PGPKey) == 6 {
		v4Pin = u.PGPFingerprintV6
	}
	if found && ((c.PGPKeyFingerprint != "" && !strings.EqualFold(c.PGPKeyFingerprint, v4Pin)) ||
		(c.PGPKeyV6Fingerprint != "" && !strings.EqualFold(c.PGPKeyV6Fingerprint, u.PGPFingerprintV6))) {
		return resolvedKey{Tier: tierKeyChanged}, true, nil
	}
	cap := armoredCapability(u.PGPPublicKeyV6)
	if cap == "" {
		cap = "pq"
	}
	return resolvedKey{Armored: u.PGPPublicKeyV6, Fingerprint: u.PGPFingerprintV6, Tier: tierContactVerified, Usable: true, Capability: cap, SelectedCapability: cap}, true, nil
}
