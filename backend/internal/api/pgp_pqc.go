package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// This is an additive conversion only: the v6 certificate, the member that carries the secret
// of hidden addresses, or both in one write. Retirement, publication and history merging
// deliberately have no HTTP writer here.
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
	if req.ExpectedRevision == nil || req.Keyring.Version != 2 || (req.PublicKeyV6 == "" && req.Keyring.AddressSecret == "") ||
		!strings.EqualFold(req.ExpectedFingerprint, u.PGPFingerprint) {
		http.Error(w, "v2 keyring, v6 certificate, expected revision and fingerprint required", http.StatusBadRequest)
		return
	}
	if req.PublicKeyV6 != "" && !s.v6CertificateFits(w, u, req.PublicKeyV6) {
		return
	}
	update := users.PGPKeyringUpdate{
		ExpectedRevision: *req.ExpectedRevision, MaterialGeneration: req.Keyring.MaterialGeneration,
		PrimaryFingerprints: req.Keyring.PrimaryFingerprints, KeyFingerprints: req.Keyring.KeyFingerprints,
		PublicKey: u.PGPPublicKey, PublicKeyV6: req.PublicKeyV6, AddressSecret: req.Keyring.AddressSecret,
		PasswordEnvelope: req.Wrapped, RecoveryEnvelope: req.RecoveryEnvelope, Source: "generated",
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
	if req.PublicKeyV6 != "" {
		s.logger.Info("pgp PQ certificate added", "user_id", u.ID, "fingerprint", u.PGPFingerprintV6)
	} else {
		s.logger.Info("pgp address secret named", "user_id", u.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pgpRevision": u.PGPRevision})
}

// v6CertificateFits checks one UID per current account address, and answers the request when
// it doesn't: never accept someone else's address in the internal certificate. The store
// independently enforces the profile.
func (s *Server) v6CertificateFits(w http.ResponseWriter, u users.User, armored string) bool {
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		http.Error(w, "invalid v6 public key", http.StatusBadRequest)
		return false
	}
	addresses := s.suggestedKeyUserIDs(u.ID)
	ids := key.GetEntity().Identities
	if len(addresses) == 0 || len(ids) != len(addresses) {
		http.Error(w, "certificate must carry every account address exactly once", http.StatusBadRequest)
		return false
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
			return false
		}
		seen[address] = true
	}
	return true
}

func (s *Server) pgpV6Ready(u users.User) bool {
	ready, err := s.pgpV6Readiness(u)
	return err == nil && ready
}

// pgpV6Readiness is pgpV6Ready with an unreadable device list as an error.
func (s *Server) pgpV6Readiness(u users.User) (bool, error) {
	if u.PGPPublicKeyV6 == "" || u.PGPKeyring == nil || u.PGPKeyring.Version != 2 || !pgpmail.EncryptsNow(u.PGPPublicKeyV6) {
		return false, nil
	}
	keyRead("store")
	store, err := s.userStore(u.ID)
	if err != nil {
		return false, err
	}
	return store.PGPV6Ready(u.PGPKeyring.MaterialGeneration, u.PGPFingerprint, u.OrgID != "")
}

// accountKeys are the keys u's mail can be encrypted to now: best is v6 when u is ready for
// it, else v4, and v4 is for a sender who can't use v6. Both come from one reading of u's
// devices. Capability names the best one u has.
func (s *Server) accountKeys(u users.User) (best, v4 resolvedKey, err error) {
	none := resolvedKey{Tier: tierNone}
	if u.PGPProtection() != users.PGPProtectionClient {
		return none, none, nil
	}
	for _, key := range []string{u.PGPPublicKey, u.PGPPublicKeyV6} {
		if key != "" && pgpmail.KeyVersion(key) == 0 {
			return none, none, errors.New("a stored certificate does not parse")
		}
	}
	ready, err := s.pgpV6Readiness(u)
	if err != nil {
		return none, none, err
	}
	switch version := pgpmail.KeyVersion(u.PGPPublicKey); {
	case ready:
		best = resolvedKey{Armored: u.PGPPublicKeyV6, Fingerprint: u.PGPFingerprintV6}
	case version == 6 && pgpmail.EncryptsNow(u.PGPPublicKey):
		best = resolvedKey{Armored: u.PGPPublicKey, Fingerprint: u.PGPFingerprint}
	}
	if pgpmail.KeyVersion(u.PGPPublicKey) == 4 && pgpmail.EncryptsStrongly(u.PGPPublicKey) {
		v4 = resolvedKey{Armored: u.PGPPublicKey, Fingerprint: u.PGPFingerprint}
	}
	if best.Armored == "" {
		best = v4
	}
	capability := armoredCapability(best.Armored)
	for _, k := range []*resolvedKey{&best, &v4} {
		if k.Armored == "" {
			*k = none
			continue
		}
		k.Tier, k.Usable, k.Capability, k.SelectedCapability = tierContactVerified, true, capability, armoredCapability(k.Armored)
	}
	return best, v4, nil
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

// resolveRecipient is the contact/WKD ladder, then internal discovery, which
// gives the account's v6 key when the resolver may choose v6 and its v4 key
// otherwise. A broken pin is never overridden. A hosted cell's own addresses never get
// here (internalKeys), so there an address is always an outside one.
func (s *Server) resolveRecipient(ctx context.Context, sender users.User, address string, resolver *keyResolver) (resolvedKey, error) {
	rk := resolver.resolve(ctx, address)
	if rk.Err != nil || rk.Tier == tierKeyChanged || s.multiTenant() {
		return rk, rk.Err
	}
	want := "v4"
	if resolver.preferV6 {
		want = "pq"
	}
	if rk.Usable && rk.Tier == tierContactVerified && rk.SelectedCapability == want {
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
			// Nobody knows whose the other addresses are then, so every lookup in this
			// organization fails until the operator acts. Go on: name each such account.
			s.logger.Error("key lookups for this account's whole organization are stopped: its addresses can't be read; restore its data from a backup, or deactivate the account until then", "user_id", u.ID, "error", err.Error())
			idx.failed = true
			s.markRecipientKeysUnread(err)
			continue
		}
		seenForUser := make(map[string]bool, len(addresses))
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
			idx.owners[norm] = u // whichever key it has: accountKeys chooses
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
	hosted, owner, err := s.keyOwnerOf(ctx, "", address)
	return err == nil && (!hosted || owner != nil && owner.ID == u.ID), err // not hosted: a send-as alias elsewhere
}

// keyReadHook is a test seam: called before every read of keyHolderOf and recipientKeys.
var keyReadHook func(what string)

func keyRead(what string) {
	if keyReadHook != nil {
		keyReadHook(what)
	}
}

// keyOwnerOf is keyHolderOf for everything that ties an address to its account's key: a
// masked address, which has a key of its own, has no owner here.
func (s *Server) keyOwnerOf(ctx context.Context, asker, address string) (hosted bool, owner *users.User, err error) {
	hosted, owner, masked, err := s.keyHolderOf(ctx, asker, address)
	if masked != "" {
		owner = nil
	}
	return hosted, owner, err
}

// keyHolderOf is the active account whose key address has as its own, for an address in
// this server's ledger (hosted), or nil. For a masked address in use it is the account that
// holds it, and masked is the address as it was made, without a plus tag: its key is
// recipientKeys', never the account's. Nil is an answer only for this closed list: the
// address is unknown, disabled, released, refused or a shared mailbox's, or its
// account is deactivated. (An account not set up yet is returned; it has no key.) Anything
// else, such as a half-made mailbox or an owner without a record, is an error.
//
// It reads the current state on every call. An address without an account costs the same
// reads as one with: asker's own records are read then, and not used, so the time doesn't
// tell which of the reasons it is. An empty asker does without that.
func (s *Server) keyHolderOf(ctx context.Context, asker, address string) (hosted bool, owner *users.User, masked string, err error) {
	defer func() {
		if ctx.Err() == nil { // given up by the caller, whatever the store says then
			s.markRecipientKeysUnread(err)
		}
	}()
	if s.ssoLifecycle == nil {
		if s.multiTenant() {
			return false, nil, "", errors.New("a hosted server without its address ledger")
		}
		return false, nil, "", nil
	}
	keyRead("ledger")
	x, err := s.ssoLifecycle.NativeKeyAddress(ctx, strings.ToLower(strings.TrimSpace(address)))
	if err != nil {
		return false, nil, "", err
	}
	held, id := x.State == sso.KeyAddressHeld, x.User
	if !held {
		if id = asker; id == "" {
			return x.State != sso.KeyAddressUnknown, nil, "", nil
		}
	}
	keyRead("settings")
	settings, settingsErr := config.LoadUserSettingsContext(ctx, s.userSettingsPath(id))
	if err := ctx.Err(); err != nil { // the next reading can't be stopped
		return held, nil, "", err
	}
	keyRead("account")
	u, userErr := s.users.Get(id)
	var members []string
	var membersErr error
	if s.multiTenant() { // only a hosted server shares mailboxes
		keyRead("members")
		members, membersErr = tenancy.MailboxMembers(ctx, s.tenancy, x.Mailbox)
	}
	if !held {
		return x.State != sso.KeyAddressUnknown, nil, "", nil
	}
	if userErr != nil {
		userErr = fmt.Errorf("the account %s of an address in use: %w", id, userErr)
	}
	if err := errors.Join(settingsErr, userErr, membersErr); err != nil {
		return true, nil, "", err
	}
	if !u.Active || settings.RefusesAddress(x.Address, x.Tagged, time.Now()) || len(members) > 0 {
		return true, nil, "", nil
	}
	if _, ok := settings.Masked(x.Address); ok {
		masked = x.Address
	}
	return true, &u, masked, nil
}

// keyless reports whether address is hosted here and has no key of its own, so that no
// contact, WKD or pinned key may stand in for it. An address on a retired domain is served
// elsewhere, whatever the ledger still keeps of it (as in internalAccounts).
func (s *Server) keyless(ctx context.Context, address string) (bool, error) {
	if parsed, err := mail.ParseAddress(address); err == nil {
		address = parsed.Address
	}
	if s.ssoLifecycle != nil {
		set, err := s.nativeDomains.ReadSet()
		if err != nil {
			s.markRecipientKeysUnread(err)
			s.logger.Error("recipient key lookup could not read the mail domains", "error", err.Error())
			return false, err
		}
		if slices.Contains(set.Retired, sso.AddressDomain(address)) {
			return false, nil
		}
	}
	hosted, owner, err := s.keyOwnerOf(ctx, "", address)
	if err != nil {
		s.logger.Error("recipient key lookup could not read an address's state", "error", err.Error())
	}
	return hosted && owner == nil, err
}

// Internal discovery uses only the sender's own organization and only proven
// address bindings, and finds an account with a v4 key alone too (accountKeys); an
// address two accounts prove is ambiguous and yields no internal key. Existing contact
// pins still veto a changed certificate; adding v6 never replaces the v4 pin.
func (s *Server) localPQRecipient(sender users.User, address string, resolver *keyResolver) (resolvedKey, bool, error) {
	idx, err := s.internalPQIndexFor(sender, resolver)
	if err != nil {
		return resolvedKey{}, false, err
	}
	if idx.failed {
		return resolvedKey{}, false, errors.New("internal discovery could not read every colleague's addresses")
	}
	norm := strings.ToLower(strings.TrimSpace(address))
	if idx.ambiguous[norm] {
		s.logger.Warn("internal PQ discovery refused an address proven by two accounts", "user_id", sender.ID)
		return resolvedKey{}, false, nil
	}
	u, ok := idx.owners[norm]
	if !ok || !s.orgAdmit(AuthContext{OrgID: sender.OrgID}, u) {
		return resolvedKey{}, false, nil
	}
	if own, err := s.hasOwnKey(context.Background(), u, address); err != nil || !own {
		return resolvedKey{}, false, err
	}
	c, found, err := findContact(resolver.store, address)
	if err != nil {
		return resolvedKey{}, false, err
	}
	key, v4, err := s.accountKeys(u)
	if !resolver.preferV6 {
		key = v4
	}
	if err != nil || !key.Usable {
		return resolvedKey{}, false, err
	}
	v4Pin := u.PGPFingerprint
	if keyVersionOf(c.PGPKey) == 6 && u.PGPFingerprintV6 != "" {
		v4Pin = u.PGPFingerprintV6
	}
	if found && ((c.PGPKeyFingerprint != "" && !strings.EqualFold(c.PGPKeyFingerprint, v4Pin)) ||
		(c.PGPKeyV6Fingerprint != "" && !strings.EqualFold(c.PGPKeyV6Fingerprint, u.PGPFingerprintV6))) {
		return resolvedKey{Tier: tierKeyChanged}, true, nil
	}
	return key, true, nil
}
