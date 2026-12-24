package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// keyserverBaseURL is a var (not const) so tests can point it at a local
// httptest.Server instead of the real keys.openpgp.org.
var keyserverBaseURL = "https://keys.openpgp.org"

// errKeyserverKeyNotFound is returned by keyserverLookup when the keyserver
// itself reports (via HTTP 404) that it has no key for the address, so
// callers can distinguish "no key" from other lookup failures.
var errKeyserverKeyNotFound = errors.New("no key found for this address")

// keyserverLookup queries keys.openpgp.org for email and returns the
// armored key it finds, along with its fingerprint and usability status.
// It only handles fetch/parse — it does not gate on key usability (revoked,
// expired, or UID mismatch); keys.openpgp.org is looked up by-email, so
// there's no UID to check here. Callers (handlePGPKeyserverLookup and the
// send-time ladder) apply their own usability policy.
func keyserverLookup(ctx context.Context, keyless keylessFunc, email string) (armored, fingerprint string, status pgpmail.KeyStatus, err error) {
	if err := mayAskOutside(ctx, keyless, email); err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	lookupURL := keyserverBaseURL + "/vks/v1/by-email/" + url.PathEscape(email)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, lookupURL, nil)
	if err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	resp, err := newSSRFSafeHTTPClient(10 * time.Second).Do(req)
	if err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", "", pgpmail.KeyStatus{}, errKeyserverKeyNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", pgpmail.KeyStatus{}, fmt.Errorf("keyserver status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	armored = string(body)
	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	if err := pgpmail.CheckArmoredKeyPolicy(armored); err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	status, err = pgpmail.CheckKeyStatus(armored)
	if err != nil {
		return "", "", pgpmail.KeyStatus{}, err
	}
	return armored, key.GetFingerprint(), status, nil
}

// handlePGPKeyserverLookup queries keys.openpgp.org's Verifying Keyserver
// (VKS) for the given email's published public key. Explicit, user-
// triggered only — never called automatically at send time, so a user
// always sees and confirms the key (fingerprint) before it's attached to a
// contact.
func (s *Server) handlePGPKeyserverLookup(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	if email == "" {
		http.Error(w, "email is required", http.StatusBadRequest)
		return
	}

	armored, fingerprint, status, err := keyserverLookup(r.Context(), s.keyless, email)
	if err != nil {
		if errors.Is(err, errAddressState) {
			writeUnavailable(w)
			return
		}
		if errors.Is(err, errKeyserverKeyNotFound) || errors.Is(err, errNoOwnKey) {
			http.Error(w, "no key found for this address", http.StatusNotFound)
			return
		}
		if errors.Is(err, pgpmail.ErrKeyPolicy) {
			http.Error(w, "the keyserver's key is not accepted: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, "keyserver lookup failed", http.StatusBadGateway)
		return
	}

	key, err := crypto.NewKeyFromArmored(armored)
	if err != nil {
		http.Error(w, "keyserver returned an unparseable key", http.StatusBadGateway)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"email":       email,
		"fingerprint": fingerprint,
		"keyId":       key.GetHexKeyID(),
		"publicKey":   armored,
		"revoked":     status.Revoked,
		"expired":     status.Expired,
	})
}

// handlePGPRecipientsCheck reports, for each address in the request, whether
// the caller's contacts already have a PGP key on file — used by compose to
// warn before sending with encryption enabled.
func (s *Server) handlePGPRecipientsCheck(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	var req struct {
		Addresses []string `json:"addresses"`
		Sign      bool     `json:"sign"`
		AcceptsV6 bool     `json:"acceptsV6"` // apps that can't encrypt to v6 never say so
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Same bound, same reason, as maxRecipientsPerSend on the send path: the
	// per-address lookup below re-reads and re-unmarshals the whole contacts
	// file, so cost is O(addresses x contacts). Unlike the send path this loop
	// makes no network call, so there is nothing that would notice a client
	// disconnect — an uncapped list is uninterruptible work.
	if len(req.Addresses) > s.recipientLimit() {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error": fmt.Sprintf("too many addresses (maximum %d)", s.recipientLimit()),
		})
		return
	}

	contactsStore, err := s.userContactsStore(ac.UserID)
	if err != nil {
		http.Error(w, "failed to open contacts store", http.StatusInternalServerError)
		return
	}

	type addressStatus struct {
		Address string `json:"address"`
		HasKey  bool   `json:"hasKey"`
		Revoked bool   `json:"revoked"`
		Expired bool   `json:"expired"`
		Tier    string `json:"tier"`
		// Capability is the best key class held for the address ("pq",
		// "v6", "v4"), omitted without a usable key. Additive.
		Capability string `json:"capability,omitempty"`
		// SelectedCapability is the class of the certificate selected for
		// this send ("pq", "v6", "v4"), accounting for signer compatibility.
		SelectedCapability string `json:"selectedCapability,omitempty"`
		// Hosted: on this server's own mail domains, so the answer is final. Says nothing
		// about whether the address exists.
		Hosted bool `json:"hosted,omitempty"`
	}
	sender, err := s.users.Get(ac.UserID)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	useV6 := req.AcceptsV6 && preferV6(sender, req.Sign)
	hosted, ok := s.hostedRecipientKeys(w, r, sender, req.Addresses, useV6)
	if !ok {
		return
	}
	resolver := &keyResolver{keyless: s.keyless, v4Only: !req.AcceptsV6, store: contactsStore, preferV6: useV6}
	statuses := make([]addressStatus, 0, len(req.Addresses))
	for _, addr := range req.Addresses {
		status := addressStatus{Address: addr, Tier: string(tierNone)}
		if rk, internal := hosted[strings.ToLower(strings.TrimSpace(addr))]; internal {
			status.Hosted = true
			status.HasKey, status.Tier, status.Capability, status.SelectedCapability = rk.Usable, string(rk.Tier), rk.Capability, rk.SelectedCapability
			statuses = append(statuses, status)
			continue
		}
		// Before any stored key: an address hosted here may have none of its own.
		none, err := s.keyless(r.Context(), addr)
		if err != nil {
			writeUnavailable(w)
			return
		}
		if none {
			statuses = append(statuses, status)
			continue
		}
		c, ok, err := findKeyedContact(contactsStore, addr)
		if err != nil {
			http.Error(w, "failed to read contacts", http.StatusInternalServerError)
			return
		}
		if ok {
			if ks, err := pgpmail.CheckKeyStatus(c.PGPKey); err == nil {
				status.Revoked = ks.Revoked
				status.Expired = ks.Expired
				status.HasKey = ks.Usable()
				if status.HasKey {
					status.Tier = string(tierContactVerified)
					status.Capability = contactCapability(c)
					status.SelectedCapability = armoredCapability(c.PGPKey)
				}
			}
		}
		if sender.PGPProtection() == users.PGPProtectionClient {
			rk, err := s.resolveRecipient(r.Context(), sender, addr, resolver)
			if err != nil {
				writeUnavailable(w)
				return
			}
			status.HasKey, status.Tier, status.Capability, status.SelectedCapability = rk.Usable, string(rk.Tier), rk.Capability, rk.SelectedCapability
		}
		statuses = append(statuses, status)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": statuses, "encryptedOnly": s.encryptedOnly()})
}
