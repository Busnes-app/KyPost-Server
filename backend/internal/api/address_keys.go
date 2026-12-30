package api

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/addresskey"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

var (
	errAddressKeyForm    = errors.New("not the certificates of this address in a form this server knows")
	errAddressKeySecret  = errors.New("your encryption keys changed; reload and try again")
	errAddressKeyProof   = errors.New("the address key isn't signed with the account's own key")
	errAddressKeyPaused  = errors.New("a paused masked address gets no key; resume it first")
	errAddressKeyVersion = errors.New("this version of address keys isn't known here")
)

// addressKeyPage is how many records one read of the list takes from the database.
const addressKeyPage = 1000

type addressKeyIDs struct {
	Fingerprint string `json:"fingerprint"`
	Subkey      string `json:"subkey"`
}

type addressKeyCertificates struct {
	V4 []byte `json:"v4"`
	V6 []byte `json:"v6"`
}

// addressKeyRecord is one record as clients read it. Published is no part of it: records never
// change, and which one is published does.
type addressKeyRecord struct {
	Address      string                  `json:"address"`
	Version      string                  `json:"version"`
	Secret       string                  `json:"secret"`
	V4           addressKeyIDs           `json:"v4"`
	V6           addressKeyIDs           `json:"v6"`
	Certificates *addressKeyCertificates `json:"certificates,omitempty"`
}

func addressKeyRecordOf(k state.AddressKey) addressKeyRecord {
	r := addressKeyRecord{Address: k.Address, Version: k.Version, Secret: k.Secret, V4: addressKeyIDs{k.V4, k.V4Subkey}, V6: addressKeyIDs{k.V6, k.V6Subkey}}
	if len(k.V4Certificate) > 0 {
		r.Certificates = &addressKeyCertificates{V4: k.V4Certificate, V6: k.V6Certificate}
	}
	return r
}

// handleAddressKeys is GET /api/addresses/keys: which ring member new hidden addresses' keys are
// calculated from, and every key recorded so far, without certificates. The list only grows, until
// the account deletes its key. A client keeps what it has read when a later answer is shorter.
//
// With ?published=1 it adds what senders are given now for the addresses in use, certificates
// included, for the owner's client to compare with what it calculates.
func (s *Server) handleAddressKeys(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.nativeMail && u.AddressKeysOwed {
		if err := s.finishAddressKeyDeletion(r.Context(), ac.UserID); err != nil {
			s.logger.Error("address keys of a deleted key not deleted yet", "user_id", ac.UserID, "error", err.Error())
			http.Error(w, "address keys unreadable; try again later", http.StatusServiceUnavailable)
			return
		}
	}
	secret := ""
	if u.PGPKeyring != nil {
		secret = u.PGPKeyring.AddressSecret
	}
	answer := map[string]any{"addressSecret": secret}
	records, err := s.addressKeyRecords(r.Context(), ac.UserID)
	if answer["records"] = records; err == nil && r.URL.Query().Get("published") == "1" {
		answer["published"], err = s.publishedAddressKeys(r.Context(), ac.UserID)
	}
	if err != nil {
		s.logger.Error("address keys unreadable", "user_id", ac.UserID, "error", err.Error())
		http.Error(w, "address keys unreadable; try again later", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

func (s *Server) addressKeyRecords(ctx context.Context, userID string) ([]addressKeyRecord, error) {
	records := []addressKeyRecord{}
	if !s.nativeMail {
		return records, nil
	}
	store, err := s.userStore(userID)
	if err != nil {
		return nil, err
	}
	for after := int64(0); ; {
		keys, err := store.AddressKeys(ctx, after, addressKeyPage, false)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			records, after = append(records, addressKeyRecordOf(k)), k.Seq
		}
		if len(keys) < addressKeyPage {
			return records, nil
		}
	}
}

func (s *Server) publishedAddressKeys(ctx context.Context, userID string) ([]addressKeyRecord, error) {
	records := []addressKeyRecord{}
	if !s.nativeMail {
		return records, nil
	}
	store, err := s.userStore(userID)
	if err != nil {
		return nil, err
	}
	st, err := config.LoadUserSettings(s.userSettingsPath(userID))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, m := range st.MaskedAddresses {
		if !m.Live(now) {
			continue
		}
		k, ok, err := store.PublishedAddressKey(ctx, m.Address)
		if err != nil {
			return nil, err
		}
		if ok {
			records = append(records, addressKeyRecordOf(k))
		}
	}
	return records, nil
}

// handleAddressKeyPublish is PUT /api/addresses/masked/{address}/key {version, secret,
// certificates: {v4, v6}, proof}: it records the key the owner's client calculated for the address and
// gives it to senders from then on. The fingerprints are the server's own reading of the
// certificates. It can't tell whether they come from the secret, so the account's own key signs
// them: a web session without the unlocked ring publishes nothing.
func (s *Server) handleAddressKeyPublish(w http.ResponseWriter, r *http.Request) {
	userID, mailboxID, ok := s.maskedGate(w, r)
	if !ok {
		return
	}
	var req struct {
		Version      string                 `json:"version"`
		Secret       string                 `json:"secret"`
		Certificates addressKeyCertificates `json:"certificates"`
		Proof        string                 `json:"proof"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req) != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ac, _ := authFromContext(r)
	caps, err := s.maskedCapsFor(r.Context(), ac.OrgID)
	if err != nil {
		s.answerMasked(w, userID, "publish_masked_key", err)
		return
	}
	address := strings.ToLower(r.PathValue("address"))
	var k state.AddressKey
	// Under the lock that pausing, deleting and deleting the account's key take too.
	err = s.withMaskedSettings(r.Context(), ac.UserID, func(ctx context.Context, st *config.UserSettings, _ func() error) error {
		i := slices.IndexFunc(st.MaskedAddresses, func(m config.MaskedAddress) bool { return m.Address == address })
		if i < 0 {
			return errMaskedUnknown
		}
		x, err := s.ssoLifecycle.NativeAddress(address)
		switch m := st.MaskedAddresses[i]; {
		case err != nil:
			return err
		case m.State == "deleted":
			return errMaskedDeleted
		case m.State == "active" && !m.Live(time.Now()):
			return errMaskedExpired
		case x.Address == "" || x.Mailbox != mailboxID:
			return errMaskedUnknown
		case m.State != "active" || x.State != "active":
			return errAddressKeyPaused
		}
		if k, err = addressKeyOf(address, req.Version, req.Secret, req.Certificates); err != nil {
			return err
		}
		u, err := s.users.Get(ac.UserID)
		if err != nil {
			return err
		}
		if u.PGPProtection() != users.PGPProtectionClient || u.PGPKeyring == nil || u.PGPKeyring.AddressSecret != k.Secret {
			return errAddressKeySecret
		}
		if own := cmp.Or(u.PGPPublicKeyV6, u.PGPPublicKey); !pgpmail.SignedBy(own, addressKeyProofMessage(k), []byte(req.Proof)) {
			return errAddressKeyProof
		}
		store, err := s.userStore(ac.UserID)
		if err != nil {
			return err
		}
		if err := s.deleteOwedAddressKeys(ctx, ac.UserID); err != nil {
			return err
		}
		// Addresses made before they got keys count too, so never fewer than the usual limit.
		return store.PublishAddressKey(ctx, k, max(caps.perDay, maskedPerDay))
	})
	if s.answerMasked(w, userID, "publish_masked_key", err) {
		return
	}
	writeJSON(w, http.StatusOK, addressKeyRecordOf(state.AddressKey{Address: k.Address, Version: k.Version, Secret: k.Secret, V4: k.V4, V4Subkey: k.V4Subkey, V6: k.V6, V6Subkey: k.V6Subkey}))
}

// addressKeyProofMessage is what the account's v6 key signs, or its v4 key when it has no v6 one, to
// publish k. No mail starts like it, so a signature on mail is never one of these.
func addressKeyProofMessage(k state.AddressKey) []byte {
	return fmt.Appendf(nil, "kypost-address-key/%s\n%s\n%s\n%x\n%x", k.Version, k.Address, k.Secret, sha256.Sum256(k.V4Certificate), sha256.Sum256(k.V6Certificate))
}

// addressKeyOf checks what a client sent. The certificates must be exactly of the frozen form and
// name nothing but address, so nothing in them can point to the account.
func addressKeyOf(address, version, secret string, certificates addressKeyCertificates) (k state.AddressKey, err error) {
	if version != addresskey.Version {
		return k, errAddressKeyVersion
	}
	if len(secret) != 64 || strings.Trim(secret, "0123456789ABCDEF") != "" {
		return k, errAddressKeyForm
	}
	v4, err := addresskey.CheckV4(certificates.V4, address)
	if err != nil {
		return k, errAddressKeyForm
	}
	v6, err := addresskey.CheckV6(certificates.V6, address)
	if err != nil {
		return k, errAddressKeyForm
	}
	return state.AddressKey{Address: address, Version: version, Secret: secret,
		V4: fmt.Sprintf("%X", v4.Fingerprint), V4Subkey: fmt.Sprintf("%X", v4.Subkey), V6: fmt.Sprintf("%X", v6.Fingerprint), V6Subkey: fmt.Sprintf("%X", v6.Subkey),
		V4Certificate: v4.Certificate, V6Certificate: v6.Certificate}, nil
}

// clearPGPIdentity deletes the account's OpenPGP key and then the records of its hidden addresses'
// keys, which are calculated from it. In that order a refused deletion loses no record. Without the
// key no sender is given a record; those that can't be deleted now stay owed on the account, and
// the next list, publishing or sweep deletes them.
func (s *Server) clearPGPIdentity(ctx context.Context, userID string, expectedRevision *uint64) (users.User, error) {
	if !s.nativeMail {
		return s.users.ClearPGPIdentity(userID, expectedRevision)
	}
	var cleared users.User
	// The lock keeps publishing out from between the two.
	err := s.withMaskedSettings(ctx, userID, func(ctx context.Context, _ *config.UserSettings, _ func() error) (err error) {
		if cleared, err = s.users.ClearPGPIdentity(userID, expectedRevision); err != nil {
			return err
		}
		if err := s.deleteOwedAddressKeys(ctx, userID); err != nil {
			s.logger.Error("address keys of a deleted key not deleted yet; tried again later", "user_id", userID, "error", err.Error())
		}
		return nil
	})
	return cleared, err
}

// deleteOwedAddressKeys deletes the records left from a key the account has deleted, if any. The
// caller holds the settings lock, so none of a later key are among them.
func (s *Server) deleteOwedAddressKeys(ctx context.Context, userID string) error {
	u, err := s.users.Get(userID)
	if err != nil || !u.AddressKeysOwed {
		return err
	}
	store, err := s.userStore(userID)
	if err != nil {
		return err
	}
	if err := store.DeleteAddressKeys(ctx); err != nil {
		return err
	}
	return s.users.ClearAddressKeysOwed(userID)
}

func (s *Server) finishAddressKeyDeletion(ctx context.Context, userID string) error {
	return s.withMaskedSettings(ctx, userID, func(ctx context.Context, _ *config.UserSettings, _ func() error) error {
		return s.deleteOwedAddressKeys(ctx, userID)
	})
}
