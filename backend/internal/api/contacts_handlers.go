package api

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpdiscovery"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// contactPayload is the client-supplied subset of contacts.Contact — it omits
// the server-assigned/bookkeeping fields (uid, rev, deleted, timestamps).
type contactPayload struct {
	FormattedName string                    `json:"fn"`
	GivenName     string                    `json:"givenName,omitempty"`
	FamilyName    string                    `json:"familyName,omitempty"`
	MiddleName    string                    `json:"middleName,omitempty"`
	Prefix        string                    `json:"prefix,omitempty"`
	Suffix        string                    `json:"suffix,omitempty"`
	Nickname      string                    `json:"nickname,omitempty"`
	Org           string                    `json:"org,omitempty"`
	Title         string                    `json:"title,omitempty"`
	Emails        []contacts.ContactValue   `json:"emails,omitempty"`
	Phones        []contacts.ContactValue   `json:"phones,omitempty"`
	Addresses     []contacts.ContactAddress `json:"addresses,omitempty"`
	Notes         string                    `json:"notes,omitempty"`
	Birthday      string                    `json:"birthday,omitempty"`

	// PhotoRef is server-owned: it is set only by POST /api/contacts/{id}/photo
	// and cleared by DELETE. It is serialized so a GET response carries it, but
	// toContact deliberately ignores whatever a client sends back — see the
	// comment there. It used to be copied through, which made the one thing
	// standing between a client string and an os.Stat + http.ServeFile a lone
	// filepath.Base; that blocks traversal but not "..", which resolves to the
	// caller's own state directory.
	PhotoRef           string                        `json:"photoRef,omitempty"`
	GroupIDs           []string                      `json:"groupIDs,omitempty"`
	PGPKey             string                        `json:"pgpKey,omitempty"`
	IMs                []contacts.ContactIM          `json:"ims,omitempty"`
	Websites           []contacts.ContactURL         `json:"websites,omitempty"`
	Relations          []contacts.ContactRelation    `json:"relations,omitempty"`
	Events             []contacts.ContactEvent       `json:"events,omitempty"`
	PhoneticGivenName  string                        `json:"phoneticGivenName,omitempty"`
	PhoneticFamilyName string                        `json:"phoneticFamilyName,omitempty"`
	Department         string                        `json:"department,omitempty"`
	CustomFields       []contacts.ContactCustomField `json:"customFields,omitempty"`
	Pronouns           string                        `json:"pronouns,omitempty"`
}

// capValues bounds one repeatable field to maxValuesPerField entries.
//
// The JSON contact path accepted unbounded arrays — 20,000 emails on one
// contact went in — while the vCard path that writes the SAME records has
// capped every repeatable family at 64 since it was written. The asymmetry is
// the whole point: two write paths, one shared file, one bound. It is not a
// cross-user issue (contacts.json is per-user, so this is self-DoS), which is
// why it is a consistency fix rather than a finding, but a client that can
// write a record the other writer refuses to produce is a bug waiting to be
// found through the reader they share.
func capValues[T any](in []T) []T {
	if len(in) <= maxValuesPerField {
		return in
	}
	return in[:maxValuesPerField]
}

func (p contactPayload) toContact(uid string) contacts.Contact {
	return contacts.Contact{
		UID:           uid,
		FormattedName: strings.TrimSpace(p.FormattedName),
		GivenName:     p.GivenName,
		FamilyName:    p.FamilyName,
		MiddleName:    p.MiddleName,
		Prefix:        p.Prefix,
		Suffix:        p.Suffix,
		Nickname:      p.Nickname,
		Org:           p.Org,
		Title:         p.Title,
		Emails:        capValues(p.Emails),
		Phones:        capValues(p.Phones),
		Addresses:     capValues(p.Addresses),
		Notes:         p.Notes,
		Birthday:      p.Birthday,
		// PhotoRef is intentionally NOT copied from the payload. It names a
		// file the server writes and later serves; callers do not get to
		// choose it. Callers that need to preserve an existing photo across an
		// update get it carried forward by the store, not echoed by the client.
		GroupIDs:           capValues(p.GroupIDs),
		PGPKey:             p.PGPKey,
		IMs:                capValues(p.IMs),
		Websites:           capValues(p.Websites),
		Relations:          capValues(p.Relations),
		Events:             capValues(p.Events),
		PhoneticGivenName:  p.PhoneticGivenName,
		PhoneticFamilyName: p.PhoneticFamilyName,
		Department:         p.Department,
		CustomFields:       capValues(p.CustomFields),
		Pronouns:           p.Pronouns,
	}
}

// checkContactKeyWrite refuses a client-supplied key that fails
// validateContactKey. Resending the stored key unchanged is not a new key and
// is accepted as-is, so a key that has since expired does not block edits.
func checkContactKeyWrite(c contacts.Contact, stored string) error {
	if c.PGPKey == "" || c.PGPKey == stored {
		return nil
	}
	return validateContactKey(c.PGPKey, c.Emails)
}

// discoveryCreatedEmails returns the email addresses of the contact at uid if
// it exists and was created by the key-discovery ladder — the set to suppress
// when it is deleted. A non-discovery contact (or a missing one) yields nil,
// so deleting it records no suppression.
func discoveryCreatedEmails(store *contacts.Store, uid string) ([]string, error) {
	c, ok, err := store.Get(uid)
	if err != nil {
		return nil, err
	}
	if !ok || !c.DiscoveryCreated {
		return nil, nil
	}
	emails := make([]string, 0, len(c.Emails))
	for _, e := range c.Emails {
		if v := strings.TrimSpace(e.Value); v != "" {
			emails = append(emails, v)
		}
	}
	return emails, nil
}

// suppressDiscoveryOnDelete records a discovery opt-out (reason "deleted") for
// each address of a removed discovery-created contact, so the ladder does not
// silently re-create it on the next encrypted send. Best-effort: a failed
// write is swallowed because the delete itself already succeeded.
func (s *Server) suppressDiscoveryOnDelete(userID string, emails []string) {
	dir := s.userStateDir(userID)
	for _, e := range emails {
		_ = pgpdiscovery.AddSuppression(dir, e, pgpdiscovery.ReasonDeleted)
	}
}

// handleContacts serves the caller's own address book list and creates new
// contacts.
func (s *Server) handleContacts(w http.ResponseWriter, r *http.Request) {
	store, err := s.contactsFor(r)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := store.List()
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		if list == nil {
			list = []contacts.Contact{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"contacts": list})
	case http.MethodPost:
		var payload contactPayload
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(payload.FormattedName) == "" {
			http.Error(w, "fn is required", http.StatusBadRequest)
			return
		}
		if ac, ok := authFromContext(r); ok {
			ids, gerr := s.sanitizeGroupIDsForUser(ac.UserID, payload.GroupIDs)
			if gerr != nil {
				http.Error(w, "failed to read groups", documentStatus(gerr, http.StatusInternalServerError))
				return
			}
			payload.GroupIDs = ids
		}
		c := payload.toContact("")
		if err := checkContactKeyWrite(c, ""); err != nil {
			http.Error(w, "invalid PGP key: "+err.Error(), http.StatusBadRequest)
			return
		}
		created, err := store.Upsert(c)
		if err != nil {
			http.Error(w, "failed to create contact", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.invalidatePGPVerdictsOnKeyChange(r, contacts.Contact{}, created)
		writeJSON(w, http.StatusOK, created)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleContactsDedupe finds and merges duplicate contacts in the caller's own
// address book, returning a report of what merged. Duplicates arrive because
// web CRUD, mobile sync, and the CardDAV client pull each assign their own UIDs.
func (s *Server) handleContactsDedupe(w http.ResponseWriter, r *http.Request) {
	store, err := s.contactsFor(r)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}
	report, err := store.Dedupe()
	if err != nil {
		http.Error(w, "failed to dedupe contacts", documentStatus(err, http.StatusInternalServerError))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// handleContactByID serves single-contact read/update/delete for the caller's
// own address book.
func (s *Server) handleContactByID(w http.ResponseWriter, r *http.Request) {
	store, err := s.contactsFor(r)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	if uid == "" {
		http.Error(w, "id is required", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		c, ok, err := store.Get(uid)
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		if !ok || c.Deleted {
			http.Error(w, "contact not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, c)
	case http.MethodPut:
		existing, ok, err := store.Get(uid)
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		if !ok || existing.Deleted {
			http.Error(w, "contact not found", http.StatusNotFound)
			return
		}
		var payload contactPayload
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(payload.FormattedName) == "" {
			http.Error(w, "fn is required", http.StatusBadRequest)
			return
		}
		if ac, ok := authFromContext(r); ok {
			ids, gerr := s.sanitizeGroupIDsForUser(ac.UserID, payload.GroupIDs)
			if gerr != nil {
				http.Error(w, "failed to read groups", documentStatus(gerr, http.StatusInternalServerError))
				return
			}
			payload.GroupIDs = ids
		}
		c := payload.toContact(uid)
		if err := checkContactKeyWrite(c, existing.PGPKey); err != nil {
			http.Error(w, "invalid PGP key: "+err.Error(), http.StatusBadRequest)
			return
		}
		updated, err := store.Upsert(c)
		if err != nil {
			http.Error(w, "failed to update contact", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.invalidatePGPVerdictsOnKeyChange(r, existing, updated)
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		// Both reads run before the delete and both must succeed: `deleted` is
		// the before-image the verdict invalidation is computed from, and
		// `emails` is the discovery opt-out set. Deleting without them removes
		// the key while leaving cached verdicts standing and lets the discovery
		// ladder re-create the contact on the next encrypted send.
		deleted, _, err := store.Get(uid)
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		emails, err := discoveryCreatedEmails(store, uid)
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		removed, err := store.Delete(uid)
		if err != nil {
			http.Error(w, "failed to delete contact", documentStatus(err, http.StatusInternalServerError))
			return
		}
		if removed && len(emails) > 0 {
			if ac, ok := authFromContext(r); ok {
				s.suppressDiscoveryOnDelete(ac.UserID, emails)
			}
		}
		if removed {
			s.invalidatePGPVerdictsOnKeyChange(r, deleted, contacts.Contact{})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleContactPGPKeyConfirm records that the user compared the contact's
// pinned key fingerprint with its owner, so that key's signatures read as
// verified. It is a trust grant, so it takes the same step-up as one.
func (s *Server) handleContactPGPKeyConfirm(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Fingerprint string `json:"fingerprint"`
		AuthSecret  string `json:"authSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Fingerprint) == "" {
		http.Error(w, "fingerprint is required", http.StatusBadRequest)
		return
	}
	if !s.confirmActor(w, r, ac.UserID, req.AuthSecret) {
		return
	}
	store, err := s.contactsFor(r)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}
	c, found, err := store.ConfirmPGPKey(r.PathValue("id"), req.Fingerprint)
	switch {
	case errors.Is(err, contacts.ErrPGPKeyMismatch):
		http.Error(w, "the fingerprint does not match this contact's current key", http.StatusConflict)
	case err != nil:
		http.Error(w, "failed to update contact", documentStatus(err, http.StatusInternalServerError))
	case !found:
		http.Error(w, "contact not found", http.StatusNotFound)
	default:
		writeJSON(w, http.StatusOK, c)
	}
}

// handleContactsBulkDelete deletes multiple contacts in the caller's own
// address book, returning a report of successes and failures.
func (s *Server) handleContactsBulkDelete(w http.ResponseWriter, r *http.Request) {
	store, err := s.contactsFor(r)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}

	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	uniqueIDs := make([]string, 0, len(req.IDs))
	seen := map[string]bool{}
	for _, uid := range req.IDs {
		clean := strings.TrimSpace(uid)
		if clean == "" {
			continue
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		uniqueIDs = append(uniqueIDs, clean)
	}
	if len(uniqueIDs) == 0 {
		http.Error(w, "at least one id is required", http.StatusBadRequest)
		return
	}
	if len(uniqueIDs) > maxContactsBulkDeleteIDs {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error":  "too many ids in one request",
			"maxIds": maxContactsBulkDeleteIDs,
		})
		return
	}

	type bulkDeleteFailure struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	ac, _ := authFromContext(r)
	failures := make([]bulkDeleteFailure, 0)

	// Collect first, write once — the same reason handleContactsSync batches:
	// store.Delete takes the file lock, re-reads contacts.json and rewrites the
	// whole file with an fsync, so this loop used to be one full-file rewrite
	// per id, blocking every other reader of the address book throughout.
	ops := make([]contacts.BatchOp, 0, len(uniqueIDs))
	suppress := make([]string, 0)
	for _, uid := range uniqueIDs {
		emails, err := discoveryCreatedEmails(store, uid)
		if err != nil {
			failures = append(failures, bulkDeleteFailure{ID: uid, Error: err.Error()})
			continue
		}
		ops = append(ops, contacts.BatchOp{Delete: true, UID: uid})
		suppress = append(suppress, emails...)
	}
	processed := len(ops)
	if err := store.ApplyBatch(ops); err != nil {
		// All or nothing: nothing was deleted, so every id in the batch failed.
		for _, op := range ops {
			failures = append(failures, bulkDeleteFailure{ID: op.UID, Error: err.Error()})
		}
		processed = 0
		suppress = nil
	}
	if len(suppress) > 0 {
		s.suppressDiscoveryOnDelete(ac.UserID, suppress)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        len(failures) == 0,
		"processed": processed,
		"failed":    failures,
	})
}

// hostedCardDAVMaxLifetime is the absolute ceiling enforced on existing
// CardDAV app passwords in hosted multi-tenant mode (minting new ones stays 404).
const hostedCardDAVMaxLifetime = 90 * 24 * time.Hour

// davPasswordFile is the on-disk shape of the caller's app-specific CardDAV
// password (an Argon2id hash, never the raw secret — the raw value is shown
// exactly once at generation time).
type davPasswordFile struct {
	Hash      string `json:"hash"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

func (s *Server) currentDAVTime() time.Time {
	if s.davNow != nil {
		return s.davNow().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) stateStore() *state.Store {
	if s.shared != nil {
		return s.shared
	}
	return s.globalStore
}

func (s *Server) ensureHostedCardDAVCeilingEpoch(ctx context.Context) {
	st := s.stateStore()
	if st == nil {
		return
	}
	if _, err := st.EnsureHostedCardDAVCeilingEpoch(ctx, s.currentDAVTime()); err != nil && s.logger != nil {
		s.logger.Error("failed to persist hosted CardDAV ceiling epoch", "error", err.Error())
	}
}

// hostedDAVPasswordExpiry computes the effective absolute expiry for f in
// hosted multi-tenant mode. Existing files without expiresAt receive
// createdAt+90d when that falls between migrationEpoch and migrationEpoch+90d,
// or migrationEpoch+90d otherwise, anchoring legacy grace periods to upgrade
// time rather than first request time.
func hostedDAVPasswordExpiry(f davPasswordFile, migrationEpoch time.Time) (exp time.Time, needsBackfill, ok bool) {
	if raw := strings.TrimSpace(f.ExpiresAt); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		return t.UTC(), false, err == nil
	}
	if migrationEpoch.IsZero() {
		return time.Time{}, false, false
	}
	epoch := migrationEpoch.UTC().Truncate(time.Second)
	grace := epoch.Add(hostedCardDAVMaxLifetime)
	if created, err := time.Parse(time.RFC3339, strings.TrimSpace(f.CreatedAt)); err == nil {
		cand := created.UTC().Add(hostedCardDAVMaxLifetime)
		if cand.After(epoch) && cand.Before(grace) {
			return cand, true, true
		}
	}
	return grace, true, true
}

// ensureHostedDAVPasswordExpiry persists the backfilled expiresAt on a legacy
// hosted carddav-auth.json when absent, anchored to the persisted upgrade epoch,
// preserving any concurrent write or delete.
func (s *Server) ensureHostedDAVPasswordExpiry(ctx context.Context, userID string, f davPasswordFile, now time.Time) (davPasswordFile, time.Time, bool, error) {
	if strings.TrimSpace(f.ExpiresAt) != "" {
		exp, _, ok := hostedDAVPasswordExpiry(f, time.Time{})
		return f, exp, ok, nil
	}
	st := s.stateStore()
	if st == nil {
		return f, time.Time{}, false, errors.New("hosted CardDAV ceiling epoch store unavailable")
	}
	epoch, okEpoch, err := st.HostedCardDAVCeilingEpoch(ctx)
	if err != nil {
		return f, time.Time{}, false, err
	}
	if !okEpoch {
		return f, time.Time{}, false, errors.New("hosted CardDAV ceiling epoch not initialized")
	}
	exp, needsBackfill, ok := hostedDAVPasswordExpiry(f, epoch)
	if !ok || !needsBackfill {
		return f, exp, ok, nil
	}
	updated := f
	updated.ExpiresAt = exp.UTC().Format(time.RFC3339)
	changed := false
	doc := vol.OpenDocument(s.userCardDAVAuthPath(userID))
	err = doc.Update(func() error {
		cur, exists, err := readDAVDocument(doc)
		if err != nil {
			return err
		}
		if !exists || cur.Hash != f.Hash {
			changed = true
			return nil
		}
		if strings.TrimSpace(cur.ExpiresAt) != "" {
			updated = cur
			return nil
		}
		cur.ExpiresAt = exp.UTC().Format(time.RFC3339)
		b, err := json.MarshalIndent(cur, "", "  ")
		if err != nil {
			return err
		}
		if err := doc.Write(b); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		if !now.Before(exp) {
			return updated, exp, true, nil
		}
		return f, time.Time{}, false, err
	}
	if changed {
		return f, time.Time{}, false, nil
	}
	exp, _, ok = hostedDAVPasswordExpiry(updated, epoch)
	return updated, exp, ok, nil
}

func (s *Server) readDAVPassword(userID string) (davPasswordFile, bool, error) {
	return readDAVDocument(vol.OpenDocument(s.userCardDAVAuthPath(userID)))
}

func readDAVDocument(doc *vol.Document) (davPasswordFile, bool, error) {
	b, err := doc.Read()
	if err != nil {
		if os.IsNotExist(err) {
			return davPasswordFile{}, false, nil
		}
		return davPasswordFile{}, false, err
	}
	var f davPasswordFile
	if err := json.Unmarshal(b, &f); err != nil {
		return davPasswordFile{}, false, err
	}
	return f, true, nil
}

func (s *Server) writeDAVPassword(userID string, f davPasswordFile) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	doc := vol.OpenDocument(s.userCardDAVAuthPath(userID))
	return doc.Update(func() error {
		if _, err := doc.Read(); err != nil && !os.IsNotExist(err) {
			return err
		}
		return doc.Write(b)
	})
}

// handleContactsDAVPassword manages the caller's app-specific CardDAV
// password: GET reports whether one is configured, POST (re)generates one
// after a step-up (returning the raw secret exactly once), DELETE revokes it.
func (s *Server) handleContactsDAVPassword(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		f, exists, err := s.readDAVPassword(ac.UserID)
		if err != nil {
			http.Error(w, "failed to read carddav password state", documentStatus(err, http.StatusInternalServerError))
			return
		}
		resp := map[string]any{"configured": exists}
		if exists {
			if s.multiTenant() {
				now := s.currentDAVTime()
				var exp time.Time
				var okExp bool
				f, exp, okExp, err = s.ensureHostedDAVPasswordExpiry(r.Context(), ac.UserID, f, now)
				if err != nil {
					http.Error(w, "failed to read carddav password state", documentStatus(err, http.StatusInternalServerError))
					return
				}
				resp["expiresAt"] = f.ExpiresAt
				resp["expired"] = !okExp || !now.Before(exp)
			}
			resp["createdAt"] = f.CreatedAt
		}
		writeJSON(w, http.StatusOK, resp)
	case http.MethodPost:
		// Hosted contacts sync through the account provider's own apps, so no
		// long-lived CardDAV credential is minted in multi-tenant mode.
		if s.multiTenant() {
			http.NotFound(w, r)
			return
		}
		// The password outlives this session and logout, so minting it takes
		// the same step-up as an agent token: a stolen cookie alone must not
		// turn into a lasting contacts credential.
		var req struct {
			AuthSecret string `json:"authSecret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if !s.confirmActor(w, r, ac.UserID, req.AuthSecret) {
			return
		}
		raw, err := randomToken(24)
		if err != nil {
			http.Error(w, "failed to generate password", documentStatus(err, http.StatusInternalServerError))
			return
		}
		// Under the shared derivation slots, like every other KDF derivation
		// on a request path. This one was the clearest hole: any authenticated
		// session could POST here in a loop with no lockout and no cost, and
		// each call allocated memory outside the ceiling that was supposed to
		// bound exactly that.
		hash, err := users.HashPassword(r.Context(), raw)
		if errors.Is(err, users.ErrKDFBusy) {
			writeKDFBusy(w)
			return
		}
		if err != nil {
			http.Error(w, "failed to store password", documentStatus(err, http.StatusInternalServerError))
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		// Under the same file lock rehashDAVAppPassword takes, so an in-flight
		// hash upgrade of the OLD password cannot land on top of this one.
		if err := s.writeDAVPassword(ac.UserID, davPasswordFile{Hash: hash, CreatedAt: now}); err != nil {
			http.Error(w, "failed to persist carddav password", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.davCredentials.invalidateUser(ac.Username)
		writeJSON(w, http.StatusOK, map[string]any{"password": raw, "createdAt": now})
	case http.MethodDelete:
		// Same lock: a revoke that lands between an in-flight rehash's re-read
		// and its write was the resurrection bug — see rehashDAVAppPassword.
		if err := vol.OpenDocument(s.userCardDAVAuthPath(ac.UserID)).Update(func() error {
			if err := vol.RemoveFile(s.userCardDAVAuthPath(ac.UserID)); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}); err != nil {
			http.Error(w, "failed to revoke carddav password", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.davCredentials.invalidateUser(ac.Username)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// contactSyncChange is one mobile-side create/update/delete pushed via
// POST /api/contacts/sync. Rev carries the client's last-known revision but
// is not currently used for conflict rejection — v1 policy is last-write-wins
// (see backend/AGENTS.md and docs/API.md).
type contactSyncChange struct {
	UID     string `json:"uid"`
	Rev     int64  `json:"rev"`
	Deleted bool   `json:"deleted,omitempty"`
	// Explicit consent to import a kept contact without a rejected key.
	OmitUnusableKey bool `json:"omitUnusableKey,omitempty"`
	contactPayload
}

type contactsSyncPushRequest struct {
	BaseCursor int64               `json:"baseCursor"`
	Changes    []contactSyncChange `json:"changes"`
}

// handleContactsSync is the mobile two-way sync endpoint. It is unauthenticated
// by web session — like handleNotificationNativePull, the caller proves
// ownership of a specific paired device with the deviceId + deviceSecret
// minted during registration (POST /api/notifications/native/register), sent
// via the X-Kypost-Device-Id/X-Kypost-Device-Secret headers (see
// device_auth.go).
// maxContactsSyncChanges bounds one mobile-sync push.
//
// The 1 MiB body limit alone was not a bound on work: a compact change is on the
// order of 200 bytes, so a full body could carry several thousand of them, and
// each one used to be an independent full-file rewrite under the store's lock.
// Batching (see contacts.Store.ApplyBatch) removed the per-change cost, and this
// bounds the size of the single transaction that replaced it. A client with more
// than this to push pages it.
const maxContactsSyncChanges = 500

// maxContactsSyncBodyBytes bounds one mobile-sync push body.
const maxContactsSyncBodyBytes = 1 << 20

// maxContactsBulkDeleteIDs bounds one bulk delete from the web UI. Same figure
// and same reason as maxContactsSyncChanges — it sizes a single ApplyBatch
// transaction — but its own constant because the two endpoints have separate
// clients that page off separate limits.
const maxContactsBulkDeleteIDs = maxContactsSyncChanges

func (s *Server) handleContactsSync(w http.ResponseWriter, r *http.Request) {
	userID, _, ok, retryAfter := s.deviceAuthFromRequest(r)
	if !ok {
		writeDeviceAuthFailure(w, retryAfter)
		return
	}
	// This route MUTATES on a device credential, which no shared middleware
	// meters. See meterDeviceWrite.
	if !s.meterDeviceWrite(w, r, userID) {
		return
	}
	store, err := s.userContactsStore(userID)
	if err != nil {
		http.Error(w, "failed to open contacts store", documentStatus(err, http.StatusInternalServerError))
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.writeContactsSyncResponse(w, store, parseNonNegativeInt64Query(r, "since"))
	case http.MethodPost:
		// An over-cap body is the same "split the batch" signal as too many
		// changes, so it gets the same 413 shape a client pages off.
		var req contactsSyncPushRequest
		tooLarge := ""
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxContactsSyncBodyBytes)).Decode(&req); err != nil {
			if contactImportReadStatus(err) != http.StatusRequestEntityTooLarge {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			tooLarge = "request body too large"
		} else if len(req.Changes) > maxContactsSyncChanges {
			tooLarge = "too many changes in one request"
		}
		if tooLarge != "" {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":      tooLarge,
				"maxChanges": maxContactsSyncChanges,
				"maxBytes":   maxContactsSyncBodyBytes,
			})
			return
		}

		// Translate first, write once. This was a loop calling store.Upsert /
		// store.Delete per change, and each of those takes the file lock,
		// re-reads contacts.json and rewrites the whole file with an fsync —
		// so a large push from a phone that had been offline was one full-file
		// rewrite per contact.
		//
		// It was also non-atomic: a failure at change 500 left 499 committed and
		// returned 500, after which the client resynced from its old base cursor
		// and re-applied everything. ApplyBatch commits all or none, which is
		// what makes the cursor returned below mean anything.
		live, err := store.List()
		if err != nil {
			http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
			return
		}
		storedKeys := make(map[string]string, len(live))
		for _, c := range live {
			storedKeys[c.UID] = c.PGPKey
		}
		ops := make([]contacts.BatchOp, 0, len(req.Changes))
		for _, change := range req.Changes {
			uid := strings.TrimSpace(change.UID)
			if change.Deleted {
				if uid == "" {
					continue
				}
				ops = append(ops, contacts.BatchOp{Delete: true, UID: uid})
				continue
			}
			if strings.TrimSpace(change.FormattedName) == "" {
				continue
			}
			ids, gerr := s.sanitizeGroupIDsForUser(userID, change.GroupIDs)
			if gerr != nil {
				http.Error(w, "failed to read groups", documentStatus(gerr, http.StatusInternalServerError))
				return
			}
			change.GroupIDs = ids
			c := change.toContact(uid)
			if err := checkContactKeyWrite(c, storedKeys[uid]); err != nil {
				if !change.OmitUnusableKey {
					http.Error(w, "invalid PGP key for contact "+uid+": "+err.Error(), http.StatusBadRequest)
					return
				}
				c.PGPKey = ""
			}
			ops = append(ops, contacts.BatchOp{Contact: c})
		}
		if err := store.ApplyBatch(ops); err != nil {
			http.Error(w, "failed to apply changes", documentStatus(err, http.StatusInternalServerError))
			return
		}
		s.writeContactsSyncResponse(w, store, req.BaseCursor)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) writeContactsSyncResponse(w http.ResponseWriter, store *contacts.Store, since int64) {
	changed, deleted, cursor, tooOld, err := store.ChangedSince(since)
	if err != nil {
		// A delta computed from a stale in-memory copy hands the client a
		// cursor that claims to cover changes this process could not read, and
		// the client then never asks for them again.
		http.Error(w, "failed to read contacts", documentStatus(err, http.StatusInternalServerError))
		return
	}
	resp := map[string]any{"cursor": cursor, "tooOld": tooOld}
	if !tooOld {
		resp["changed"] = changed
		resp["deleted"] = deleted
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseNonNegativeInt64Query(r *http.Request, key string) int64 {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// invalidatePGPVerdictsOnKeyChange clears the caller's cached signature
// verdicts when a write changed a contact's PGP key.
//
// The verdict is anchored in the address book (see signerKeysForSender), so
// removing or replacing a contact's key — the obvious remediation after
// discovering a forged badge — has to reach the verdicts that key produced.
// Without this the old verdict stood for every message already in the
// 5,000-entry window, and remediating the contact did not remediate the mail.
//
// Best-effort: a stale verdict is worth logging about, not worth failing the
// contact write the user asked for.
func (s *Server) invalidatePGPVerdictsOnKeyChange(r *http.Request, before, after contacts.Contact) {
	if before.PGPKey == after.PGPKey {
		return
	}
	ac, ok := authFromContext(r)
	if !ok {
		return
	}
	// Every mailbox of the user caches verdicts against the same contacts.
	for _, mailboxID := range append([]string{""}, s.extraMailboxIDs(ac.UserID)...) {
		cache, err := s.mailboxCacheStore(ac.UserID, mailboxID)
		if err != nil {
			s.logger.Error("could not open the mail cache to invalidate pgp verdicts", "error", err.Error())
			continue
		}
		if err := cache.InvalidatePGPVerdicts(); err != nil {
			s.logger.Error("failed to invalidate cached pgp verdicts after a contact key change", "error", err.Error())
		}
	}
}
