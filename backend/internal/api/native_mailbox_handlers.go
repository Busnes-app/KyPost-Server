package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// mailboxHeader selects one of the caller's mailboxes on mail endpoints.
const mailboxHeader = "X-KyPost-Mailbox"

// extraMailboxID is the only shape CreateNativeMailbox mints: "mbx-" + UUIDv4.
// Checked at the boundary so a header or path value is never a path before
// the ledger resolves it.
var extraMailboxID = regexp.MustCompile(`^mbx-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// withMailbox admits the mailbox an X-KyPost-Mailbox header selects, inside
// withMailAuth, on every request. Absent or the caller's own user ID is the
// primary, so older clients are unchanged. Unknown, foreign and disabled
// mailboxes get the same 404 before any storage is opened: the header is
// resolved through the ledger and never used as a path before that.
func (s *Server) withMailbox(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r, ok := s.admitMailbox(w, r, r.Header.Get(mailboxHeader)); ok {
			next(w, r)
		}
	}
}

// admitMailbox is withMailbox's admission for a mailbox ID from any source.
// It writes the refusal and returns false when the caller may not proceed.
func (s *Server) admitMailbox(w http.ResponseWriter, r *http.Request, id string) (*http.Request, bool) {
	ac, ok := authFromContext(r)
	if ok && s.refuseUntilEncryptionSetup(w, r, ac) {
		return r, false
	}
	if !ok || id == "" || id == ac.UserID {
		return r, true
	}
	if !extraMailboxID.MatchString(id) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "mailbox not found"})
		return r, false
	}
	a, _, err := s.nativeMailboxAssignment(r.Context(), ac.UserID, id)
	if err == nil && s.multiTenant() {
		// The ledger already admits only the caller's own mailbox; the org gate is the
		// second, independent check K5 asks for.
		if owner, gerr := s.users.Get(a.UserID()); gerr != nil || !s.orgAdmit(ac, owner) {
			err = sso.ErrNativeMailboxUnknown
		}
	}
	if err != nil {
		if s.refuseNativeAdministrator(w, r, ac.UserID, err) {
			return r, false
		}
		if errors.Is(err, sso.ErrNativeMailboxUnknown) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "mailbox not found"})
			return r, false
		}
		http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
		return r, false
	}
	ac.Mailbox = id
	return r.WithContext(withAuthContext(r.Context(), ac)), true
}

// selectedExtraMailbox reports whether ctx carries an admitted extra mailbox.
func selectedExtraMailbox(ctx context.Context) bool {
	ac, _ := ctx.Value(authContextKey{}).(AuthContext)
	return ac.Mailbox != ""
}

// extraMailboxIDs lists the user's prepared extra mailboxes in any state, for
// maintenance of their caches; none outside native mode. An unprepared one
// has no directory, and none may be created for it before preparation.
func (s *Server) extraMailboxIDs(userID string) []string {
	if !s.nativeMail {
		return nil
	}
	all, err := s.ssoLifecycle.NativeMailboxesOf(userID)
	if err != nil {
		s.logger.Error("cannot list mailboxes", "user_id", userID, "error", err.Error())
		return nil
	}
	ids := []string{}
	for _, m := range all {
		if m.User != userID || m.Kind != "extra" {
			continue
		}
		if ok, err := vol.Exists(filepath.Join(s.mailboxStateDir(userID, m.ID), "native-mailbox.json")); err == nil && ok {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

type clientMailbox struct {
	Shared    bool            `json:"shared,omitempty"`
	CanReport bool            `json:"canReport,omitempty"`
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Addresses []clientAddress `json:"addresses"`
	// UsedBytes is what the mailbox stores against QuotaBytes, absent when
	// its database cannot be read.
	UsedBytes  *int64 `json:"usedBytes,omitempty"`
	QuotaBytes int64  `json:"quotaBytes"`
}

func usedBytes(m sso.NativeMailbox) *int64 {
	if !m.Prepared || m.Dir == "" {
		return nil
	}
	u, err := mailbox.ReadUsage(filepath.Join(m.Dir, "mailbox"))
	if err != nil {
		return nil
	}
	return &u.Bytes
}

type clientAddress struct {
	Address string `json:"address"`
	Kind    string `json:"kind"`
	Masked  bool   `json:"masked,omitempty"`
}

// handleMailboxes lists the caller's accessible mailboxes (primary first) and
// their active addresses; disabled mailboxes are omitted. It ignores the
// selection header. A non-native account has none.
func (s *Server) handleMailboxes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	out := []clientMailbox{}
	if _, native, err := s.nativeMailAssignment(r.Context(), ac.UserID); err != nil || !native {
		if err != nil {
			http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"mailboxes": out})
		return
	}
	all, err := s.ssoLifecycle.NativeMailboxesOf(ac.UserID)
	if err != nil {
		http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
		return
	}
	settings, err := config.LoadUserSettings(s.userSettingsPath(ac.UserID))
	if err != nil {
		writeUnavailable(w)
		return
	}
	for _, m := range all {
		// The primary was admitted above; its ledger state may lag a
		// reactivation until the worker reconciles it.
		if m.User != ac.UserID || m.Kind == "extra" && (m.State != "active" || !m.Prepared) {
			continue
		}
		box := clientMailbox{ID: m.ID, Kind: m.Kind, Addresses: []clientAddress{}, UsedBytes: usedBytes(m), QuotaBytes: m.QuotaBytes}
		if s.multiTenant() && m.Kind == "extra" {
			members, err := tenancy.MailboxMembers(r.Context(), s.tenancy, m.ID)
			if err != nil {
				writeUnavailable(w)
				return
			}
			box.Shared = len(members) > 0
		}
		for _, x := range m.Addresses {
			// Clients offer these as From; one on an organisation's own domain works only while
			// this server has those.
			if x.State == "active" && (x.Scope() == "" || s.ssoLifecycle.Custom != nil) {
				_, masked := settings.Masked(x.Address)
				box.Addresses = append(box.Addresses, clientAddress{Address: x.Address, Kind: x.Kind, Masked: masked})
			}
		}
		if m.Kind == "primary" {
			out = append([]clientMailbox{box}, out...)
		} else {
			out = append(out, box)
		}
	}
	if s.multiTenant() && !ac.ExportOnly { // an export takes only the person's own mailboxes
		ids, err := tenancy.SharedMailboxCandidates(r.Context(), s.tenancy, ac.UserID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		for _, id := range ids {
			if a, ok := s.sharedMailboxAssignment(r, ac, id); ok {
				grant, err := tenancy.HasReportGrant(r.Context(), s.tenancy, id, ac.UserID)
				if err != nil {
					writeUnavailable(w)
					return
				}
				out = append(out, clientMailbox{ID: id, Kind: "shared", Shared: true, CanReport: grant, Addresses: []clientAddress{{Address: a.Address, Kind: "primary"}}})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"mailboxes": out})
}

// handleNativeMailboxes lists mailboxes (GET, optional ?user=<id>) or creates
// an extra mailbox (POST {user, address}) for an everyday identity.
func (s *Server) handleNativeMailboxes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.handleNativeMailAddresses(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		User    string `json:"user"`
		Address string `json:"address"`
	}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	// Only a published native account gets an extra mailbox.
	u, err := s.users.Get(body.User)
	if err == nil && !s.staffOrgAdmit(r, u) {
		err = users.ErrNotFound
	}
	switch {
	case err == nil && u.NativeMailboxSource == "" && u.Role == users.RoleAdmin:
		err = sso.ErrNativeAddressAdministrator
	case errors.Is(err, users.ErrNotFound) || err == nil && u.NativeMailboxSource == "":
		err = sso.ErrNativeAddressUnknown
	}
	if err == nil {
		err = s.orgMailboxRoom(r.Context(), u)
	}
	if errors.Is(err, errOrgMailboxQuota) {
		ac, _ := authFromContext(r)
		s.logger.Info("native mailbox change", "actor", ac.UserID, "action", "create_mailbox", "target", "", "result", "refused")
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "code": "mailbox_quota"})
		return
	}
	m := sso.NativeMailbox{}
	if err == nil {
		err = s.withIncomingEncryptionOff(r.Context(), u.ID, func(ctx context.Context) (err error) {
			m, err = s.ssoLifecycle.CreateNativeMailbox(ctx, s.stateDir, body.User, body.Address)
			return err
		})
	}
	s.answerNativeMailbox(w, r, "create_mailbox", m, err)
}

func (s *Server) handleNativeMailboxDisable(w http.ResponseWriter, r *http.Request) {
	s.setNativeMailboxState(w, r, "disable_mailbox", false)
}

func (s *Server) handleNativeMailboxEnable(w http.ResponseWriter, r *http.Request) {
	s.setNativeMailboxState(w, r, "enable_mailbox", true)
}

func (s *Server) setNativeMailboxState(w http.ResponseWriter, r *http.Request, action string, active bool) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct{}
	if !s.nativeDomainGate(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	m, err := sso.NativeMailbox{ID: id}, sso.ErrNativeAddressUnknown
	ok, orgErr := s.staffMailboxAdmit(r, id)
	if !ok {
		s.answerNativeMailbox(w, r, action, sso.NativeMailbox{}, cmp.Or(orgErr, err))
		return
	}
	if extraMailboxID.MatchString(id) {
		set := func(ctx context.Context) (err error) {
			m, err = s.ssoLifecycle.SetNativeMailboxState(ctx, s.stateDir, id, active)
			return err
		}
		err = nil
		owner := ""
		if active {
			owner, err = s.extraMailboxOwner(id)
		}
		switch {
		case err != nil:
		case owner != "":
			err = s.withIncomingEncryptionOff(r.Context(), owner, set)
		default:
			err = set(r.Context())
		}
	}
	if m.ID == "" {
		m.ID = id
	}
	s.answerNativeMailbox(w, r, action, m, err)
}

// Incoming encryption keeps one journal per user and covers the primary
// mailbox only, so it and an active extra mailbox are mutually exclusive: an
// extra mailbox's mail would otherwise stay plaintext while the user believes
// it is encrypted. Where mail is sealed on arrival anyway, both are fine: an owner who has
// the setting on can get a mailbox that passes to them, and cannot turn it off. Disabling
// every extra mailbox lifts the rule. Both sides
// decide under the owner's settings file lock, the one EncryptIncoming is
// written under; lock order is settings, then domains, then directory. The
// poller refuses to poll past the rule as a backstop.
var (
	errExtraMailboxIncomingEncryption = errors.New("this user has incoming encryption on (or a replacement pending); they must turn it off before an additional mailbox can be created or enabled")
	errIncomingEncryptionExtraMailbox = errors.New("incoming encryption covers only your primary mailbox, so it cannot be turned on while you have an active additional mailbox; an administrator can disable your additional mailboxes, and they must stay disabled while encryption is on")
)

// extraMailboxOwner returns the ID of the user who owns the mailbox now; "" for an unknown id, which is left to the ledger's 404.
func (s *Server) extraMailboxOwner(id string) (string, error) {
	a, _, err := s.ssoLifecycle.NativeMailboxAssignment(id)
	return a.UserID(), err
}

// withIncomingEncryptionOff runs change under the owner's settings lock once
// incoming encryption is off and no replacement is pending, both read fresh. change takes its
// own locks with the context it is given.
func (s *Server) withIncomingEncryptionOff(ctx context.Context, userID string, change func(context.Context) error) error {
	ctx, release, err := config.LockUserSettings(ctx, s.userSettingsPath(userID))
	if err != nil {
		return err
	}
	defer release()
	u, err := s.users.Get(userID)
	if err != nil {
		return err
	}
	if err := s.refuseExtraBesideIncomingEncryption(u); err != nil {
		return err
	}
	return change(ctx)
}

func (s *Server) refuseExtraBesideIncomingEncryption(u users.User) error {
	settings, err := config.LoadUserSettings(s.userSettingsPath(u.ID))
	if err != nil {
		return err
	}
	if (settings.EncryptIncoming || u.IncomingEncryptionPending) && !s.sealedOnArrival(u) {
		return errExtraMailboxIncomingEncryption
	}
	return nil
}

// ownsActiveExtraMailbox reports whether the user has an active, prepared
// extra mailbox. An unfinished one can only finish through create, which
// refuses an owner with incoming encryption. Only native accounts can.
func (s *Server) ownsActiveExtraMailbox(userID string) (bool, error) {
	u, err := s.users.Get(userID)
	if err != nil || u.NativeMailboxSource == "" {
		return false, err
	}
	all, err := s.ssoLifecycle.NativeMailboxesOf(userID)
	if err != nil {
		return false, err
	}
	for _, m := range all {
		if m.User == userID && m.Kind == "extra" && m.State == "active" && m.Prepared {
			return true, nil
		}
	}
	return false, nil
}

// answerNativeMailbox maps the ledger's fixed errors as answerNativeAddress
// does and audits the mailbox, never an address.
func (s *Server) answerNativeMailbox(w http.ResponseWriter, r *http.Request, action string, m sso.NativeMailbox, err error) {
	if errors.Is(err, errExtraMailboxIncomingEncryption) {
		ac, _ := authFromContext(r)
		s.logger.Info("native mailbox change", "actor", ac.UserID, "action", action, "target", m.ID, "result", "refused")
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if err == nil {
		ac, _ := authFromContext(r)
		s.logger.Info("native mailbox change", "actor", ac.UserID, "action", action, "target", m.ID, "result", "committed")
		writeJSON(w, http.StatusOK, m)
		return
	}
	if errors.Is(err, sso.ErrNativeRoutesPending) {
		ac, _ := authFromContext(r)
		s.logger.Info("native mailbox change", "actor", ac.UserID, "action", action, "target", m.ID, "result", "committed_routes_pending")
		writeJSON(w, http.StatusOK, map[string]any{"mailbox": m.ID, "user": m.User, "kind": m.Kind, "state": m.State, "prepared": m.Prepared, "addresses": m.Addresses, "warning": sso.ErrNativeRoutesPending.Error()})
		return
	}
	s.answerNativeAddress(w, r, action, m.ID, sso.NativeAddress{}, err)
}
