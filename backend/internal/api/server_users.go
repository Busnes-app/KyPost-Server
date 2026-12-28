package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// withAdmin layers an admin-role requirement on top of withAuth. Handlers
// wrapped by it can rely on authFromContext returning an admin.
func (s *Server) withAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuth(func(w http.ResponseWriter, r *http.Request) {
		ac, ok := authFromContext(r)
		if !ok || ac.Role != users.RoleAdmin || !s.isStaff(ac) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin access required"})
			return
		}
		next(w, r)
	})
}

// withAdminStepUp confirms the acting admin (confirmActor) before next runs.
// Register inside withAdmin(withActionDigest(...)). The credential travels as
// adminAuthSecret because create and reset bodies carry a password of their own.
func (s *Server) withAdminStepUp(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body) // bounded by withActionDigest
		var cred struct {
			AuthSecret string `json:"adminAuthSecret"`
		}
		if err != nil || len(raw) > 0 && json.Unmarshal(raw, &cred) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		ac, _ := authFromContext(r)
		if !s.confirmActor(w, r, ac.UserID, cred.AuthSecret) {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		next(w, r)
	}
}

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request) {
	all, err := s.users.List()
	if err != nil {
		http.Error(w, "failed to list users", http.StatusInternalServerError)
		return
	}
	out := make([]users.Public, 0, len(all))
	for _, u := range all {
		if s.staffOrgAdmit(r, u) {
			out = append(out, u.Public())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleUsersCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}
	// Checked here as well as inside Create so a bad username is reported
	// alongside a bad password rather than only after the password passes.
	if err := users.ValidateUsername(req.Username); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := users.ValidatePassword(req.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	role, err := parseRole(req.Role)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	u, err := s.users.Create(r.Context(), req.Username, req.Password, role)
	if err != nil {
		if errors.Is(err, users.ErrUsernameTaken) {
			http.Error(w, "username already in use", http.StatusConflict)
			return
		}
		writeUserStoreError(w, err)
		return
	}
	s.logger.Info("user created", "user_id", u.ID, "role", string(u.Role))
	writeJSON(w, http.StatusCreated, u.Public())
}

// refusePausedEdit refuses an administrator's change to a paused person, whose access and
// sign-ins must be found as they were once the pause is lifted. Deactivating is not asked.
func refusePausedEdit(w http.ResponseWriter, u users.User) bool {
	if !u.Paused {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{"code": "paused", "error": brand.Name() + " is turned off for this person's organisation in KyIdentity. Turn it on there first. You can still deactivate the account here."})
	return true
}

// refuseWhileHeld refuses a change here to the access of an account that is linked to KyIdentity
// (linked) while a restore hold stands: the repair sets it from KyIdentity's evidence, and the
// release has checked it. Replacing the password and clearing the second factor count too, since
// both revoke the link. It comes before anything is changed and reads the hold where it is
// stored. No lock is needed only because a hold is never set while a server runs (a restore
// works on a stopped one, fence-restored-database refuses beside another session): it can only go away,
// and then the release is over. Setting one in a running server needs the directory lock here.
func (s *Server) refuseWhileHeld(w http.ResponseWriter, linked bool) bool {
	if !linked {
		return false
	}
	err := sso.RequireNativeRestoreReleased(s.stateDir)
	switch {
	case err == nil:
		return false
	case errors.Is(err, sso.ErrNativeRestoreHold):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "restore_held", "error": "This server was restored and isn't released yet. Until then an account linked to KyIdentity can't be changed here, because KyIdentity decides about its access. Try again after the release."})
	default:
		s.logger.Error("the restore hold can't be read; account unchanged", "error", logging.WithoutAddresses(err.Error()))
		writeUnavailable(w)
	}
	return true
}

func (s *Server) handleUsersUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Role string `json:"role"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	role, err := parseRole(req.Role)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	if role != users.RoleAdmin {
		if blocked, err := s.isLastActiveAdmin(id); err != nil {
			http.Error(w, "failed to update user", http.StatusInternalServerError)
			return
		} else if blocked {
			http.Error(w, "cannot demote the last active admin", http.StatusBadRequest)
			return
		}
	}
	before, err := s.users.Get(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if s.refuseWhileHeld(w, before.SSOSub != "") || refusePausedEdit(w, before) {
		return
	}
	// An administrator changing their own role keeps the session in use.
	keep := ""
	if sess, token, ok := s.sessionOf(r); ok && sess.UserID == id {
		keep = token
	}
	u, err := s.changeRole(r.Context(), before, role, keep)
	if errors.Is(err, errCredentialsNotEnded) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "unavailable", "error": "the role was not changed: the account's sessions could not be ended first; try again"})
		return
	}
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	// SetRole raised the account's credential generation with the role, so any
	// session or agent token made meanwhile is refused from now on; deleting it is
	// tidying up. The session in use moves to the new generation; if that fails,
	// it ends like the others.
	if sess, token, ok := s.sessionOf(r); ok && sess.UserID == u.ID {
		s.moveOwnSession(r.Context(), token, u)
	}
	s.cleanUpCredentials(r.Context(), u)
	s.logger.Info("user role updated", "user_id", u.ID, "role", string(u.Role))
	writeJSON(w, http.StatusOK, u.Public())
}

func (s *Server) handleUsersResetPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := users.ValidatePassword(req.Password); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Snapshot before deriving the new credential. A concurrent keyring update
	// must invalidate this reset; preserved opaque material needs the previous
	// password or recovery secret, which the response and audit record explain.
	before, err := s.users.Get(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if s.refuseWhileHeld(w, before.SSOSub != "") || refusePausedEdit(w, before) {
		return
	}
	destroysClientKey := before.PGPProtection() == users.PGPProtectionClient
	if !s.revokeSessionsFirst(w, id, "") {
		return
	}

	u, err := s.users.SetPassword(r.Context(), id, req.Password, true, &before.PGPRevision)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	// The admin's own session isn't among this account's sessions, so there's
	// no "current session" to keep — every one of the target's live sessions
	// (e.g. a stolen cookie the reset is meant to shut out) is revoked, along
	// with paired devices (own secret, independent of the password) and cached
	// CardDAV credentials. See revokeAllUserCredentials.
	if err := s.revokeAllUserCredentials(u); err != nil {
		http.Error(w, "password reset completed but credential revocation failed; retry immediately", http.StatusInternalServerError)
		return
	}
	if destroysClientKey {
		s.logger.Error("user password reset by admin destroyed a client-protected pgp key",
			"user_id", u.ID, "pgp_fingerprint", u.PGPFingerprint)
	} else {
		s.logger.Info("user password reset by admin", "user_id", u.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": u.Public(),
		// So the admin UI can say what just happened, and warn before the next
		// one. Public() cannot carry it: it describes the account, and this
		// describes the effect of this request.
		//
		// Named for what actually happened. SetPassword writes no envelope
		// field, and the wrapping salt lives inside the envelope rather than in
		// LoginSalt, so the key is unreadable under the NEW password and fully
		// recoverable with the old one. Calling it "destroyed" sent users to
		// regenerate, which is the one action that really does destroy it.
		"pgpKeyInaccessible": destroysClientKey,
	})
}

func (s *Server) handleUsersDeactivate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	before, err := s.users.Get(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if s.refuseWhileHeld(w, before.SSOSub != "") {
		return
	}
	if blocked, err := s.isLastActiveAdmin(id); err != nil {
		http.Error(w, "failed to deactivate user", http.StatusInternalServerError)
		return
	} else if blocked {
		http.Error(w, "cannot deactivate the last active admin", http.StatusBadRequest)
		return
	}
	if !s.revokeSessionsFirst(w, id, "") {
		return
	}
	u, err := s.users.Deactivate(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	// Cut off every credential type the account holds — web sessions, paired
	// devices, and cached CardDAV Basic Auth (see revokeAllUserCredentials).
	// The device-auth path also rejects inactive accounts live (see
	// deviceAuthFromRequest), but purging here makes revocation explicit and
	// durable across any future reactivation.
	if err := s.revokeAllUserCredentials(u); err != nil {
		http.Error(w, "user deactivated but credential revocation failed; retry immediately", http.StatusInternalServerError)
		return
	}
	_ = s.users.ClearCredentialCleanup(u.ID, u.CredentialGeneration)
	s.passMailboxesOn(r.Context(), u)
	s.logger.Info("user deactivated", "user_id", u.ID)
	writeJSON(w, http.StatusOK, u.Public())
}

func (s *Server) handleUsersReactivate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	before, err := s.users.Get(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if s.refuseWhileHeld(w, before.SSOSub != "") || refusePausedEdit(w, before) {
		return
	}
	if before.DirectoryDeleted {
		writeJSON(w, http.StatusConflict, map[string]any{"code": "deleted_in_directory", "error": "This person was deleted in KyIdentity, so the account can't be reactivated here. Add them again in KyIdentity."})
		return
	}
	u, err := s.activateAccount(r.Context(), before)
	if err != nil && !errors.Is(err, errCredentialsNotEnded) {
		writeUserStoreError(w, err)
		return
	}
	if err != nil {
		s.logger.Error("earlier credentials not ended; account left inactive", "user_id", id, "error", err.Error())
		http.Error(w, "earlier sign-ins could not be ended, so the user stays deactivated; retry", http.StatusInternalServerError)
		return
	}
	s.passMailboxesOn(r.Context(), u)
	s.logger.Info("user reactivated", "user_id", u.ID)
	writeJSON(w, http.StatusOK, u.Public())
}

// handleUsersClearMFA lets an admin reset another user's two-factor auth
// (TOTP, recovery codes, and push approval) when they've lost access to their
// authenticator, e.g. a new device with no recovery codes saved.
func (s *Server) handleUsersClearMFA(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.staffTarget(r, id); err != nil {
		writeUserStoreError(w, err)
		return
	}
	before, err := s.users.Get(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	if s.refuseWhileHeld(w, before.SSOSub != "") || refusePausedEdit(w, before) || !s.revokeSessionsFirst(w, id, "") {
		return
	}
	u, err := s.users.DisableTOTP(id)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	// Clearing MFA is an account-recovery action; revoke paired devices and
	// cached CardDAV credentials too, so nothing issued under the old trust
	// state retains access.
	if err := s.revokeAllUserCredentials(u); err != nil {
		http.Error(w, "MFA cleared but credential revocation failed; retry immediately", http.StatusInternalServerError)
		return
	}
	// Also purge any in-flight push-MFA challenge: DisableTOTP clears the
	// PushMFAEnabled bit, but a challenge already approved before this call
	// is otherwise still redeemable via handlePushFinish until it naturally
	// expires (up to a few minutes) — see mfa.Store.DeleteByUser.
	s.mfaChallenges.DeleteByUser(u.ID)
	s.logger.Info("user MFA cleared by admin", "user_id", u.ID)
	writeJSON(w, http.StatusOK, u.Public())
}

// isLastActiveAdmin reports whether the given user is the only active admin
// left, in which case deactivating or demoting them would lock everyone out
// of user management permanently.
func (s *Server) isLastActiveAdmin(id string) (bool, error) {
	all, err := s.users.List()
	if err != nil {
		return false, err
	}
	target := false
	otherActiveAdmins := 0
	for _, u := range all {
		if u.Role != users.RoleAdmin || !u.Active {
			continue
		}
		if u.ID == id {
			target = true
		} else {
			otherActiveAdmins++
		}
	}
	return target && otherActiveAdmins == 0, nil
}

func parseRole(raw string) (users.Role, error) {
	switch users.Role(strings.TrimSpace(raw)) {
	case users.RoleAdmin:
		return users.RoleAdmin, nil
	case users.RoleUser, "":
		return users.RoleUser, nil
	default:
		return "", errors.New("invalid role; expected admin or user")
	}
}

func writeUserStoreError(w http.ResponseWriter, err error) {
	// Create and SetPassword both derive Argon2id, so both can be shed. 503, not
	// "user store error": nothing was written and the caller should retry, which
	// a 500 does not say. These are admin-only endpoints, but the derivation
	// slots are shared with every login on the instance — an admin creating an
	// account during a burst waits behind them, or is told to come back.
	if errors.Is(err, users.ErrKDFBusy) {
		writeKDFBusy(w)
		return
	}
	if errors.Is(err, users.ErrAccountWriteContention) {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":             "account update is busy, try again shortly",
			"retryAfterSeconds": 1,
		})
		return
	}
	if errors.Is(err, users.ErrNotFound) {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	// A rejected password or username is caller error, not a store failure —
	// both messages are safe to echo verbatim since they only state the rule.
	if errors.Is(err, users.ErrPasswordWeak) || errors.Is(err, users.ErrUsernameInvalid) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The store now enforces the last-admin invariant inside its own write
	// lock (the handler's pre-check remains as a fast path with a friendlier
	// message, but this is the authoritative refusal).
	if errors.Is(err, users.ErrLastActiveAdmin) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, users.ErrPGPKeyringUpgradeRequired) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "keyringUpgradeRequired": true})
		return
	}
	if errors.Is(err, users.ErrPGPGenerationChanged) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "pgpStateChanged": true})
		return
	}
	if errors.Is(err, users.ErrDeviceEnvelopeVersion) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "deviceEnvelopeVersion": true})
		return
	}
	if errors.Is(err, users.ErrInvalidDeviceEnvelope) || errors.Is(err, users.ErrRetiredDeviceEnvelope) || errors.Is(err, users.ErrDeviceDeliveryIncomplete) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, users.ErrInvalidPGPKeyring) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, users.ErrIncomingEncryptionPending) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if errors.Is(err, users.ErrPGPRevisionChanged) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "pgpStateChanged": true})
		return
	}
	if errors.Is(err, users.ErrInvalidPGPRevision) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if errors.Is(err, users.ErrPGPIdentityChanged) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if errors.Is(err, users.ErrNotClientProtected) || errors.Is(err, users.ErrWouldDowngradeCustody) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if errors.Is(err, users.ErrInvalidEnvelopeSlot) || errors.Is(err, users.ErrTooManyEnvelopeSlots) ||
		errors.Is(err, users.ErrWrappedEnvelopeTooLarge) || errors.Is(err, users.ErrNoPGPIdentity) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Error(w, "user store error", http.StatusInternalServerError)
}

// activateAccount is the only way an existing account becomes active again
// (admin route and directory; native recovery holds the account until its own
// clean-up has finished). An account already active is returned as it is, so a
// double click or a retried request ends nothing. Otherwise it first ends every
// credential the account ever had (sessions, paired devices, CardDAV, agent
// tokens) and activates only once that has worked, so a failure leaves it
// inactive and a retry starts over. The check, the clean-up and the write run
// under one per-user pairing lock, so of two activations at once only the first
// cleans up and the second finds the account active. A failure of the clean-up,
// rather than of the account store, is errCredentialsNotEnded.
func (s *Server) activateAccount(ctx context.Context, u users.User) (users.User, error) {
	var current users.User
	var storeErr error
	err := s.revokeUserCredentialsHeld(ctx, u, "", false, accessReturning, nil, false, func() (bool, error) {
		cur, err := s.users.Get(u.ID)
		if err != nil {
			storeErr = err
			return false, err
		}
		current = cur
		if cur.Active {
			return false, nil
		}
		if activationCleanupHook != nil {
			if err := activationCleanupHook(); err != nil {
				return false, err
			}
		}
		return true, nil
	}, func() error {
		active, err := s.users.Reactivate(u.ID)
		if err != nil {
			storeErr = err
			return err
		}
		current = active
		if active.CredentialCleanupPending {
			// Everything was just ended, so nothing older is owed.
			_ = s.users.ClearCredentialCleanup(active.ID, active.CredentialGeneration)
		}
		return nil
	})
	if err != nil {
		// The clean-up reads the account too; one deleted meanwhile is not found.
		if storeErr == nil && !errors.Is(err, users.ErrNotFound) {
			err = errors.Join(errCredentialsNotEnded, err)
		}
		return users.User{}, err
	}
	return current, nil
}

// activationCleanupHook, when set by a test and returning an error, stands in
// for activateAccount's credential clean-up failing.
var activationCleanupHook func() error

// errCredentialsNotEnded refuses a role change or activation whose credentials
// could not be ended first; the account is unchanged.
var errCredentialsNotEnded = errors.New("sessions and agent tokens could not be ended")

// changeRole is how a role changes. It first ends u's agent tokens and sessions
// (except keepToken) and changes nothing when that fails: a replica that does not
// check credential generations would otherwise accept a left-over session with the
// new role. SetRole then raises the generation, which refuses whatever was made in
// between. The role u already has ends nothing.
func (s *Server) changeRole(ctx context.Context, u users.User, role users.Role, keepToken string) (users.User, error) {
	if u.Role != role {
		if s.globalStore != nil {
			if err := s.globalStore.DeleteUserAgentTokens(ctx, u.ID); err != nil {
				return users.User{}, errors.Join(errCredentialsNotEnded, err)
			}
		}
		if err := s.revokeUserSessions(u.ID, keepToken); err != nil {
			return users.User{}, errors.Join(errCredentialsNotEnded, err)
		}
		if keepToken != "" {
			if _, err := s.changeSession(ctx, keepToken, func(cur *Session) bool {
				cur.MovingUntil = time.Now().Add(sessionMoveWait)
				return true
			}); err != nil {
				return users.User{}, errors.Join(errCredentialsNotEnded, err)
			}
		}
		if beforeRoleWriteHook != nil {
			beforeRoleWriteHook()
		}
	}
	return s.users.SetRole(u.ID, role)
}

// beforeRoleWriteHook, when set by a test, runs between changeRole ending the
// credentials and writing the role: where a sign-in on another replica can fall.
var beforeRoleWriteHook func()

// credentialCleanupHook, when set by a test and returning an error, stands in
// for every delete in cleanUpCredentials failing.
var credentialCleanupHook func() error

// sessionMoveWait bounds how long changeRole's kept session may wait for
// moveOwnSession; after it, a session still on the old generation ends.
const sessionMoveWait = 30 * time.Second

// errSessionMoving is a session between those two: unavailable, not signed out.
var errSessionMoving = errors.New("the session is moving to a new credential generation")

// moveOwnSession moves the caller's session to u's new credential generation,
// so an administrator who changed their own role, or a recovery operator whose
// account it changed, stays signed in. A failure ends it after sessionMoveWait.
func (s *Server) moveOwnSession(ctx context.Context, token string, u users.User) {
	if _, err := s.changeSession(ctx, token, func(cur *Session) bool {
		cur.CredentialGeneration, cur.MovingUntil = u.CredentialGeneration, time.Time{}
		return true
	}); err != nil {
		s.logger.Error("own session not moved to the new generation", "user_id", u.ID, "error", err.Error())
	}
}

// cleanUpCredentials deletes u's sessions and AI agent tokens from before u's
// credential generation, never from a later one, then clears the clean-up the account owes. The generation
// already refuses them, so this matters only to a replica or rollback that does
// not check it. A failure is logged and stays owed: StartCredentialCleanupSweeper
// retries it. Paired devices and CardDAV never reach a role-gated route, so a
// role change keeps them; activateAccount ends them before an account returns.
func (s *Server) cleanUpCredentials(ctx context.Context, u users.User) {
	if !u.CredentialCleanupPending {
		return
	}
	err := s.deleteStaleCredentials(ctx, u.ID, u.CredentialGeneration)
	if err == nil {
		err = s.users.ClearCredentialCleanup(u.ID, u.CredentialGeneration)
	}
	if err != nil {
		s.logger.Error("credentials from an earlier generation not deleted yet; retried by the sweeper", "user_id", u.ID, "error", err.Error())
	}
}

func (s *Server) deleteStaleCredentials(ctx context.Context, userID string, generation uint64) error {
	if credentialCleanupHook != nil {
		if err := credentialCleanupHook(); err != nil {
			return err
		}
	}
	if s.shared != nil {
		ctx, cancel := sharedContext()
		defer cancel()
		rows, err := s.shared.UserSessions(ctx, userID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			var sess Session
			if json.Unmarshal([]byte(row.Data), &sess) == nil && sess.CredentialGeneration >= generation {
				continue
			}
			if time.Now().Before(sess.MovingUntil) {
				return errSessionMoving // stays owed
			}
			if err := s.shared.DeleteSession(ctx, row.Hash); err != nil {
				return err
			}
		}
	} else {
		moving := false
		s.sessMu.Lock()
		for token, sess := range s.sessions {
			if sess.UserID == userID && sess.CredentialGeneration < generation {
				if time.Now().Before(sess.MovingUntil) {
					moving = true
					continue
				}
				delete(s.sessions, token)
			}
		}
		s.sessMu.Unlock()
		if moving {
			return errSessionMoving // stays owed
		}
	}
	if s.globalStore != nil {
		return s.globalStore.DeleteStaleAgentTokens(ctx, userID, generation)
	}
	return nil
}

// StartCredentialCleanupSweeper retries, every minute, the clean-up of any account
// that still owes one, so a failed delete or a restart cannot leave it undone. Only
// the elected api-sweepers owner runs it.
func (s *Server) StartCredentialCleanupSweeper(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.sweepCredentialCleanup(ctx); err != nil {
				s.logger.Error("credential clean-up sweep could not read the accounts that owe one", "error", err.Error())
			}
		}
	}
}

// sweepCredentialCleanup finishes every owed clean-up. With none owed it reads no
// account record (users.CredentialCleanupOwed).
func (s *Server) sweepCredentialCleanup(ctx context.Context) error {
	owed, err := s.users.CredentialCleanupOwed(ctx)
	if err != nil {
		return err
	}
	for _, u := range owed {
		if ctx.Err() == nil {
			s.cleanUpCredentials(ctx, u)
		}
	}
	return nil
}
