package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// maxSyncEventBytes bounds a directory event body. A SCIM User is a few
// hundred bytes.
const maxSyncEventBytes = 1 << 18

// syncFenceBudget bounds the total wait across all locks/fences on a directory
// sync webhook. Staying well below KyIdentity's 5-second delivery timeout lets
// lock contention answer 503 with Retry-After before any write instead of timing
// out and leaving the sender uncertain about whether a write landed.
var syncFenceBudget = 3 * time.Second

// KyIdentity waits 5 seconds and sends an event again after a 503. So an event's work ends at
// syncWorkTime, and the answer is out by syncAnswerTime even if a step that takes no context is
// still waiting for the database. That step keeps the subject's lock until it ends, so nothing
// newer overtakes it.
var (
	syncWorkTime   = 3500 * time.Millisecond
	syncAnswerTime = 4 * time.Second
)

func syncWebhookConcurrency() int {
	if dbbackend.Postgres() {
		if n, err := dbbackend.StorePoolSize(); err == nil && n > 0 {
			return max(2, n/4)
		}
	}
	return 4
}

func (s *Server) isSecuritySyncEvent(issuer, eventType string, body []byte, u sso.DirectoryUser) bool {
	if eventType == "user.mfa_reset" || eventType == "user.deleted" || eventType == "user.disabled" || eventType == "user.erased" {
		return true
	}
	if u.Active != nil && !*u.Active {
		return true
	}
	if sso.HasAdminRole(u.Roles) {
		return false
	}
	// Multi-tenant: bindDirectoryOrg turns any staff-org update without
	// kypost.admin into an inactive user, revoking staff admin access;
	// customer accounts cannot hold admin roles under K7.
	if s.multiTenant() {
		var ev struct {
			OrgID string `json:"org_id"`
		}
		return json.Unmarshal(body, &ev) == nil && s.staffOrg != "" && ev.OrgID == s.staffOrg
	}
	// Single-tenant: an active update without kypost.admin removes privileges
	// when the subject currently holds the administrator role.
	if eventType != "user.created" {
		existing, err := s.users.GetBySSOSubIssuer(issuer, u.ID)
		if err == nil && existing.Role == users.RoleAdmin {
			return true
		}
		if err != nil && !errors.Is(err, users.ErrNotFound) {
			return true
		}
	}
	return false
}

func waitSem(ctx context.Context, sem chan struct{}, deadline time.Time) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return false
	}
	timer := time.NewTimer(rem)
	defer timer.Stop()
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (s *Server) acquireSyncSlot(ctx context.Context, security bool, deadline time.Time) (func(), bool) {
	if s.syncWebhookSlots == nil {
		return func() {}, true
	}
	var releaseRoutine func()
	if !security && s.syncRoutineSlots != nil {
		if !waitSem(ctx, s.syncRoutineSlots, deadline) {
			return nil, false
		}
		releaseRoutine = func() { <-s.syncRoutineSlots }
	}
	if !waitSem(ctx, s.syncWebhookSlots, deadline) {
		if releaseRoutine != nil {
			releaseRoutine()
		}
		return nil, false
	}
	return func() {
		<-s.syncWebhookSlots
		if releaseRoutine != nil {
			releaseRoutine()
		}
	}, true
}

func writeSyncBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "directory account authority is busy; retry later", http.StatusServiceUnavailable)
}

func isSyncLockWait(err error) bool {
	return errors.Is(err, state.ErrFenceWait) || errors.Is(err, vol.ErrLockWait)
}

func isSyncBusy(err error) bool {
	return isSyncLockWait(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// writeSyncNotApplied answers any other failure: 503, never 500. The event's revision was not
// recorded, or its COMMIT brought no answer. Either way the same event may come again: the
// revision and the event's ID are compared in the transaction that records them, and every
// step before it can be repeated (TestDirectoryEventSurvivesEveryLostCommit).
func (s *Server) writeSyncNotApplied(w http.ResponseWriter, eventID string, body []byte, err error) {
	if isSyncBusy(err) {
		writeSyncBusy(w)
		return
	}
	s.logger.Error("directory event was not applied; the sender tries again", "event_id", eventID, "error", syncErrorText(err, body))
	w.Header().Set("Retry-After", "1")
	http.Error(w, "directory event was not applied; retry later", http.StatusServiceUnavailable)
}

// syncErrorText is an error for the log: a database error can quote the person's record.
func syncErrorText(err error, body []byte) string { return personErrorText(body)(err) }

// maxPersonText bounds what a waiting job keeps of its event.
const maxPersonText = 4 << 10

// personErrorText is syncErrorText for later. It keeps only what it hides from the log, not body;
// where that is too much to keep, the log gets no error text.
func personErrorText(body []byte) func(error) string {
	var u struct {
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
		Name        struct {
			Formatted string `json:"formatted"`
		} `json:"name"`
		Emails []struct {
			Value string `json:"value"`
		} `json:"emails"`
	}
	_ = json.Unmarshal(body, &u) // the event was read before; what is missing hides nothing
	known := []string{u.DisplayName, u.Name.Formatted, u.UserName}
	for _, e := range u.Emails {
		known = append(known, e.Value)
	}
	size := 0
	for _, text := range known {
		size += len(text) + 16
	}
	if size > maxPersonText {
		return func(error) string { return "withheld: the event has too much personal data to hide" }
	}
	return func(err error) string { return logging.WithoutAddresses(err.Error(), known...) }
}

// writeSyncRefusal answers with the refusal's own text; what caused it goes to the log only.
func (s *Server) writeSyncRefusal(w http.ResponseWriter, eventID string, body []byte, status int, err error) {
	if cause := errors.Unwrap(err); cause != nil {
		s.logger.Error("directory event was not applied; the sender tries again", "event_id", eventID, "reason", err.Error(), "error", syncErrorText(cause, body))
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	http.Error(w, err.Error(), status)
}

// syncFailure is a failure the sender hears as what, never with its cause.
type syncFailure struct {
	what  string
	cause error
}

func (e *syncFailure) Error() string { return e.what + "; retry later" }
func (e *syncFailure) Unwrap() error { return e.cause }

// handleSyncWebhook receives KySignOn's desired state for one subject: a
// SCIM User signed with syncauth, whose meta.version is a monotonic
// revision. It is applied behind the revision fence in sso.LifecycleStore,
// so a retry, a reordered delivery and a replayed capture all converge on
// what the directory said last.
//
// Every persistence error reaches the sender: a 503 means retry, a 4xx means
// this will never work and an operator must look. Conflicts answer 422, not
// 409, because the sender counts 409 on user.created as success.
func (s *Server) handleSyncWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	answerWithin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), syncWorkTime)
		defer cancel()
		r = r.WithContext(ctx)
		body, err := io.ReadAll(io.LimitReader(r.Body, maxSyncEventBytes+1))
		if err != nil { // it broke off on the way: a 400 would end the event for good
			w.Header().Set("Retry-After", "1")
			http.Error(w, "the event did not arrive in full; send it again", http.StatusServiceUnavailable)
			return
		}
		if len(body) > maxSyncEventBytes {
			http.Error(w, "the event is too large", http.StatusBadRequest)
			return
		}
		event, settings, ok := s.verifySyncEvent(r, body)
		if !ok {
			http.Error(w, "unauthorized sync request", http.StatusUnauthorized)
			return
		}
		s.receiveDirectoryEvent(w, r, body, event, settings)
	}), syncAnswerTime, writeSyncBusy).ServeHTTP(w, r)
}

// receiveDirectoryEvent applies an event whose signature handleSyncWebhook has checked.
func (s *Server) receiveDirectoryEvent(w http.ResponseWriter, r *http.Request, body []byte, event syncauth.Event, settings sso.SSOSettings) {
	if settings.IssuerURL == "" {
		http.Error(w, "Single Sign-On issuer is not configured", http.StatusServiceUnavailable)
		return
	}
	var u sso.DirectoryUser
	if err := json.Unmarshal(body, &u); err != nil {
		http.Error(w, "invalid SCIM User", http.StatusBadRequest)
		return
	}
	u.DropUnusable()
	// user.erased (multi-tenant only) is a removal that also deletes the member's data
	// (tenancy design, Delete everything): applied as user.deleted, then purged.
	erased := s.multiTenant() && event.Type == "user.erased"
	eventType := event.Type
	if erased {
		eventType = "user.deleted"
	}
	revision, err := u.Revision(eventType)
	if err != nil {
		http.Error(w, "invalid directory event: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Bound total concurrency and lock/fence acquisition across org and directory
	// locks well below the sender's 5-second timeout so contention answers 503
	// before borrowing a pool connection or performing any write. Security events
	// (disable, delete, mfa_reset, erased) skip syncRoutineSlots so at least one
	// slot stays reserved for them during create/update bursts.
	now := time.Now()
	deadline := now.Add(syncFenceBudget)
	// Cap slot wait at half the budget so any request that wins a slot still
	// retains at least half of syncFenceBudget for database fence acquisition
	// instead of entering HoldFences near expiry and discarding connections.
	slotDeadline := now.Add(syncFenceBudget / 2)
	releaseSlot, ok := s.acquireSyncSlot(r.Context(), s.isSecuritySyncEvent(settings.IssuerURL, event.Type, body, u), slotDeadline)
	if !ok {
		writeSyncBusy(w)
		return
	}
	syncCtx := vol.WithLockDeadline(r.Context(), deadline)

	// Admission belongs to the signed event's handoff, before another helper
	// receives its account ID. Table mode runs this boundary under the shared
	// org fence; an erased member enters the exclusive purge separately.
	// Release the sync slot and org fence immediately once the directory write
	// commits so post-commit inline provisioning cannot hold sync slots or
	// exhaust fence sessions during a burst.
	var syncStatus string
	var syncApplied bool
	apply := func(ctx context.Context) {
		if s.multiTenant() && erased {
			// Multi-tenant only; erased is already gated by s.multiTenant() above.
			var identity struct {
				Org string `json:"org_id"`
			}
			if json.Unmarshal(body, &identity) != nil || !config.ValidOrgID(identity.Org) {
				http.Error(w, "invalid directory event: org_id is required", http.StatusBadRequest)
				return
			}
			s.eraseMember(w, r.WithContext(ctx), settings.IssuerURL, event, u, body, identity.Org)
			return
		}

		// Acquire every required directory lock before any write (including subject-org
		// binding) so a lock wait timeout cleanly answers 503 with no side effects.
		fctx, releaseDir, err := s.ssoLifecycle.LockDirectorySubjectContext(ctx, settings.IssuerURL, u.ID)
		if err != nil {
			s.writeSyncNotApplied(w, event.ID, body, err)
			return
		}
		paused, err := s.pauseEvent(settings.IssuerURL, eventType, &u, body)
		if err != nil {
			releaseDir()
			s.writeSyncNotApplied(w, event.ID, body, err)
			return
		}
		if s.multiTenant() {
			if _, status, err := s.bindDirectoryOrg(fctx, settings.IssuerURL, event.ID, body, &u); err != nil {
				releaseDir()
				s.writeSyncRefusal(w, event.ID, body, status, err)
				return
			}
		}

		syncStatus, syncApplied = s.applyVerifiedSync(w, r.WithContext(fctx), settings, event, u, body, revision, paused && *u.Active) // bindDirectoryOrg can still end it
		releaseDir()
	}

	if s.multiTenant() && users.TableMode(s.configDir) && !erased {
		var identity struct {
			Org string `json:"org_id"`
		}
		if json.Unmarshal(body, &identity) != nil || !config.ValidOrgID(identity.Org) {
			releaseSlot()
			http.Error(w, "invalid directory event: org_id is required", http.StatusBadRequest)
			return
		}
		err := s.withAccountOrgFence(syncCtx, identity.Org, true, func(ctx context.Context) error {
			// Re-read the cache under the fence before any provisioning write.
			if identity.Org != s.staffOrg {
				if _, err := tenancy.LookupOrg(ctx, s.tenancy, identity.Org); err != nil {
					return err
				}
			}
			apply(ctx)
			return nil
		})
		releaseSlot()
		if err != nil {
			writeSyncBusy(w)
			return
		}
	} else {
		apply(syncCtx)
		releaseSlot()
	}

	if !syncApplied {
		return
	}
	if s.beforeSyncProvisionInline != nil {
		s.beforeSyncProvisionInline(event.ID)
	}
	if s.nativeMail && !u.Erased {
		// Multi-tenant: a replay has nothing new to provision, so nobody waits for the look at any
		// earlier unfinished work, and a burst is acknowledged at once and provisioned after it.
		var err error
		job := &provisionJob{reconcile: s.reconcileNativeSubject, issuer: settings.IssuerURL, subject: u.ID,
			eventID: event.ID, errorText: personErrorText(body)}
		switch {
		case sso.RequireNativeRestoreReleased(s.stateDir) != nil:
			err = errProvisioningDeferred // the worker does it after the release, and says so once
		case !s.multiTenant():
			err = s.reconcileNativeSubject(r.Context(), settings.IssuerURL, u.ID)
		case syncStatus == sso.DirectoryAlreadyApplied:
			s.queueProvisioning(job)
			err = errProvisioningDeferred
		default:
			err = s.provisionInline(r.Context(), job)
		}
		if err != nil {
			if !errors.Is(err, errProvisioningDeferred) {
				s.logger.Error("native mailbox provisioning pending", "event_id", event.ID, "error", syncErrorText(err, body))
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": syncStatus, "eventId": event.ID, "version": u.Meta.Version, "mailboxStatus": "pending"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": syncStatus, "eventId": event.ID, "version": u.Meta.Version})
}

// applyVerifiedSync receives only a verified, org-admitted directory event whose
// directory subject lock is already held on r.Context().
func (s *Server) applyVerifiedSync(w http.ResponseWriter, r *http.Request, settings sso.SSOSettings, event syncauth.Event, u sso.DirectoryUser, body []byte, revision int64, paused bool) (string, bool) {
	// Evidence of a restore that is newer than the event holds the person's whole state, and
	// their credentials ended with it: the sender is told it arrived, or it stays open there.
	if covered, err := s.ssoLifecycle.CoveredByRecoveryEvidence(settings.IssuerURL, u.ID, revision); err == nil && covered {
		s.logger.Info("directory event superseded by restore evidence", "event_id", event.ID, "revision", strconv.FormatInt(revision, 10))
		writeJSON(w, http.StatusOK, map[string]any{"status": "superseded", "eventId": event.ID, "version": u.Meta.Version})
		return "", false
	}
	status, err := s.ssoLifecycle.ApplyDirectoryUserHeld(r.Context(), settings.IssuerURL, event, u, sso.EventDigest(event.Type, body), func(ctx context.Context) (bool, error) {
		fence, err := s.applyDirectoryUserContext(ctx, settings.IssuerURL, u, paused)
		if err == nil && event.Type == "user.deleted" {
			err = s.markDirectoryDeleted(settings.IssuerURL, u.ID)
		}
		if err != nil || event.Type != "user.mfa_reset" {
			return fence, err
		}
		// Whoever signed in again since the reset keeps that sign-in, unless the same event also
		// changes their role, ends their access or pauses it.
		cutoff, newer := time.Now().Unix()+31, newerSignIn(nil)
		if at, ok := resetTime(body); ok && !fence && *u.Active && !paused {
			cutoff = at + resetClockSkew + 1 // the first second that is kept
			newer = func(id sso.SessionIdentity) bool {
				return id.Issuer == settings.IssuerURL && id.Subject == u.ID && id.IssuedAt.Unix() >= cutoff
			}
		}
		existing, err := s.users.GetBySSOSubIssuer(settings.IssuerURL, u.ID)
		if errors.Is(err, users.ErrNotFound) {
			if err := s.ssoLifecycle.RaiseDirectoryTokenFenceHeld(ctx, settings.IssuerURL, u.ID, *u.Active, cutoff); err != nil {
				return false, err
			}
			return newer == nil, nil // retain the token fence even before local provisioning
		}
		if errors.Is(err, users.ErrNativeAccountConflict) {
			return false, &syncRefusal{http.StatusUnprocessableEntity, errIssuerConflict}
		}
		if err != nil {
			return false, fmt.Errorf("failed to look up user: %w", err)
		}
		if !s.peerOrgAdmit(body, existing) {
			return false, &syncRefusal{http.StatusUnprocessableEntity, errors.New("directory event refused: the subject is bound to another org")}
		}
		// Persist the ID-token revocation fence durably before revoking credentials
		// so that a request cancellation or partial cleanup failure still leaves
		// pre-reset ID tokens rejected before any retry.
		if err := s.ssoLifecycle.RaiseDirectoryTokenFenceHeld(ctx, settings.IssuerURL, u.ID, *u.Active, cutoff); err != nil {
			return false, err
		}
		// Reset transport credentials; the directory identity remains a sign-in path.
		why := endingOf(existing)
		if why == credentialsChanged {
			why = credentialsResetRemotely
		}
		if err := s.revokeUserCredentialsHeld(ctx, existing, "", true, why, newer, false, nil, nil); err != nil {
			return false, err
		}
		if s.afterMFAResetCleanup != nil {
			s.afterMFAResetCleanup()
		}
		// true raises the fence once more, to now + 31. With the reset's own time it stands already.
		return newer == nil, nil
	})
	var refusal *syncRefusal
	switch {
	case errors.Is(err, sso.ErrDirectoryConflict):
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return "", false
	case errors.As(err, &refusal):
		s.writeSyncRefusal(w, event.ID, body, refusal.status, refusal.err)
		return "", false
	case err != nil:
		s.writeSyncNotApplied(w, event.ID, body, err)
		return "", false
	}
	s.logger.Info("directory event "+status, "event_id", event.ID, "revision", strconv.FormatInt(revision, 10))
	return status, true
}

// resetClockSkew is how many seconds after a reset a sign-in still counts as older, since each
// KyIdentity server dates by its own clock (KyIdentity's docs/PROVISIONING.md).
const resetClockSkew = 10

// resetTime is when a two-step reset took place, by KyIdentity's clock (ky_event_at). false: an
// older KyIdentity sent none, or it is no time a reset can have; then everything ends.
func resetTime(body []byte) (int64, bool) {
	var event struct {
		At int64 `json:"ky_event_at"`
	}
	err := json.Unmarshal(body, &event)
	return event.At, err == nil && event.At > 0 && event.At <= time.Now().Unix()
}

// verifySyncEvent checks the syncauth signature against the pairing secret and
// returns the settings the event is applied under. Multi-tenant cells accept
// only the dedicated pairing secret; single-tenant installs keep the SSO
// client-secret fallback so self-hosted setups (including KyQuickStart, which
// signs webhooks with client-kypost.secret while pairing.key is generated
// locally) keep working unchanged. The pairing secret is in memory and tried
// first, on its own, so an unauthenticated flood costs one HMAC and never a
// settings-file read. A key shorter than syncauth allows is skipped, never
// tried. The reason for a refusal goes to the log, where the operator pairing
// the two can read it.
func (s *Server) verifySyncEvent(r *http.Request, body []byte) (syncauth.Event, sso.SSOSettings, bool) {
	h := syncauth.FromRequest(r)
	verify := func(key string) (syncauth.Event, error) {
		if len(key) < syncauth.MinKeyBytes {
			return syncauth.Event{}, errors.New("no sync secret of usable length is configured")
		}
		return syncauth.Verify([]byte(key), h, body, syncauth.Options{})
	}
	ev, err := verify(s.pairingSecret)
	if err == nil {
		return ev, s.ssoStore.Load(), true
	}
	// Only a well-formed signature under some other key is worth a second
	// try; a request with no signature is refused without any disk read.
	// Multi-tenant cells always provision a dedicated PAIRING_SECRET and
	// never fall back to the OIDC client secret.
	if !s.multiTenant() && (errors.Is(err, syncauth.ErrBadSignature) || len(s.pairingSecret) < syncauth.MinKeyBytes) {
		settings := s.ssoStore.Load()
		if ev, err = verify(settings.ClientSecret); err == nil {
			return ev, settings, true
		}
	}
	s.logger.Info("directory event refused", "reason", err.Error())
	return syncauth.Event{}, sso.SSOSettings{}, false
}

// syncRefusal is an apply error with the status the sender should see.
type syncRefusal struct {
	status int
	err    error
}

func (e *syncRefusal) Error() string { return e.err.Error() }

// errIssuerConflict refuses an event for a subject whose account another issuer owns.
// It is a 422, not a 500: retrying cannot make it apply.
var errIssuerConflict = errors.New("directory event refused: the subject's account belongs to another issuer")

// applyDirectoryUser makes the local account match u, and reports whether
// the change invalidates ID tokens issued before it. Nothing here erases
// data: a disabled or deleted user keeps their mailbox and keys and loses
// only access. paused (pauseEvent) applies the same content to somebody who may not come in
// for now: refused first, let back in last.
func (s *Server) applyDirectoryUserContext(ctx context.Context, issuer string, u sso.DirectoryUser, paused bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	active := *u.Active
	role := users.RoleUser
	if active && sso.HasAdminRole(u.Roles) {
		role = users.RoleAdmin
	}

	existing, err := s.users.GetBySSOSubIssuer(issuer, u.ID)
	if errors.Is(err, users.ErrNotFound) {
		if !active {
			return false, nil // nothing to disable; the fence alone refuses a login
		}
		if s.nativeMail && role != users.RoleAdmin {
			return false, nil // retain desired state; allocate after the directory unlock
		}
		return false, s.provisionDirectoryUser(ctx, issuer, u, role)
	}
	if errors.Is(err, users.ErrNativeAccountConflict) {
		return false, &syncRefusal{http.StatusUnprocessableEntity, errIssuerConflict}
	}
	if err != nil {
		return false, fmt.Errorf("failed to look up user: %w", err)
	}

	if !active {
		if status, err := s.deactivateAndRevoke(ctx, existing.ID); err != nil {
			return false, &syncRefusal{status, err}
		}
		return true, nil
	}

	if paused && !existing.Paused {
		if existing, err = s.users.SetPaused(existing.ID, true); err != nil {
			status, err := syncErrStatus(err, "failed to pause user")
			return false, &syncRefusal{status, err}
		}
		s.logger.Info("account paused", "user_id", existing.ID)
	}

	fence := false
	if existing.Role != role {
		// A demotion of the last active admin is refused, not swallowed: the
		// fence stays at the prior revision, so the same event applies once
		// the directory has promoted somebody else.
		// Checked before changeRole ends anything, so a refused event, redelivered
		// or not, does not sign the last administrator out.
		if role != users.RoleAdmin {
			if last, err := s.isLastActiveAdmin(existing.ID); err != nil {
				return false, fmt.Errorf("failed to set role: %w", err)
			} else if last && paused {
				// The app going off is not refused for it: they are kept out, and the
				// role is decided when the app is on again.
				return false, nil
			} else if last {
				status, err := syncErrStatus(users.ErrLastActiveAdmin, "failed to set role")
				return false, &syncRefusal{status, err}
			}
		}
		updated, err := s.changeRole(ctx, existing, role, "")
		if errors.Is(err, errCredentialsNotEnded) {
			return false, &syncRefusal{http.StatusServiceUnavailable, errors.New("the user's sessions could not be ended, so the role is unchanged; retry later")}
		}
		if err != nil {
			status, err := syncErrStatus(err, "failed to set role")
			return false, &syncRefusal{status, err}
		}
		existing = updated
		fence = true
		// The new credential generation already refuses them; this tidies up.
		s.cleanUpCredentials(ctx, existing)
	}
	if !existing.Active {
		// The account stays inactive until activateAccount has ended every
		// earlier credential; a failure is retried in full by redelivery.
		if _, err := s.activateAccount(ctx, existing); err != nil {
			if isSyncBusy(err) {
				return false, &syncRefusal{http.StatusServiceUnavailable, errors.New("directory account authority is busy; retry later")}
			}
			return false, &syncRefusal{http.StatusServiceUnavailable, &syncFailure{"failed to reactivate user", err}}
		}
		// Only the repair of a restore pauses somebody it finds deactivated: the hold keeps
		// them out until this is written.
		if paused {
			if _, err := s.users.SetPaused(existing.ID, true); err != nil {
				status, err := syncErrStatus(err, "failed to pause user")
				return false, &syncRefusal{status, err}
			}
		}
	} else if existing.Paused && !paused {
		// Nothing was ended, so nothing is owed: the kept sign-ins work again.
		if _, err := s.users.SetPaused(existing.ID, false); err != nil {
			status, err := syncErrStatus(err, "failed to resume user")
			return false, &syncRefusal{status, err}
		}
		s.logger.Info("account resumed", "user_id", existing.ID)
	}
	return fence, nil
}

// pauseEvent reports whether a verified event only turns this app off for the person's
// organisation or for everyone (ky_reason org_not_active) and there is somebody to pause. It
// then makes u the person's active state at the event's revision, so accepted mail is still
// stored and receiving can answer "later": what the event says about name, addresses and
// roles, and for each it leaves out the stored value, or the account's own while the directory
// has sent nothing about them yet. KyIdentity always states the roles, and
// leaves out addresses only when there are none; an event cannot say which of the two it is,
// so the stored ones stay until the next active update.
// Any other reason, or none, is somebody's own access ending. So is a pause for somebody whose
// access has ended already or was never set up. The subject lock is held.
func (s *Server) pauseEvent(issuer, eventType string, u *sso.DirectoryUser, body []byte) (bool, error) {
	var reason struct {
		KyReason string `json:"ky_reason"`
	}
	if *u.Active || eventType == "user.deleted" || json.Unmarshal(body, &reason) != nil || reason.KyReason != sso.LogoutOrgNotActive {
		return false, nil
	}
	existing, err := s.users.GetBySSOSubIssuer(issuer, u.ID)
	if errors.Is(err, users.ErrNotFound) || errors.Is(err, users.ErrNativeAccountConflict) || err == nil && !existing.Active {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d, known, err := s.ssoLifecycle.Directory(issuer, u.ID)
	if err != nil || known && !d.Active {
		return false, err
	}
	last := d.Resource
	if last == nil { // made or linked by a sign-in, and no update until now
		last = accountResource(existing)
	}
	u.Active = new(true)
	if u.UserName == "" {
		u.UserName = last.UserName
	}
	if len(u.Emails) == 0 {
		u.Emails = last.Emails
	}
	if len(u.Roles) == 0 || string(u.Roles) == "null" {
		u.Roles = last.Roles
	}
	return true, nil
}

// accountResource is what the account itself says about its person, for one the directory
// has sent nothing about.
func accountResource(u users.User) *sso.DirectoryUser {
	r := &sso.DirectoryUser{UserName: cmp.Or(u.SSOUsername, u.Username), Roles: json.RawMessage(`[]`)}
	if u.Role == users.RoleAdmin {
		r.Roles = json.RawMessage(`["` + sso.AdminAppRole + `"]`)
	}
	if u.SSOEmail != "" {
		r.Emails = append(r.Emails, struct {
			Value   string `json:"value"`
			Type    string `json:"type,omitempty"`
			Primary bool   `json:"primary"`
		}{u.SSOEmail, "work", true})
	}
	return r
}

// provisionDirectoryUser creates a non-native account, the only kind an
// administrator subject gets even in native mode, under a distinct name when
// a local account already owns the directory's userName. In multi mode it
// carries the subject's org, and user_orgs is written after it.
func (s *Server) provisionDirectoryUser(ctx context.Context, issuer string, u sso.DirectoryUser, role users.Role) error {
	org, err := s.subjectOrg(ctx, issuer, u.ID)
	if err != nil {
		return fmt.Errorf("the subject's org is not bound: %w", err)
	}
	if s.multiTenant() && users.TableMode(s.configDir) && org != s.staffOrg {
		o, err := tenancy.LookupOrg(ctx, s.tenancy, org)
		if err != nil {
			return err
		}
		if o.Status == "deleted" {
			return tenancy.ErrNotServed
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	username := ssoUsername(u.UserName, u.ID)
	created, err := s.users.CreateSSOUserIssuerContext(ctx, issuer, username, role, u.ID, u.UserName, u.Email(), org)
	if errors.Is(err, users.ErrUsernameTaken) {
		created, err = s.users.CreateSSOUserIssuerContext(ctx, issuer, ssoUsernameWithSuffix(username, u.ID), role, u.ID, u.UserName, u.Email(), org)
	}
	if err != nil {
		status, err := syncErrStatus(err, "failed to create user")
		return &syncRefusal{status, err}
	}
	if err := s.bindNewAccount(ctx, created); err != nil {
		return fmt.Errorf("failed to bind the account's org: %w", err)
	}
	return nil
}

// markDirectoryDeleted records on the account that user.deleted closed it, before the ledger
// decides about the person's shared mailboxes in the same event.
func (s *Server) markDirectoryDeleted(issuer, subject string) error {
	u, err := s.users.GetBySSOSubIssuer(issuer, subject)
	if errors.Is(err, users.ErrNotFound) {
		return nil
	}
	if err == nil && !u.DirectoryDeleted {
		_, err = s.users.SetDirectoryDeleted(u.ID)
	}
	if err != nil {
		return errors.New("failed to record the deletion")
	}
	return nil
}

// deactivateAndRevoke runs the removal unconditionally rather than only when
// the local user still looks active.
//
// That is what makes a retry converge. If a previous delivery deactivated the
// user and then failed to revoke their credentials, the user is already
// inactive; a "deactivate only if active" guard would skip straight past the
// revocation that never happened and report success. Both steps are
// idempotent, so repeating them costs nothing and closes that gap.
func (s *Server) deactivateAndRevoke(ctx context.Context, userID string) (int, error) {
	deactivated, err := s.users.Deactivate(userID)
	if err != nil {
		return syncErrStatus(err, "failed to deactivate user")
	}
	if status, err := s.revokeForSync(ctx, deactivated); err != nil {
		return status, err
	}
	// Everything was just ended; a failure here only leaves it to the sweeper.
	_ = s.users.ClearCredentialCleanup(deactivated.ID, deactivated.CredentialGeneration)
	return 0, nil
}

// revokeForSync ends every credential u holds, within the sync deadline.
func (s *Server) revokeForSync(ctx context.Context, u users.User) (int, error) {
	if err := s.revokeAllUserCredentialsContext(ctx, u); err != nil {
		if isSyncBusy(err) {
			return http.StatusServiceUnavailable, errors.New("directory account authority is busy; retry later")
		}
		return http.StatusServiceUnavailable, &syncFailure{"failed to revoke user credentials", err}
	}
	return 0, nil
}

// syncErrStatus separates "try again" from "this cannot be applied here".
func syncErrStatus(err error, what string) (int, error) {
	switch {
	case errors.Is(err, users.ErrKDFBusy), errors.Is(err, users.ErrAccountWriteContention):
		return http.StatusServiceUnavailable, errors.New(what + ": account authority is busy; retry later")
	case errors.Is(err, users.ErrLastActiveAdmin):
		// Retrying forever will not conjure a second administrator. Say so
		// once, loudly, so the sender stops and an operator intervenes.
		return http.StatusUnprocessableEntity, errors.New(what + ": refusing to remove the last active admin")
	case errors.Is(err, users.ErrUsernameTaken):
		return http.StatusUnprocessableEntity, errors.New(what + ": username already in use by a local account")
	case errors.Is(err, users.ErrUsernameInvalid):
		return http.StatusBadRequest, errors.New(what + ": username is not representable here")
	default:
		return http.StatusServiceUnavailable, &syncFailure{what, err}
	}
}
