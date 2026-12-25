package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Busnes-app/ky-primitives/syncauth"

	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// AdminAppRole is the KySignOn application role that makes a subject a
// KyPost administrator. Roles are scoped to this app at the provider, so no
// other name maps to it, and a central global admin never does.
const AdminAppRole = "kypost.admin"

// HasAdminRole reports whether a SCIM `roles` value names AdminAppRole. An
// entry may be a bare string or an object with a `value`; anything else is
// ignored rather than refused, so an unrelated role name neither grants
// admin nor blocks the event that carries it.
func HasAdminRole(raw json.RawMessage) bool {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return false
	}
	for _, e := range entries {
		var name string
		var obj struct {
			Value string `json:"value"`
		}
		if json.Unmarshal(e, &name) != nil && json.Unmarshal(e, &obj) == nil {
			name = obj.Value
		}
		if name == AdminAppRole {
			return true
		}
	}
	return false
}

// directoryDemoted is an active resource without the administrator role, the
// only state that clears legacyMixedUse. Deactivation is not demotion.
func directoryDemoted(u DirectoryUser) bool {
	return u.Active != nil && *u.Active && !HasAdminRole(u.Roles)
}

const scimUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User"

// DirectoryUser is the versioned SCIM User a KySignOn directory event
// carries: the desired state of one subject, at one revision.
type DirectoryUser struct {
	Schemas    []string        `json:"schemas"`
	ID         string          `json:"id"`
	ExternalID string          `json:"externalId"`
	UserName   string          `json:"userName"`
	Active     *bool           `json:"active"`
	Roles      json.RawMessage `json:"roles"`
	Emails     []struct {
		Value   string `json:"value"`
		Type    string `json:"type,omitempty"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Meta struct {
		Version string `json:"version"`
	} `json:"meta"`
}

func directoryIdentifier(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// DropUnusable forgets the name and the addresses of somebody inactive when they are no valid
// identifiers. KyIdentity only trims names, and PostgreSQL stores no NUL. Ending an access
// needs just the subject and the revision, and refusing it for the rest would keep the access
// for good; somebody active is still refused for the name.
func (u *DirectoryUser) DropUnusable() {
	if u.Active == nil || *u.Active {
		return
	}
	if !directoryIdentifier(u.UserName) {
		u.UserName = ""
	}
	for _, e := range u.Emails {
		if !directoryIdentifier(e.Value) {
			u.Emails = nil
			break
		}
	}
}

// Revision validates the resource for an event of the given type and returns
// its revision, the n in `W/"n"`.
func (u DirectoryUser) Revision(eventType string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(u.Meta.Version, `W/"`), `"`), 10, 64)
	switch {
	case err != nil || n <= 0 || u.Meta.Version != fmt.Sprintf(`W/"%d"`, n):
		return 0, errors.New("meta.version is not a monotonic weak ETag")
	case len(u.Schemas) != 1 || u.Schemas[0] != scimUserSchema:
		return 0, errors.New("not a SCIM User")
	case !directoryIdentifier(u.ID) || u.ExternalID != u.ID:
		return 0, errors.New("id and externalId must be one valid identifier")
	case u.Active == nil:
		return 0, errors.New("active is required")
	case u.UserName != "" && !directoryIdentifier(u.UserName), *u.Active && u.UserName == "":
		return 0, errors.New("an active user needs a valid userName")
	}
	switch eventType {
	case "user.created", "user.updated", "user.mfa_reset":
	case "user.deleted":
		if *u.Active {
			return 0, errors.New("a deleted user cannot be active")
		}
	default:
		return 0, errors.New("unsupported event type")
	}
	return n, nil
}

// Email returns the primary address, else the first, else nothing.
func (u DirectoryUser) Email() string {
	for _, e := range u.Emails {
		if e.Primary {
			return e.Value
		}
	}
	if len(u.Emails) > 0 {
		return u.Emails[0].Value
	}
	return ""
}

// EventDigest identifies the exact resource an event delivered, so a retry
// is recognised and a different body under a reused event ID or revision is
// refused.
func EventDigest(eventType string, body []byte) string {
	sum := sha256.Sum256(append([]byte(eventType+"\n"), body...))
	return hex.EncodeToString(sum[:])
}

// DirectoryState is the directory's last applied word on one subject: the
// fence that refuses a stale event, and what a login checks before trusting
// a token for that subject.
type DirectoryState struct {
	// Resource retains the supported verified SCIM fields for later repair.
	// Nil on legacy records: never infer missing desired state from a login.
	Resource *DirectoryUser `json:"resource,omitempty"`
	Revision int64          `json:"revision"`
	Digest   string         `json:"digest"`
	Active   bool           `json:"active"`
	EventID  string         `json:"eventId"`
	// RevokedBefore fences ID tokens: one issued before it was minted under
	// access the directory has since changed, and is refused at sign-in.
	RevokedBefore int64 `json:"revokedBefore,omitempty"`
}

type directoryEvent struct {
	Issuer    string `json:"issuer"`
	Digest    string `json:"digest"`
	ExpiresAt int64  `json:"expiresAt"`
	// Pending marks an erasure reserved before its purge ran. It keeps the
	// event ID for this issuer and digest only; the retry resumes it.
	Pending bool `json:"pending,omitempty"`
}

// ErrDirectoryConflict refuses an event the fence cannot order: a revision
// older than the one applied, or the same revision or event ID with a
// different body. The handler answers 422, because the sender counts 409 on
// user.created as success.
var ErrDirectoryConflict = errors.New("stale or conflicting directory event")

const (
	DirectoryApplied        = "applied"
	DirectoryAlreadyApplied = "already_applied"
)

func directoryKey(issuer, subject string) string { return issuer + "\x00" + subject }

// ApplyDirectory admits one verified directory event under the revision
// fence and, when it carries new state, runs apply and records the result.
//
// The order is deliberate: the fence and replay checks run first, apply
// mutates the account, and only then is the state written. A crash between
// the last two leaves the event unrecorded, so the sender's retry applies it
// again, every apply being idempotent, rather than being told it already
// happened. apply reports whether the change invalidates ID tokens issued
// before it, such as a role change or a deactivation.
func (s *LifecycleStore) ApplyDirectory(issuer string, ev syncauth.Event, subject string, revision int64, digest string, active bool, apply func() (fence bool, err error)) (string, error) {
	return s.applyDirectory(context.Background(), issuer, ev, subject, revision, digest, active, nil, func(context.Context) (bool, error) {
		return apply()
	})
}

// ApplyDirectoryUser is called only after transport signature verification.
// Desired resource and the access/replay fence publish in the same write.
// Unknown SCIM extensions are not captured; emails are not inferred aliases.
func (s *LifecycleStore) ApplyDirectoryUser(issuer string, ev syncauth.Event, resource DirectoryUser, digest string, apply func() (bool, error)) (string, error) {
	return s.ApplyDirectoryUserContext(context.Background(), issuer, ev, resource, digest, func(context.Context) (bool, error) {
		return apply()
	})
}

// ApplyDirectoryUserContext is ApplyDirectoryUser under ctx, honouring ctx
// cancellation and any shared vol.LockDeadline across all directory fences.
func (s *LifecycleStore) ApplyDirectoryUserContext(ctx context.Context, issuer string, ev syncauth.Event, resource DirectoryUser, digest string, apply func(context.Context) (bool, error)) (string, error) {
	revision, err := resource.Revision(ev.Type)
	if err != nil {
		return "", err
	}
	return s.applyDirectory(ctx, issuer, ev, resource.ID, revision, digest, *resource.Active, &resource, apply)
}

// ApplyDirectoryUserHeld runs ApplyDirectoryUserContext while the caller
// already holds LockDirectorySubjectContext(ctx, issuer, resource.ID).
func (s *LifecycleStore) ApplyDirectoryUserHeld(ctx context.Context, issuer string, ev syncauth.Event, resource DirectoryUser, digest string, apply func(context.Context) (bool, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	revision, err := resource.Revision(ev.Type)
	if err != nil {
		return "", err
	}
	return s.applyDirectoryHeld(ctx, issuer, ev, resource.ID, revision, digest, *resource.Active, &resource, func() (bool, error) {
		return apply(ctx)
	})
}

func (s *LifecycleStore) applyDirectory(ctx context.Context, issuer string, ev syncauth.Event, subject string, revision int64, digest string, active bool, resource *DirectoryUser, apply func(context.Context) (bool, error)) (string, error) {
	fctx, release, err := s.lockDirectorySubject(ctx, issuer, subject)
	if err != nil {
		return "", err
	}
	defer release()
	return s.applyDirectoryHeld(fctx, issuer, ev, subject, revision, digest, active, resource, func() (bool, error) {
		return apply(fctx)
	})
}

// RaiseDirectoryTokenFenceHeld durably raises a subject's ID-token revocation
// cutoff (RevokedBefore) while the caller already holds the exclusive directory
// subject lock, without advancing the subject's revision or recording a replay
// event. Callers use this before credential cleanup so that cancellation or
// partial failure during cleanup still leaves pre-reset ID tokens rejected
// before any retry.
func (s *LifecycleStore) RaiseDirectoryTokenFenceHeld(ctx context.Context, issuer, subject string, active bool, cutoff int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.authority().Update(ctx, func(w authorityWriter) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		key := directoryKey(issuer, subject)
		cur, existed := f.Directory[key]
		if !existed {
			cur.Active = active
		}
		if cur.RevokedBefore >= cutoff {
			return nil
		}
		cur.RevokedBefore = cutoff
		f.Directory[key] = cur
		return w.PutLifecycle(f)
	})
}

// applyDirectoryHeld runs applyDirectory's authority update while the caller
// already holds LockDirectoryContext(ctx).
func (s *LifecycleStore) applyDirectoryHeld(ctx context.Context, issuer string, ev syncauth.Event, subject string, revision int64, digest string, active bool, resource *DirectoryUser, apply func() (bool, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if ev.Type == "user.mfa_reset" {
		return s.applyDirectoryMFAResetHeld(ctx, issuer, ev, subject, revision, digest, active, resource, apply)
	}
	status := DirectoryAlreadyApplied
	err := s.updateDirectory(ctx, func(w authorityWriter) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		key := directoryKey(issuer, subject)
		if floor, held := f.RecoveryFloors[key]; held && revision <= floor {
			return ErrDirectoryConflict
		}
		if floor, held := f.ReleaseFloors[key]; held && floor.refuses(revision, active) {
			return ErrDirectoryConflict
		}
		now := time.Now().Unix()
		for id, e := range f.Events {
			if e.ExpiresAt < now {
				delete(f.Events, id)
			}
		}
		if seen, ok := f.Events[ev.ID]; ok {
			if seen.Issuer != issuer || seen.Digest != digest {
				return ErrDirectoryConflict
			}
			if !seen.Pending {
				return nil
			}
		}
		prior := f.Directory[key]
		// A release wrote this row inactive from signed evidence; the
		// directory's own inactive event at that revision is the same state.
		releaseEcho := prior.EventID == nativeReleaseEventID && !prior.Active && !active
		if revision < prior.Revision || (revision == prior.Revision && digest != prior.Digest && !releaseEcho) {
			return ErrDirectoryConflict
		}
		if revision > prior.Revision {
			if err := ctx.Err(); err != nil {
				return err
			}
			fence, err := apply()
			if err != nil {
				return err
			}
			state := DirectoryState{Resource: resource, Revision: revision, Digest: digest, Active: active, EventID: ev.ID, RevokedBefore: prior.RevokedBefore}
			if fence {
				state.RevokedBefore = max(prior.RevokedBefore, now)
			}
			if err := s.syncNativeDirectory(ctx, w, key, state); err != nil {
				return err
			}
			f.Directory[key] = state
			if f.RecoveryRepair != nil && f.RecoveryRepair.Issuer == issuer {
				f.RecoveryRepair = nil
			}
			if f.RecoveryReceipt != nil && f.RecoveryReceipt.Challenge.Issuer == issuer {
				f.RecoveryReceipt = nil
			}
			if f.RecoveryChallenge != nil && f.RecoveryChallenge.Issuer == issuer {
				f.RecoveryChallenge = nil
			}
			status = DirectoryApplied
		} else if err := ctx.Err(); err != nil {
			return err
		}
		f.Events[ev.ID] = directoryEvent{Issuer: issuer, Digest: digest, ExpiresAt: ev.At.Add(syncauth.DefaultWindow).Unix()}
		return w.PutLifecycle(f)
	})
	return status, err
}

// applyDirectoryMFAResetHeld runs user.mfa_reset outside an open authority
// transaction during apply() so the handler can durably raise RevokedBefore
// via RaiseDirectoryTokenFenceHeld before credential cleanup starts.
func (s *LifecycleStore) applyDirectoryMFAResetHeld(ctx context.Context, issuer string, ev syncauth.Event, subject string, revision int64, digest string, active bool, resource *DirectoryUser, apply func() (bool, error)) (string, error) {
	key := directoryKey(issuer, subject)

	// Phase 1: check floors, replay ledger, and revision fence before any write.
	var prior DirectoryState
	var needsApply bool
	var alreadyApplied bool
	err := s.authority().View(ctx, func(r authorityReader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := r.Lifecycle()
		if err != nil {
			return err
		}
		if floor, held := f.RecoveryFloors[key]; held && revision <= floor {
			return ErrDirectoryConflict
		}
		if floor, held := f.ReleaseFloors[key]; held && floor.refuses(revision, active) {
			return ErrDirectoryConflict
		}
		now := time.Now().Unix()
		if seen, ok := f.Events[ev.ID]; ok && seen.ExpiresAt >= now {
			if seen.Issuer != issuer || seen.Digest != digest {
				return ErrDirectoryConflict
			}
			if !seen.Pending {
				alreadyApplied = true
				return nil
			}
		}
		prior = f.Directory[key]
		releaseEcho := prior.EventID == nativeReleaseEventID && !prior.Active && !active
		if revision < prior.Revision || (revision == prior.Revision && digest != prior.Digest && !releaseEcho) {
			return ErrDirectoryConflict
		}
		needsApply = revision > prior.Revision
		return nil
	})
	if err != nil {
		return "", err
	}
	if alreadyApplied {
		return DirectoryAlreadyApplied, nil
	}

	// Phase 2: apply local account/credential mutations while holding the
	// exclusive directory subject lock without an open authority transaction,
	// so user.mfa_reset can durably raise RevokedBefore before revoking credentials.
	var fence bool
	if needsApply {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fence, err = apply()
		if err != nil {
			return "", err
		}
	}

	// Phase 3: persist the updated directory state and replay event.
	status := DirectoryAlreadyApplied
	err = s.updateDirectory(ctx, func(w authorityWriter) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		for id, e := range f.Events {
			if e.ExpiresAt < now {
				delete(f.Events, id)
			}
		}
		if needsApply {
			cur := f.Directory[key]
			state := DirectoryState{
				Resource:      resource,
				Revision:      revision,
				Digest:        digest,
				Active:        active,
				EventID:       ev.ID,
				RevokedBefore: max(prior.RevokedBefore, cur.RevokedBefore),
			}
			if fence {
				// Cover the current second and the verifier's 30-second future
				// skew, measured after credential cleanup has succeeded.
				cutoff := time.Now().Unix() + 31
				state.RevokedBefore = max(state.RevokedBefore, cutoff)
			}
			if err := s.syncNativeDirectory(ctx, w, key, state); err != nil {
				return err
			}
			f.Directory[key] = state
			if f.RecoveryRepair != nil && f.RecoveryRepair.Issuer == issuer {
				f.RecoveryRepair = nil
			}
			if f.RecoveryReceipt != nil && f.RecoveryReceipt.Challenge.Issuer == issuer {
				f.RecoveryReceipt = nil
			}
			if f.RecoveryChallenge != nil && f.RecoveryChallenge.Issuer == issuer {
				f.RecoveryChallenge = nil
			}
			status = DirectoryApplied
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		f.Events[ev.ID] = directoryEvent{Issuer: issuer, Digest: digest, ExpiresAt: ev.At.Add(syncauth.DefaultWindow).Unix()}
		return w.PutLifecycle(f)
	})
	return status, err
}

// DirectoryEventSeen reports whether eventID is already recorded in the
// directory replay ledger for issuer and digest. A reused eventID with a
// different issuer or digest returns ErrDirectoryConflict.
func (s *LifecycleStore) DirectoryEventSeen(ctx context.Context, issuer, eventID, digest string) (bool, error) {
	return s.directoryEventSeen(ctx, issuer, eventID, digest)
}

func (s *LifecycleStore) directoryEventSeen(ctx context.Context, issuer, eventID, digest string) (bool, error) {
	var seen bool
	err := s.authority().View(ctx, func(r authorityReader) error {
		f, err := r.Lifecycle()
		if err != nil {
			return err
		}
		e, ok := f.Events[eventID]
		if !ok || e.ExpiresAt < time.Now().Unix() {
			return nil
		}
		if e.Issuer != issuer || e.Digest != digest {
			return ErrDirectoryConflict
		}
		seen = !e.Pending
		return nil
	})
	return seen, err
}

// recordDirectoryEventHeld records ev.ID in the directory replay ledger without
// changing the subject's revision fence while the caller holds LockDirectoryContext.
func (s *LifecycleStore) recordDirectoryEventHeld(ctx context.Context, issuer string, ev syncauth.Event, digest string) error {
	return s.authority().Update(ctx, func(w authorityWriter) error {
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		for id, e := range f.Events {
			if e.ExpiresAt < now {
				delete(f.Events, id)
			}
		}
		if seen, ok := f.Events[ev.ID]; ok {
			if seen.Issuer != issuer || seen.Digest != digest {
				return ErrDirectoryConflict
			}
			if !seen.Pending {
				return nil
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		f.Events[ev.ID] = directoryEvent{Issuer: issuer, Digest: digest, ExpiresAt: ev.At.Add(syncauth.DefaultWindow).Unix()}
		return w.PutLifecycle(f)
	})
}

// reserveDirectoryEventHeld commits ev.ID as pending for issuer and digest before
// the purge runs, so no other replica can start a purge under the same ID. It
// reports whether the event is already applied; a pending match resumes.
func (s *LifecycleStore) reserveDirectoryEventHeld(ctx context.Context, issuer string, ev syncauth.Event, digest string) (bool, error) {
	var applied bool
	err := s.authority().Update(ctx, func(w authorityWriter) error {
		f, err := w.Lifecycle()
		if err != nil {
			return err
		}
		now := time.Now().Unix()
		for id, e := range f.Events {
			if e.ExpiresAt < now {
				delete(f.Events, id)
			}
		}
		if seen, ok := f.Events[ev.ID]; ok {
			if seen.Issuer != issuer || seen.Digest != digest {
				return ErrDirectoryConflict
			}
			applied = !seen.Pending
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		f.Events[ev.ID] = directoryEvent{Issuer: issuer, Digest: digest, ExpiresAt: ev.At.Add(syncauth.DefaultWindow).Unix(), Pending: true}
		return w.PutLifecycle(f)
	})
	return applied, err
}

// ApplyDirectoryErasureHeld applies a signed user.erased while the caller
// already holds the global directory fence (LockDirectoryContext). It first
// commits ev.ID as pending in the replay ledger, then runs beforeApply (which
// records the purge), then applies the removal and marks ev.ID applied. The
// reservation is its own commit, so a crash after the purge leaves the ID held:
// the identical retry resumes, and a conflicting delivery (other digest, so
// other org or body) returns ErrDirectoryConflict without invoking beforeApply,
// on any replica. A revision-fence conflict is not a failure for erasure: ev.ID
// is still recorded under the same fence and the returned status is "erased".
func (s *LifecycleStore) ApplyDirectoryErasureHeld(
	ctx context.Context,
	issuer string,
	ev syncauth.Event,
	resource DirectoryUser,
	digest string,
	beforeApply func(context.Context) error,
	apply func(context.Context) (bool, error),
) (string, error) {
	removal := ev
	removal.Type = "user.deleted"
	revision, err := resource.Revision(removal.Type)
	if err != nil {
		return "", err
	}
	applied, err := s.reserveDirectoryEventHeld(ctx, issuer, ev, digest)
	if err != nil {
		return "", err
	}
	if applied {
		return DirectoryAlreadyApplied, nil
	}
	if beforeApply != nil {
		if err := beforeApply(ctx); err != nil {
			return "", err
		}
	}
	status, err := s.applyDirectoryHeld(ctx, issuer, removal, resource.ID, revision, digest, *resource.Active, &resource, func() (bool, error) {
		return apply(ctx)
	})
	if errors.Is(err, ErrDirectoryConflict) {
		if err := s.recordDirectoryEventHeld(ctx, issuer, ev, digest); err != nil {
			return "", err
		}
		return "erased", nil
	}
	return status, err
}

// syncNativeDirectory runs in the event's Update before the revision is
// recorded: a demotion clears legacyMixedUse, and every ledger address is set
// to its desired state with a generation bump (writeNative), its route
// written inactive. In the same write a shared mailbox whose owner has lost
// it passes to a member, or is kept for the members (passOn). Any load or write failure fails the event, so the sender
// retries it and the rule converges.
func (s *LifecycleStore) syncNativeDirectory(ctx context.Context, w authorityWriter, key string, d DirectoryState) error {
	// Any load failure (a corrupt ledger) fails the event. Unmigrated storage
	// never gets here: the runtime refuses it before the Update.
	f, directory, err := w.Snapshot()
	if err != nil {
		return err
	}
	if len(f.Accounts) == 0 {
		return nil
	}
	if a := f.Accounts[key]; a.LegacyMixedUse && d.Resource != nil && directoryDemoted(*d.Resource) {
		a.LegacyMixedUse = false
		f.Accounts[key] = a
	}
	directory = maps.Clone(directory)
	directory[key] = d
	ids, err := s.mailboxesOf(ctx, f, key)
	if err != nil && d.Active {
		return err // one that ends their access never waits for it
	}
	if _, err := s.passOn(ctx, &f, directory, "", ids); err != nil {
		return err
	}
	return s.writeNative(w, f, map[string]DirectoryState{key: d}, true)
}

// LockDirectory holds the lock ApplyDirectory applies under, so a caller can
// read Directory and act on the answer before any directory event lands. The
// caller must defer release and must not call a recording method meanwhile:
// the lock is not reentrant. It is a flock shared by every lifecycle write in
// every process, so hold it briefly: local disk work only, never network I/O.
func (s *LifecycleStore) LockDirectory() (release func(), err error) {
	_, release, err = s.LockDirectoryContext(context.Background())
	return release, err
}

// LockDirectoryContext returns the context the fenced work must use (vol.Lock).
func (s *LifecycleStore) LockDirectoryContext(ctx context.Context) (context.Context, func(), error) {
	return vol.Lock(ctx, s.path, vol.FenceSSOLifecycle, vol.Gated)
}

// LockDirectorySharedContext is the directory fence for read-only decisions
// such as admission and existing-user SSO sign-in: it excludes every writer
// (ApplyDirectory, RecordLogout, allocation, linking, auto-provisioning) while
// allowing concurrent readers. Nothing under it may write authority or users.
func (s *LifecycleStore) LockDirectorySharedContext(ctx context.Context) (context.Context, func(), error) {
	return s.lockDirectoryShared(ctx)
}

type dirSharedHeldKey struct{}

// lockDirectoryShared is the directory fence for read-only decisions such as
// sign-on, local delivery, outbound, and fallback admission: it excludes both
// whole-directory writers (sso-lifecycle EX) and per-subject directory writers
// (sso-directory-read EX) while allowing concurrent readers.
func (s *LifecycleStore) lockDirectoryShared(ctx context.Context) (context.Context, func(), error) {
	if ctx.Value(dirSharedHeldKey{}) != nil {
		return ctx, func() {}, nil
	}
	fctx, relLife, err := vol.Lock(ctx, s.path, vol.FenceSSOLifecycle, vol.Shared)
	if err != nil {
		return nil, nil, err
	}
	if !vol.OpenDocument(s.path).IsTable() {
		return context.WithValue(fctx, dirSharedHeldKey{}, true), relLife, nil
	}
	fctx, relRead, err := vol.Lock(fctx, s.path, vol.FenceSSODirectoryRead, vol.Shared)
	if err != nil {
		relLife()
		return nil, nil, err
	}
	return context.WithValue(fctx, dirSharedHeldKey{}, true), func() {
		relRead()
		relLife()
	}, nil
}

// LockDirectorySubjectContext acquires the per-subject directory mutation fence
// under ctx, honouring ctx cancellation and any shared vol.LockDeadline.
func (s *LifecycleStore) LockDirectorySubjectContext(ctx context.Context, issuer, subject string) (context.Context, func(), error) {
	return s.lockDirectorySubject(ctx, issuer, subject)
}

// lockDirectorySubject serializes a single-subject directory mutation
// (ApplyDirectoryUser / ApplyDirectoryDelete) against whole-directory writers
// (sso-lifecycle SH), multi-subject shared readers (sso-directory-read EX),
// other directory mutations (sso-directory-read EX), and same-subject
// AdmitOpenMailbox calls (sso-subject:<issuer,subject> EX), while allowing
// unrelated subjects' AdmitOpenMailbox calls to proceed without blocking.
func (s *LifecycleStore) lockDirectorySubject(ctx context.Context, issuer, subject string) (context.Context, func(), error) {
	if !vol.OpenDocument(s.path).IsTable() || issuer == "" || subject == "" {
		return s.LockDirectoryContext(ctx)
	}
	fctx, relLife, err := vol.Lock(ctx, s.path, vol.FenceSSOLifecycle, vol.Shared)
	if err != nil {
		return nil, nil, err
	}
	fctx, relRead, err := vol.Lock(fctx, s.path, vol.FenceSSODirectoryRead, vol.Gated)
	if err != nil {
		relLife()
		return nil, nil, err
	}
	fctx, relSub, err := vol.Lock(fctx, s.path, vol.FenceSSOSubjectName(issuer, subject), vol.Gated)
	if err != nil {
		relRead()
		relLife()
		return nil, nil, err
	}
	return fctx, func() {
		relSub()
		relRead()
		relLife()
	}, nil
}

// DirectoryVersion identifies a subject's latest applied directory state.
type DirectoryVersion struct {
	Revision int64
	Digest   string
}

// DirectoryVersions returns the latest applied (Revision, Digest) for each
// known subject under issuer in one read-only authority view, taking no fence.
func (s *LifecycleStore) DirectoryVersions(ctx context.Context, issuer string, subjects []string) (map[string]DirectoryVersion, error) {
	out := make(map[string]DirectoryVersion, len(subjects))
	if len(subjects) == 0 {
		return out, nil
	}
	err := s.authority().View(ctx, func(r authorityReader) error {
		for _, subject := range subjects {
			d, ok, err := r.Directory(issuer, subject)
			if err != nil {
				return err
			}
			if ok {
				out[subject] = DirectoryVersion{Revision: d.Revision, Digest: d.Digest}
			}
		}
		return nil
	})
	return out, err
}

// Directory returns the last applied state for a subject, and whether the
// directory has ever spoken about it.
func (s *LifecycleStore) Directory(issuer, subject string) (st DirectoryState, ok bool, err error) {
	err = s.authority().View(context.Background(), func(r authorityReader) error {
		st, ok, err = r.Directory(issuer, subject)
		return err
	})
	if err != nil {
		return DirectoryState{}, false, err
	}
	return st, ok, nil
}

// NativeDirectoryRepairSubjects discovers unfinished work from one fenced
// lifecycle/ledger snapshot. Skipping an already-applied revision grants no
// access; every returned subject still needs fresh reconciliation. Nothing is
// retained across passes, and discovery never replays access over local revocation.
func (s *LifecycleStore) NativeDirectoryRepairSubjects(ctx context.Context, issuer string, accounts *users.Store) ([]string, error) {
	// The fence covers the snapshot only: the account reads below are not authority, and
	// holding the directory fence across them stalls every sign-in behind a large cell.
	f, assignments, err := s.repairSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	// A failed read leaves every subject as work for the normal path, as a failed lookup did.
	linked, lookupErr := readLinkedAccounts(accounts, issuer)
	bySub := make(map[string]users.User, len(linked))
	for _, u := range linked {
		bySub[u.SSOSub] = u
	}
	var subjects, idle []string
	for key, d := range f.Directory {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.Resource == nil || key != directoryKey(issuer, d.Resource.ID) {
			continue
		}
		a, reserved := assignments.Accounts[key]
		u, found := bySub[d.Resource.ID]
		if lookupErr == nil && !found && !d.Active && !reserved {
			idle = append(idle, d.Resource.ID)
			continue
		}
		// An account missing here, or one another issuer's mailbox owns, is work for the
		// normal path, as a failed lookup was.
		if found && (u.NativeMailboxSource == "" || u.NativeMailboxIssuer == issuer) {
			if u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
				continue // Existing external/admin accounts never migrate through repair.
			}
			floor := f.ReleaseFloors[key]
			if reserved && a.Status == "applied" && a.Revision == d.Revision && a.Digest == d.Digest && !floor.refuses(d.Revision, d.Active) {
				continue
			}
		}
		// Missing users and lookup errors remain work for the normal path,
		// including unpublished storage and issuer conflicts. No guessed owner.
		subjects = append(subjects, d.Resource.ID)
	}
	// Nothing is owed for an inactive subject that never got an account or a ledger row:
	// reconciling it returns at once, after reads that add up over many such people. An
	// account under another issuer keeps it (a conflict to report), and so does a failed
	// read. A reactivation is a new directory state, so the next pass returns it.
	if len(idle) > 0 {
		elsewhere, err := readLinkedSubjects(accounts, idle)
		for _, subject := range idle {
			if err != nil || elsewhere[subject] {
				subjects = append(subjects, subject)
			}
		}
	}
	return subjects, nil
}

// readLinkedAccounts and readLinkedSubjects are the account reads of repair discovery,
// seams for the tests that they run without the directory fence and that a failure skips
// nobody.
var (
	readLinkedAccounts = func(a *users.Store, issuer string) ([]users.User, error) { return a.ListBySSOIssuer(issuer) }
	readLinkedSubjects = func(a *users.Store, subjects []string) (map[string]bool, error) { return a.LinkedSubjects(subjects) }
)

func (s *LifecycleStore) repairSnapshot(ctx context.Context) (f lifecycleFile, assignments nativeAssignments, err error) {
	ctx, release, err := s.lockDirectoryShared(ctx)
	if err != nil {
		return f, assignments, err
	}
	defer release()
	err = s.authority().View(ctx, func(r authorityReader) error {
		if f, err = r.Lifecycle(); err != nil {
			return err
		}
		assignments, _, err = r.Snapshot()
		return err
	})
	return f, assignments, err
}
