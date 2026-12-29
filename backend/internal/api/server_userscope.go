package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/groups"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type userStoreFlightKey struct {
	kind   string
	userID string
}

type userStoreFlight struct {
	done chan struct{}
	val  any
	err  error
}

// getOrCreateUserStore returns the cached per-user store, constructing and
// caching it on first access, and stamps the user as recently seen so
// sweepIdleUserStores can reclaim them. Shared by the userStore/
// userContactsStore/userGroupsStore/userRulesStore/userMailCacheStore getters
// below, which otherwise differ only in which map and constructor they use.
func getOrCreateUserStore[T any](mu *sync.Mutex, cache map[string]T, lastSeen map[string]time.Time, flights *map[userStoreFlightKey]*userStoreFlight, kind, userID string, construct func() (T, error)) (T, error) {
	return acquireUserStore(mu, cache, lastSeen, flights, kind, userID, construct, true)
}

// acquireUserStore is getOrCreateUserStore with control over whether the access
// counts as the user being seen.
//
// touch=false exists for the server's own maintenance passes: sweepDeviceIndex
// and the compatibility fallback for device discovery. A rebuild is triggered
// under a 30-second throttle by an unknown device id, i.e. by an unauthenticated
// request. Stamping maintenance as activity meant that on any instance with
// device traffic every user looked freshly active twice a minute, so
// sweepIdleUserStores could never evict anything and the idle TTL it enforces
// was unreachable. The bookkeeping recorded the server's own polling as user
// activity.
//
// The store is still constructed and cached when absent; only the "recently
// seen" claim is withheld, because it would not be true.
//
// construct runs outside mu with per-(kind, userID) singleflight so cold
// database/file opens for one user never stall other users behind s.userMu.
func acquireUserStore[T any](mu *sync.Mutex, cache map[string]T, lastSeen map[string]time.Time, flights *map[userStoreFlightKey]*userStoreFlight, kind, userID string, construct func() (T, error), touch bool) (T, error) {
	key := userStoreFlightKey{kind: kind, userID: userID}
	mu.Lock()
	if touch {
		lastSeen[userID] = time.Now()
	}
	if st, ok := cache[userID]; ok {
		mu.Unlock()
		return st, nil
	}
	if *flights == nil {
		*flights = map[userStoreFlightKey]*userStoreFlight{}
	}
	if f, busy := (*flights)[key]; busy {
		mu.Unlock()
		<-f.done
		if f.err != nil {
			var zero T
			return zero, f.err
		}
		if f.val == nil {
			var zero T
			return zero, errors.New("store constructor panicked")
		}
		return f.val.(T), nil
	}
	f := &userStoreFlight{done: make(chan struct{})}
	(*flights)[key] = f
	mu.Unlock()

	var st T
	var err error
	completed := false
	defer func() {
		if !completed {
			mu.Lock()
			delete(*flights, key)
			close(f.done)
			mu.Unlock()
		}
	}()
	st, err = construct()
	completed = true

	mu.Lock()
	delete(*flights, key)
	f.val, f.err = st, err
	if err == nil {
		cache[userID] = st
		// A store this pass constructed still needs an entry, or it is invisible to
		// the sweep and leaks for the process lifetime. Stamp it only if it is new,
		// so a genuinely idle user's existing timestamp is not refreshed.
		if touch {
			lastSeen[userID] = time.Now()
		} else if _, known := lastSeen[userID]; !known {
			lastSeen[userID] = time.Now()
		}
	}
	close(f.done)
	mu.Unlock()
	if err != nil {
		var zero T
		return zero, err
	}
	return st, nil
}

// userStoreForMaintenance is userStore for the server's own background passes:
// it opens the store without claiming the user was active. See
// acquireUserStore.
func (s *Server) userStoreForMaintenance(userID string) (*state.Store, error) {
	source, err := s.validateUserStorage(userID)
	if err != nil {
		return nil, err
	}
	return acquireUserStore(&s.userMu, s.userStores, s.userLastSeen, &s.userStoreFlight, "state", userID, func() (*state.Store, error) {
		if source != "" {
			return state.OpenNative(s.userStateDir(userID), source)
		}
		return state.New(s.userStateDir(userID))
	}, false)
}

// userStoreIdleTTL is how long a user's cached stores survive with no requests
// before sweepIdleUserStores reclaims them. Without a bound, every user who ever
// authenticates pins their full processed-message set and decision history in
// RAM for the process lifetime.
//
// Eviction is safe because these stores hold no state a reopen cannot rebuild: a
// dropped store costs one reopen. Anything added here that holds a live resource
// MUST release it on becoming unreachable (state.New's runtime cleanup is the
// pattern) — never by closing it in sweepIdleUserStores, which cannot tell
// whether a caller is still using it.
const userStoreIdleTTL = 2 * time.Hour

// userStoreSweepInterval is how often idle per-user stores are reclaimed. A
// var so tests can drive it.
var userStoreSweepInterval = 30 * time.Minute

// StartUserStoreSweeper reclaims per-user stores idle past userStoreIdleTTL and
// prunes deviceIndex residue. Call once after NewServer.
//
// The device-index prune rides this ticker and uses temporary device reads
// where compatible. Afterwards evict stores idle since real request activity.
func (s *Server) StartUserStoreSweeper(ctx context.Context) {
	ticker := time.NewTicker(userStoreSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !dbbackend.Postgres() {
				s.sweepDeviceIndex()
			}
			s.sweepIdleUserStores(time.Now())
		}
	}
}

// sweepIdleUserStores drops every cached store for users not seen since
// userStoreIdleTTL ago, returning how many users were reclaimed. Split out so
// tests can drive it without the ticker. All six caches are keyed by user id
// and swept together, since a request acquires them together.
func (s *Server) sweepIdleUserStores(now time.Time) int {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	removed := 0
	for userID, seen := range s.userLastSeen {
		if now.Sub(seen) < userStoreIdleTTL {
			continue
		}
		// Dropping the map entry is the whole eviction. It deliberately does NOT Close
		// the state.Store's SQLite handle.
		//
		// The caches hand out bare pointers and release userMu before the caller has
		// finished, and userLastSeen records when a store was ACQUIRED, not released —
		// so "idle for two hours" does not mean "nobody is holding it". Closing here
		// severs the handle under any caller that outlived the TTL (a stalled IMAP fetch
		// inside the 10-minute WriteTimeout, a large attachment stream) and turns their
		// next query into "database is closed".
		//
		// state.New registers a runtime cleanup instead, so the fd and WAL are released
		// once the Store is genuinely unreachable. Anything added here that holds a live
		// resource must arrange the same. Pinned by
		// TestEvictedStoreStaysUsableForItsHolder.
		delete(s.userStores, userID)
		delete(s.userContacts, userID)
		delete(s.userSendAs, userID)
		delete(s.userGroups, userID)
		delete(s.userRules, userID)
		delete(s.userMailCache, userID)
		delete(s.userLastSeen, userID)
		removed++
	}
	return removed
}

// errIMAPNotConfigured is returned when a caller has not stored IMAP
// credentials yet; handlers translate it into a 400 with a clear message.
var errIMAPNotConfigured = errors.New("imap configuration is required")

// errMailUnauthorized is returned by resolveMailAuthContext for any failed
// auth attempt (no session, no/invalid device credentials).
var (
	errMailUnauthorized   = errors.New("unauthorized")
	errMailDeviceRevoked  = errors.New("device_revoked")
	errMailSessionExpired = errors.New("session_expired")
	errMailOrgNotActive   = errors.New("org_not_active")
)

// mailAdmissionError keeps the administrator refusal distinct (403, see
// refuseNativeAdministrator) and a fault apart (503): a phone told 401 would pair again and a
// page would reload. Every other admission failure stays 401, except that a browser session whose
// mailbox is not ready is told to ask again (resolveMailAuthContext).
func mailAdmissionError(err error) error {
	if errors.Is(err, sso.ErrNativeAdministrator) {
		return err
	}
	if errors.Is(err, sso.ErrNativeUnavailable) {
		return fmt.Errorf("%w: %w", errSharedUnavailable, err)
	}
	return errMailUnauthorized
}

// mailLockedOutError is returned by resolveMailAuthContext instead of
// errMailUnauthorized when device-secret auth failed for a reason that is
// "come back later" rather than "the credentials were wrong": the deviceID is
// locked out (see s.deviceLockout), or the secret was never compared because
// the derivation slots were saturated. resolveMailAuthContext holds no
// ResponseWriter, so it hands its one caller (withMailAuth) this typed sentinel
// to write the response.
//
// kdfBusy separates the two, because they are not the same answer: a lockout is
// 429 "too many failed attempts", which is a statement about this caller, while
// a shed derivation is 503 writeKDFBusy — the server is out of capacity and the
// caller did nothing wrong. Telling a phone syncing mail that it has failed too
// many attempts, when its secret was never even compared, is the same lie in a
// softer status code.
type mailLockedOutError struct {
	retryAfter time.Duration
	kdfBusy    bool
}

func (e *mailLockedOutError) Error() string {
	if e.kdfBusy {
		return "credential verification is busy"
	}
	return "device locked out"
}

func (s *Server) userConfigDir(userID string) string { return config.UserDir(s.configDir, userID) }
func (s *Server) userStateDir(userID string) string  { return config.UserDir(s.stateDir, userID) }
func (s *Server) userIMAPConfigPath(userID string) string {
	return config.UserIMAPConfigPath(s.configDir, userID)
}
func (s *Server) userTuningPath(userID string) string {
	return config.UserTuningPath(s.configDir, userID)
}
func (s *Server) userSettingsPath(userID string) string {
	return config.UserSettingsPath(s.configDir, userID)
}

// userLabels reads one account's label set, seeding it from the house list the
// first time the account is seen.
//
// An error is answered with the house list rather than an empty one: an empty
// allowlist means "this account labels nothing", which is a much louder wrong
// answer than "this account still has the defaults" for a read that only feeds
// the inbox tab scaffold.
func (s *Server) userLabels(userID string) config.UserLabelSettings {
	labels, _ := s.readUserLabels(userID)
	return labels
}

// readUserLabels is userLabels that also says whether they could be read.
func (s *Server) readUserLabels(userID string) (labels config.UserLabelSettings, ok bool) {
	s.cfgMu.RLock()
	house := s.cfg
	s.cfgMu.RUnlock()

	settings, err := config.LoadUserLabelSettings(s.userSettingsPath(userID), house)
	if err != nil {
		s.logger.Error("failed to read label settings; falling back to the house list",
			"user_id", userID, "error", err.Error())
	}
	return settings.Labels, err == nil
}

// userCardDAVAuthPath is where the user's app-specific CardDAV password hash
// is stored — separate from imap-config.json since it is a one-way Argon2id hash
// (not reversible credentials), so it needs no encryption-at-rest key.
func (s *Server) userCardDAVAuthPath(userID string) string {
	return filepath.Join(s.userConfigDir(userID), "carddav-auth.json")
}

func (s *Server) validateUserStorage(userID string) (string, error) {
	if s.users == nil {
		return "", nil
	}
	u, err := s.users.Get(userID)
	if err != nil {
		return "", err
	}
	return u.NativeMailboxSource, sso.NewLifecycleStore(s.configDir).ValidateNativeUserStorage(s.stateDir, u)
}

func (s *Server) userStore(userID string) (*state.Store, error) {
	return s.userStoreFor(context.Background(), userID)
}

// userStoreFor is userStore within a request: its own recent admission has
// already checked the storage.
func (s *Server) userStoreFor(ctx context.Context, userID string) (*state.Store, error) {
	source := ""
	if a, ok := recentAdmission(ctx, userID, ""); ok {
		source = a.Source
	} else {
		var err error
		if source, err = s.validateUserStorage(userID); err != nil {
			return nil, err
		}
	}
	return getOrCreateUserStore(&s.userMu, s.userStores, s.userLastSeen, &s.userStoreFlight, "state", userID, func() (*state.Store, error) {
		if source != "" {
			return state.OpenNative(s.userStateDir(userID), source)
		}
		return state.New(s.userStateDir(userID))
	})
}

// userSubscriberID reads the authenticated user's notification subscriber ID
// for GET /api/auth/me without re-running full native-authority and mailbox.db
// preparation validation on every poll. Callers must already have authenticated
// u (including active status and restore-hold checks via currentUser). Native
// accounts still open only existing source-bound state.db via state.OpenNative
// (never creating missing storage); all operational, pairing and mail routes
// continue to use userStore with full validateUserStorage.
func (s *Server) userSubscriberID(u users.User) string {
	store, err := s.signInStore(u)
	if err != nil || store == nil {
		return ""
	}
	return store.SubscriberID()
}

// signInStore opens u's state for userSubscriberID and subscriberOf, or returns nil when u has
// none yet.
func (s *Server) signInStore(u users.User) (*state.Store, error) {
	if u.ID == "" || u.NativeMailboxIssuer != "" && u.NativeMailboxSource == "" {
		return nil, nil
	}
	if u.NativeMailboxSource != "" && !fsutil.SafePathComponent(u.ID) {
		return nil, state.ErrMailSource
	}
	return getOrCreateUserStore(&s.userMu, s.userStores, s.userLastSeen, &s.userStoreFlight, "state", u.ID, func() (*state.Store, error) {
		if u.NativeMailboxSource != "" {
			return state.OpenNative(s.userStateDir(u.ID), u.NativeMailboxSource)
		}
		return state.New(s.userStateDir(u.ID))
	})
}

// Only credential deletion/rotation may open held native state. Do not cache it
// or use this opener for authentication, enrollment or correspondence access.
func (s *Server) withUserStoreForRevocation(userID string, action func(*state.Store) error) error {
	u, err := s.users.Get(userID)
	if err != nil {
		return err
	}
	if u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
		store, err := s.userStore(userID)
		if err != nil {
			return err
		}
		return action(store)
	}
	// Until the ledger records this account's source nothing was ever admitted to its store, and
	// once recorded a source is never cleared: there is nothing to revoke in it.
	a, ok, err := s.ssoLifecycle.NativeAssignment(u.NativeMailboxIssuer, u.SSOSub)
	if err != nil {
		return err
	}
	if ok && a.Source == "" && u.NativeMailboxSource != "" && a.Owner == (mailbox.Owner{Issuer: u.NativeMailboxIssuer, Subject: u.SSOSub, Mailbox: u.ID}) {
		return nil
	}
	if err := s.ssoLifecycle.ValidateNativeUserOwnership(s.stateDir, u); err != nil {
		return err
	}
	store, err := state.OpenNative(s.userStateDir(userID), u.NativeMailboxSource)
	if err != nil {
		return err
	}
	defer store.Close()
	return action(store)
}

// storeFor resolves the calling user's state store from the request's
// AuthContext (requires the handler to be wrapped in withAuth).
func (s *Server) storeFor(r *http.Request) (*state.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	return s.userStore(ac.UserID)
}

func (s *Server) userContactsStore(userID string) (*contacts.Store, error) {
	return getOrCreateUserStore(&s.userMu, s.userContacts, s.userLastSeen, &s.userStoreFlight, "contacts", userID, func() (*contacts.Store, error) {
		if s.multiTenant() {
			return contacts.NewHosted(s.userStateDir(userID))
		}
		return contacts.New(s.userStateDir(userID))
	})
}

// contactsFor resolves the calling user's contacts store from the request's
// AuthContext (requires the handler to be wrapped in withAuth or withMailAuth,
// or otherwise inject an AuthContext).
func (s *Server) contactsFor(r *http.Request) (*contacts.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	if err := s.exportOnlyFinds(ac, "contacts.json"); err != nil {
		return nil, err
	}
	return s.userContactsStore(ac.UserID)
}

func (s *Server) userSendAsStore(userID string) (*sendas.Store, error) {
	return getOrCreateUserStore(&s.userMu, s.userSendAs, s.userLastSeen, &s.userStoreFlight, "sendas", userID, func() (*sendas.Store, error) {
		return sendas.New(s.userStateDir(userID))
	})
}

// sendAsFor resolves the calling user's send-as alias store from the
// request's AuthContext (requires the handler to be wrapped in withAuth).
func (s *Server) sendAsFor(r *http.Request) (*sendas.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	return s.userSendAsStore(ac.UserID)
}

func (s *Server) userGroupsStore(userID string) (*groups.Store, error) {
	return getOrCreateUserStore(&s.userMu, s.userGroups, s.userLastSeen, &s.userStoreFlight, "groups", userID, func() (*groups.Store, error) {
		return groups.New(s.userStateDir(userID))
	})
}

// groupsFor resolves the calling user's groups store from the request's
// AuthContext (requires the handler to be wrapped in withAuth).
func (s *Server) groupsFor(r *http.Request) (*groups.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	if err := s.exportOnlyFinds(ac, "groups.json"); err != nil {
		return nil, err
	}
	return s.userGroupsStore(ac.UserID)
}

// exportOnlyFinds is fs.ErrNotExist when an export-only session, which only reads, asks for a
// document its user never saved: opening the store would write an empty one.
func (s *Server) exportOnlyFinds(ac AuthContext, name string) error {
	if !ac.ExportOnly {
		return nil
	}
	_, err := vol.OpenDocument(filepath.Join(s.userStateDir(ac.UserID), name)).Read()
	return err
}

func (s *Server) userRulesStore(userID string) (*rules.Store, error) {
	return getOrCreateUserStore(&s.userMu, s.userRules, s.userLastSeen, &s.userStoreFlight, "rules", userID, func() (*rules.Store, error) {
		return rules.New(s.userStateDir(userID))
	})
}

// rulesFor resolves the calling user's rules store from the request's
// AuthContext (requires the handler to be wrapped in withAuth or
// withMailAuth).
func (s *Server) rulesFor(r *http.Request) (*rules.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	return s.userRulesStore(ac.UserID)
}

// sanitizeGroupIDsForUser drops any group ID that isn't a real group owned
// by userID, so a stale or forged ID from a client can't create a dangling
// Contact.GroupIDs reference.
//
// A groups read failure is returned, not answered with an empty set: every
// caller writes the result straight onto a contact, so "I could not read
// groups.json" silently became "this contact belongs to no groups" and the
// user's group memberships were erased by a transient storage fault.
func (s *Server) sanitizeGroupIDsForUser(userID string, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return ids, nil
	}
	gs, err := s.userGroupsStore(userID)
	if err != nil {
		return nil, err
	}
	all, err := gs.List()
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(all))
	for _, g := range all {
		known[g.ID] = true
	}
	kept := make([]string, 0, len(ids))
	for _, id := range ids {
		if known[id] {
			kept = append(kept, id)
		}
	}
	return kept, nil
}

// userContactPhotosDir is where a user's contact photo files live, one
// content-hashed file per uploaded photo.
func (s *Server) userContactPhotosDir(userID string) string {
	return filepath.Join(s.userStateDir(userID), "contact-photos")
}

// userContactPhotoPath resolves a photoRef to its on-disk path.
// filepath.Base guards against path traversal from a hostile ref.
func (s *Server) userContactPhotoPath(userID, ref string) string {
	return filepath.Join(s.userContactPhotosDir(userID), filepath.Base(ref))
}

func (s *Server) userMailCacheStore(userID string) (*mailcache.Store, error) {
	return s.mailboxCacheStore(userID, "")
}

// Mail caches are keyed by mailbox ID: the primary's equals its user ID and
// extra IDs never do. mailboxID must come from an admitted AuthContext (or
// the ledger); "" is the primary.
func (s *Server) mailboxCacheStore(userID, mailboxID string) (*mailcache.Store, error) {
	key := cmp.Or(mailboxID, userID)
	return getOrCreateUserStore(&s.userMu, s.userMailCache, s.userLastSeen, &s.userStoreFlight, "mailcache", key, func() (*mailcache.Store, error) {
		return mailcache.New(s.mailboxStateDir(userID, mailboxID))
	})
}

// mailboxStateDir is an admitted mailbox's storage directory.
func (s *Server) mailboxStateDir(userID, mailboxID string) string {
	if mailboxID == "" {
		return s.userStateDir(userID)
	}
	return filepath.Join(s.stateDir, "mailboxes", config.SafeUserPathComponent(mailboxID))
}

// mailboxStore is the selected mailbox's state (processed, decisions,
// checkpoint). Device, pairing and notification state always uses userStore.
// An extra mailbox is readmitted before every cache hit, as userStore
// validates storage.
func (s *Server) mailboxStore(ctx context.Context, userID, mailboxID string) (*state.Store, error) {
	if mailboxID == "" {
		return s.userStoreFor(ctx, userID)
	}
	a, _, err := s.nativeMailboxAssignment(ctx, userID, mailboxID)
	if err != nil {
		return nil, err
	}
	return getOrCreateUserStore(&s.userMu, s.userStores, s.userLastSeen, &s.userStoreFlight, "state", mailboxID, func() (*state.Store, error) {
		return state.OpenNative(a.Dir(s.stateDir), a.Source)
	})
}

// mailCacheFor resolves the selected mailbox's cache from the request's
// AuthContext (requires withMailAuth, plus withMailbox for a selection).
func (s *Server) mailCacheFor(r *http.Request) (*mailcache.Store, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	return s.mailboxCacheStore(ac.UserID, ac.Mailbox)
}

type serverMailEntry struct {
	client    imapadapter.Client
	updatedAt string
	native    bool
	userID    string // native: who the client admits; an extra mailbox can pass on
}

// configuredMailboxClientContext returns a cached IMAP client for the user, rebuilt whenever
// their stored credential payload changes (keyed by the payload UpdatedAt).
// Returns errIMAPNotConfigured when the user has no stored credentials.
// It serves an admitted mailbox ("" is the primary); only native accounts have
// extra mailboxes.
func (s *Server) configuredMailboxClientContext(ctx context.Context, userID, mailboxID string) (imapadapter.Client, error) {
	if s.users != nil {
		client, native, err := s.nativeMailboxClientContext(ctx, userID, mailboxID)
		if native || err != nil {
			return client, err
		}
	}
	if mailboxID != "" {
		return nil, sso.ErrNativeMailboxUnknown
	}
	payload, exists, err := mailmsg.ReadIMAPConfigPayload(s.userIMAPConfigPath(userID), s.imapConfigKeyPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errIMAPNotConfigured
	}
	s.userMu.Lock()
	defer s.userMu.Unlock()
	if entry, ok := s.userMail[userID]; ok {
		if entry.updatedAt == payload.UpdatedAt {
			return entry.client, nil
		}
		closeMailClient(entry.client)
	}
	client := imapadapter.NewAPIClientFromStoredConfig(s.userIMAPConfigPath(userID), s.imapConfigKeyPath)
	s.retainMailClient(userID, &serverMailEntry{client: client, updatedAt: payload.UpdatedAt})
	return client, nil
}

// Bind before handing a client to any route. State and cache independently
// fail closed; interrupted first binding can resume only with the same source.
func (s *Server) userMailClient(userID string) (imapadapter.Client, error) {
	return s.mailboxMailClient(userID, "")
}

// mailboxMailClient binds the selected mailbox's client to its own state and
// cache; "" is the primary.
func (s *Server) mailboxMailClient(userID, mailboxID string) (imapadapter.Client, error) {
	return s.mailboxMailClientContext(context.Background(), userID, mailboxID)
}

func (s *Server) mailboxMailClientContext(ctx context.Context, userID, mailboxID string) (imapadapter.Client, error) {
	client, err := s.configuredMailboxClientContext(ctx, userID, mailboxID)
	if err != nil {
		return nil, err
	}
	source := imapadapter.MailSourceIdentity(client)
	st, err := s.mailboxStore(ctx, userID, mailboxID)
	if err != nil {
		return nil, err
	}
	// st.BindMailSource is read-only: checking it before cache.BindSource avoids
	// mutating state while consolidating the cache source and reference-prefix
	// checks into a single cache pass.
	if err = st.BindMailSource(source); err != nil {
		return nil, err
	}
	cache, err := s.mailboxCacheStore(userID, mailboxID)
	if err != nil {
		return nil, err
	}
	prefix := ""
	if source != "imap" {
		prefix = imapadapter.MessageReference(client, "")
	}
	if err = cache.BindSource(source, prefix); err != nil {
		return nil, err
	}
	return client, nil
}

// closeMailClient hangs up a mail client that is being dropped from a cache.
//
// An imapadapter.APIClient holds a live authenticated IMAP session for its whole
// life and nothing reclaims that when the value becomes unreachable, so an
// evicted client leaks one connection per eviction in each of the two processes
// that keep such a cache. IMAP providers cap concurrent sessions per account, so
// the leak ends as "too many simultaneous connections" and mail stops syncing.
//
// io.Closer rather than a Close method on imapadapter.Client: the interface has
// six test fakes with nothing to close. A client that isn't a Closer is a no-op.
// maxRetainedMailClients bounds stateful external IMAP clients (each holds a
// TCP session). Native mailbox clients hold zero dedicated PG connections and
// use maxRetainedNativeMailClients so 5,000+ active users avoid cache churn.
const (
	maxRetainedMailClients       = 64
	maxRetainedNativeMailClients = 8192
)

// retainMailClient requires userMu. Arbitrary eviction, as in the daemon. The
// evicted client may belong to another user and be mid-dial to a slow host,
// so it closes off the lock rather than stalling every request on userMu.
func (s *Server) retainMailClient(key string, entry *serverMailEntry) {
	limit := maxRetainedMailClients
	if entry.native {
		limit = maxRetainedNativeMailClients
	}
	if _, exists := s.userMail[key]; !exists {
		sameKind := 0
		for _, e := range s.userMail {
			if e.native == entry.native {
				sameKind++
			}
		}
		if sameKind >= limit {
			for old, e := range s.userMail {
				if e.native != entry.native {
					continue
				}
				delete(s.userMail, old)
				go closeMailClient(e.client)
				break
			}
		}
	}
	s.userMail[key] = entry
}

func closeMailClient(client imapadapter.Client) {
	if c, ok := client.(io.Closer); ok {
		_ = c.Close()
	}
}

func (s *Server) mailFor(r *http.Request) (imapadapter.Client, error) {
	ac, ok := authFromContext(r)
	if !ok {
		return nil, errors.New("no auth context on request")
	}
	return s.mailboxMailClientContext(r.Context(), ac.UserID, ac.Mailbox)
}

// resolveMailAuthContext authenticates a mail request either by session cookie
// (web) or by per-device pairing credentials (mobile/native, the same device
// trust boundary as native push and contacts sync). Device credentials come from
// the X-Kypost-Device-Id/X-Kypost-Device-Secret headers (see device_auth.go).
// Mobile never sees or sets raw IMAP/SMTP credentials; it only acts on an
// account already configured through the web UI.
func (s *Server) resolveMailAuthContext(r *http.Request) (AuthContext, error) {
	ac, ok, err := s.currentUser(r)
	if errors.Is(err, errPaused) {
		return AuthContext{}, errMailOrgNotActive
	}
	if err != nil {
		return AuthContext{}, fmt.Errorf("%w: %v", errSharedUnavailable, err)
	}
	if ok {
		if _, _, err := s.nativeMailAssignment(r.Context(), ac.UserID); err != nil {
			if errors.Is(err, sso.ErrNativeProvisioning) && !errors.Is(err, sso.ErrNativeUnavailable) {
				return ac, err // the session is good: a 401 would only reload the page, again and again
			}
			return ac, mailAdmissionError(err)
		}
		return ac, nil
	}
	userID, device, epoch, ok, retryAfter := s.deviceAuthSnapshot(r)
	if !ok {
		if retryAfter == retryAfterKDFBusy {
			// A shed secret check is "come back later" too — nothing was
			// examined and no strike was spent — so it must not fall through to
			// the 401 that tells a client its credential is dead. Same answer
			// the direct call sites give through writeDeviceAuthFailure.
			return AuthContext{}, &mailLockedOutError{retryAfter: kdfMaxQueueWait(), kdfBusy: true}
		}
		if retryAfter == retryAfterDeviceRevoked {
			return AuthContext{}, errMailDeviceRevoked
		}
		if retryAfter == retryAfterSessionExpired {
			return AuthContext{}, errMailSessionExpired
		}
		if retryAfter == retryAfterOrgNotActive {
			return AuthContext{}, errMailOrgNotActive
		}
		if retryAfter > 0 {
			return AuthContext{}, &mailLockedOutError{retryAfter: retryAfter}
		}
		return AuthContext{}, errMailUnauthorized
	}
	org, ok, err := s.deviceOrg(userID)
	if err != nil {
		return AuthContext{}, &mailLockedOutError{retryAfter: kdfMaxQueueWait(), kdfBusy: true}
	}
	if !ok {
		if org != "" { // stopped since the check above
			return AuthContext{}, errMailOrgNotActive
		}
		return AuthContext{}, errMailUnauthorized
	}
	if _, _, err := s.nativeMailAssignment(r.Context(), userID); err != nil {
		return AuthContext{UserID: userID, OrgID: org}, mailAdmissionError(err)
	}
	ac = AuthContext{UserID: userID, OrgID: org, DeviceID: device.DeviceID, NativeSendEpoch: epoch, DeviceWitness: state.NativeDeviceWitness(device)}
	if org != "" && device.BookOrg == org && device.SSOIssuer != "" && device.SSOClientID != "" {
		ac.bookSubject = device.SSOSubject
	}
	return ac, nil
}

func (s *Server) invalidateUserMail(userID string) {
	s.userMu.Lock()
	if entry, ok := s.userMail[userID]; ok {
		closeMailClient(entry.client)
	}
	delete(s.userMail, userID)
	s.userMu.Unlock()
}

// lookupUserBySubscriber maps a per-user subscriber ID back to its owning
// user, for the unauthenticated native-register endpoint. The in-memory
// index is lazily rebuilt on a miss so a subscriber ID minted after server
// start is still found without a restart. An error is "unknown", never "nobody's".
func (s *Server) lookupUserBySubscriber(ctx context.Context, subscriberID string) (string, bool, error) {
	subscriberID = strings.TrimSpace(subscriberID)
	if subscriberID == "" {
		return "", false, nil
	}
	if userID, ok, shared, err := lookupUserByRouteShared(ctx, state.RouteSubscriber, subscriberID); shared || err != nil {
		return userID, ok, err
	}
	s.userMu.Lock()
	if userID, ok := s.subIndex[subscriberID]; ok {
		s.userMu.Unlock()
		return userID, true, nil
	}
	s.userMu.Unlock()

	s.rescanSubscriberIndex()

	s.userMu.Lock()
	defer s.userMu.Unlock()
	userID, ok := s.subIndex[subscriberID]
	return userID, ok, nil
}

// knownUserIDs lists every account with a per-user state directory. The
// directory layout is the index; there is no separate registry.
func (s *Server) knownUserIDs() []string {
	entries, err := os.ReadDir(filepath.Join(s.stateDir, "users"))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

// rescanSubscriberIndex rebuilds subscriberID -> userID across every per-user
// store. Cheap at this scale (a handful of accounts).
//
// It goes through state.Store rather than reading the underlying file: parsing
// storage directly hard-coded state.json, so the move to SQLite left it silently
// finding nothing and every device registration answering "unknown subscriber".
func (s *Server) rescanSubscriberIndex() {
	next := map[string]string{}
	// userStore takes s.userMu, so resolve every store BEFORE taking it below.
	for _, userID := range s.knownUserIDs() {
		store, err := s.userStore(userID)
		if err != nil {
			continue
		}
		if id := strings.TrimSpace(store.SubscriberID()); id != "" {
			next[id] = userID
		}
	}
	s.userMu.Lock()
	// Merge rather than replace, for the same reason as rescanDeviceIndex:
	// never let a rescan discard an in-memory entry a concurrent request is
	// still relying on. Both indexes are owner-resolution hints; neither
	// grants access on its own.
	for id, owner := range next {
		s.subIndex[id] = owner
	}
	s.userMu.Unlock()
}

// lookupUserByDevice maps a per-device ID back to its owning user, for the
// ongoing device-auth path (mail/contacts/pull/push-approve/deregister). It only
// finds the account, whose own store decides.
//
// On Postgres every server asks the database's list (dbbackend.DeviceAccount) and
// keeps nothing in memory; errDevicesUnlisted means that the list is not complete yet,
// so an ID it lacks may still be somebody's. On the shared_v2 layout the table of phones
// answers itself (lookupUserByRouteShared) and nothing is unlisted. On SQLite the index below is lazily
// rebuilt on a miss, mirroring lookupUserBySubscriber.
func (s *Server) lookupUserByDevice(ctx context.Context, deviceID string) (string, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return "", false, nil
	}
	if dbbackend.Postgres() {
		if userID, ok, shared, err := lookupUserByRouteShared(ctx, state.RouteDevice, deviceID); shared || err != nil {
			return userID, ok, err
		}
		userID, unfinished, err := dbbackend.DeviceAccount(ctx, s.usersStateDir(), deviceID)
		if err == nil && unfinished {
			err = errDevicesUnlisted
			select {
			case s.trackDevices <- struct{}{}:
			default:
			}
		}
		return userID, userID != "", err
	}
	s.userMu.Lock()
	if userID, ok := s.deviceIndex[deviceID]; ok {
		s.userMu.Unlock()
		return userID, true, nil
	}
	s.userMu.Unlock()

	// Throttled. The index is a resolution hint with no startup warm, so a miss must
	// still be able to rebuild it — but deviceID is caller-supplied with unbounded
	// cardinality, so rotating the id meant every unauthenticated request forced a
	// full rescan that opens SQLite for every account on the instance.
	//
	// The rescan MERGES; sweepDeviceIndex is what removes. A rescan can be triggered
	// by an unauthenticated caller and must never delete anything, least of all a
	// reservation another registration is holding but has not yet persisted.
	if ok, _ := s.deviceRescan.allow(""); ok {
		s.rescanDeviceIndex()
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()
	userID, ok := s.deviceIndex[deviceID]
	return userID, ok, nil
}

var (
	errDevicesUnlisted = errors.New("the list of paired devices is not complete yet")
	errDeviceTaken     = errors.New("the device ID belongs to another account")
)

func (s *Server) usersStateDir() string { return filepath.Join(s.stateDir, "users") }

// The pace of StartDeviceTracker: between two passes at least the first, until every account
// is listed another try after the second, and then one look after the third. That is within
// the hour an unknown device ID waits for an account an earlier version has made since.
const (
	deviceTrackGap   = 5 * time.Second
	deviceTrackRetry = time.Minute
	deviceTrackIdle  = 30 * time.Minute
)

// StartDeviceTracker lists the phones of accounts from before the shared list, in every
// server that starts, and afterwards of those an earlier version made meanwhile, when a
// request finds the list incomplete or after deviceTrackIdle.
func (s *Server) StartDeviceTracker(ctx context.Context) {
	if !dbbackend.Postgres() {
		return
	}
	if err := dbbackend.RenewDeviceWait(ctx, s.usersStateDir()); err != nil && ctx.Err() == nil {
		s.logger.Error("the wait for paired devices that are not listed was not renewed", "error", err.Error())
	}
	var full time.Time // the last pass that also tried the accounts that failed
	for {
		again := time.Since(full) >= deviceTrackRetry
		if again {
			full = time.Now()
		}
		left, err := dbbackend.TrackDevices(ctx, s.usersStateDir(), again)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.logger.Error("paired devices could not be listed", "error", err.Error())
		}
		retry := time.After(deviceTrackIdle)
		if left > 0 || err != nil {
			retry = time.After(time.Until(full.Add(deviceTrackRetry)))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(deviceTrackGap):
		}
		select {
		case <-ctx.Done():
			return
		case <-retry:
		case <-s.trackDevices:
		}
	}
}

// reserveDeviceID atomically reserves deviceID for ownerID in the shared
// deviceIndex, refusing if it is already reserved by a different owner. Check
// and reservation share one critical section, so two concurrent registrations
// for the same client-chosen deviceId from different owners cannot both succeed
// and silently orphan one of them.
//
// The returned release MUST be deferred by the caller. A reservation is a
// promise to write a NativeDevice row under this ID, and a registration that
// returns without keeping it — a failed secret mint, a failed
// UpsertNativeDevice, a merge into an existing row — leaves a permanent index
// entry with nothing behind it. That entry makes the ID unregisterable by
// anyone, and every auth attempt against it burns a deviceLockout strike,
// because deviceAuthFromRequest resolves the owner and only THEN finds no
// device. One transient SQLite error during re-pairing bricks that phone against
// this server until the process restarts.
//
// Release and Commit are idempotent and mutually exclusive — whichever runs
// first wins — so the defer is safe on every return path, including the success
// path that has already committed.
//
// An empty deviceID is a no-op; the server mints a fresh random UUID.
//
// On Postgres the database refuses a second account when the row is written
// (state.ErrDeviceElsewhere), on whichever server, so nothing is reserved here. Only a
// single-tenant ID, which the client chooses, is looked up first: while the list is
// incomplete nobody may take an ID that another account may hold.
func (s *Server) reserveDeviceID(ctx context.Context, ownerID, deviceID string) (*deviceReservation, error) {
	deviceID = strings.TrimSpace(deviceID)
	if dbbackend.Postgres() {
		if !s.multiTenant() {
			if owner, found, err := s.lookupUserByDevice(ctx, deviceID); err != nil {
				return nil, err
			} else if found && owner != ownerID {
				return nil, errDeviceTaken
			}
		}
		return nil, nil
	}
	if deviceID == "" {
		return &deviceReservation{srv: s, ownerID: ownerID}, nil
	}
	// Warm the index from disk on a miss, so a device registered before this process
	// started is still honored by the check below. Outside the critical section
	// because it does disk I/O and takes userMu itself — which is why
	// rescanDeviceIndex must merge rather than replace: a rescan triggered here must
	// not wipe a reservation another in-flight registration has not yet persisted.
	_, _, _ = s.lookupUserByDevice(ctx, deviceID)

	s.userMu.Lock()
	defer s.userMu.Unlock()
	if existing, exists := s.deviceIndex[deviceID]; exists && existing != ownerID {
		return nil, errDeviceTaken
	}
	s.deviceIndex[deviceID] = ownerID
	// Mark it in-flight so sweepDeviceIndex, which decides what is residue by
	// looking at DISK, does not mistake a reservation that has not reached disk
	// yet for an orphan and delete it.
	s.deviceReserving[deviceID]++
	return &deviceReservation{srv: s, ownerID: ownerID, deviceID: deviceID}, nil
}

// deviceReservation is one outstanding claim on a device ID, held from
// reserveDeviceID until Commit or Release settles it; nil (Postgres) is none.
//
// Release and Commit share the `done` flag rather than being independent,
// because the handler arms Release with defer and then calls Commit on success:
// as separate operations the deferred Release fires afterwards and deletes the
// entry the commit just wrote. One object, one settled flag, first call wins.
type deviceReservation struct {
	srv      *Server
	ownerID  string
	deviceID string
	done     bool
}

// Release drops the reservation, for a registration that never wrote a device
// row. Safe to defer unconditionally; a no-op once Commit has run.
func (res *deviceReservation) Release() {
	if res == nil || res.deviceID == "" {
		return
	}
	res.srv.userMu.Lock()
	defer res.srv.userMu.Unlock()
	if res.done {
		return
	}
	res.done = true
	res.srv.endReservationLocked(res.deviceID)
	// Only drop an entry this owner still holds: a rescan between the
	// reservation and the failure may legitimately have re-pointed the ID at
	// whoever actually has the device on disk, and clobbering that would be the
	// hijack reserveDeviceID exists to prevent.
	if owner, exists := res.srv.deviceIndex[res.deviceID]; exists && owner == res.ownerID {
		delete(res.srv.deviceIndex, res.deviceID)
	}
}

// Commit points the index at the ID the device was actually persisted under and
// settles the reservation on the ID the request asked for. The two differ when
// UpsertNativeDevice merged this registration into an existing row (same push
// token and platform), whose ID wins; the requested ID then never got a
// NativeDevice record, so leaving its entry behind is the orphan described on
// reserveDeviceID.
func (res *deviceReservation) Commit(registeredID string) {
	if res == nil {
		return
	}
	registeredID = strings.TrimSpace(registeredID)

	res.srv.userMu.Lock()
	defer res.srv.userMu.Unlock()
	if !res.done && res.deviceID != "" {
		res.done = true
		res.srv.endReservationLocked(res.deviceID)
		if res.deviceID != registeredID {
			if owner, exists := res.srv.deviceIndex[res.deviceID]; exists && owner == res.ownerID {
				delete(res.srv.deviceIndex, res.deviceID)
			}
		}
	}
	if registeredID != "" {
		res.srv.deviceIndex[registeredID] = res.ownerID
	}
}

// endReservationLocked decrements the in-flight count for deviceID. Callers must
// hold userMu. Counted rather than a plain set because two registrations for the
// same ID from the same owner can legitimately overlap.
func (s *Server) endReservationLocked(deviceID string) {
	if n := s.deviceReserving[deviceID]; n > 1 {
		s.deviceReserving[deviceID] = n - 1
	} else {
		delete(s.deviceReserving, deviceID)
	}
}

// sweepDeviceIndex drops index entries with no device behind them, and reports
// how many went.
//
// The index is a resolution hint rebuilt from disk, so an entry matching no
// NativeDevice row is residue — from a registration that failed after reserving,
// from a device the DAEMON removed as stale in the other process, or from an
// unpair. Residue is not inert: it makes the ID unregisterable and turns every
// attempt against it into a deviceLockout strike.
//
// In-flight reservations are exempt: they legitimately have no disk row yet, and
// deleting one re-opens the concurrent-registration hijack reserveDeviceID
// closes.
//
// Driven by StartUserStoreSweeper, which already walks the user list on a timer.
// Preserve fresh storage validation before temporary device-row discovery.
// Valid current stores are read without retaining a writable cache entry;
// compatibility failures keep the existing validated maintenance fallback.
func (s *Server) sweepDeviceIndex() int {
	live := map[string]bool{}
	unreadable := map[string]bool{}
	for _, userID := range s.knownUserIDs() {
		if _, err := s.validateUserStorage(userID); err != nil {
			unreadable[userID] = true
			continue
		}
		devices, err := s.deviceDiscoveryRows(userID)
		if err != nil {
			// Cannot prove this user's devices are gone. Keep their entries:
			// dropping them on a transient open error would unpair working
			// devices and cost each one a lockout strike on its next request.
			unreadable[userID] = true
			continue
		}
		for _, d := range devices {
			if id := strings.TrimSpace(d.DeviceID); id != "" {
				live[id] = true
			}
		}
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()
	removed := 0
	for id, owner := range s.deviceIndex {
		if live[id] || unreadable[owner] || s.deviceReserving[id] > 0 {
			continue
		}
		delete(s.deviceIndex, id)
		removed++
	}
	return removed
}

// revokeAllUserCredentials also clears historical app passwords on upgraded installations.
func (s *Server) revokeAllUserCredentials(u users.User) error {
	return s.revokeAllUserCredentialsExcept(u, "")
}

func (s *Server) revokeAllUserCredentialsContext(ctx context.Context, u users.User) error {
	return s.revokeUserCredentialsContext(ctx, u, "", false)
}

// revokeAllUserCredentialsExcept is revokeAllUserCredentials with one session
// spared. The self-service password change needs this: it must cut off devices
// exactly like the admin paths do, but logging the user out of the
// tab they just changed their password in would be a surprising way to answer
// "I secured my account".
func (s *Server) revokeAllUserCredentialsExcept(u users.User, keepSessionToken string) error {
	return s.revokeUserCredentials(u, keepSessionToken, false)
}

// Recovery keeps local link-revocation flags intact; only transport/session
// credentials are deleted after exact native ownership and the hold are checked. Sessions and
// agent tokens end for all accounts at once, the rest one account after another; step is
// called as each part is done. A part that fails does not keep the others from being done, and
// all errors are returned together; only the end of ctx or of the hold stops it.
func (s *Server) revokeNativeRecoveryCredentials(ctx context.Context, all []users.User, step func()) error {
	if !errors.Is(sso.RequireNativeRestoreReleased(s.stateDir), sso.ErrNativeRestoreHold) {
		return sso.ErrNativeRecovery
	}
	ids := make([]string, len(all))
	for i, u := range all {
		ids[i] = u.ID
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	errs := []error{s.revokeSharedCredentials(ctx, ids, "", nil)}
	step()
	for _, u := range all {
		// A restore is not the person's doing: whoever keeps their access, or is only paused,
		// signs in again on their phone, and it erases nothing.
		why := accessReturning
		if !u.Active {
			why = accessEnded
		}
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if !errors.Is(sso.RequireNativeRestoreReleased(s.stateDir), sso.ErrNativeRestoreHold) {
			errs = append(errs, sso.ErrNativeRecovery)
			break
		}
		if (u.NativeMailboxIssuer != "" || u.NativeMailboxSource != "") && s.ssoLifecycle.ValidateNativeUserOwnership(s.stateDir, u) != nil {
			errs = append(errs, sso.ErrNativeRecovery)
		} else if err := s.revokeUserCredentialsHeld(ctx, u, "", true, why, nil, true, nil, nil); err != nil {
			errs = append(errs, err)
		}
		step()
	}
	return errors.Join(errs...)
}

// revokeSharedCredentials ends what one store keeps for every account: the sessions, except
// keepSessionToken and those newer names, and the AI agent tokens. Without a global store no agent token can be used
// either: withMCPAuth refuses every one then.
func (s *Server) revokeSharedCredentials(ctx context.Context, userIDs []string, keepSessionToken string, newer newerSignIn) error {
	if len(userIDs) == 0 {
		return nil
	}
	err := s.revokeUsersSessions(ctx, userIDs, keepSessionToken, newer)
	if s.globalStore == nil {
		return err
	}
	if tokenErr := s.globalStore.DeleteUserAgentTokens(ctx, userIDs...); tokenErr != nil {
		s.logger.Error("failed to revoke agent tokens", "user_id", userIDs[0], "accounts", strconv.Itoa(len(userIDs)), "error", logging.WithoutAddresses(tokenErr.Error()))
		err = errors.Join(err, fmt.Errorf("revoke AI agent tokens: %w", tokenErr))
	}
	return err
}

func (s *Server) revokeUserCredentials(u users.User, keepSessionToken string, preserveSSOLink bool) error {
	return s.revokeUserCredentialsContext(context.Background(), u, keepSessionToken, preserveSSOLink)
}

func (s *Server) revokeUserCredentialsContext(ctx context.Context, u users.User, keepSessionToken string, preserveSSOLink bool) error {
	return s.revokeUserCredentialsHeld(ctx, u, keepSessionToken, preserveSSOLink, endingOf(u), nil, false, nil, nil)
}

// endingOf takes the account as the caller just wrote it: inactive after a deactivation, and
// for a password or second factor reset on somebody already deactivated.
func endingOf(u users.User) deviceEnding {
	if !u.Active {
		return accessEnded
	}
	return credentialsChanged
}

// deviceEnding is why every device of an account ends, which decides what each is told.
type deviceEnding int

const (
	// The person lost their access: every device is revoked, and its app erases its data.
	accessEnded deviceEnding = iota
	// A password or second factor was changed or reset here; the person stays. Their devices
	// have to sign in again, and no app erases.
	credentialsChanged
	// The same after a reset at KyIdentity, which sends it again when it fails.
	credentialsResetRemotely
	// What an earlier deactivation left behind, cleared because the person gets their access
	// back, or what a restore brought back. Their devices are told the same.
	accessReturning
)

// newerSignIn names the KyIdentity sign-ins that a revocation leaves alone, because they were
// made after what it is about. nil names none.
type newerSignIn func(sso.SessionIdentity) bool

func (n newerSignIn) keeps(id sso.SessionIdentity) bool { return n != nil && n(id) }

// revokeUserCredentialsHeld is revokeUserCredentialsContext with two steps run
// under the same pairing locks: guard, before anything is revoked (false
// revokes nothing), and after, once everything was revoked without error. An
// activation uses them so that its check, clean-up and write are one step.
// newer leaves the sessions, devices and push subscriptions of those sign-ins; everything else
// ends whenever it was made, since an older sign-in may have made it.
// recovery is the clean-up after a restore: revokeSharedCredentials was called for u already,
// and no write is begun once ctx has ended. Everybody else's revocation, once begun, is
// carried through whatever becomes of ctx.
func (s *Server) revokeUserCredentialsHeld(ctx context.Context, u users.User, keepSessionToken string, preserveSSOLink bool, why deviceEnding, newer newerSignIn, recovery bool, guard func() (bool, error), after func() error) error {
	deadline, bounded := vol.LockDeadline(ctx)
	if bounded {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	// Native registration holds pairingMu from its final subscriber-generation
	// check through device commit. Acquire pairingMu and the cross-replica
	// pairing lock BEFORE revoking sessions or devices so a bounded sync-webhook
	// timeout returns 503 + Retry-After with zero session/credential side effects,
	// while still bumping the session revocation fence (under sessMu, rank > pairingMu)
	// before sweeping devices to preserve sso_native's persist-then-mint invariant.
	if bounded {
		if !s.pairingMu.TryLock() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return fmt.Errorf("pairing lock: %w: pairing mutex budget exhausted", state.ErrFenceWait)
			}
			timer := time.NewTimer(rem)
			ticker := time.NewTicker(5 * time.Millisecond)
			locked := false
			for !locked {
				select {
				case <-ctx.Done():
					timer.Stop()
					ticker.Stop()
					return fmt.Errorf("pairing lock: %w", ctx.Err())
				case <-timer.C:
					ticker.Stop()
					return fmt.Errorf("pairing lock: %w: pairing mutex budget exhausted", state.ErrFenceWait)
				case <-ticker.C:
					locked = s.pairingMu.TryLock()
				}
			}
			timer.Stop()
			ticker.Stop()
		}
	} else {
		s.pairingMu.Lock()
	}
	defer s.pairingMu.Unlock()
	var errs []error
	if release, err := s.holdUserPairing(ctx, u.ID); err != nil {
		if bounded && (isSyncLockWait(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			return fmt.Errorf("pairing lock: %w", err)
		}
		// Unable to take it on an unbounded caller, revoke anyway: an unserialized revocation still beats none.
		errs = append(errs, fmt.Errorf("pairing lock: %w", err))
	} else {
		defer release()
	}
	if guard != nil {
		if proceed, err := guard(); err != nil || !proceed {
			return err
		}
	}
	writes := context.Background()
	if recovery {
		writes = ctx
	} else if err := s.revokeSharedCredentials(writes, []string{u.ID}, keepSessionToken, newer); err != nil {
		errs = append(errs, err)
	}
	if err := s.revokeUserDevices(writes, u.ID, why, newer); err != nil {
		errs = append(errs, err)
	}
	if err := writes.Err(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	s.dropPendingDevicesLocked(u.ID)
	// Remove any legacy app-password hash retained by an upgrade.
	if err := vol.OpenDocument(s.userCardDAVAuthPath(u.ID)).Update(func() error {
		if err := writes.Err(); err != nil {
			return err
		}
		if err := vol.RemoveFile(s.userCardDAVAuthPath(u.ID)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}); err != nil {
		s.logger.Error("failed to revoke carddav credential", "user_id", u.ID, "error", logging.WithoutAddresses(err.Error(), u.Username))
		errs = append(errs, fmt.Errorf("remove CardDAV credential: %w", err))
	}
	// Cut off the linked SSO identity — by flag, and only for an account that
	// has a credential of its own to fall back on.
	//
	// RevokeSSOLink re-reads users.json inside the store's file lock, so it
	// cannot clobber a write that landed after the caller's copy of u was taken
	// — the password change is exactly that case. That copy is still the right
	// thing to read HasLocalCredential from: SetPassword runs before this, so a
	// stale read can only say "no credential" for an account that has just been
	// given one, and skipping is the safe direction of that error.
	//
	// An unlinked or already-revoked account is a no-op; ErrNotFound means the
	// record is gone, which is nothing left to revoke.
	if u.HasLocalCredential() && !preserveSSOLink {
		if err := s.users.RevokeSSOLink(u.ID); err != nil && !errors.Is(err, users.ErrNotFound) {
			s.logger.Error("failed to revoke sso link", "user_id", u.ID, "error", logging.WithoutAddresses(err.Error(), u.Username))
			errs = append(errs, fmt.Errorf("revoke SSO link: %w", err))
		}
	} else if u.SSOSub != "" && !preserveSSOLink {
		s.logger.Info("kept sso link: account has no other credential",
			"user_id", u.ID)
	}
	if err := errors.Join(errs...); err != nil || after == nil {
		return err
	}
	return after()
}

// revokeUserDevices removes every browser push subscription, paired native device and open pairing token of userID from both
// the per-user store and the global deviceIndex, so an admin-driven
// deactivate / password-reset / MFA-clear cuts off device access with the same
// action that cuts off web sessions (see revokeUserSessions). Best-effort:
// errors are logged, not fatal, so revocation of the primary credential still
// succeeds.
//
// why comes from the caller, not from the account as it is now: an activation clears old
// devices while the account is still inactive. No write is begun once ctx has ended. What belongs
// to a sign-in newer names stays.
func (s *Server) revokeUserDevices(ctx context.Context, userID string, why deviceEnding, newer newerSignIn) error {
	var earlier error
	if why == accessEnded {
		earlier = s.restartEndedNativeDevices(ctx, userID)
	}
	return errors.Join(earlier, s.withUserStoreForRevocation(userID, func(store *state.Store) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// First, so that a pairing which is not serialized with this either fails its check of
		// the ID or is among the devices below.
		tokenErr := s.revokePairingTokens(store, userID)
		// A failure here is reported, but the devices are ended first.
		pushErr := store.EndNotificationSubscriptions(func(sub state.NotificationSubscription) bool {
			return ctx.Err() == nil && !newer.keeps(subscriptionSSOIdentity(sub))
		})
		if pushErr != nil {
			pushErr = fmt.Errorf("remove browser push subscriptions: %w", pushErr)
		}
		devices, err := store.ListNativeDevicesStrict()
		if err != nil {
			return errors.Join(tokenErr, pushErr, err)
		}
		// Every device is told why, and none ends before that is stored. Only on a self-hosted
		// server, after a change made there, a device without a sign-in ends all the same. It
		// then gets a plain 401, on which no app erases.
		var named, plain []state.NativeDevice
		for _, dev := range devices {
			if newer.keeps(deviceSSOIdentity(dev)) {
				continue
			}
			if dev.UserID == "" {
				dev.UserID = userID
			}
			if dev.SSOIssuer != "" || why != credentialsChanged || s.multiTenant() {
				named = append(named, dev)
			} else {
				plain = append(plain, dev)
			}
		}
		errs := []error{tokenErr, pushErr}
		if err := s.recordEndedNativeDevice(ctx, why != accessEnded, plain...); err != nil {
			s.logger.Error("phones ended without storing why", "user_id", userID, "error", err.Error())
		}
		if err := s.recordEndedNativeDevice(ctx, why != accessEnded, named...); err != nil {
			// Their rows stay, for a retry. Somebody who lost their access is refused by
			// the account itself meanwhile.
			errs = append(errs, fmt.Errorf("record revoked native devices: %w", err))
			named = nil
		}
		for _, dev := range append(plain, named...) {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			if _, err := s.removeRevokedNativeDevice(ctx, store, dev); err != nil {
				errs = append(errs, fmt.Errorf("remove native device %q: %w", dev.DeviceID, err))
				continue
			}
			s.userMu.Lock()
			delete(s.deviceIndex, dev.DeviceID)
			s.userMu.Unlock()
		}
		return errors.Join(errs...)
	}))
}

// revokePairingTokens rotates the subscriber ID.
//
// Everything else revokes something that EXISTS: a session, a device row, a
// stored credential. An outstanding native pairing token is none of those —
// it is a stateless HMAC over {sub, exp, nonce, purpose}, signed with the
// server-wide pairing secret and bound to nothing the others touch. So
// a token minted before an admin password reset still redeemed after one and
// minted a fresh device credential on an account the
// admin believed was secured. The single-use nonce guard does not help: the
// token is redeemed exactly once, just later than intended.
//
// Rotating the subscriber ID kills every outstanding token at once, because
// their Sub stops resolving to any account. The stale index entry has to go
// with it — subIndex is a lazily-rebuilt cache, so leaving the old ID mapped
// would keep answering for exactly the tokens this is meant to invalidate.
// It also ends every proof still being checked (proofStamp.Subscriber).
func (s *Server) revokePairingTokens(store *state.Store, userID string) error {
	previous, err := store.RotateSubscriberID()
	if err != nil {
		s.logger.Error("failed to rotate subscriber id", "user_id", userID, "error", logging.WithoutAddresses(err.Error()))
		return fmt.Errorf("rotate subscriber id: %w", err)
	}
	if previous != "" {
		s.userMu.Lock()
		delete(s.subIndex, previous)
		s.userMu.Unlock()
	}
	return nil
}

// rescanDeviceIndex rebuilds deviceID -> userID across every per-user store.
// Mirrors rescanSubscriberIndex, including going through state.Store rather
// than parsing storage directly.
func (s *Server) rescanDeviceIndex() {
	next := map[string]string{}
	for _, userID := range s.knownUserIDs() {
		devices, err := s.deviceDiscoveryRows(userID)
		if err != nil {
			continue
		}
		for _, d := range devices {
			if id := strings.TrimSpace(d.DeviceID); id != "" {
				next[id] = userID
			}
		}
	}
	s.userMu.Lock()
	// Merge into the live index rather than replacing it. A reservation made by
	// reserveDeviceID for an in-flight registration has not reached disk yet, so
	// replacing the map would drop it — and two concurrent registrations racing the
	// same client-chosen deviceId would then both see a free slot, which is the
	// device-ID hijack reserveDeviceID exists to prevent.
	//
	// Merging can leave an entry for a device the other process since unpaired. That
	// is safe: the index only resolves deviceId -> owner so the owner's store can be
	// opened; authorization is decided by state.Store.GetNativeDevice and the
	// secret-hash check in deviceAuthFromRequest, which read through to disk and
	// fail closed.
	for id, owner := range next {
		s.deviceIndex[id] = owner
	}
	s.userMu.Unlock()
}

// deviceDiscoveryRows reads owner-resolution hints, never credentials admitted for
// use. Avoid loading the full native authority ledger and retaining a writable
// state handle for every account on an unauthenticated cold index miss. The
// selected owner's normal userStore and device/mail admission still validate
// current storage, ownership, restore state and credentials on every request.
func (s *Server) deviceDiscoveryRows(userID string) ([]state.NativeDevice, error) {
	// With an older state.json still beside it, the database may be empty: importing it needs
	// the path below.
	if store, err := state.OpenReadOnly(s.userStateDir(userID)); err == nil && s.userHasOldState(userID) {
		_ = store.Close()
	} else if err == nil {
		devices, readErr := store.ListNativeDevicesStrict()
		closeErr := store.Close()
		if readErr == nil && closeErr == nil {
			return devices, nil
		}
	}
	// Old schemas/JSON state still need the existing validated migration path.
	// A failed read is never evidence that the account has no devices.
	store, err := s.userStoreForMaintenance(userID)
	if err != nil {
		return nil, err
	}
	return store.ListNativeDevicesStrict()
}

// All mail operations reject an account source mismatch before touching IDs.
func writeMailSourceConflict(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, state.ErrMailSource) && !errors.Is(err, mailcache.ErrMailSource) {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	return true
}
