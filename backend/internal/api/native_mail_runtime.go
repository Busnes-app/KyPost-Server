package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

type requestAdmissionKey struct{}

type admittedEntry struct {
	assignment sso.NativeAssignment
	native     bool
	at         time.Time // before the admission's first read
}

// requestAdmissionCache deduplicates sso.AdmitUserMailbox calls for the same
// (userID, mailboxID) within a single HTTP request. It lives only on r.Context()
// and is never shared across requests, so a sign-out, a disabled account or a
// changed role counts from the next request on.
type requestAdmissionCache struct {
	mu      sync.Mutex
	entries map[[2]string]admittedEntry
	once    bool // set by admittedOnce, before the handler starts
}

// admissionReuse is how long recentAdmission trusts an admission: a request
// that outlives it is admitted again.
const admissionReuse = 5 * time.Second

func withRequestAdmissionCache(ctx context.Context) context.Context {
	if ctx.Value(requestAdmissionKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, requestAdmissionKey{}, &requestAdmissionCache{entries: map[[2]string]admittedEntry{}})
}

// admittedOnce marks a route, inside withMailAuth, that only answers from the mailbox: its
// state store and its mailbox client keep the request's own admission instead of asking again.
// Never for a route that changes mail or hands it out in parts, as an export does.
func admittedOnce(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c := requestAdmissionCacheFrom(r.Context()); c != nil {
			c.once = true
		}
		next(w, r)
	}
}

// recentAdmission is this request's own admission of the mailbox, if its route
// is marked admittedOnce and it has a native one younger than admissionReuse.
// Only shared_v2's admission checks the stored mailbox and state scope as well,
// so today's layout never has one.
func recentAdmission(ctx context.Context, userID, mailboxID string) (sso.NativeAssignment, bool) {
	cache := requestAdmissionCacheFrom(ctx)
	if cache == nil || !cache.once {
		return sso.NativeAssignment{}, false
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil || !shared {
		return sso.NativeAssignment{}, false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	e, ok := cache.entries[[2]string{userID, mailboxID}]
	return e.assignment, ok && e.native && time.Since(e.at) < admissionReuse
}

func requestAdmissionCacheFrom(ctx context.Context) *requestAdmissionCache {
	c, _ := ctx.Value(requestAdmissionKey{}).(*requestAdmissionCache)
	return c
}

func (c *requestAdmissionCache) get(userID, mailboxID string) (sso.NativeAssignment, bool, bool) {
	c.mu.Lock()
	e, ok := c.entries[[2]string{userID, mailboxID}]
	c.mu.Unlock()
	return e.assignment, e.native, ok
}

func (c *requestAdmissionCache) put(userID, mailboxID string, a sso.NativeAssignment, native bool, at time.Time) {
	c.mu.Lock()
	c.entries[[2]string{userID, mailboxID}] = admittedEntry{assignment: a, native: native, at: at}
	c.mu.Unlock()
}

// EnableNativeMail is startup-only, before request/background goroutines start.
func (s *Server) EnableNativeMail() { s.nativeMail = true }

// DisableAISorting records that AI sorting is off and why (config.AISortingOff)
// so the settings UI can say so. Startup-only, like EnableNativeMail.
func (s *Server) DisableAISorting(why string) { s.aiDisabled, s.aiOffReason = true, why }

// refuseNativeAdministrator answers the administrator-separation refusal with
// 403, never 401: the identity is valid, so a client must not drop its
// session or credential. It reports false for any other error.
func (s *Server) refuseNativeAdministrator(w http.ResponseWriter, r *http.Request, userID string, err error) bool {
	if !errors.Is(err, sso.ErrNativeAdministrator) {
		return false
	}
	// The route pattern, never the path: a path can carry a download token.
	s.logger.Info("native mail refused for administrator identity", "actor", userID, "action", r.Method, "target", r.Pattern, "result", "refused")
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "administrator identities have no mailbox; use your everyday identity", "administratorIdentity": true})
	return true
}

// refuseAdministratorIMAP keeps native-mode administrators off ordinary mail
// setup. Stored IMAP configuration is left as is: removing it belongs to the
// mixed-use migration. IMAP-only deployments are unaffected.
func (s *Server) refuseAdministratorIMAP(w http.ResponseWriter, r *http.Request, userID string) bool {
	if !s.nativeMail {
		return false
	}
	u, err := s.users.Get(userID)
	if err != nil {
		writeUserStoreError(w, err)
		return true
	}
	return u.Role == users.RoleAdmin && s.refuseNativeAdministrator(w, r, userID, sso.ErrNativeAdministrator)
}

var errNativeRelayUnavailable = errors.New("native sending requires an administrator-configured domain relay; sending is not enabled yet")

// All outbound configuration consumers share this refusal. Installing an IMAP
// credential file cannot make a native account send through a legacy path.
func (s *Server) outboundMailConfig(userID string) (mailmsg.IMAPConfigPayload, bool, error) {
	if s.users != nil {
		u, err := s.users.Get(userID)
		if err != nil {
			return mailmsg.IMAPConfigPayload{}, false, err
		}
		if u.NativeMailboxIssuer != "" || u.NativeMailboxSource != "" {
			return mailmsg.IMAPConfigPayload{}, false, errNativeRelayUnavailable
		}
	}
	return mailmsg.ReadIMAPConfigPayload(s.userIMAPConfigPath(userID), s.imapConfigKeyPath)
}

func outboundConfigError(w http.ResponseWriter, err error) {
	if errors.Is(err, errNativeRelayUnavailable) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	http.Error(w, "failed to read mail configuration", http.StatusInternalServerError)
}

func (s *Server) nativeMailAssignment(ctx context.Context, userID string) (sso.NativeAssignment, bool, error) {
	return s.nativeMailboxAssignment(ctx, userID, "")
}

// nativeMailboxAssignment is sso.AdmitUserMailbox ("" is the primary).
func (s *Server) nativeMailboxAssignment(ctx context.Context, userID, mailboxID string) (sso.NativeAssignment, bool, error) {
	if cache := requestAdmissionCacheFrom(ctx); cache != nil {
		if a, native, ok := cache.get(userID, mailboxID); ok {
			return a, native, nil
		}
	}
	at := time.Now()
	a, native, err := sso.AdmitUserMailbox(ctx, s.nativeMail, s.ssoStore, s.ssoLifecycle, s.users, s.stateDir, userID, mailboxID, nil)
	if err == nil {
		if cache := requestAdmissionCacheFrom(ctx); cache != nil {
			cache.put(userID, mailboxID, a, native, at)
		}
	}
	return a, native, err
}

// The client cache is keyed by mailbox ID (a primary's is its user ID).
func (s *Server) nativeMailboxClientContext(ctx context.Context, userID, mailboxID string) (imapadapter.Client, bool, error) {
	a, native, err := s.nativeMailboxAssignment(ctx, userID, mailboxID)
	if err != nil || !native {
		return nil, native, err
	}
	key := a.Owner.Mailbox
	s.userMu.Lock()
	defer s.userMu.Unlock()
	if entry, ok := s.userMail[key]; ok && entry.updatedAt == a.Source && entry.userID == userID {
		return entry.client, true, nil
	}
	client, err := mailbox.OpenClient(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Address, a.Source, func(ctx context.Context, held *mailbox.Prepared) error {
		// A route marked admittedOnce keeps the request's own admission; every
		// other one is admitted again right before each step, and a write
		// inside a reading step always is.
		if current, ok := recentAdmission(ctx, userID, mailboxID); ok && !mailbox.LiveAccess(ctx) && current.Source == a.Source {
			return nil
		}
		current, _, err := sso.AdmitUserMailbox(ctx, s.nativeMail, s.ssoStore, s.ssoLifecycle, s.users, s.stateDir, userID, mailboxID, held)
		if err != nil {
			return err
		}
		if current.Source != a.Source {
			return sso.ErrNativeProvisioning
		}
		return nil
	})
	if err != nil {
		return nil, true, err
	}
	if entry, ok := s.userMail[key]; ok {
		closeMailClient(entry.client)
	}
	s.retainMailClient(key, &serverMailEntry{client: client, updatedAt: a.Source, native: true, userID: userID})
	return client, true, nil
}
