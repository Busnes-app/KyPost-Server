package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/brand"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/redaction"
	"github.com/Busnes-app/kypost-server/backend/internal/retry"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sorter"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/wkdpublish"
)

// maxConcurrentUserTicks bounds how many user mailboxes are polled in
// parallel. The shared classifier client serializes classify calls anyway, so
// this mainly overlaps IMAP fetch latency across users.
const maxConcurrentUserTicks = 4

type configStamp struct {
	size     int64
	revision int64
	mod      time.Time
	ino      uint64
	table    bool
	ok       bool
}

func configStampOf(ctx context.Context, path string) configStamp {
	if rev, table, err := vol.OpenDocument(path).TableRevision(ctx); table {
		return configStamp{revision: rev, table: true, ok: err == nil}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return configStamp{}
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if st == nil {
		return configStamp{}
	}
	return configStamp{size: fi.Size(), mod: fi.ModTime(), ino: st.Ino, ok: true}
}

// Poller polls every active user's mailbox each tick. Global config (scan
// interval, rate-limit policy, labels, redaction) is shared; IMAP
// credentials, checkpoint/processed state, tuning prompt, and notification
// preferences are loaded per user.
type Poller struct {
	// memberKey is the hosted key lookup (SetMemberKeys).
	memberKey       func(ctx context.Context, address string) (armored string, member bool, err error)
	storedCopies    string       // SetStoredCopies
	tickBegan       atomic.Int64 // UnixNano, tickLate
	cfg             config.Config
	cfgMu           sync.RWMutex
	cfgPath         string
	cfgStamp        configStamp
	cfgGen          uint64
	onConfigUpdated func(config.Config)
	cbMu            sync.Mutex
	notifiedGen     uint64

	log   *logging.Logger
	users *users.Store
	// globalStore holds install-wide state: the sticky AI-credits flag for
	// the one shared LLM backend. Per-user mailbox state lives in stores.
	globalStore          *state.Store
	health               *health.Service
	classifier           *classifier.HTTPClient
	redaction            *redaction.Engine
	nativePushDispatcher *NativePushDispatcher
	nativeMail           bool
	aiSortingDisabled    bool
	// itip forwards DKIM-aligned invitations to KyCalendar; nil when unpaired.
	itip *itipForwarder
	// ctx/cancel bound the background tick loop. They are established exactly once,
	// via ctxOnce, and never reassigned. Assigning cancel inside Run — which runs in
	// its own goroutine — raced with Stop, which could read a nil cancel and
	// silently do nothing, leaving the poller running through a shutdown that
	// believed it had stopped.
	//
	// New primes them, but Run and Stop prime them too: several tests build a Poller
	// as a struct literal, and the zero value has to stay usable.
	ctxOnce sync.Once
	ctx     context.Context
	cancel  context.CancelFunc
	// wg tracks the tick loop, health publisher and eager startup goroutines, so
	// a caller can wait for all poller-owned work to unwind before tearing
	// down the state directory underneath it. Start seeds the counter before
	// Run begins, which is what makes the children's Add calls inside Run
	// legal against a concurrent Wait.
	wg      sync.WaitGroup
	tickSem chan struct{}

	pollHook func() // for tests: called after each mailbox pass that ran

	// wkdStore is the single instance-level WKD domain-claim store, shared
	// with (the same *wkdpublish.Store instance as) the API server — see
	// wkdpublish.Store's doc comment for why a shared instance matters.
	wkdStore *wkdpublish.Store

	stateDir    string
	configDir   string
	imapKeyPath string

	// newMailClient builds one user's IMAP client from their sealed credential
	// file. A field rather than a direct call to
	// imapadapter.NewAPIClientFromStoredConfig — the same test-seam idiom as
	// sendRejectionNotice — so a test can drive a whole tickMailbox against a
	// scripted mailbox and assert what the checkpoint, the processed set and
	// the audit log look like afterwards. Those are the contracts that decide
	// whether mail is retried or thrown away, and until this existed they could
	// only be tested a piece at a time. nil means the real client.
	newMailClient func(configPath, keyPath string) imapadapter.Client

	// quiet holds native mailboxes the tick may pass over (quiet.go).
	quietMu sync.Mutex
	quiet   map[string]quietMailbox

	// The shared_v2 layout's wake loop, and what the tick remembers there (sharedv2_poll.go);
	// shared is the running tick's, under tickSem.
	wakeMu sync.Mutex
	wake   *sharedWake
	shared sharedPoll

	// pollWork is what the running tick is doing now (beginPoll), so a tick
	// that hangs is reported (pollStuck).
	pollWorkMu sync.Mutex
	pollWork   map[string]*pollWork

	userMu            sync.Mutex
	ssoStore          *sso.Store
	ssoLifecycle      *sso.LifecycleStore
	stores            map[string]*state.Store
	nativeMailClients map[string]*mailClientEntry
	mailClients       map[string]*mailClientEntry
	mailCaches        map[string]*mailcache.Store
	rulesStores       map[string]*rules.Store
	sendAsStores      map[string]*sendas.Store
	contactsStores    map[string]*contacts.Store
	rate              map[string][]time.Time

	// calendarParts holds the calendar parts of arriving mail (calendar_parts.go); nil when off.
	calendarParts  *ingress.Store
	calendarPruned time.Time
	// orgGate gates multi-tenant outbound queueing (out-of-office replies); nil in single mode.
	orgGate interface {
		Serve(ctx context.Context, org string) error
	}

	// The embedding sorter (hybrid engine). embed is nil when it is off, and
	// then every message goes to the LLM exactly as before. heads caches each
	// user's trained head; all three are guarded by userMu. See sorter.go.
	embed    *sorter.Model
	embedMin float64
	heads    map[string]*cachedHead
}

type mailClientEntry struct {
	client  imapadapter.Client
	modTime time.Time
	source  string
	user    string // native: who the client admits; an extra mailbox can pass on
}

// userCtx bundles one user's per-tick dependencies.
type userCtx struct {
	// claim, in table mode, is this host's claim on the message being handled: every
	// decision write renews it in its own transaction (message_claims.go). nil otherwise.
	claim    *state.Lease
	id       string
	username string
	// store is the polled mailbox's state (processed, decisions, checkpoint);
	// primary is the user's primary state, which alone holds devices,
	// subscriptions, notifications and sorter data. nil means store is it.
	store   *state.Store
	primary *state.Store
	raw     *rawRead // of the message being handled; nil outside of that
	// mailbox is the native mailbox ID notifications carry ("" for IMAP).
	mailbox  string
	mail     imapadapter.Client
	tuning   string
	settings config.UserNotificationSettings
	// autoLabelEnabled mirrors settings.Labels.AutoApplyEnabled at the time
	// this tick's userCtx was built. When false, handleMessage skips AI
	// classification entirely and tags every message with the account's
	// default label instead (disabledLabelingFallback).
	autoLabelEnabled bool
	// ruleSort: the user wants automatic labels but AI sorting is off on this
	// instance, so the fixed rules (rulesort) label instead of the fallback.
	ruleSort        bool
	encryptIncoming bool
	incomingPending bool
	// allowlist and keywordMappings are this account's own label set, seeded
	// from the house list the first time the account is seen. Per-user, not
	// per-instance: two accounts on one server sort their mail differently.
	allowlist       []string
	keywordMappings map[string][]string
	// rules holds every filter rule (enabled and disabled) loaded for this
	// tick; rules.Evaluate skips disabled rules and rules out of Scope for
	// the evaluated folder itself, so no pre-filtering happens here.
	rules []rules.Rule
	// headers holds, per UID fetched this tick, the pre-sort headers plus
	// every header a rule tests. knownSenders is nil when contacts could not
	// be read, which turns the known-sender pre-sort off rather than guessing.
	headers      map[int]map[string][]string
	headersBusy  bool // of some message they were not read: no memory for it now
	knownSenders map[string]bool
	// head is this user's embedding sorter for the tick (nil: LLM only), and
	// guesses memoises its answer per message so the rate-limit pre-check and
	// handleMessage embed each message once.
	head    *sorter.Head
	guesses map[string]sortGuess
	// kycalSub and kycalIssuer name the user to KyCalendar; empty when
	// invitations are not forwarded for them (kyCalendarIdentity).
	kycalSub, kycalIssuer string
	// kycalOrg is the account's org_id, sent on KyCalendar bodies and charged by the direct
	// FCM per-org push limit; empty in single mode.
	kycalOrg string
	// ooo is the user's out-of-office reply; zero for an extra mailbox.
	ooo config.OutOfOffice
	// receiptOnly suppresses the polling health and AI-credit writes.
	receiptOnly bool
	// mailCache reuses the cache store opened in mailboxTickContext for sealBacklog.
	mailCache *mailcache.Store
	// noPendingNotices and noIncomingKey are set by mailboxTickContext when the
	// freshly loaded user settings / account record already prove there are no
	// pending setting notices or usable incoming PGP key this tick. Zero-value
	// userCtx values in unit tests stay false (fail-open to checking).
	noPendingNotices bool
	noIncomingKey    bool
}

var errIncomingEncryptionExtraMailbox = errors.New("incoming encryption is on for the owner of an extra mailbox; disable it or the mailbox")

// primaryStore is the user's primary state.
func (uc userCtx) primaryStore() *state.Store {
	if uc.primary != nil {
		return uc.primary
	}
	return uc.store
}

// extraMailbox reports whether the polled mailbox is an extra one.
func (uc userCtx) extraMailbox() bool { return uc.mailbox != "" && uc.mailbox != uc.id }

func New(cfg config.Config, log *logging.Logger, globalStore *state.Store, usersStore *users.Store, stateDir, configDir string, healthSvc *health.Service, classifierClient *classifier.HTTPClient, wkdStore *wkdpublish.Store) (*Poller, error) {
	re, err := redaction.New(cfg.Redaction.Patterns)
	if err != nil {
		return nil, err
	}
	p := &Poller{
		cfg:                  cfg,
		log:                  log,
		users:                usersStore,
		globalStore:          globalStore,
		health:               healthSvc,
		classifier:           classifierClient,
		redaction:            re,
		nativePushDispatcher: NewNativePushDispatcher(log, cfg.Notifications.PublicKey, cfg.Notifications.PrivateKeyPath, globalStore),
		wkdStore:             wkdStore,
		stateDir:             stateDir,
		configDir:            configDir,
		imapKeyPath:          config.SecretFile("IMAP_CONFIG_KEY_FILE", "imap-config.key"),
		stores:               map[string]*state.Store{},
		nativeMailClients:    map[string]*mailClientEntry{},
		mailClients:          map[string]*mailClientEntry{},
		mailCaches:           map[string]*mailcache.Store{},
		rulesStores:          map[string]*rules.Store{},
		sendAsStores:         map[string]*sendas.Store{},
		contactsStores:       map[string]*contacts.Store{},
		rate:                 map[string][]time.Time{},
	}
	if dbbackend.Postgres() { // refused at start, not at the first mail
		if _, err := wakeWorkerCount(); err != nil {
			return nil, err
		}
	}
	p.tickSem = make(chan struct{}, 1)
	p.tickSem <- struct{}{}
	p.initCtx()
	return p, nil
}

// initCtx establishes the tick loop's context exactly once. Called from New so
// the common path has it before any goroutine starts, and from both Run and
// Stop so a directly-constructed Poller (as several tests build) still works
// and still cannot race.
func (p *Poller) initCtx() {
	p.ctxOnce.Do(func() {
		p.ctx, p.cancel = context.WithCancel(context.Background())
	})
}

// lifetimeCtx is the poller's own context: cancelled by Stop, and by nothing
// else. Notification delivery uses it rather than context.Background() so a
// shutdown can actually interrupt a relay that is timing out — three attempts
// at a 12s timeout apiece, per device, otherwise runs to completion with
// nothing able to stop it. It is not the per-message context, which is
// cancelled as soon as handleMessage returns and so would abort the very
// notification the message just earned (and is already cancelled by the time
// recordMessageFailure notifies).
//
// It calls initCtx for the same reason Run and Stop do: a directly-constructed
// Poller, as several tests build, has never been through New.
func (p *Poller) lifetimeCtx() context.Context {
	p.initCtx()
	return p.ctx
}

func (p *Poller) userStateDir(userID string) string { return config.UserDir(p.stateDir, userID) }
func (p *Poller) userIMAPConfigPath(userID string) string {
	return config.UserIMAPConfigPath(p.configDir, userID)
}
func (p *Poller) userTuningPath(userID string) string {
	return config.UserTuningPath(p.configDir, userID)
}
func (p *Poller) userSettingsPath(userID string) string {
	return config.UserSettingsPath(p.configDir, userID)
}

func (p *Poller) userStore(userID string) (*state.Store, error) {
	source := ""
	if p.users != nil {
		u, err := p.users.Get(userID)
		if err != nil {
			return nil, err
		}
		if err := p.lifecycleStore().ValidateNativeUserStorage(p.stateDir, u); err != nil {
			return nil, err
		}
		source = u.NativeMailboxSource
	}
	return p.openUserStoreWithSource(userID, source)
}

func (p *Poller) openUserStoreWithSource(userID, source string) (*state.Store, error) {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.stores[userID]; ok {
		return st, nil
	}
	var st *state.Store
	var err error
	if source != "" {
		st, err = state.OpenNative(p.userStateDir(userID), source)
	} else {
		st, err = state.New(p.userStateDir(userID))
	}
	if err != nil {
		return nil, err
	}
	retainPollerResource(p.stores, userID, st)
	return st, nil
}

// userMailClient returns the cached IMAP client for a user, rebuilding it when
// their encrypted credential file changed on disk. The evicted client is closed
// rather than dropped: it holds a live, authenticated IMAP session that nothing
// else reclaims, and the api process keeps its own identical cache. See
// api.closeMailClient for why this is an io.Closer assertion.
func (p *Poller) userMailClient(userID string, configModTime time.Time) imapadapter.Client {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if entry, ok := p.mailClients[userID]; ok {
		if entry.modTime.Equal(configModTime) {
			return entry.client
		}
		if c, isCloser := entry.client.(io.Closer); isCloser {
			_ = c.Close()
		}
	}
	build := p.newMailClient
	if build == nil {
		build = func(configPath, keyPath string) imapadapter.Client {
			return imapadapter.NewAPIClientFromStoredConfig(configPath, keyPath)
		}
	}
	client := build(p.userIMAPConfigPath(userID), p.imapKeyPath)
	p.mailClients[userID] = &mailClientEntry{client: client, modTime: configModTime}
	return client
}

// userMailCacheStore returns the cached mail-cache store for a user,
// mirroring userStore — the api process independently constructs its own
// mailcache.Store over the same on-disk file (see server_userscope.go's
// userMailCacheStore); refreshFromDiskLocked is what keeps the two
// processes' in-memory views coherent, exactly as with state.Store.
func (p *Poller) userMailCacheStore(userID string) (*mailcache.Store, error) {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.mailCaches[userID]; ok {
		return st, nil
	}
	st, err := mailcache.New(p.userStateDir(userID))
	if err != nil {
		return nil, err
	}
	p.mailCaches[userID] = st
	return st, nil
}

// userRulesStore returns the cached rules store for a user, mirroring
// userMailCacheStore — the api process independently constructs its own
// rules.Store over the same on-disk rules.json (see server_userscope.go's
// userRulesStore); refreshFromDiskLocked is what keeps the two processes'
// in-memory views coherent, exactly as with state.Store.
func (p *Poller) userRulesStore(userID string) (*rules.Store, error) {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.rulesStores[userID]; ok {
		return st, nil
	}
	st, err := rules.New(p.userStateDir(userID))
	if err != nil {
		return nil, err
	}
	p.rulesStores[userID] = st
	return st, nil
}

// userContactsStore returns the cached contacts store for a user, mirroring
// userRulesStore — the api process independently constructs its own
// contacts.Store over the same on-disk contacts.json, so
// refreshFromDiskLocked keeps the two processes' in-memory views coherent,
// exactly as with state.Store.
func (p *Poller) userContactsStore(userID string) (*contacts.Store, error) {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	if st, ok := p.contactsStores[userID]; ok {
		return st, nil
	}
	st, err := contacts.New(p.userStateDir(userID))
	if err != nil {
		return nil, err
	}
	p.contactsStores[userID] = st
	return st, nil
}

func (p *Poller) SetConfigPath(path string) {
	trimmed := strings.TrimSpace(path)
	var stamp configStamp
	if trimmed != "" {
		stamp = configStampOf(context.Background(), trimmed)
	}
	p.cfgMu.Lock()
	p.cfgPath = trimmed
	p.cfgStamp = stamp
	p.cfgMu.Unlock()
}

// SetOnConfigUpdated registers a listener invoked whenever UpdateConfig commits
// a new config, keeping a process's passive local sorter in step with an elected
// daemon poller across config reloads.
func (p *Poller) SetOnConfigUpdated(fn func(config.Config)) {
	p.cfgMu.Lock()
	p.onConfigUpdated = fn
	p.cfgMu.Unlock()
}

// SetOrgGate installs the multi-tenant org entitlement gate for outbound
// out-of-office queueing. Nil disables gating (single-tenant mode).
func (p *Poller) SetOrgGate(g interface {
	Serve(ctx context.Context, org string) error
}) {
	p.orgGate = g
}

func (p *Poller) Run() {
	p.initCtx()
	ctx := p.ctx
	interval := time.Duration(p.currentConfig().Scan.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 90 * time.Second
	}

	p.log.Info("poller started", "interval", interval.String())
	if _, err := p.wakeLoop(); err != nil {
		p.log.Error("mail wake loop not started; the next poll tick tries again", "error", err.Error())
	}
	p.logDuplicateProvenAliases()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	wkdTicker := time.NewTicker(recheckWKDInterval)
	defer wkdTicker.Stop()

	// Publish eagerly, then independently of the synchronous scan/maintenance
	// loop. A separate ticker in that loop still stops reporting during a long
	// scan. One joined publisher owns all subsequent writes; completed ticks
	// request a fresh snapshot without queuing another scan or report writer.
	p.reportDaemonHealth()
	healthUpdates := make(chan struct{}, 1)
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		heartbeatTicker := time.NewTicker(daemonHeartbeatInterval)
		defer heartbeatTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeatTicker.C:
			case <-healthUpdates:
			}
			if ctx.Err() != nil {
				return
			}
			p.reportDaemonHealth()
		}
	}()

	// time.NewTicker only fires after the first full interval, so a host that
	// restarts more often than recheckWKDInterval (12h) would never run
	// recheckWKDDomains — silently disabling the revocation half of the WKD
	// DNS-proof control. It is idempotent and cheap (its per-claim LastCheckedAt
	// guard skips anything checked recently), so one eager run is safe. Backgrounded
	// so it never delays the tick loop from starting.
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.recheckWKDDomains()
	}()

	// Retention housekeeping, not per-tick work. Eager first run for the same
	// reason recheckWKDDomains has one: a host restarting more often than the
	// interval would otherwise never run it.
	cleanupTicker := time.NewTicker(stateCleanupInterval)
	defer cleanupTicker.Stop()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.cleanupAllUsers()
	}()

	for {
		select {
		case <-ctx.Done():
			p.log.Info("poller stopped")
			return
		case <-ticker.C:
			p.tick()
			// Also after a tick, not only on the heartbeat ticker: a tick is
			// when the subsystem flags actually change, and waiting up to
			// daemonHeartbeatInterval to publish a classifier failure would
			// leave the health page stale for no reason.
			select {
			case healthUpdates <- struct{}{}:
			default:
			}
		case <-wkdTicker.C:
			p.recheckWKDDomains()
		case <-cleanupTicker.C:
			p.cleanupAllUsers()
		}
	}
}

// reportDaemonHealth publishes this process's health to shared state, where the
// API process reads it (health.MergeDaemonReport). Without it, everything the
// poller observes — classifier failures, native-push failures, whether any
// mailbox is reachable at all — stays in a health.Service that only this
// process can see, while /api/health serves the API's untouched copy of the
// same fields and reports them as false.
//
// A write failure is logged and otherwise ignored: the report ages out on its
// own, and the API treats a report that stopped arriving as a daemon that
// stopped, which is the correct reading of "the daemon cannot write to its
// state database".
func (p *Poller) reportDaemonHealth() {
	if p.globalStore == nil || p.health == nil {
		return
	}
	st := p.health.GetStatus()
	// The last finished tick's verdict says nothing about one that hangs. Reported
	// only: this process's own health, which restarts it, stays the ticks' to set.
	if p.pollStuck(time.Now()) {
		st.Healthy = false
		st.FailureReason = append(st.FailureReason, "poll tick is stuck")
	}
	encoded, err := health.NewDaemonReport(st, time.Now()).Encode()
	if err != nil {
		p.log.Error("failed to encode daemon health report", "error", err.Error())
		return
	}
	if err := p.globalStore.SetDaemonHealth(encoded); err != nil {
		p.log.Error("failed to publish daemon health report", "error", err.Error())
	}
}

const (
	// tickTimeout bounds one user's whole poll tick, and perMessageTimeout one
	// message within it. Both are ceilings on work that is ALREADY cancellable
	// by Stop(): they derive from lifetimeCtx, so shutdown does not wait for
	// them to elapse. They exist to stop a wedged IMAP or classifier call from
	// holding the tick semaphore forever, not to bound shutdown.
	tickTimeout       = 8 * time.Minute
	perMessageTimeout = 4 * time.Minute

	// stateCleanupInterval is how often processed-message IDs and decisions are
	// trimmed. Against a 30-day window, a longer gap only means state.db
	// carries a few extra hours of entries past the cutoff.
	stateCleanupInterval = 6 * time.Hour
	// stateRetentionDays bounds both the audit view's history and the growth of
	// the processed and decisions tables.
	stateRetentionDays = 30
)

// daemonHeartbeatInterval is how often the poller publishes its health to
// shared state for the API process to serve. Comfortably under
// health.DaemonHeartbeatMaxAge (5m). Poll/maintenance work cannot hold the
// publisher's loop; a failed or blocked state write can still age out.
var daemonHeartbeatInterval = 30 * time.Second

// classifyRetryInterval is the backoff between transient classifier attempts.
var classifyRetryInterval = 5 * time.Second

// cleanupAllUsers trims expired state for every active user. Errors are logged
// per user and never abort the sweep — one unreadable state directory must not
// stop the others being trimmed.
func (p *Poller) cleanupAllUsers() {
	if p.users == nil {
		// Defensive only, as in recheckWKDDomains: guards Poller values built
		// without New(). Needed here and not in tick() because this also runs
		// eagerly at Run(), before any ticker has fired.
		return
	}
	all, err := p.users.List()
	if err != nil {
		p.log.Error("failed to list users for state cleanup", "error", err.Error())
		return
	}
	for _, u := range all {
		if !u.Active {
			continue
		}
		store, err := p.userStore(u.ID)
		if err != nil {
			p.log.Error("failed to open user state store for cleanup", "user_id", u.ID, "error", err.Error())
			continue
		}
		if err := store.Cleanup(stateRetentionDays); err != nil {
			p.log.Error("state cleanup failed", "user_id", u.ID, "error", err.Error())
		}
		runtime.KeepAlive(store)
	}
	p.cleanupExtraMailboxes()
	if w, err := p.wakeLoop(); err != nil {
		p.log.Error("sorting decisions not cleaned", "error", err.Error())
	} else if w != nil {
		if _, err := state.ExpireSharedDecisions(p.lifetimeCtx(), time.Now()); err != nil && p.lifetimeCtx().Err() == nil {
			p.log.Error("sorting decisions not cleaned", "error", err.Error())
		}
	}
}

// cleanupExtraMailboxes trims the state of every admitted extra mailbox.
func (p *Poller) cleanupExtraMailboxes() {
	p.forExtraMailboxStores("state cleanup", func(store *state.Store) error { return store.Cleanup(stateRetentionDays) })
}

// activeExtraMailboxes lists each user's extra mailboxes that may be polled:
// active and prepared. Admission refuses the rest anyway; listing them would
// only log a refusal every tick.
func (p *Poller) activeExtraMailboxes() map[string][]string {
	extras := map[string][]string{}
	if !p.nativeMail {
		return extras
	}
	mailboxes, err := p.lifecycleStore().NativeMailboxesWithoutAddresses()
	if err != nil {
		p.log.Error("failed to list extra mailboxes", "error", err.Error())
		return extras
	}
	for _, m := range mailboxes {
		if m.Kind == "extra" && m.State == "active" && m.Prepared {
			extras[m.User] = append(extras[m.User], m.ID)
		}
	}
	return extras
}

// forExtraMailboxStores runs action on the state of every admitted extra
// mailbox, logging failures per mailbox.
func (p *Poller) forExtraMailboxStores(what string, action func(*state.Store) error) {
	for userID, ids := range p.activeExtraMailboxes() {
		for _, id := range ids {
			a, _, err := p.nativeMailboxAssignment(p.lifetimeCtx(), userID, id)
			var store *state.Store
			if err == nil {
				store, err = p.mailboxStore(a)
			}
			if err == nil {
				err = action(store)
				runtime.KeepAlive(store)
			}
			if err != nil {
				p.log.Error("mailbox "+what+" failed", "user_id", userID, "error", err.Error())
			}
		}
	}
}

// Start runs the tick loop in its own goroutine, tracked so Wait can observe
// it. Prefer this over `go p.Run()`: Run spawns further goroutines that write
// per-user state, and only work started through Start is covered by Wait.
func (p *Poller) Start() {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.Run()
	}()
}

// Stop cancels the background tick loop. It is safe to call before Run, after
// Run, or concurrently with it, and safe to call more than once
// (context.CancelFunc is idempotent). Stop only signals; use Wait to block
// until the work has actually finished.
func (p *Poller) Stop() {
	p.initCtx()
	p.cancel()
}

// Wait blocks until the tick loop and its startup goroutines have returned.
// Callers that tear down the state directory after shutdown must call this:
// Run eagerly launches recheckWKDDomains and cleanupAllUsers, both of which
// write per-user state, and both of which used to outlive Stop entirely.
// Safe to call on a Poller that was never started — the counter is zero.
func (p *Poller) Wait() {
	p.wg.Wait()
}

func (p *Poller) TriggerNow() {
	p.forgetQuiet()
	if w, _ := p.wakeLoop(); w != nil {
		w.hurry()
	}
	p.tick()
}

// TriggerUnreadSweep resets every active user's checkpoint so the next tick
// reconsiders all unread mail, then runs a tick.
//
// Not on the shared_v2 layout: a message that waits for the classifier leaves its mailbox
// unsettled there, so it is passed again anyway, and only it.
func (p *Poller) TriggerUnreadSweep() {
	if w, err := p.wakeLoop(); w != nil || err != nil {
		p.TriggerNow()
		return
	}
	all, err := p.users.List()
	if err != nil {
		p.log.Error("failed to list users for unread sweep", "error", err.Error())
	} else {
		for _, u := range all {
			if !u.Active {
				continue
			}
			store, err := p.userStore(u.ID)
			if err != nil {
				p.log.Error("failed to open user store for unread sweep", "user_id", u.ID, "error", err.Error())
				continue
			}
			if err := store.SetCheckpoint(""); err != nil {
				p.log.Error("failed to reset checkpoint for unread sweep", "user_id", u.ID, "error", err.Error())
			}
			runtime.KeepAlive(store)
		}
		p.forExtraMailboxStores("unread sweep", func(store *state.Store) error { return store.SetCheckpoint("") })
	}
	p.forgetQuiet() // checkpoints live in state.db, which the stamp does not cover
	p.tick()
}

// UpdateConfig swaps the global config and rebuilds the shared redaction
// engine when the patterns changed (previously edits to redaction patterns
// never took effect until restart).
func (p *Poller) UpdateConfig(cfg config.Config) {
	p.cfgMu.Lock()
	if !p.commitConfigLocked(cfg) {
		p.cfgMu.Unlock()
		return
	}
	p.cfgMu.Unlock()
	p.notifyConfigUpdated()
}

// commitConfigLocked installs cfg under p.cfgMu, refusing if redaction patterns
// do not compile. Returns true if committed.
func (p *Poller) commitConfigLocked(cfg config.Config) bool {
	patternsChanged := !slices.Equal(p.cfg.Redaction.Patterns, cfg.Redaction.Patterns)
	if patternsChanged {
		re, err := redaction.New(cfg.Redaction.Patterns)
		if err != nil {
			// Refuse the update rather than committing it. Assigning p.cfg
			// first meant a pattern set that failed to compile was still
			// recorded as current, so every later diff said "unchanged", the
			// rebuild never retried, and redaction silently kept enforcing the
			// OLD set while the API reported the new one as live — a privacy
			// control failing open and quietly.
			if p.log != nil {
				p.log.Error("refusing config update: redaction patterns do not compile", "error", err.Error())
			}
			return false
		}
		p.redaction = re
	}
	p.cfg = cfg
	p.cfgGen++
	return true
}

// notifyConfigUpdated delivers the latest committed config to onConfigUpdated
// in strictly monotonic generation order without holding cfgMu across the call.
func (p *Poller) notifyConfigUpdated() {
	p.cbMu.Lock()
	defer p.cbMu.Unlock()
	p.cfgMu.RLock()
	cfg, cb, gen := p.cfg, p.onConfigUpdated, p.cfgGen
	p.cfgMu.RUnlock()
	if cb == nil || gen <= p.notifiedGen {
		return
	}
	cb(cfg)
	p.notifiedGen = gen
}

func (p *Poller) currentConfig() config.Config {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.cfg
}

func (p *Poller) currentRedaction() *redaction.Engine {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.redaction
}

func (p *Poller) tick() {
	// Refuse to start a tick after Stop. TriggerNow (the admin "poll now"
	// button) and TriggerUnreadSweep call tick() directly, not through Run's
	// select, so without this an admin request arriving during shutdown starts
	// a full tick that shutdown then waits for.
	if err := p.lifetimeCtx().Err(); err != nil {
		p.log.Info("poll tick skipped: poller is shutting down")
		return
	}

	p.reloadConfigIfNeeded()

	// acquire semaphore; if another tick is running, log that we're waiting
	select {
	case <-p.tickSem:
		// acquired immediately
	default:
		p.log.Info("poll tick waiting for previous tick to finish")
		select {
		case <-p.tickSem:
		case <-p.lifetimeCtx().Done():
			p.log.Info("poll tick abandoned: poller is shutting down")
			return
		}
	}
	defer func() { p.tickSem <- struct{}{} }()

	// Re-checked after the wait: acquiring the semaphore can block for as long
	// as the tick ahead runs, and shutdown may have started in the meantime.
	if err := p.lifetimeCtx().Err(); err != nil {
		p.log.Info("poll tick abandoned: poller is shutting down")
		return
	}

	p.tickBegan.Store(time.Now().UnixNano())
	endReading := p.beginPoll("", "")
	defer endReading()
	all, err := p.users.List()
	if err != nil {
		p.log.Error("failed to list users for poll tick", "error", err.Error())
		p.health.MarkUnhealthy("users store unreadable")
		return
	}

	sem := make(chan struct{}, maxConcurrentUserTicks)
	var wg sync.WaitGroup
	var resMu sync.Mutex
	usersPolled := 0
	usersFailed := 0
	quiet := 0
	extras := p.activeExtraMailboxes()
	// The users this tick does not vouch for: a mailbox it did not poll, or one
	// that failed. Guarded by resMu.
	missed := map[string]bool{}
	missedCut := false
	wake, err := p.wakeLoop()
	if err == nil && wake != nil {
		usersPolled, usersFailed = wake.counts()
		var revisions map[string][2]int64
		if revisions, err = dbbackend.AccountRevisions(p.lifetimeCtx()); err == nil {
			missed, missedCut, err = p.tickShared(p.lifetimeCtx(), wake, all, extras, revisions)
		}
	}
	if err != nil {
		p.log.Error("failed to read what the mail wake loop left", "error", err.Error())
		p.health.MarkUnhealthy("mail storage unreadable")
		return
	}
	var pgStamps map[string]int64
	if wake == nil {
		pgStamps = p.loadQuietStamps(p.lifetimeCtx())
	}
	failed := func(userID string) {
		resMu.Lock()
		defer resMu.Unlock()
		usersFailed++
		missed[userID] = true
	}
	endReading()

	for _, u := range all {
		// A paused person's mail waits as it is: the checkpoint stays, so their rules and
		// sorting run on all of it once they are back.
		if !u.Active || u.Paused {
			continue
		}
		modTime := time.Time{}
		if u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
			fi, err := os.Stat(p.userIMAPConfigPath(u.ID))
			if err != nil {
				// No external mailbox configured, or no longer.
				resMu.Lock()
				missed[u.ID] = true
				resMu.Unlock()
				continue
			}
			modTime = fi.ModTime()
		} else if wake != nil {
			continue // the wake loop's
		}
		for _, mailboxID := range append([]string{""}, extras[u.ID]...) {
			key := quietKey(u.ID, mailboxID)
			if p.skipQuiet(key, pgStamps) {
				quiet++
				continue
			}
			usersPolled++
			wg.Add(1)
			sem <- struct{}{}
			go func(u users.User, mailboxID string, modTime time.Time) {
				defer wg.Done()
				defer func() { <-sem }()
				defer p.beginPoll(key, u.ID)()
				defer func() {
					if r := recover(); r != nil {
						p.log.Error("user poll tick panic", "user_id", u.ID, "panic", fmt.Sprint(r))
						failed(u.ID)
					}
				}()
				if err := p.tickMailbox(u, mailboxID, modTime); err != nil {
					failed(u.ID)
				}
			}(u, mailboxID, modTime)
		}
	}
	wg.Wait()

	tickFields := []string{"users_polled", strconv.Itoa(usersPolled), "users_failed", strconv.Itoa(usersFailed), "mailboxes_quiet", strconv.Itoa(quiet)}
	// Carry classifier admission depth onto the tick line. A tick that
	// "completed" while messages are still queued behind the model looks
	// identical to a healthy one otherwise, which is how a backlog that never
	// drains stays invisible.
	if p.classifier != nil {
		st := p.classifier.Stats()
		tickFields = append(tickFields,
			"classify_inflight", strconv.Itoa(st.InFlight),
			"classify_queued", strconv.Itoa(st.Queued))
	}
	p.log.Info("poll tick completed", tickFields...)

	// The poll cycle: the tick's end and the users it does not vouch for.
	// ponytail: with more than health.MaxPollMissed accounts without a mailbox the list is
	// always cut and every status page shows its stored record; list only accounts that
	// ever had one if an install gets there.
	cut, more := cutMissed(missed)
	p.health.SetPollCycle(time.Now(), cut, more || missedCut)

	// Fault isolation: one broken mailbox must not restart the container.
	// Only flip global health when every polled mailbox failed.
	if usersPolled > 0 && usersFailed == usersPolled {
		p.health.MarkUnhealthy("imap unreachable for all users")
		return
	}
	p.health.MarkHealthy()
}

// cutMissed returns missed sorted, at most health.MaxPollMissed of it, and
// whether others were left out.
func cutMissed(missed map[string]bool) ([]string, bool) {
	ids := slices.Sorted(maps.Keys(missed))
	return ids[:min(len(ids), health.MaxPollMissed)], len(ids) > health.MaxPollMissed
}

// pollWork is one piece of the running tick: reading what there is to poll
// (key ""), or one mailbox (its quietKey).
type pollWork struct {
	user   string
	since  time.Time
	logged bool
}

// pollStuckAfter is how long one piece of a tick may run before the poll cycle
// counts as stuck. tickTimeout ends a mailbox's own work at 8 minutes; the rest
// covers finishing its last message.
const pollStuckAfter = 15 * time.Minute

// beginPoll records that key's piece of the tick has begun; the returned func ends it.
func (p *Poller) beginPoll(key, user string) (end func()) {
	p.pollWorkMu.Lock()
	defer p.pollWorkMu.Unlock()
	if p.pollWork == nil {
		p.pollWork = map[string]*pollWork{}
	}
	p.pollWork[key] = &pollWork{user: user, since: time.Now()}
	return func() {
		p.pollWorkMu.Lock()
		defer p.pollWorkMu.Unlock()
		delete(p.pollWork, key)
	}
}

// pollStuck reports whether a piece of the running tick has taken longer than
// pollStuckAfter, and logs each such piece once. The tick cannot end while one
// does, so nothing is polled again until it returns.
func (p *Poller) pollStuck(now time.Time) bool {
	p.pollWorkMu.Lock()
	defer p.pollWorkMu.Unlock()
	stuck := false
	for _, w := range p.pollWork {
		if now.Sub(w.since) <= pollStuckAfter {
			continue
		}
		stuck = true
		if !w.logged {
			w.logged = true
			p.log.Error("poll tick is stuck; no mailbox is polled again until it returns", "user_id", w.user)
		}
	}
	return stuck
}

// mailCacheEntriesFromMessages converts freshly fetched UNSEEN messages into
// mail-cache entries. Status is always "unread": ListUnreadInbox only returns
// messages matching an IMAP UNSEEN search, so there is nothing to infer from
// flags here (unlike the live overview-sync path).
func mailCacheEntriesFromMessages(messages []imapadapter.Message) []mailcache.Entry {
	entries := make([]mailcache.Entry, 0, len(messages))
	for _, msg := range messages {
		uid, err := strconv.Atoi(strings.TrimSpace(msg.ID))
		if err != nil || msg.Busy { // its row would say that it is empty
			continue
		}
		entries = append(entries, mailcache.Entry{
			UID:            uid,
			MessageID:      msg.ID,
			Subject:        msg.Subject,
			Sender:         msg.Sender,
			SentTo:         msg.SentTo,
			CC:             msg.CC,
			BCC:            msg.BCC,
			Keywords:       msg.Keywords,
			Status:         "unread",
			AtUTC:          msg.AtUTC,
			Body:           msg.Body,
			HasAttachments: msg.HasAttachments,
		})
	}
	return entries
}

// tickMailbox polls one of the user's mailboxes ("" is the primary) with the
// user's settings, rules and labels. Incoming encryption keeps one journal per
// user, so it runs on the primary mailbox only.
func (p *Poller) tickMailbox(u users.User, mailboxID string, imapConfigModTime time.Time) error {
	_, err := p.passMailbox(u, mailboxID, imapConfigModTime)
	return err
}

// passMailbox is tickMailbox and what it left behind, for the shared_v2 wake loop.
func (p *Poller) passMailbox(u users.User, mailboxID string, imapConfigModTime time.Time) (passResult, error) {
	key := quietKey(u.ID, mailboxID)
	p.setQuiet(key, quietMailbox{})
	if !p.mayAct(u.ID) { // the tick's list can be minutes old by now
		return passFailed, nil // passShared decides on the next one
	}
	uc, a, err := p.mailboxTickContext(u, mailboxID, imapConfigModTime)
	if err != nil {
		return passFailed, err
	}

	// Cache eviction may make these the last references. Retain the whole
	// context through every synchronous poll/notification/state operation.
	defer runtime.KeepAlive(uc)

	// Derived from lifetimeCtx, not context.Background(), so Stop() cancels the
	// IMAP fetch, classifier call and state writes that Wait() blocks on.
	ctx, cancel := context.WithTimeout(p.lifetimeCtx(), tickTimeout)
	defer cancel()
	// The passes, the imports and whoever opens mail share the memory for large messages.
	ctx, done := mailbox.Passing(ctx)
	defer done()

	// Resume a durable replacement even when the user disabled future encryption,
	// or another mail client has marked the original read.
	if mailboxID == "" {
		if err := p.resumeIncomingEncryption(ctx, uc); err != nil {
			p.log.Error("incoming encryption paused; original or verified encrypted copy retained", "user_id", u.ID, "error_kind", processorErrorKind(err))
			return passFailed, err
		}
	}

	// Before fetchUnread, so a woken IMAP message is processed as new this tick.
	p.wakeSnoozed(ctx, uc)

	// A notification a dead worker left pending goes out again before new
	// mail. An unreadable pending set fails the pass, so the mailbox stays
	// unsettled and is retried; it is never read as "none" (shared layout
	// only: today's layout keeps none).
	if err := p.resumePendingNotifications(ctx, uc); err != nil {
		return passFailed, err
	}

	// Before the fetch: mail landing after it changes the stamp.
	var quiet quietMailbox
	if a.Owner.Mailbox != "" && !uc.store.Shared() {
		db := filepath.Join(a.Dir(p.stateDir), "mailbox", "mailbox.db")
		if q, ok := stampQuiet(ctx, db); ok {
			quiet = q
		}
	}
	checkpoint, messages, nextCheckpoint, err := p.fetchUnread(ctx, uc)
	if err != nil {
		return passFailed, err
	}
	fetched, stopped := 0, false
	var res tickResult
	for {
		mailCache := p.warmMailCache(u.ID, a, messages)
		headersNeeded, headersErr := p.loadBatchHeaders(ctx, &uc, messages) // reads the same messages again
		mailbox.Opened(ctx, keptBytes(messages, uc.headers))
		res.add(p.processBatch(ctx, uc, messages, mailCache, headersNeeded, headersErr))
		mailbox.Opened(ctx, 0)
		fetched += len(messages)
		// The checkpoint stays below a message there was no memory for, so every pass begins
		// there again. The mail behind its page is handled now instead of after it.
		if res.busy == 0 || len(messages) == 0 || res.ledgerErr != nil || res.rateLimited > 0 || ctx.Err() != nil || !p.mayAct(u.ID) {
			break
		}
		if messages, nextCheckpoint, err = uc.mail.ListUnreadInbox(ctx, nextCheckpoint); err != nil {
			p.log.Error("fetch unread inbox failed", "user_id", uc.id, "error_kind", imapadapter.ErrorKind(err))
			stopped = true
			break
		}
	}
	if !p.mayAct(u.ID) {
		p.commitCheckpoint(uc, checkpoint, nextCheckpoint, res.deferredIDs)
		return passFailed, res.ledgerErr
	}
	left := passClean
	wait := func(waiting bool) {
		if waiting {
			left = max(left, passWaiting)
		}
	}
	wait(uc.incomingPending)
	if mailboxID == "" && uc.kycalSub != "" {
		wait(p.processDeferred(ctx, uc))
	}
	if mailboxID == "" {
		wait(p.deliverSettingNotices(ctx, uc))
	}
	filedErr := p.recordFiledVerdicts(ctx, uc)
	checkpointHeld := p.commitCheckpoint(uc, checkpoint, nextCheckpoint, res.deferredIDs)

	wait(p.checkPendingSendAsAliases(ctx, u.ID, uc.mail))
	// After the check above, so it sees the freshest verdict for the account's
	// own address and doesn't probe an address just proven. Native accounts
	// never use IMAP own-address probes (ensureOwnAddressProven returns early).
	if u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
		p.ensureOwnAddressProven(u.ID)
	}
	// Verified aliases are no longer added to the key as User IDs: that needed
	// server custody, now retired, and nothing replaces it. WKD still serves the
	// key for such an alias while recipients reject it for missing the address.

	// Mail stored while the owner had no usable key is sealed once they have one.
	moreCopies := false
	if !uc.noIncomingKey {
		cache := uc.mailCache
		var err error
		if cache == nil {
			cache, err = p.mailboxCacheStore(u.ID, a)
		}
		if err != nil {
			p.log.Error("incoming backlog encryption paused", "user_id", u.ID, "error", err.Error())
			left = passFailed
		} else if backlog, err := p.sealBacklog(ctx, uc, cache); err != nil {
			p.log.Error("incoming backlog encryption paused; plaintext mail retained until it resumes", "user_id", u.ID, "error_kind", processorErrorKind(err))
			left = passFailed
		} else {
			left = max(left, backlog)
			if moreCopies, err = p.sealStoredCopies(ctx, uc, cache); err != nil {
				moreCopies = true // the next tick tries again, though the mailbox is quiet
				left = passFailed
				p.log.Error("sealing stored copies paused; what is not sealed stays as it was", "user_id", u.ID, "error_kind", processorErrorKind(err))
			}
			wait(moreCopies) // a batch at a time, as on a tick
		}
	}

	p.recordTick(uc, fetched, res, checkpointHeld)
	// Only a pass that found no mail is quiet: this one may have stopped before a body it
	// could not read, or at the batch limit.
	if res.failed > 0 || len(res.deferredIDs) > res.busy || checkpointHeld && res.busy == 0 || stopped {
		left = passFailed
	} else if res.busy > 0 {
		left = max(left, passWaiting) // every page was read: only these wait, and new mail need not
	} else if fetched > 0 {
		left = max(left, passMore)
	} else if res.ledgerErr == nil && !moreCopies {
		p.setQuiet(key, quiet)
	}
	// Returned last: the work this tick did is persisted; the error only changes
	// the tick's reported outcome (see tick's usersFailed accounting).
	return left, passEnd(uc.store, res.ledgerErr, filedErr)
}

// sealedOnArrival reports whether IncomingSeal encrypts what native mail u receives.
func (p *Poller) sealedOnArrival(u users.User) bool {
	return (p.globalStore == nil || !p.globalStore.IncomingEncryptionOff()) && usableIncomingKey(u) == nil
}

// mailboxTickContext admits the mailbox and loads what one tick needs: its
// state stores, the user's settings, tuning and runnable rules, and the
// mail-source binding of its state and cache.
func (p *Poller) mailboxTickContext(u users.User, mailboxID string, imapConfigModTime time.Time) (userCtx, sso.NativeAssignment, error) {
	mail, a, err := p.mailClientForMailbox(u.ID, mailboxID, imapConfigModTime)
	if err != nil {
		p.log.Error("mailbox admission refused", "user_id", u.ID, "error", err.Error())
		return userCtx{}, a, err
	}
	var primary *state.Store
	if mailboxID == "" && a.Source != "" {
		// mailClientForMailbox just admitted this primary native mailbox and
		// verified its storage ownership, so skip a duplicate ValidateNativeUserStorage.
		primary, err = p.openUserStoreWithSource(u.ID, a.Source)
	} else {
		primary, err = p.userStore(u.ID)
	}
	if err != nil {
		p.log.Error("failed to open user state store", "user_id", u.ID, "error", err.Error())
		return userCtx{}, a, err
	}
	store := primary
	if mailboxID != "" {
		if store, err = p.mailboxStore(a); err != nil {
			p.log.Error("failed to open mailbox state store", "user_id", u.ID, "error", err.Error())
			return userCtx{}, a, err
		}
	}
	// Cleanup runs on its own ticker (cleanupAllUsers), not on the poll path.

	settings, err := config.LoadUserLabelSettings(p.userSettingsPath(u.ID), p.currentConfig())
	if err != nil {
		p.log.Error("cannot read or seed user settings; skipping tick", "user_id", u.ID, "error", err.Error())
		return userCtx{}, a, err
	}
	// Incoming encryption has one journal per user, kept for the primary.
	// The API refuses enabling it beside an active extra mailbox and creating
	// or enabling one while it is on; never poll an extra mailbox past that rule.
	// Where mail is sealed on arrival anyway (IncomingSeal) the setting adds nothing, so
	// whoever has it on can still get a mailbox that passes to them.
	if mailboxID != "" && (settings.EncryptIncoming || u.IncomingEncryptionPending) && !p.sealedOnArrival(u) {
		p.log.Error("extra mailbox not polled: incoming encryption is on for its owner", "user_id", u.ID)
		return userCtx{}, a, errIncomingEncryptionExtraMailbox
	}

	tuning := ""
	if b, err := vol.OpenDocument(p.userTuningPath(u.ID)).Read(); err == nil {
		tuning = strings.TrimSpace(string(b))
	}

	uc := userCtx{
		id:               u.ID,
		username:         u.Username,
		store:            store,
		primary:          primary,
		mailbox:          a.Owner.Mailbox,
		mail:             mail,
		tuning:           tuning,
		settings:         settings.Notifications,
		autoLabelEnabled: settings.Labels.AutoApplyEnabled && !p.aiSortingDisabled,
		ruleSort:         settings.Labels.AutoApplyEnabled && p.aiSortingDisabled,
		encryptIncoming:  settings.EncryptIncoming && mailboxID == "",
		incomingPending:  u.IncomingEncryptionPending && mailboxID == "",
		allowlist:        settings.Labels.Allowlist,
		keywordMappings:  settings.Labels.KeywordMappings,
		rules:            p.runnableRules(u.ID),
		guesses:          map[string]sortGuess{},
		noPendingNotices: len(settings.PendingNotices) == 0,
		// Mirrors sealBacklog's own early exit (incoming_seal.go:246:
		// `if usableIncomingKey(u) != nil || u.IncomingEncryptionPending { return nil }`).
		// usableIncomingKey (incoming_encryption.go:62) returns a non-nil error when u
		// lacks a usable key, and IncomingEncryptionPending means an in-progress
		// incoming-encryption replacement job holds the key (cleared by
		// incoming_encryption.go, never by sealBacklog), so skipping sealBacklog
		// avoids opening HoldIncomingKey when it would return nil immediately.
		noIncomingKey: usableIncomingKey(u) != nil || u.IncomingEncryptionPending,
	}
	uc.kycalSub, uc.kycalIssuer = p.kyCalendarIdentity(u, settings)
	uc.kycalOrg = u.OrgID
	if !uc.extraMailbox() {
		uc.ooo = settings.OutOfOffice
	}

	boundCache, err := p.mailboxCacheStore(u.ID, a)
	if err != nil {
		return userCtx{}, a, err
	}
	uc.mailCache = boundCache
	source := imapadapter.MailSourceIdentity(uc.mail)
	if err = boundCache.CheckMailSource(source); err != nil {
		return userCtx{}, a, err
	}
	if err = store.BindMailSource(source); err != nil {
		return userCtx{}, a, err
	}
	if err = boundCache.BindMailSource(source); err != nil {
		return userCtx{}, a, err
	}
	if source != "imap" {
		if err = boundCache.BindMessageReferencePrefix(imapadapter.MessageReference(uc.mail, "")); err != nil {
			return userCtx{}, a, err
		}
	}
	uc.head = p.userHead(u.ID, primary, settings.Labels)
	return uc, a, nil
}

// runnableRules loads the user's filter rules, or none when they cannot be
// read: rules move, mark as spam and delete, so a list this tick cannot
// confirm is not one to act on.
func (p *Poller) runnableRules(userID string) []rules.Rule {
	list, _ := p.checkedRules(userID)
	return list
}

func (p *Poller) checkedRules(userID string) ([]rules.Rule, bool) {
	rulesStore, err := p.userRulesStore(userID)
	if err != nil {
		p.log.Error("failed to open user rules store, skipping rule evaluation", "user_id", userID, "error", err.Error())
		return nil, false
	}
	activeRules, err := rulesStore.List()
	if err != nil {
		p.log.Error("failed to read user rules, skipping rule evaluation", "user_id", userID, "error", err.Error())
		return nil, false
	}
	// rules.json is a plain file that predates ValidateRule, so the API's write
	// boundaries cannot be the only gate. An unexecutable rule would otherwise
	// fail as retryable on every matching message and defer each one for the
	// full maxDeferralAttempts window.
	activeRules, rejected := rules.FilterRunnable(activeRules)
	for _, why := range rejected {
		p.log.Error("skipping unexecutable rule", "user_id", userID, "reason", why)
	}
	return activeRules, len(rejected) == 0
}

// fetchUnread reads the checkpoint and fetches the unread batch above it.
func (p *Poller) fetchUnread(ctx context.Context, uc userCtx) (checkpoint string, messages []imapadapter.Message, next string, err error) {
	checkpoint, err = uc.store.Checkpoint()
	if err != nil {
		// An unreadable checkpoint must not look like "never polled", which
		// re-scans the whole mailbox on every tick the read keeps failing.
		p.log.Error("cannot read poll checkpoint; skipping this tick", "user_id", uc.id, "error", err.Error())
		return "", nil, "", err
	}
	messages, next, err = uc.mail.ListUnreadInbox(ctx, checkpoint)
	if err != nil {
		p.log.Error("fetch unread inbox failed", "user_id", uc.id, "error_kind", imapadapter.ErrorKind(err))
		return "", nil, "", err
	}
	if reset, changed := imapadapter.UIDNamespaceReset(checkpoint, next); changed {
		p.log.Info("mailbox UIDVALIDITY or account changed; forgetting processed UIDs", "user_id", uc.id)
		if err := uc.store.ResetUIDNamespace(reset); err != nil {
			p.log.Error("cannot reset processed set for new UID namespace", "user_id", uc.id, "error", err.Error())
			return "", nil, "", err
		}
		checkpoint = reset
	}
	return checkpoint, messages, next, nil
}

// warmMailCache upserts the fetched batch into the INBOX mail cache (same IMAP
// round trip, no extra calls) before classification, so a slow tick never
// delays cache freshness; see mailcache/AGENTS.md for why other folders are
// warmed lazily. nil when the store won't open, which mirrorPhishKeyword
// tolerates.
func (p *Poller) warmMailCache(userID string, a sso.NativeAssignment, messages []imapadapter.Message) *mailcache.Store {
	if len(messages) == 0 {
		return nil
	}
	mailCache, err := p.mailboxCacheStore(userID, a)
	if err != nil {
		p.log.Error("failed to open mail cache store", "user_id", userID, "error", err.Error())
		return nil
	}
	if err := mailCache.Upsert("INBOX", mailCacheEntriesFromMessages(messages)); err != nil {
		p.log.Error("failed to warm mail cache", "user_id", userID, "error", err.Error())
	}
	return mailCache
}

// loadBatchHeaders makes one header-only FETCH for the batch, feeding both
// pre-sort and header rules, and loads the known senders. TooLarge and Busy
// messages are left out: their size is the reason nothing of them is downloaded;
// one with a ParseError is never sorted. If the
// fetch fails while a rule tests a header, headersErr holds the batch rather
// than letting the rule run blind; pre-sort alone just loses its bulk check.
// A message there is no memory for holds only itself: the others' headers are there.
func (p *Poller) loadBatchHeaders(ctx context.Context, uc *userCtx, messages []imapadapter.Message) (headersNeeded bool, headersErr error) {
	ruleHeaders := rules.HeaderNames(uc.rules)
	headersNeeded = len(ruleHeaders) > 0
	if len(messages) == 0 {
		return headersNeeded, nil
	}
	uids := make([]int, 0, len(messages))
	for _, m := range messages {
		if uid, err := strconv.Atoi(strings.TrimSpace(m.ID)); err == nil && !m.TooLarge && !m.ParseError && !m.Busy {
			uids = append(uids, uid)
		}
	}
	headerNames := append(slices.Clone(ruleHeaders), presortHeaderNames...)
	slices.Sort(headerNames)
	headerLines, err := uc.mail.FetchHeaderFields(ctx, "", uids, slices.Compact(headerNames)...)
	uc.headers, uc.headersBusy = nil, errors.Is(err, imapadapter.ErrOpenBusy)
	switch {
	case err == nil || uc.headersBusy:
		uc.headers = headersByUID(headerLines)
	case headersNeeded:
		p.log.Error("fetch message headers failed; holding messages", "user_id", uc.id, "error_kind", imapadapter.ErrorKind(err))
		headersErr = fmt.Errorf("fetch message headers: %w", err)
	default:
		p.log.Error("fetch message headers failed; pre-sort bulk check off this tick", "user_id", uc.id, "error_kind", imapadapter.ErrorKind(err))
	}
	if p.orgGate != nil {
		return headersNeeded, headersErr
	}
	if cs, err := p.userContactsStore(uc.id); err != nil {
		p.log.Error("failed to open contacts store; known-sender pre-sort off this tick", "user_id", uc.id, "error", err.Error())
	} else if uc.knownSenders, err = knownSenders(cs); err != nil {
		p.log.Error("failed to read contacts; known-sender pre-sort off this tick", "user_id", uc.id, "error", err.Error())
	}
	return headersNeeded, headersErr
}

// tickResult is what one tick did with its batch.
type tickResult struct {
	processed, skippedSeen, failed, rateLimited int
	// deferredIDs are the messages left for a later tick. "The next tick
	// retries it" only holds while the checkpoint stays below them; see
	// imapadapter.ClampCheckpoint.
	deferredIDs []string
	busy        int // how many of them wait for memory only
	// ledgerErr fails the tick once its work is persisted, so a state-store
	// outage reaches health instead of showing up only as mail that quietly
	// stopped being processed.
	ledgerErr error
}

// add counts the next page of the same tick.
func (r *tickResult) add(page tickResult) {
	r.processed += page.processed
	r.skippedSeen += page.skippedSeen
	r.failed += page.failed
	r.rateLimited += page.rateLimited
	r.deferredIDs = append(r.deferredIDs, page.deferredIDs...)
	r.busy += page.busy
	r.ledgerErr = page.ledgerErr // the first one ends the tick
}

// deferBusy defers msg, uncounted: there is no memory for it now.
func (r *tickResult) deferBusy(msg imapadapter.Message) {
	r.deferredIDs = append(r.deferredIDs, msg.ID)
	r.busy++
}

// deferFrom defers msgs, all of them untouched.
func (r *tickResult) deferFrom(msgs []imapadapter.Message) {
	for _, m := range msgs {
		r.deferredIDs = append(r.deferredIDs, m.ID)
	}
}

// keptBytes is what the texts and headers of a page take while it is handled.
func keptBytes(messages []imapadapter.Message, headers map[int]map[string][]string) (n int) {
	for _, m := range messages {
		n += len(m.Body) + len(m.BodyHTML)
	}
	for _, header := range headers {
		for _, values := range header {
			for _, v := range values {
				n += len(v) + imapadapter.HeaderLineRoom
			}
		}
	}
	return n
}

// rawRead is the new message being handled as it is stored, read once for all that ask for it.
// So a large one there is no memory for is known before anything is done that could not be done
// again: it is deferred then.
type rawRead struct {
	raw  []byte
	busy bool
}

// rawMessage reads the new message uc is for as it is stored.
func rawMessage(ctx context.Context, uc userCtx, uid int) ([]byte, error) {
	if uc.raw == nil {
		return uc.mail.FetchRawMessage(ctx, "", uid)
	}
	if uc.raw.busy {
		return nil, imapadapter.ErrOpenBusy
	}
	if len(uc.raw.raw) > 0 {
		return uc.raw.raw, nil
	}
	raw, err := uc.mail.FetchRawMessage(ctx, "", uid)
	uc.raw.busy = errors.Is(err, imapadapter.ErrOpenBusy)
	if err == nil {
		uc.raw.raw = raw
	}
	return raw, err
}

// processBatch runs each unprocessed message through handleMessage, deferring
// what this tick cannot finish.
func (p *Poller) processBatch(ctx context.Context, uc userCtx, messages []imapadapter.Message, mailCache *mailcache.Store, headersNeeded bool, headersErr error) tickResult {
	harvestEnabled, harvestSuppressed := p.autocryptHarvestConfig(uc.id)
	// Once per tick: it reads and decrypts the sealed IMAP config. Empty is a
	// valid answer — see flagAppImpersonation.
	ownAddress := p.accountAddress(uc.id)

	if uc.kycalSub != "" && p.mayAct(uc.id) {
		p.retryForwards(ctx, uc)
	}
	var res tickResult
	claimed := p.messageClaims()
	defer claimed.release()
	// A rule that tests a header does not decide without it.
	awaitsHeaders := func(msg imapadapter.Message, uid int) bool {
		switch {
		case headersErr != nil:
			res.deferredIDs = append(res.deferredIDs, msg.ID)
			if res.ledgerErr == nil {
				res.ledgerErr = headersErr
			}
		case !headersNeeded || msg.TooLarge || msg.ParseError || uc.headers[uid] != nil:
			return false
		case uc.headersBusy:
			res.deferBusy(msg)
		default: // past the header byte budget: a later, smaller batch fetches it
			res.deferredIDs = append(res.deferredIDs, msg.ID)
		}
		return true
	}
	kept := keptBytes(messages, uc.headers)
	for i, msg := range messages {
		mailbox.Opened(ctx, kept)
		seen, err := uc.store.Seen(msg.ID)
		if err != nil {
			// Unknown is not unprocessed. Reprocessing re-labels the message and
			// re-notifies every paired device; skipping costs one poll interval.
			p.log.Error("cannot determine processed state; skipping message this tick",
				"user_id", uc.id, "message_id", msg.ID, "error", err.Error())
			res.deferredIDs = append(res.deferredIDs, msg.ID)
			res.skippedSeen++
			continue
		}
		if seen {
			res.skippedSeen++
			continue
		}
		if msg.Busy {
			res.deferBusy(msg)
			continue
		}
		uid, _ := strconv.Atoi(strings.TrimSpace(msg.ID))
		lease, ok := claimed.take(uc.store, uc.id, msg.ID)
		if !ok {
			// Another host works on it (or the claim cannot be read): hold it, uncounted.
			res.deferredIDs = append(res.deferredIDs, msg.ID)
			res.skippedSeen++
			continue
		}
		if lease != nil {
			// Read again under the claim: another host may have finished it since.
			if seen, err = uc.store.Seen(msg.ID); err != nil || seen {
				if err != nil {
					res.deferredIDs = append(res.deferredIDs, msg.ID)
				}
				res.skippedSeen++
				continue
			}
		}
		uc := uc
		uc.claim, uc.raw = lease, &rawRead{}
		if _, notice := imapadapter.SentMailNotice(uc.mail, msg.Keywords); notice {
			uc.sortsNothing()
		}
		if !p.mayAct(uc.id) {
			p.log.Info("account paused or ended, deferring remaining emails", "user_id", uc.id)
			res.deferFrom(messages[i:])
			break
		}
		// Anti-phishing runs ahead of everything below: a security verdict must
		// not be rationed by the rate limit, nor skipped by a rule that moves,
		// deletes or stops, or by a classifier failure. Flagging first also means
		// the keyword travels with the message if a rule moves it.
		// A lost message has only its envelope: handleMessage records the loss, nothing else runs.
		if !msg.Lost {
			phish := p.flagAppImpersonation(ctx, uc, msg, ownAddress)
			if phish {
				p.mirrorPhishKeyword(mailCache, msg)
			}
			phish = phish || hasPhishKeyword(msg.Keywords) // by a pass that deferred it
			if p.orgGate == nil && harvestEnabled {
				p.harvestAutocrypt(ctx, uc, msg, harvestSuppressed)
			}
			p.forwardInvitation(ctx, uc, msg)
			msg.Keywords = imapadapter.ShownKeywords(msg.Keywords) // no rule or notification sees the store's own marks
			if !phish && (p.orgGate == nil || !msg.PGPEncrypted) {
				// No reply to what a rule would throw away.
				if uc.repliesNow() && !uc.raw.busy && awaitsHeaders(msg, uid) {
					continue
				}
				p.outOfOfficeReply(ctx, uc, msg, ownAddress)
			}
			busy := uc.raw.busy
			uc.raw = nil
			mailbox.Opened(ctx, kept) // sorting can take a while
			if busy {
				res.deferBusy(msg) // the next pass does all of the above
				continue
			}
		}
		// Messages already sorted at import (rules and labels applied in their
		// storing transaction) skip header re-checks, embedding/LLM rate quota,
		// and handleMessage's classification path: record once, notify once, drop.
		if mail, ok := uc.mail.(importVerdicts); ok && !msg.ParseError {
			id, _ := strconv.ParseInt(strings.TrimSpace(msg.ID), 10, 64)
			v, found, verr := mail.ImportVerdict(ctx, id)
			if verr != nil {
				res.failed++
				p.settleFailure(uc, msg, &retryableErr{err: verr}, &res)
				continue
			}
			if found {
				if err := ctx.Err(); err != nil {
					p.log.Info("shutdown requested, deferring remaining emails", "user_id", uc.id)
					res.deferFrom(messages[i:])
					break
				}
				messageCtx, messageCancel := context.WithTimeout(ctx, perMessageTimeout)
				err = p.recordImportVerdict(messageCtx, uc, mail, v, &msg, true)
				messageCancel()
				if err != nil {
					res.failed++
					p.settleFailure(uc, msg, err, &res)
				} else {
					res.processed++
				}
				continue
			}
		}
		if awaitsHeaders(msg, uid) {
			continue
		}
		// The rate limit rations LLM calls; mail pre-sort labels, or that the
		// embedding sorter is confident about, does not spend it. Decided here,
		// before handleMessage, because handleMessage runs the user's filter
		// rules first and a deferral after them would re-run their actions on
		// the retry. Incoming encryption defers all mutations, so it admits quota
		// after feasibility checks, immediately before the LLM call instead.
		// Mail handleMessage never classifies (labelling off, too large,
		// encrypted) spends nothing.
		if label, allow, _ := presort(uc, msg, uid); uc.autoLabelEnabled && !msg.ParseError && !msg.TooLarge && !msg.PGPEncrypted && !uc.encryptIncoming && label == "" &&
			!p.guess(uc, msg, allow).confident(p.embedMin) && !p.allowByRate(uc.id) {
			p.log.Info("rate limit reached, deferring remaining emails", "user_id", uc.id)
			res.rateLimited = len(messages) - res.processed - res.skippedSeen - res.failed
			// Already-processed messages swept up here are filtered by Seen next tick.
			res.deferFrom(messages[i:])
			break
		}
		// Stop admitting new work once shutdown has begun, deferring like the
		// rate-limit break, so cancellation is not delayed to the end of the batch.
		if err := ctx.Err(); err != nil {
			p.log.Info("shutdown requested, deferring remaining emails", "user_id", uc.id)
			res.deferFrom(messages[i:])
			break
		}
		if !p.mayAct(uc.id) { // again: forwarding and replying above can take a while
			res.deferFrom(messages[i:])
			break
		}
		messageCtx, messageCancel := context.WithTimeout(ctx, perMessageTimeout)
		err = p.handleMessage(messageCtx, uc, msg)
		messageCancel()
		switch {
		case errors.Is(err, errIncomingRateLimited):
			res.rateLimited++
			res.deferredIDs = append(res.deferredIDs, msg.ID)
		case errors.Is(err, imapadapter.ErrOpenBusy): // sealing it reads it again
			res.deferBusy(msg)
		case errors.Is(err, state.ErrLeaseLost), errors.Is(err, errMayNotAct):
			res.deferredIDs = append(res.deferredIDs, msg.ID)
		case err != nil:
			res.failed++
			p.settleFailure(uc, msg, err, &res)
		default:
			// RecordProcessedDecision already dropped any deferral row.
			res.processed++
		}
	}
	return res
}

// settleFailure decides, once, whether a failed message is retired or deferred
// and records it. Retiring the message and advancing the checkpoint past it are
// the same decision, so recordMessageFailure is handed it, never re-derives it.
func (p *Poller) settleFailure(uc userCtx, msg imapadapter.Message, err error, res *tickResult) {
	var encryptionErr *incomingEncryptionErr
	if errors.As(err, &encryptionErr) && !errors.Is(err, errIncomingPermanent) {
		// Recoverable key/mailbox failures and durable jobs must remain retryable.
		res.deferredIDs = append(res.deferredIDs, msg.ID)
		res.ledgerErr = err
		p.log.Error("incoming encryption deferred; restore the key or IMAP connection to retry", "user_id", uc.id, "message_id", msg.ID, "error_kind", processorErrorKind(err))
		return
	}
	retire := shouldMarkProcessedOnError(err)
	if encryptionErr != nil {
		// Permanent per-message rejection uses the existing bounded ledger.
		// Preserve plaintext in IMAP, but never retain it in failure previews.
		retire = false
		msg.Subject = pgpmail.OuterPlaceholderSubject
		msg.PGPEncrypted = true
	}
	if !retire {
		// A deferral re-fetches every later message too: affordable while the
		// failure is transient, ruinous if it never clears — the attempt cap decides.
		attempts, cerr := uc.store.RecordDeferral(msg.ID)
		switch {
		case cerr != nil:
			// Fail closed: retiring would be another write to the store that just
			// failed, advancing the checkpoint past mail with neither label nor
			// audit row. Hold it and fail the tick so the outage is visible.
			p.log.Error("cannot count deferral attempts; holding message for retry and failing the tick",
				"user_id", uc.id, "message_id", msg.ID, "error", cerr.Error())
			res.deferredIDs = append(res.deferredIDs, msg.ID)
			if res.ledgerErr == nil {
				res.ledgerErr = fmt.Errorf("deferral ledger unwritable: %w", cerr)
			}
		case attempts >= maxDeferralAttempts:
			p.log.Error("deferral limit reached; retiring message",
				"user_id", uc.id, "message_id", msg.ID,
				"attempts", strconv.Itoa(attempts),
				"limit", strconv.Itoa(maxDeferralAttempts),
				"error_kind", processorErrorKind(err))
			retire = true
			// The audit log is the only place an operator learns mail was abandoned.
			err = fmt.Errorf("gave up after %d deferred attempts: %w", attempts, err)
		default:
			res.deferredIDs = append(res.deferredIDs, msg.ID)
		}
	}
	p.recordMessageFailure(uc.store, uc.id, uc, msg, err, retire)
}

// commitCheckpoint persists the fetched checkpoint clamped below every deferred
// message, and reports whether it was held back.
func (p *Poller) commitCheckpoint(uc userCtx, checkpoint, next string, deferredIDs []string) bool {
	if next == "" {
		return false
	}
	clamped := imapadapter.ClampCheckpoint(checkpoint, next, deferredIDs)
	held := clamped != next
	if held {
		p.log.Info("holding poll checkpoint below deferred messages so they are retried",
			"user_id", uc.id, "deferred", strconv.Itoa(len(deferredIDs)),
			"checkpoint", clamped, "fetched_through", next)
	}
	if clamped == checkpoint {
		return held // an idle pass: PostgreSQL would write a new version of the same row
	}
	if err := uc.store.SetCheckpoint(clamped); err != nil {
		p.log.Error("failed to persist checkpoint", "user_id", uc.id, "error", err.Error())
	}
	return held
}

// recordTick logs the summary of a tick that did something, and persists every one for the
// health page. A line for each idle tick would push all others out of a busy server's log. Only
// completed ticks reach here: every early return leaves the previous record so
// its age keeps growing, which is the outage signal. A failed write is logged,
// not returned — the tick's work is already done.
func (p *Poller) recordTick(uc userCtx, fetched int, res tickResult, checkpointHeld bool) {
	if res.processed+res.failed+res.rateLimited > 0 {
		p.log.Info(
			"user poll tick summary",
			"user_id", uc.id,
			"fetched", strconv.Itoa(fetched),
			"processed", strconv.Itoa(res.processed),
			"skipped_seen", strconv.Itoa(res.skippedSeen),
			"failed", strconv.Itoa(res.failed),
			"deferred_rate_limited", strconv.Itoa(res.rateLimited),
		)
	}
	if p.pollHook != nil {
		p.pollHook()
	}
	if err := uc.store.RecordPollTick(state.PollTick{
		AtUTC:          time.Now().UTC().Format(time.RFC3339),
		Fetched:        fetched,
		Processed:      res.processed,
		SkippedSeen:    res.skippedSeen,
		Failed:         res.failed,
		Deferred:       len(res.deferredIDs),
		RateLimited:    res.rateLimited > 0,
		CheckpointHeld: checkpointHeld,
	}); err != nil {
		p.log.Error("failed to record poll tick", "user_id", uc.id, "error", err.Error())
	}
}

// classifierErr marks an error returned by classifyWithRetry so tickMailbox's
// message loop (via shouldMarkProcessedOnError) can apply the classifier's own
// permanent/transient split (isPermanentClassifierError) rather than the
// blanket judgement below.
type classifierErr struct {
	err error
}

func (e *classifierErr) Error() string { return e.err.Error() }
func (e *classifierErr) Unwrap() error { return e.err }

// retryableErr marks a handleMessage failure that a LATER TICK MAY SUCCEED AT:
// an IMAP action that timed out or lost its connection, a state write that lost
// a lock race. The message is left unmarked and the poll checkpoint is held
// below it, so the next tick tries again.
//
// This exists because the opposite was the default. Every non-classifier error
// used to retire the message it belonged to — deliberately, to preserve the
// behaviour that predated classifier gating — which meant an IMAP reset while
// applying a keyword recorded the message as handled, advanced the checkpoint
// past it, and never applied the label. The message was classified correctly
// and the result was silently thrown away, which is the one thing this program
// exists to do.
//
// Not everything is retryable, and the default stays "retire": a rule
// referencing a folder that does not exist, or a malformed action, fails
// identically forever, and retrying it only holds the checkpoint back. Wrapping
// is therefore opt-in at the call site that knows the failure is an outage
// rather than a mistake. The attempt cap in tickMailbox is the backstop for
// getting that judgement wrong in the retryable direction.
type retryableErr struct {
	err error
}

func (e *retryableErr) Error() string { return e.err.Error() }
func (e *retryableErr) Unwrap() error { return e.err }

// shouldMarkProcessedOnError reports whether tickMailbox should mark a message
// processed after handleMessage returned err — that is, whether to RETIRE the
// message or leave it for a later tick.
//
//   - a classifier error retires only when permanent (bad input / AI credits
//     exhausted, per isPermanentClassifierError); a transient outage defers.
//   - a retryableErr (transient IMAP, transient state-store) always defers.
//   - anything else retires, because an unrecognised failure that repeats
//     forever must not hold the checkpoint forever.
//
// Deferral is not unbounded: tickMailbox counts attempts per message and retires
// one that has exhausted them, whatever this says.
func shouldMarkProcessedOnError(err error) bool {
	var cerr *classifierErr
	if errors.As(err, &cerr) {
		return isPermanentClassifierError(cerr.err)
	}
	// Retryable defers; everything else retires.
	var rerr *retryableErr
	return !errors.As(err, &rerr)
}

// maxDeferralAttempts caps how many consecutive ticks may defer one message
// before it is retired with a recorded failure.
//
// Deferring holds the poll checkpoint below the message, and every tick
// re-fetches the whole batch above it, so an unbounded deferral degrades from
// "retry" into "re-fetch this mailbox forever and never make progress". The cap
// converts a permanent failure that was mistaken for a transient one back into
// a retirement.
//
// 120 against the default 90-second scan interval is about three hours of
// retries. The asymmetry is deliberate: deferring costs one re-fetched batch
// per tick, while retiring too early permanently loses the label for mail that
// was classified correctly. Three hours rides out an IMAP server restart, a
// classifier model re-pull, or a network partition, and still stops a genuinely
// poisoned message from holding the checkpoint for a whole day.
const maxDeferralAttempts = 120

// maxDecisionDetailBytes bounds the Detail of a recorded Decision.
//
// Detail is an error string from anywhere in handleMessage — a classifier
// reply, an IMAP server's response, a rule action — none of which the message
// pipeline controls the size of. It lands in state.db and is served back
// through the decisions API, so an unbounded one is a row (and a response)
// sized by whatever a remote endpoint felt like returning. 4 KiB holds any
// diagnostic worth reading.
const maxDecisionDetailBytes = 4096

// clipDetail bounds an error string for storage as a Decision's Detail,
// stripping newlines and keeping the result valid UTF-8.
func clipDetail(s string) string {
	s = strings.TrimSpace(s)
	truncated := false
	if len(s) > maxDecisionDetailBytes {
		s = s[:maxDecisionDetailBytes]
		truncated = true
	}
	s = strings.ToValidUTF8(strings.NewReplacer("\n", " ", "\r", " ").Replace(s), "")
	if truncated {
		s += "...(truncated)"
	}
	return s
}

// processorErrorKind classifies a handleMessage error into a bounded constant
// for instance-wide logs without echoing user-defined keywords, folder names,
// rule names, or remote server replies. Detailed error text stays in the
// owning user's private Decision record.
func processorErrorKind(err error) string {
	if err == nil {
		return ""
	}
	var cerr *classifierErr
	if errors.As(err, &cerr) {
		if isPermanentClassifierError(cerr.err) {
			return "classifier_permanent_error"
		}
		return "classifier_transient_error"
	}
	var encErr *incomingEncryptionErr
	if errors.As(err, &encErr) {
		if errors.Is(err, errIncomingPermanent) {
			return "incoming_encryption_permanent_error"
		}
		return "incoming_encryption_transient_error"
	}
	var rerr *retryableErr
	if errors.As(err, &rerr) {
		if kind := imapadapter.ErrorKind(rerr.err); kind != "imap_error" {
			return kind
		}
		return "retryable_error"
	}
	return imapadapter.ErrorKind(err)
}

// recordMessageFailure is what tickMailbox's message loop runs on every
// handleMessage failure: it logs the failure and records it as a "failed"
// Decision, retiring the message (marking it processed) only when retire says
// so. A deferred message is deliberately left unmarked so it retries next poll
// tick — which also requires tickMailbox to hold the poll checkpoint below it, or
// the retry cannot happen at all.
//
// retire is passed in rather than re-derived from err. tickMailbox has to make the
// same call to decide the checkpoint, and it also applies the deferral attempt
// cap, which err alone cannot express: a message given up on after 40 attempts
// carries an error that still looks perfectly transient.
//
// A retired message reaches this exactly once, so its Decision and its push
// notification are unconditional. A DEFERRED one reaches it on every tick
// until the outage clears, so both are gated on not having been reported
// already — the audit log is per message, not per attempt, and a user gets one
// notification for one email.
func (p *Poller) recordMessageFailure(store *state.Store, userID string, uc userCtx, msg imapadapter.Message, err error, retire bool) {
	p.log.Error("message processing failed", "user_id", userID, "message_id", msg.ID, "error_kind", processorErrorKind(err))
	decision := state.Decision{
		MessageID: msg.ID,
		Sender:    msg.Sender,
		SentTo:    msg.SentTo,
		Subject:   msg.Subject,
		Status:    "failed",
		Detail:    clipDetail(err.Error()),
	}
	// Both writes together when the message is being retired, so a failure
	// cannot leave it retired-but-unrecorded — see RecordProcessedDecision.
	// A deferred message records the decision only: it is deliberately left
	// unmarked so the next tick retries it.
	var writeErr error
	pending := pendingFor(uc, msg, "", nil)
	if retire {
		writeErr = store.RecordProcessedDecisionNotifying(uc.claim, decision, pending)
	} else {
		p.log.Info("transient failure; leaving message unmarked so it is retried next poll tick", "user_id", userID, "message_id", msg.ID)
		// Record and notify ONCE per message, not once per attempt. A deferred
		// message really does come back every tick (the checkpoint is held
		// below it), so an unconditional write here would append an audit row
		// and push a notification every ~90 seconds for the whole length of a
		// classifier outage, multiplied by every affected message. "I don't
		// know" counts as reported: duplicating on an unreadable audit log is
		// the unbounded direction, and the failure is logged at Error above
		// regardless.
		reported, readErr := store.HasDecisionWithStatus(msg.ID, "failed")
		if readErr != nil {
			p.log.Error("cannot determine whether this failure was already recorded; not repeating it",
				"user_id", userID, "message_id", msg.ID, "error", readErr.Error())
		}
		if reported || readErr != nil {
			return
		}
		writeErr = store.AddDecisionNotifying(uc.claim, decision, pending)
	}
	if errors.Is(writeErr, state.ErrLeaseLost) {
		return // another host took the message over; it reports the outcome
	}
	// This is already the failure path, so there is nothing above to abort;
	// logged rather than swallowed because a dropped write here means the
	// audit log is missing a message the poller reports as handled.
	if writeErr != nil {
		p.log.Error("failed to record message failure", "user_id", userID, "message_id", msg.ID, "error", writeErr.Error())
	}
	p.notify(uc, pending, msg, "", nil)
}

// sendRejectionNotice matches mailmsg.SMTPDeliver's signature. A
// package-level var — rather than calling mailmsg.SMTPDeliver directly — so
// tests can substitute a fake SMTP sender and verify the reject-and-notify
// path without standing up a live SMTP server, the same test-seam idiom
// mailmsg.MaxInboundMessageBytes uses for the size cap itself.
var sendRejectionNotice = mailmsg.SMTPDeliver

// rejectOversizedMessage is handleMessage's branch for a message ListUnreadInbox
// flagged as TooLarge. Instead of the normal rule/classify/label pipeline (which
// has no content to act on — Body was deliberately left empty), it best-effort
// emails a rejection notice to the account's own address, records a distinct
// "rejected_too_large" Decision, and marks the message processed so it is not
// retried every tick. A failed notice is folded into the Decision's Detail but
// never blocks either step: an SMTP misconfiguration must not leave the same
// oversized message retried forever.
func (p *Poller) rejectOversizedMessage(uc userCtx, msg imapadapter.Message) error {
	detail := fmt.Sprintf("message from %q exceeded the %d MiB inbound size limit and was not processed", msg.Sender, mailmsg.MaxInboundMessageBytes/(1<<20))
	if err := p.notifyMessageTooLarge(uc, msg); err != nil {
		p.log.Error("failed to send too-large rejection notice", "user_id", uc.id, "message_id", msg.ID, "error_kind", mailmsg.SMTPErrorKind(err))
		detail += "; rejection notice could not be sent: " + err.Error()
	}
	return uc.record(state.Decision{
		MessageID: msg.ID,
		Sender:    msg.Sender,
		SentTo:    msg.SentTo,
		Subject:   msg.Subject,
		Status:    "rejected_too_large",
		Detail:    detail,
	})
}

// notifyMessageTooLarge emails a rejection notice to the mailbox owner's own
// address — the IMAP username, the same convention api.handleMailSend uses for
// accountAddr — via the poller's per-user IMAP/SMTP config and the mailmsg SMTP
// helpers. The notice carries only the sender and subject the rejected message
// already exposed in its IMAP overview, plus the size limit: never the message's
// own content, which this server never read into memory.
func (p *Poller) notifyMessageTooLarge(uc userCtx, msg imapadapter.Message) error {
	if p.users != nil {
		u, err := p.users.Get(uc.id)
		if err != nil {
			return err
		}
		if u.NativeMailboxIssuer != "" || u.NativeMailboxSource != "" {
			return errors.New("native outgoing relay is not configured")
		}
	}
	payload, exists, err := mailmsg.ReadIMAPConfigPayload(p.userIMAPConfigPath(uc.id), p.imapKeyPath)
	if err != nil {
		return fmt.Errorf("read imap config: %w", err)
	}
	if !exists {
		return errors.New("no imap configuration on file for this account")
	}
	accountAddr := mailmsg.SanitizeHeaderValue(payload.Username)
	if accountAddr == "" {
		return errors.New("imap username is required to notify the account")
	}
	smtpHost, smtpPort, addr, err := mailmsg.ResolveSMTPTarget(payload)
	if err != nil {
		return err
	}

	notice := mailmsg.Message{
		From:    accountAddr,
		To:      []string{accountAddr},
		Subject: "Message rejected: too large to process",
		Body: fmt.Sprintf(
			"An incoming message was rejected because it exceeded the %d MiB size limit this server enforces, and was not read, classified, or filtered.\n\n"+
				"From: %s\nSubject: %s\n\n"+
				"The message itself was left on the server exactly as delivered — check your mailbox directly to read it — but no label or rule was applied to it.",
			mailmsg.MaxInboundMessageBytes/(1<<20), msg.Sender, msg.Subject,
		),
		Mode: "plain",
	}.Build()

	return sendRejectionNotice(smtpHost, smtpPort, addr, payload.Username, payload.Password, accountAddr, []string{accountAddr}, notice)
}

func (p *Poller) reloadConfigIfNeeded() {
	p.cfgMu.RLock()
	path := p.cfgPath
	previous := p.cfgStamp
	prevGen := p.cfgGen
	p.cfgMu.RUnlock()
	if strings.TrimSpace(path) == "" {
		return
	}
	stamp := configStampOf(context.Background(), path)
	if stamp.table && previous.table && stamp.revision < previous.revision {
		return
	}
	next, err := config.Load(path)
	if err != nil {
		p.log.Error("failed to reload config for poll tick", "error", err.Error())
		return
	}
	p.cfgMu.Lock()
	if p.cfgPath != path || p.cfgGen != prevGen || p.cfgStamp != previous {
		p.cfgMu.Unlock()
		return
	}
	if !p.commitConfigLocked(next) {
		p.cfgMu.Unlock()
		return
	}
	if stamp.ok {
		p.cfgStamp = stamp
	}
	p.cfgMu.Unlock()
	p.notifyConfigUpdated()
}

// reloadConfigIfChanged reloads cfgPath only when its table revision or file
// identity changed since startup or the last reload. Rechecks the observed
// revision/generation under cfgMu before committing so concurrent reloads can
// never reinstall older settings. Read/parse failures keep the current config.
func (p *Poller) reloadConfigIfChanged(ctx context.Context) {
	p.cfgMu.RLock()
	path := p.cfgPath
	previous := p.cfgStamp
	prevGen := p.cfgGen
	p.cfgMu.RUnlock()
	if path == "" || ctx.Err() != nil {
		return
	}
	stamp := configStampOf(ctx, path)
	if !stamp.ok || stamp == previous {
		return
	}
	if stamp.table && previous.table && stamp.revision <= previous.revision {
		return
	}
	next, err := config.LoadContext(ctx, path)
	if err != nil {
		if p.log != nil {
			p.log.Error("config.yaml changed but could not be read; keeping the settings in use", "error", err.Error())
		}
		return
	}
	p.cfgMu.Lock()
	if p.cfgPath != path || p.cfgGen != prevGen || p.cfgStamp != previous {
		p.cfgMu.Unlock()
		return
	}
	if next.Timezone == "" {
		next.Timezone = p.cfg.Timezone
	}
	if len(next.Labels.Allowlist) == 0 {
		next.Labels.Allowlist = p.cfg.Labels.Allowlist
	}
	if !p.commitConfigLocked(next) {
		p.cfgMu.Unlock()
		return
	}
	p.cfgStamp = stamp
	p.cfgMu.Unlock()
	p.notifyConfigUpdated()
}

func (p *Poller) handleMessage(ctx context.Context, uc userCtx, msg imapadapter.Message) error {
	if msg.Lost {
		return imapadapter.ErrBodyLost
	}
	if msg.ParseError {
		return imapadapter.ErrMalformedMIME
	}
	// Sorted at import: record that verdict, notify once, and run nothing again.
	if mail, ok := uc.mail.(importVerdicts); ok {
		id, _ := strconv.ParseInt(strings.TrimSpace(msg.ID), 10, 64)
		v, found, err := mail.ImportVerdict(ctx, id)
		if err != nil {
			return &retryableErr{err: err}
		}
		if found {
			return p.recordImportVerdict(ctx, uc, mail, v, &msg, true)
		}
	}
	if uc.encryptIncoming && !msg.PGPEncrypted && !msg.TooLarge {
		if err := p.encryptIncomingMessage(ctx, uc, msg); err != nil {
			return &incomingEncryptionErr{err}
		}
		return nil
	}
	// A message ListUnreadInbox flagged as too large to safely fetch (see
	// imapadapter.Message.TooLarge and mailmsg.MaxInboundMessageBytes) skips
	// every ordinary step below — rule matching, classification, labeling —
	// none of which have real content to act on anyway, since Body was
	// deliberately left empty rather than populated with an oversized read.
	if msg.TooLarge {
		return p.rejectOversizedMessage(uc, msg)
	}

	cfg := p.currentConfig()

	uid, _ := strconv.Atoi(strings.TrimSpace(msg.ID))
	if stopped, err := p.applyFilterRules(ctx, uc, msg, uid); stopped || err != nil {
		return err
	}

	if !uc.autoLabelEnabled {
		return p.tagWithFallbackLabel(ctx, uc, cfg, msg, "automatic keyword labeling disabled")
	}

	// A PGP-encrypted message carries no body to classify. GetEmails only sets
	// PGPEncryptedPayload *because* the parse produced no text (imap
	// client.go's `if body == ""` guard) — goimap cannot render
	// multipart/encrypted — and the poller never decrypts. Sending it to the
	// classifier anyway spends an Ollama call on an empty body and hands the
	// model the sender plus, for third-party PGP/MIME that does not use
	// protected headers, the real subject in the clear. Nothing useful comes
	// back for that: the model answers off metadata alone or answers nothing,
	// and the "no known label returned" path below retires the message
	// unlabeled.
	//
	// Tagging the fallback label instead of leaving it unlabeled is
	// deliberate. Mail stranded in the Uncategorized tab reads as vanished
	// rather than sorted (see disabledLabelingFallback), and a growing pile of
	// permanently-unlabeled mail is itself a statement about which messages
	// matter.
	//
	// Do NOT "improve" this with an `Encrypted` keyword. IMAP keywords are
	// stored on the mail server in the clear, so that keyword would hand
	// whoever runs that server a precise index of which messages are worth
	// attacking — the exact adversary client-protected custody exists to
	// defend against — while looking to the user like a security feature. It
	// would break the published contract in both directions at once: keywords
	// are a sorting hint and never a security boundary (README.md, SECURITY.md),
	// so such a keyword would be simultaneously not trustworthy enough to rely
	// on and harmful merely by existing. The reader's encryption column is
	// derived from the message bytes at render time and stores nothing.
	if msg.PGPEncrypted {
		return p.tagWithFallbackLabel(ctx, uc, cfg, msg, "message is encrypted; no readable content to classify")
	}

	presorted, allowlist, presortNote := presort(uc, msg, uid)
	guess := p.guess(uc, msg, allowlist)
	if presorted != "" {
		if err := p.tagWithLabel(ctx, uc, msg, presorted, "sender is a contact"); err != nil {
			return err
		}
		p.rememberPrediction(uc, msg, guess, presorted)
		return nil
	}

	detail := "label applied successfully" + presortNote
	var selected string
	if guess.confident(p.embedMin) {
		// The embedding sorter is sure enough: no LLM call, no rate budget
		// spent (tickMailbox's pre-check made the same decision). It saw the same
		// redacted, clamped text the LLM would have.
		selected = guess.label
		detail = fmt.Sprintf("label applied by the embedding sorter (confidence %.2f)", guess.conf) + presortNote
		p.log.Info("classification result", "user_id", uc.id, "message_id", msg.ID, "engine", "embedding",
			"confidence", strconv.FormatFloat(guess.conf, 'f', 2, 64))
	} else {

		label, err := p.classifyMessage(ctx, uc, msg, allowlist)
		if err != nil {
			return err
		}
		if !p.mayAct(uc.id) { // the model can take minutes
			return errMayNotAct
		}
		// No sender, subject, or user-defined label names. This logger writes
		// to the instance-wide stderr log that GET /api/logs serves to ANY
		// admin. Sender, subject, and label are recorded in the user's own
		// state.Decision row; message_id joins the two when debugging.
		p.log.Info("classification result", "user_id", uc.id, "message_id", msg.ID, "engine", "llm")
		selected = classifier.SelectLabelFromText(allowlist, label)
		if selected == "" {
			p.log.Info("classification skipped", "user_id", uc.id, "message_id", msg.ID, "reason", "no known label returned", "allowlist_count", strconv.Itoa(len(allowlist)))
			if err := p.recordNotifying(uc, state.Decision{
				MessageID: msg.ID,
				Sender:    msg.Sender,
				SentTo:    msg.SentTo,
				Subject:   msg.Subject,
				Status:    "skipped",
				Detail:    "no known label returned",
			}, msg, "", nil); err != nil {
				return &retryableErr{err: err}
			}
			return nil
		}
	}
	keywords := keywordsForSelectedLabel(selected, uc.keywordMappings)
	p.log.Info(
		"applying label",
		"user_id", uc.id,
		"message_id", msg.ID,
	)
	// The core promise of the product, and the one failure that used to be
	// discarded silently: applyKeywordsWithRetry has already exhausted its own
	// retries, so reaching here means the IMAP session is genuinely unwell.
	// Retiring the message would record a correct classification whose label
	// was never written and never will be.
	if err := applyKeywordsWithRetry(ctx, uc.mail, msg.ID, keywords); err != nil {
		p.log.Error("label apply failed", "user_id", uc.id, "message_id", msg.ID, "error_kind", imapadapter.ErrorKind(err))
		return &retryableErr{err: err}
	}
	p.log.Info("label applied", "user_id", uc.id, "message_id", msg.ID)
	if err := p.recordNotifying(uc, state.Decision{
		MessageID: msg.ID,
		Sender:    msg.Sender,
		SentTo:    msg.SentTo,
		Subject:   msg.Subject,
		Label:     selected,
		Status:    "applied",
		Detail:    detail,
	}, msg, selected, keywords); err != nil {
		return &retryableErr{err: err}
	}
	p.rememberPrediction(uc, msg, guess, selected)
	return nil
}

// applyFilterRules runs the user's filter rules before classification and
// reports whether a "stop" rule retired the message, mirroring Sieve's
// delivery-time semantics and avoiding an Ollama call on mail a rule deletes.
// Rule matching never leaves the system, so it sees the unredacted message.
func (p *Poller) applyFilterRules(ctx context.Context, uc userCtx, msg imapadapter.Message, uid int) (stopped bool, err error) {
	ruleInput := rules.EvalInput{
		UID:       uid,
		MessageID: msg.ID,
		From:      msg.Sender,
		To:        msg.SentTo,
		CC:        msg.CC,
		BCC:       msg.BCC,
		Subject:   msg.Subject,
		Body:      msg.Body,
		Keywords:  msg.Keywords,
		Folder:    "INBOX",
		Headers:   uc.headers[uid],
		Encrypted: msg.PGPEncrypted,
	}
	outcome := rules.Evaluate(ctx, ruleInput, uc.rules)
	if len(outcome.Matched) == 0 {
		return false, nil
	}
	results := rules.ApplyOutcome(ctx, uc.mail, "INBOX", ruleInput, outcome)
	detail := "rule(s) applied: " + strings.Join(outcome.Matched, ", ")
	var failures []string
	for _, r := range results {
		if r.Err == nil {
			continue
		}
		p.log.Error(
			"rule action failed",
			"user_id", uc.id,
			"message_id", msg.ID,
			"count", strconv.Itoa(len(outcome.Matched)),
			"action", r.Action.Type,
			"error_kind", imapadapter.ErrorKind(r.Err),
		)
		failures = append(failures, fmt.Sprintf("%s: %s", r.Action.Type, r.Err.Error()))
	}
	// A failed action did not happen, so nothing is recorded. Retryable: the
	// common cause is an outage, a permanent one (a missing folder) is retired
	// by the deferral cap, and retrying is safe because every action is
	// idempotent in effect or terminal on the UID.
	if len(failures) > 0 {
		return false, &retryableErr{err: fmt.Errorf(
			"%s; %d action(s) failed: %s", detail, len(failures), strings.Join(failures, "; "))}
	}
	decision := state.Decision{
		MessageID: msg.ID,
		Sender:    msg.Sender,
		SentTo:    msg.SentTo,
		Subject:   msg.Subject,
		Status:    "applied",
		Detail:    detail,
	}
	// Without "stop" the message carries on to classification, which retires
	// it, so only the decision is recorded here. A failed write is retryable:
	// the actions happened and only the bookkeeping lost a lock race.
	if !outcome.Stopped {
		if err := uc.store.AddDecisionUnder(uc.claim, decision); err != nil {
			return false, &retryableErr{err: err}
		}
		return false, nil
	}
	if err := p.recordNotifying(uc, decision, msg, "", nil); err != nil {
		return false, &retryableErr{err: err}
	}
	return true, nil
}

func (p *Poller) maybeSendPushNotification(uc userCtx, msg imapadapter.Message, selectedLabel string, messageKeywords []string) {
	p.webPushTo(uc, msg, selectedLabel, messageKeywords, pushTo{})
}

// errMayNotAct leaves a message for a later tick, uncounted: its owner may not be served now.
var errMayNotAct = errors.New("the account is paused or ended")

// mayAct reports whether background work may still act for userID: not once they are paused
// (users.User.Paused) or their access ended, nor while that cannot be read. Asked right
// before each step that works on their mail or sends something, since one tick can take
// minutes. Storing mail that was accepted earlier never asks.
func (p *Poller) mayAct(userID string) bool {
	if p.users == nil {
		return true
	}
	u, err := p.users.Get(userID)
	if err != nil {
		p.log.Error("cannot check an account before acting for it", "user_id", userID, "error", err.Error())
		return false
	}
	return u.Active && !u.Paused
}

// errNotifyLater leaves a notification open: its recipient is refused now, but not for good.
var errNotifyLater = errors.New("the recipient may not be notified now")

// mayNotify reports whether uc's person may be told about mail now. Somebody deactivated or
// removed never hears of it. An organisation that is not served, or whose status is too old
// or unreadable, may be back before the notification stops being timely: an error.
func (p *Poller) mayNotify(uc userCtx) (bool, error) {
	if p.users == nil {
		return true, nil
	}
	u, err := p.users.Get(uc.id)
	if errors.Is(err, users.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		p.log.Error("cannot check a notification's recipient", "user_id", uc.id, "error", err.Error())
		return false, err
	}
	if !u.Active {
		return false, nil
	}
	if u.Paused {
		return false, errNotifyLater
	}
	if p.orgGate == nil {
		return true, nil
	}
	switch err = p.orgGate.Serve(p.lifetimeCtx(), u.OrgID); {
	case err == nil:
		return true, nil
	case errors.Is(err, tenancy.ErrNotServed): // tenancy.ErrStale included
		return false, errNotifyLater
	}
	p.log.Error("cannot check a notification's organisation", "user_id", uc.id, "error", "organisation cache unreadable")
	return false, err
}

// keepNotifying asks mayNotify before each destination, besides keep.
func (p *Poller) keepNotifying(uc userCtx, keep func() bool) func() bool {
	return func() bool {
		if keep != nil && !keep() {
			return false
		}
		ok, err := p.mayNotify(uc)
		return ok && err == nil
	}
}

// pushTo narrows one channel's send of a pending notification (sendPending);
// the zero value sends once to every destination.
type pushTo struct {
	only  []string    // the destinations still open; nil is every one
	keep  func() bool // asked between destinations: false stops, leaving the rest open
	since time.Time   // a repeat (state.PendingNotification.Since)
}

// webPushTo sends msg's web push to the user's subscriptions named in to.only
// (WebPushKey), or to every one when it is nil, and returns the keys still
// to reach: empty when nothing is left (sent, gone, or nothing to send), nil
// when the subscriptions could not be listed (every one is still open).
func (p *Poller) webPushTo(uc userCtx, msg imapadapter.Message, selectedLabel string, messageKeywords []string, to pushTo) []string {
	done := []string{}
	cfg := p.currentConfig()
	if !shouldSendNotification(uc.settings, selectedLabel, messageKeywords) {
		p.log.Info(
			"new-email push notification skipped",
			"reason", "notification mode/keywords did not match",
			"user_id", uc.id,
			"message_id", msg.ID,
			"mode", strings.ToLower(strings.TrimSpace(uc.settings.Mode)),
		)
		return done
	}

	if ok, err := p.mayNotify(uc); err != nil {
		return nil
	} else if !ok {
		return done
	}
	subs, err := uc.primaryStore().LiveNotificationSubscriptions(p.orgGate != nil, time.Now())
	if err != nil {
		p.log.Error("failed to list notification subscriptions", "user_id", uc.id, "error", err.Error())
		return nil
	}
	if to.only != nil {
		subs = slices.DeleteFunc(subs, func(sub state.NotificationSubscription) bool {
			return !slices.Contains(to.only, WebPushKey(sub.Endpoint))
		})
	}
	if len(subs) == 0 {
		p.log.Info(
			"new-email push notification skipped",
			"reason", "no active push subscriptions",
			"user_id", uc.id,
			"message_id", msg.ID,
		)
		return done
	}
	keys := make([]string, 0, len(subs))
	for _, sub := range subs {
		keys = append(keys, WebPushKey(sub.Endpoint))
	}

	privateKeyPath := strings.TrimSpace(cfg.Notifications.PrivateKeyPath)
	publicKey := strings.TrimSpace(cfg.Notifications.PublicKey)
	if privateKeyPath == "" || publicKey == "" {
		p.log.Error("notifications enabled but vapid key material missing")
		return keys
	}

	// Web push payloads are encrypted to the browser's own subscription keys
	// (RFC 8291), so unlike the native relay path the push service sees only
	// ciphertext and there is no third-party disclosure here. The
	// ContentPreview setting is still honored, because a user who asked not
	// to see senders and subjects in notifications means on their lock
	// screen too, not just in transit.
	title := "New Email"
	body := "You have a new email."
	if uc.settings.ContentPreview {
		body = buildNotificationBody(msg)
	}

	// Deep-link straight to the email that triggered the notification
	// instead of the generic inbox view, so tapping the notification opens
	// the message rather than dropping the user on whatever tab happens to
	// be active.
	linkParams := url.Values{}
	reference := imapadapter.MessageReference(uc.mail, strings.TrimSpace(msg.ID))
	if reference == "" {
		p.log.Error("cannot create message notification reference", "user_id", uc.id)
		return done
	}
	linkParams.Set("message", reference)
	if tab := strings.TrimSpace(selectedLabel); tab != "" {
		linkParams.Set("tab", tab)
	}

	payload := map[string]any{
		"title": title,
		"body":  body,
		"url":   "/read?" + linkParams.Encode(),
		"tag":   fmt.Sprintf("kypost-email-%s", reference),
	}
	if uc.mailbox != "" {
		payload["mailbox"] = uc.mailbox
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		p.log.Error("failed to marshal notification payload", "error", err.Error())
		return done
	}

	outcome, err := SendWebPushTo(p.lifetimeCtx(), uc.primaryStore(), subs, publicKey, privateKeyPath, 300, payloadBytes, p.keepNotifying(uc, to.keep))
	if err != nil {
		p.log.Error("failed to load notification private key", "error", err.Error())
		return keys
	}

	p.log.Info(
		"new-email push notification attempt",
		"user_id", uc.id,
		"message_id", msg.ID,
		"subscriptions", strconv.Itoa(outcome.Subscriptions),
		"sent", strconv.Itoa(outcome.Sent),
		"failed", strconv.Itoa(outcome.Failed),
		"removed_stale", strconv.Itoa(outcome.Removed),
	)
	if outcome.Open == nil {
		return done
	}
	return outcome.Open
}

func (p *Poller) maybeSendNativePushNotification(uc userCtx, msg imapadapter.Message, selectedLabel string, messageKeywords []string) {
	p.nativePushTo(uc, msg, selectedLabel, messageKeywords, pushTo{})
}

// nativePushTo is webPushTo for the native channel: the devices named in
// to.only (device ID), or every one when it is nil.
func (p *Poller) nativePushTo(uc userCtx, msg imapadapter.Message, selectedLabel string, messageKeywords []string, to pushTo) []string {
	done := []string{}
	if !shouldSendNotification(uc.settings, selectedLabel, messageKeywords) {
		return done
	}

	if ok, err := p.mayNotify(uc); err != nil {
		return nil
	} else if !ok {
		return done
	}
	devices, err := uc.primaryStore().ListNativeDevicesStrict()
	if err != nil {
		p.log.Error("failed to list native devices", "user_id", uc.id, "error", err.Error())
		return nil
	}
	if p.orgGate != nil { // one past its sign-in is refused, so it hears nothing either
		now := time.Now().Unix()
		devices = slices.DeleteFunc(devices, func(d state.NativeDevice) bool {
			end, _, ok := state.HostedNativeDeviceBounds(d)
			return !ok || now >= end
		})
	}
	if to.only != nil {
		devices = slices.DeleteFunc(devices, func(d state.NativeDevice) bool { return !slices.Contains(to.only, strings.TrimSpace(d.DeviceID)) })
	}
	if len(devices) == 0 {
		return done
	}

	includeContent := nativePushIncludesContent(uc.settings, msg)
	title, body := buildNativeNotificationText(msg, includeContent)
	// Translate only this new payload; persisted pull history retains its old IDs.
	wireMessage := msg
	wireMessage.ID = imapadapter.MessageReference(uc.mail, strings.TrimSpace(msg.ID))
	if wireMessage.ID == "" {
		p.log.Error("cannot create native message notification reference", "user_id", uc.id)
		return done
	}
	data := buildNativePushData(wireMessage, messageKeywords, title, body, includeContent)
	if uc.mailbox != "" {
		data["mailbox"] = uc.mailbox
	}

	// title/body are duplicated into data so a mobile client that renders its
	// own notification from the data payload shows the sender and subject
	// instead of a generic fallback.
	notification := NativePushMessage{Title: title, Body: body, Data: data, Org: uc.kycalOrg, Since: to.since, Keep: p.keepNotifying(uc, to.keep)}

	outcome, err := SendNativePushToDevices(p.lifetimeCtx(), p.nativePushDispatcher, p.health, uc.primaryStore(), devices, notification, func(device state.NativeDevice, platform string, sendErr error) {
		// This fires only after sendWithRetry has spent its attempts — transient
		// failures (relay unreachable, upstream 5xx, 429) are retried with backoff,
		// honouring the relay's Retry-After. What reaches here is a relay that stayed
		// down for the whole window, and the notification is dropped: the email still
		// syncs in-app, and health.RecordNativePushFailure surfaces the relay as
		// failing. Re-attempt ACROSS requests would be a queue, not a retry; see
		// sendWithRetry.
		p.log.Error(
			"native notification failed",
			"user_id", uc.id,
			"message_id", msg.ID,
			"device_id", strings.TrimSpace(device.DeviceID),
			"platform", platform,
			// "sent_via", not "sender": this names the delivery path, and
			// overloading "sender" — which everywhere else in this package means
			// an email's From address — is how a field that must never be logged
			// ends up looking like one that already is.
			"sent_via", "relay",
			"error", sendErr.Error(),
		)
	})

	// App Pull mode bypasses the relay and Firebase: queue the notification
	// server-side for the paired device to fetch over plain HTTP.
	if outcome.Queued {
		if err != nil {
			p.log.Error("failed to queue native pull notification", "user_id", uc.id, "message_id", msg.ID, "error", err.Error())
			return outcome.Open
		}
		p.log.Info("new-email native notification queued for pull", "user_id", uc.id, "message_id", msg.ID)
		return done
	}

	p.log.Info(
		"new-email native notification attempt",
		"user_id", uc.id,
		"message_id", msg.ID,
		"devices", strconv.Itoa(outcome.Devices),
		"sent", strconv.Itoa(outcome.Sent),
		"failed", strconv.Itoa(outcome.Failed),
		"removed_stale", strconv.Itoa(outcome.Removed),
	)
	if outcome.Open == nil {
		return done
	}
	return outcome.Open
}

func shouldSendNotification(settings config.UserNotificationSettings, selectedLabel string, messageKeywords []string) bool {
	mode := strings.ToLower(strings.TrimSpace(settings.Mode))
	switch mode {
	case "none", "":
		return false
	case "all":
		return true
	case "keywords":
		selected := strings.TrimSpace(selectedLabel)
		if selected != "" {
			messageKeywords = append([]string{selected}, messageKeywords...)
		}

		enabled := map[string]bool{}
		for _, keyword := range settings.Keywords {
			clean := strings.ToLower(strings.TrimSpace(keyword))
			if clean != "" {
				enabled[clean] = true
			}
		}
		if len(enabled) == 0 {
			return false
		}

		for _, keyword := range messageKeywords {
			key := strings.ToLower(strings.TrimSpace(keyword))
			if key != "" && enabled[key] {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func buildNotificationBody(msg imapadapter.Message) string {
	from := strings.TrimSpace(msg.Sender)
	subject := strings.TrimSpace(msg.Subject)
	if from == "" && subject == "" {
		return "You have a new email."
	}
	if from == "" {
		return fmt.Sprintf("Subject: %s", subject)
	}
	if subject == "" {
		return fmt.Sprintf("From: %s", from)
	}
	return fmt.Sprintf("From %s: %s", from, subject)
}

// nativePushIncludesContent decides whether a native push may carry the
// message's sender and subject.
//
// ContentPreview is the user's setting, but an encrypted message overrides it.
// The outer subject is the KyPost placeholder only for KyPost-to-KyPost mail;
// third-party PGP/MIME that does not use protected headers leaves the real
// subject in the clear, and this path is cleartext to the relay Worker and to
// FCM/APNs. Shipping the subject of an end-to-end encrypted message through
// Google or Apple undoes the point of having encrypted it, and the user cannot
// see it happening, so it is not theirs to opt into by accident.
//
// Web push is deliberately not held to this: RFC 8291 encrypts that payload to
// the browser's own subscription keys, so there is no third party to withhold
// it from and ContentPreview stays the user's call there.
func nativePushIncludesContent(settings config.UserNotificationSettings, msg imapadapter.Message) bool {
	return settings.ContentPreview && !msg.PGPEncrypted
}

// buildNativeNotificationText renders a mobile push. With includeContent it
// reads as a mail app's does — sender as the title, subject as the body.
// Without it the notification is generic and carries no message metadata.
//
// includeContent is off unless the user turned on
// UserNotificationSettings.ContentPreview, because a native push goes backend ->
// relay Worker -> FCM/APNs, in cleartext to every hop.
func buildNativeNotificationText(msg imapadapter.Message, includeContent bool) (title, body string) {
	if !includeContent {
		return brand.Name(), "You have a new email."
	}
	from := strings.TrimSpace(msg.Sender)
	subject := strings.TrimSpace(msg.Subject)
	title = from
	if title == "" {
		title = "New Email"
	}
	body = subject
	if body == "" {
		body = "You have a new email."
	}
	return title, body
}

// buildNativePushData builds the data payload accompanying a native push.
//
// Without includeContent it carries only the message id (so tapping the
// notification opens the right message once the app syncs over its own
// authenticated connection) and the deep link. No sender, no subject, no
// keywords — keywords leak the classification, which is itself a statement about
// the message.
//
// The sender appears under both "sender" and "senderName", the subject under
// both "subject" and "emailSubject": the mobile client reads
// senderName/emailSubject on the FCM path and falls back to sender/subject on
// App Pull, so removing either pair breaks one of them.
func buildNativePushData(msg imapadapter.Message, messageKeywords []string, title, body string, includeContent bool) map[string]string {
	data := map[string]string{
		"messageId": strings.TrimSpace(msg.ID),
		"url":       "/read",
	}
	if !includeContent {
		return data
	}
	data["sender"] = strings.TrimSpace(msg.Sender)
	data["subject"] = strings.TrimSpace(msg.Subject)
	data["senderName"] = strings.TrimSpace(msg.Sender)
	data["emailSubject"] = strings.TrimSpace(msg.Subject)
	data["Keywords"] = strings.Join(messageKeywords, ",")
	data["title"] = title
	data["body"] = body
	return data
}

func classifyWithRetry(ctx context.Context, c *classifier.HTTPClient, labels []string, sender, subject, body, tuning string) (string, error) {
	return retry.Loop(ctx, 3, func(attempt int) time.Duration {
		return classifyRetryInterval
	}, func(attempt int) (string, error, bool) {
		out, err := c.Classify(ctx, labels, sender, subject, body, tuning)
		if err == nil && out != "" {
			return out, nil, false
		}
		if err != nil && isPermanentClassifierError(err) {
			return "", err, false
		}
		if err == nil {
			// Classify returned no error but an empty label — treat as retryable.
			err = fmt.Errorf("classifier returned empty label")
		}
		return "", err, true
	})
}

func isPermanentClassifierError(err error) bool {
	if err == nil {
		return false
	}
	// The model gave a real answer that just isn't on the allowlist. Asking
	// the same question two more times, five seconds apart, is not going to
	// change that — and the caller handles it as a skip, not a failure.
	var noLabel *classifier.NoAllowedLabelError
	if errors.As(err, &noLabel) {
		return true
	}
	var status *classifier.StatusError
	if errors.As(err, &status) && status.StatusCode == http.StatusUnprocessableEntity {
		return true
	}
	// Out of AI credits will not recover on retry; stop hammering the classifier.
	return errors.Is(err, classifier.ErrCreditsExhausted)
}

// flagAICreditsExhausted persists the AI-credits flag, mirrors it onto the
// health status, and logs once on the false->true transition.
func (p *Poller) flagAICreditsExhausted() {
	now := time.Now().UTC().Format(time.RFC3339)
	newly, err := p.globalStore.SetAICreditsExhausted(now)
	if err != nil {
		p.log.Error("failed to persist ai credits exhausted flag", "error", err.Error())
	}
	p.health.SetAICreditsExhausted(now)
	if newly {
		p.log.Error("AI credits exhausted; email classification paused until credits reset",
			"detail", "classifier returned the weekly chat limit response")
	}
}

// clearAICreditsExhausted resets the AI-credits flag after a successful classify.
func (p *Poller) clearAICreditsExhausted() {
	if exhausted, _ := p.globalStore.AICreditsExhausted(); !exhausted {
		return
	}
	cleared, err := p.globalStore.ClearAICreditsExhausted()
	if err != nil {
		p.log.Error("failed to clear ai credits exhausted flag", "error", err.Error())
	}
	p.health.ClearAICreditsExhausted()
	if cleared {
		p.log.Info("AI credits restored; email classification resumed")
	}
}

func applyKeywordsWithRetry(ctx context.Context, c imapadapter.Client, messageID string, keywords []string) error {
	for _, keyword := range keywords {
		if err := applySingleKeywordWithRetry(ctx, c, messageID, keyword); err != nil {
			return err
		}
	}
	return nil
}

// maxClassifySenderRunes/maxClassifySubjectRunes bound the two header values
// that reach the classification prompt. Generous for real headers, and small
// enough that neither can push the instruction block out of the model's
// context window.
//
// maxClassifyBodyRunes is the same bound for the body, previously a raw
// byte slice. Runes so a multi-byte character is never split, and applied
// after redaction so a pattern straddling the cut is still matched.
const (
	maxClassifySenderRunes  = 256
	maxClassifySubjectRunes = 512
	maxClassifyBodyRunes    = 2000
)

// truncateRunes clips s to at most n runes, never splitting a character.
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// keywordRetryDelay is the wait between keyword-write attempts. A var rather
// than a const only so the full-tick tests, which deliberately fail this call,
// do not spend two 30-second sleeps per message proving it.
var keywordRetryDelay = 30 * time.Second

func applySingleKeywordWithRetry(ctx context.Context, c imapadapter.Client, messageID, keyword string) error {
	_, err := retry.Loop(ctx, 3, func(attempt int) time.Duration {
		return keywordRetryDelay
	}, func(attempt int) (struct{}, error, bool) {
		err := c.EnsureLabel(ctx, keyword)
		if err == nil {
			err = c.ApplyLabel(ctx, messageID, keyword)
		}
		if err == nil {
			return struct{}{}, nil, false
		}
		// A keyword the IMAP grammar cannot express fails the same way every
		// time, before any network I/O. Retrying it bought nothing and cost
		// two 30s sleeps per message inside the instance-wide tick semaphore,
		// stalling classification for every user. Config can hand us one:
		// mailbox names may contain spaces, keywords may not, and the label
		// allowlist is populated from mailbox names by the UI.
		if errors.Is(err, imapadapter.ErrUnsafeKeyword) {
			return struct{}{}, err, false
		}
		return struct{}{}, err, true
	})
	return err
}

// tagWithFallbackLabel retires a message with the account's fallback label,
// for the two non-failure skips: auto-labeling off, and an encrypted message
// with no readable body. Mail that already carries one of the account's
// labels keeps it: stacking the fallback on top would show it in two tabs.
func (p *Poller) tagWithFallbackLabel(ctx context.Context, uc userCtx, cfg config.Config, msg imapadapter.Message, reason string) error {
	label := existingLabel(msg.Keywords, uc.allowlist, uc.keywordMappings)
	if label == "" {
		label = ruleLabel(uc, msg, msgUID(msg))
	}
	if label == "" {
		label = disabledLabelingFallback(uc.allowlist)
	}
	return p.tagWithLabel(ctx, uc, msg, label, reason)
}

// sortsNothing puts KyPost's own notice about sent mail into the tab that opens first: no rule,
// contact or classifier decides on it. The API shows it there by its mark until this label is set.
func (uc *userCtx) sortsNothing() {
	uc.rules, uc.autoLabelEnabled, uc.ruleSort = nil, false, false
	uc.allowlist = uc.allowlist[:min(1, len(uc.allowlist))]
}

// existingLabel returns the first allowlisted label whose keywords msg already
// carries, or "" when it carries none.
func existingLabel(have, allowlist []string, mappings map[string][]string) string {
	for _, label := range allowlist {
		for _, keyword := range keywordsForSelectedLabel(label, mappings) {
			for _, h := range have {
				if strings.EqualFold(strings.TrimSpace(h), keyword) {
					return strings.TrimSpace(label)
				}
			}
		}
	}
	return ""
}

// tagWithLabel retires a message the classifier is not going to be asked
// about: it applies defaultLabel, records the decision with reason as its
// Detail, and notifies. Every classifier-free path goes through it, so they
// cannot drift apart in what they write to the mailbox or the decision log.
func (p *Poller) tagWithLabel(ctx context.Context, uc userCtx, msg imapadapter.Message, defaultLabel, reason string) error {
	keywords := keywordsForSelectedLabel(defaultLabel, uc.keywordMappings)
	p.log.Info(
		"classification skipped; tagging label",
		"user_id", uc.id,
		"message_id", msg.ID,
		"reason", reason,
	)
	if err := applyKeywordsWithRetry(ctx, uc.mail, msg.ID, keywords); err != nil {
		p.log.Error("label apply failed", "user_id", uc.id, "message_id", msg.ID, "error_kind", imapadapter.ErrorKind(err))
		return &retryableErr{err: err}
	}
	if err := p.recordNotifying(uc, state.Decision{
		MessageID: msg.ID,
		Sender:    msg.Sender,
		SentTo:    msg.SentTo,
		Subject:   msg.Subject,
		Label:     defaultLabel,
		Status:    "applied",
		Detail:    reason + "; tagged " + defaultLabel,
	}, msg, defaultLabel, keywords); err != nil {
		return &retryableErr{err: err}
	}
	return nil
}

// disabledLabelingFallback picks the label applied when auto-labeling is off.
// "Primary" is preferred for backward compatibility, but it only matches a tab
// the frontend shows by default (server.go's bucket()/firstMatchingKeyword,
// ReadPage.tsx's tabs[0]) when it is genuinely one of the account's configured
// labels. Otherwise falling back to the literal string strands mail in the
// Uncategorized tab, which looks like mail vanishing rather than being sorted.
func disabledLabelingFallback(allowlist []string) string {
	for _, label := range allowlist {
		if strings.EqualFold(strings.TrimSpace(label), "Primary") {
			return strings.TrimSpace(label)
		}
	}
	if len(allowlist) > 0 {
		return strings.TrimSpace(allowlist[0])
	}
	return "Primary"
}

func keywordsForSelectedLabel(label string, mappings map[string][]string) []string {
	base := strings.TrimSpace(label)
	if base == "" {
		return []string{}
	}

	out := []string{base}
	for mappedLabel, mappedKeywords := range mappings {
		if !strings.EqualFold(strings.TrimSpace(mappedLabel), base) {
			continue
		}
		for _, keyword := range mappedKeywords {
			if cleaned := strings.TrimSpace(keyword); cleaned != "" {
				out = append(out, cleaned)
			}
		}
		break
	}

	seen := map[string]bool{}
	unique := make([]string, 0, len(out))
	for _, keyword := range out {
		key := strings.ToLower(strings.TrimSpace(keyword))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, strings.TrimSpace(keyword))
	}
	return unique
}

// allowByRate applies the global rate-limit policy as an independent budget
// per user, so one busy mailbox cannot starve the others.
func (p *Poller) allowByRate(userID string) bool {
	p.userMu.Lock()
	defer p.userMu.Unlock()
	cfg := p.currentConfig()
	now := time.Now()
	minuteCutoff := now.Add(-1 * time.Minute)
	hourCutoff := now.Add(-1 * time.Hour)
	window := p.rate[userID]
	trimmed := make([]time.Time, 0, len(window))
	for _, t := range window {
		if t.After(hourCutoff) {
			trimmed = append(trimmed, t)
		}
	}
	minuteCount := 0
	for _, t := range trimmed {
		if t.After(minuteCutoff) {
			minuteCount++
		}
	}
	if minuteCount >= cfg.RateLimits.PerMinute || len(trimmed) >= cfg.RateLimits.PerHour {
		p.rate[userID] = trimmed
		return false
	}
	p.rate[userID] = append(trimmed, now)
	return true
}

func (p *Poller) classifyMessage(ctx context.Context, uc userCtx, msg imapadapter.Message, allowlist []string) (string, error) {
	// One redaction engine, applied to everything that reaches the model.
	//
	// It used to run on the body alone, so the shipped default pattern set —
	// which leads with an email pattern — masked every address INSIDE the body
	// while the From line above it carried the real one, and an SSN or card
	// number in a Subject went through untouched. AGENTS.md and README.md both
	// describe masking "sender, subject, and body"; this is the third of it that
	// was missing, and it matters most where the classifier endpoint is remote,
	// since ValidateBaseURL accepts any https host and the request carries a
	// bearer key.
	//
	// Redact BEFORE truncating: cutting first leaves a pattern that straddles
	// the boundary unmatched, so its surviving prefix is sent in the clear.
	// Rune-wise for the body too, so a multi-byte character is never split.
	red := p.currentRedaction()
	redacted := truncateRunes(red.Apply(strings.TrimSpace(msg.Body)), maxClassifyBodyRunes)

	// Clamp the headers too. The prompt builder puts the instruction block, the
	// nonced fence and the tuning document BEFORE the email text and Ollama
	// truncates from the front, so an unbounded Subject pushes the fence out of
	// num_ctx and the model sees attacker text with no instructions. Rune-wise so a
	// multi-byte character is never split.
	sender := truncateRunes(red.Apply(strings.TrimSpace(msg.Sender)), maxClassifySenderRunes)
	subject := truncateRunes(red.Apply(strings.TrimSpace(msg.Subject)), maxClassifySubjectRunes)

	label, err := classifyWithRetry(ctx, p.classifier, allowlist, sender, subject, redacted, uc.tuning)
	// The model answering with something that isn't an allowed label is a
	// normal outcome, not a classifier failure: fall through to the
	// "no known label returned" skip path below (which retires the message
	// and still notifies) rather than treating it as an error worth
	// retrying or worth blocking MarkProcessed on.
	var noLabel *classifier.NoAllowedLabelError
	if errors.As(err, &noLabel) {
		label, err = noLabel.Output, nil
	}
	if uc.receiptOnly {
		return label, err
	}
	if err != nil {
		if errors.Is(err, classifier.ErrCreditsExhausted) {
			p.flagAICreditsExhausted()
		}
		// Surfaced in /api/health without touching Healthy: a model that never
		// installed (the container's pull can fail while everything else comes
		// up fine) otherwise showed up nowhere an operator looks.
		p.health.RecordClassifierFailure()
		// Wrapped so the caller (tickMailbox, via shouldMarkProcessedOnError)
		// can tell a classifier failure apart from rule/IMAP errors and gate
		// MarkProcessed on isPermanentClassifierError instead of always
		// retiring the message — see recordMessageFailure.
		return "", &classifierErr{err: err}
	}
	// A successful classification means the classifier has credits again; clear any flag.
	p.clearAICreditsExhausted()
	p.health.RecordClassifierSuccess()
	return label, nil
}
