package api

import (
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/ky-primitives/netallow"
	"github.com/Busnes-app/kypost-server/backend/internal/adapters/classifier"
	"github.com/Busnes-app/kypost-server/backend/internal/appversion"
	"github.com/Busnes-app/kypost-server/backend/internal/backup"
	"github.com/Busnes-app/kypost-server/backend/internal/captcha"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/contacts"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/groups"
	"github.com/Busnes-app/kypost-server/backend/internal/health"
	"github.com/Busnes-app/kypost-server/backend/internal/kycalendar"
	"github.com/Busnes-app/kypost-server/backend/internal/kydrive"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailcache"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/mfa"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/rules"
	"github.com/Busnes-app/kypost-server/backend/internal/sendas"
	"github.com/Busnes-app/kypost-server/backend/internal/sesfeedback"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/suitepair"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/wkdpublish"
)

// Server holds the HTTP surface and its process-wide state.
//
// LOCK ORDER: livePhonesMu before orgsReadRun before encPolicyMu before cfgMu before pairingMu before sessMu before userMu before ollamaMu before serverMu before
// pinProbeMu before linuxClientMu before backupDrainMu before stepUpMu before exportMu before importPublishMu before importMu before nameCheckMu before orgsReadMu. Never the reverse.
// The sso-lifecycle file lock (sso.LifecycleStore) ranks before all of them and
// is not modelled by lockRank or TestLockOrderIsRespected: hold no Server mutex
// when calling LockDirectory, ApplyDirectory, RecordLogout or RecordSignOnJTI.
// Enforced by TestLockOrderIsRespected, which reads this package's
// source and fails on a function that takes one while holding a higher-ranked
// one — directly, or through any call chain inside this package. Adding a mutex
// here means adding it to lockRank in lock_order_test.go; one that is missing
// from that map is not checked.
//
// The rule used to be stated here and enforced nowhere, with the note that
// "nothing currently takes more than one, which is the only reason there is no
// deadlock to find today". The failure it warns about — one handler reading
// s.cfg inside a userMu critical section while another does the reverse — is an
// ABBA deadlock that appears only under concurrent load, in production, and that
// no unit test would provoke. It needed a checker, not a paragraph.
//
// cfgMu and sessMu are separate because currentUser slides a session's idle
// expiry, which is a WRITE: as one mutex, every authenticated request took it
// exclusively and every s.cfg reader queued behind it.
//
// httpServer is unguarded. Prepare, Serve, Run and Shutdown all touch it with no
// lock held, which is safe only because Prepare is called synchronously before
// any goroutine can reach the others — see Prepare's doc comment.
type Server struct {
	localReplies func(sso.LocalArrival) // SetLocalReplies
	// beforeClaimMove is a test hook between claimSend's look at an earlier claim and taking it up.
	beforeClaimMove func()
	feedbackSigner  mailmsg.FeedbackSigner
	domainKey       []byte                // tenancy.DomainKeyFile, nil where customers' domains are off
	dkimPublisher   tenancy.DKIMPublisher // nil without a DNS zone: nothing is published
	// backupDrainMu is innermost: never acquire another Server mutex while held.
	backupDrainMu   sync.Mutex
	backupRuns      sync.WaitGroup
	backupStopping  bool
	cfgMu           sync.RWMutex
	cfg             config.Config
	cfgGen          uint64
	onConfigUpdated func(config.Config)
	onConfigMu      sync.Mutex
	notifiedGen     uint64

	// encPolicyMu serializes the encryption policy with the SSO provider it
	// depends on, so a Required save and a switch to a generic provider cannot
	// both pass their checks. Held across discovery: both are admin writes.
	encPolicyMu sync.Mutex
	// kySignOnChecked: issuer+client → last discovery recheck (ssoKySignOn).
	kySignOnChecked sync.Map

	// sessMu guards sessions only.
	sessMu sync.RWMutex
	// revocations counts revokeUserSessions calls; revokedAt maps a user to
	// the count of their latest one. Both change under sessMu. A password
	// sign-in reads the count before it reads the credential, and mintSession
	// refuses under sessMu if that user was revoked since: a login verified
	// against a password the owner just changed would otherwise insert its
	// session after the purge and survive it.
	revocations atomic.Uint64
	revokedAt   map[string]uint64
	// ssoEpoch counts SSO trust changes (endSSOSessions); an SSO session
	// minted under an older epoch is dead.
	ssoEpoch atomic.Uint64
	// ssoStates are the sign-in states whose callback is already paid for.
	ssoStates issuedSSOStates
	// pairingMu serializes native registration with credential revocation. A
	// pairing token resolves its owner before it writes a device; revocation must
	// not delete devices and rotate the subscriber between those two operations.
	// Native sign-on holds it from its account recheck through the subscriber
	// read, so revocation lands wholly before (refused) or after (id rotated).
	pairingMu sync.Mutex
	// pairingHolds is holdUserPairing's lock in memory mode.
	pairingHolds userHolds
	// pendingDevices holds devices awaiting approval, keyed by device id;
	// guarded by pairingMu. See native_pending.go.
	pendingDevices map[string]*pendingDevice
	// Test seams, nil in production. handleNativeSignOn: BeforeAdmit before it
	// takes the directory lock, AfterAdmit after the fence read, BeforeIssue
	// before the pairing lock. ssoCallbackAfterResolve: after resolveSSOUser.
	nativeSignOnBeforeAdmit func()
	nativeSignOnAfterAdmit  func()
	// pushStoredHook runs after a browser push subscription is stored, before its session is
	// checked again.
	pushStoredHook func()
	// agentTokenHook runs in a create or renew before its "write", and in a sign-out before
	// its "record".
	agentTokenHook                    func(point string)
	nativeSignOnBeforeIssue           func()
	pairingBeforeIssue                func() // before a proof is checked again for a pairing token
	stampAfterSubscriber              func() // in stampProof, after its first read
	sessionBeforeCheck                func() // in mintSession, after the write
	ssoCallbackAfterResolve           func()
	ssoCallbackBeforeProvisionUpgrade func()
	// nativeApproveBeforePersist runs between a device approval's subscriber check and
	// its device write.
	nativeApproveBeforePersist func()
	// Test seams in handleNativeOIDCExchange, nil in production.
	nativeExchangeBeforeDevicePersist func()
	nativeExchangeBeforeSetupSession  func()
	// afterMFAResetCleanup runs in applyVerifiedSync immediately after
	// revokeUserCredentials finishes on a user.mfa_reset event, before the
	// directory authority commits the new revision.
	afterMFAResetCleanup func()
	// betweenLogoutSteps runs in revokeNativeDevicesCoveredBy between the devices still paired
	// and those that had already ended.
	betweenLogoutSteps func()
	// beforeSyncProvisionInline runs in handleSyncWebhook after the directory
	// write commits and sync slots / org fence are released, before post-commit
	// inline provisioning runs (nil in production).
	beforeSyncProvisionInline func(eventID string)
	// syncWebhookSlots bounds concurrent in-flight directory sync webhooks per
	// replica so a large burst cannot hold all PostgreSQL pool connections on
	// fence sessions and starve inner queries past the sender's timeout.
	// syncRoutineSlots caps non-security events (creates / active updates) to
	// cap(syncWebhookSlots)-1 so at least one slot stays reserved for security
	// events (disable, delete, mfa_reset, erased, role removals).
	syncWebhookSlots chan struct{}
	syncRoutineSlots chan struct{}
	// disableAuthBatchPG forces currentUserDetail onto the unbatched path in
	// parity and regression tests.
	disableAuthBatchPG bool
	// pollOrgsShared: orgsReadNext is the read that has not begun, under orgsReadMu;
	// orgsReadRun is held while one runs.
	orgsReadMu   sync.Mutex
	orgsReadNext *orgsRead
	orgsReadRun  sync.Mutex
	// orgsSoon limits readOrgsSoon; orgsSoonRuns counts its reads, for tests to wait for.
	orgsSoon     *keyedLimiter
	orgsSoonRuns sync.WaitGroup
	// ssoSessionsEndFault, when it returns an error, fails endSSOSessions and
	// revokeSessionsCoveredBy before they change anything.
	ssoSessionsEndFault func() error
	// ssoSaveBeforeWrite runs in an SSO settings save after the first session end, before
	// the settings are written.
	ssoSaveBeforeWrite func()
	// nativeReleaseHit crashes a hold release at "intent", "lifecycle" or "rename".
	nativeReleaseHit func(point string) error

	logger            *logging.Logger
	ipHasher          *iphash.Hasher
	health            *health.Service
	users             *users.Store
	configDir         string
	stateDir          string
	configPath        string
	imapConfigKeyPath string
	totpSecretKeyPath string
	pgpPrivateKeyPath string
	// recoveryCodeDigest is the keyed digest a recovery code is stored and
	// redeemed under. Held here, built once in NewServer, because its key is a
	// file in SECRET_DIR and neither users.Store nor a per-request path should
	// be reading one — see mfa.NewRecoveryCodeDigester.
	recoveryCodeDigest func(string) string
	sessions           map[string]Session
	mfaChallenges      *mfa.Store
	pairingSecret      string
	// relayIdentity signs the TLS pin a device rolls over to; nil disables it.
	// See relay_identity.go.
	relayIdentity       ed25519.PrivateKey
	tlsPinLimiter       *keyedLimiter
	serverBaseURL       string
	orgBlocksPortal     string
	orgBlockBootFloor   int64
	baseURLFallbackWarn sync.Once
	pairingBaseURLWarn  sync.Once
	pairingSecretWarn   sync.Once
	// stepUps are the live action-bound KySignOn re-authentication
	// challenges, keyed by id. In memory like the sessions they belong to;
	// innermost, taken alone, never while another Server mutex is held.
	stepUpMu sync.Mutex
	stepUps  map[string]ssoStepUp
	// exports are the unspent mail-export download grants, keyed by token,
	// and exporting the users with a download streaming. Innermost, taken
	// alone, never while another Server mutex is held.
	exportMu  sync.Mutex
	exports   map[string]exportGrant
	exporting map[string]bool
	// importGrants are the unspent mail-import upload links and IMAP grants, keyed by token
	// (memory only; rows on PostgreSQL), imports each user's latest import job run here, and
	// importListings each user's IMAP listing in flight here. Innermost, taken alone, never
	// while another Server mutex is held. importPublishMu orders a job's status row writes.
	importMu        sync.Mutex
	importGrants    map[string]importGrant
	imports         map[string]*importJob
	importListings  map[string]importListing
	importClosed    bool           // set at Shutdown: no new import job starts
	importRuns      sync.WaitGroup // running jobs; Add only under importMu while !importClosed
	importPublishMu sync.Mutex
	// importPending is the upload bytes promised but not yet written; see uploadSpace.
	importPending atomic.Int64
	// singleUse makes each one-shot token — PGP QR key exchange, native device
	// pairing nonces — redeemable exactly once. See singleUseTokens.
	singleUse            *singleUseTokens
	nativePushDispatcher *processor.NativePushDispatcher
	pickupStore          *pgpmail.PickupStore
	poller               *processor.Poller
	loginLockout         *failureLockout
	// reviewPairingLockout is review pairing's own per-account table (its
	// verifyLogin accountLockout), so that route can never fill loginLockout.
	reviewPairingLockout *failureLockout
	// mcpLockout and mcpUserLockout count failed /mcp bearer tokens per client
	// address and per token owner; see withMCPAuth.
	mcpLockout     *failureLockout
	mcpUserLockout *failureLockout
	// mcpCallLimiter meters MCP requests and tool work per user; mcpBusy holds
	// the users with an MCP request in flight (one each).
	mcpCallLimiter *keyedLimiter
	mcpBusy        sync.Map
	mfaLockout     *failureLockout
	// passwordChangeLockout bounds current-credential guessing on
	// POST /api/auth/password, keyed on the acting user's ID.
	passwordChangeLockout *failureLockout
	// imapLoginLockout bounds failed provider sign-ins for mail import, keyed
	// on the user across every grant; imapListSlots bounds listings dialling
	// out at once.
	imapLoginLockout      *failureLockout
	bookReads             bookReadSlots
	imapListSlots         chan struct{}
	deviceLockout         *failureLockout
	deviceSecretCache     *deviceSecretCache
	wkdLimiter            *keyedLimiter
	forwardConfirmLimiter *keyedLimiter
	forwardConfirmation   *forwardingConfirmation
	sesLimiter            *keyedLimiter // POST /api/ses/sns, per client IP
	// accountWriteLimiter meters MUTATING withAuth requests per account. Every
	// such request is at least one whole-file users.json marshal + fsync under
	// a global cross-process lock that every authenticated request also reads
	// through, so an unthrottled mutating route is an instance-wide stall that
	// one session can drive. See withAuth and accountWriteBurst.
	accountWriteLimiter *keyedLimiter
	// keysUnreadMarked is when this process last stored the recipient key alert.
	keysUnreadMarked atomic.Int64
	// keyErrorLogAccount and keyErrorLog space the log lines about recipient keys that can't
	// be read: per account, and per account and address.
	keyErrorLogAccount, keyErrorLog *keyedLimiter
	// encryptionReports is how many sends are being counted under report (reportMemberEncryption).
	encryptionReports atomic.Int32
	// peopleLimiter meters GET /api/suite/people per account (autocomplete).
	peopleLimiter *keyedLimiter
	// kydriveLimiter meters every /api/kydrive route per account.
	kydriveLimiter *keyedLimiter
	// kymessageLimiter meters every /api/kymessage route per account.
	kymessageLimiter *keyedLimiter
	// pushPollLimiter meters the two unauthenticated push-MFA endpoints per IP.
	// They were the only public routes with no meter, and both take mfa.Store's
	// process-wide lock. See withPushPollRateLimit.
	pushPollLimiter *keyedLimiter
	// loginParamsLimiter meters GET /api/auth/login-params PER IP. Drawing a full
	// attempt's reservation from the instance-wide derivation budget below priced a
	// ~5us HMAC at 0.2 core-seconds: sixteen free requests emptied the bucket and
	// denied sign-in to the whole instance, with no per-IP proxy rule able to
	// restore it.
	loginParamsLimiter *keyedLimiter
	// ssoStartLimiter meters the pure SSO sign-in starts (ssoStartLimited) per address,
	// keyed by the rotating iphash bucket, in memory on each replica: an office behind one
	// NAT address signs in through it, which login-params' 30 could not carry.
	ssoStartLimiter       *keyedLimiter
	nativeStartLimiter    *keyedLimiter
	nativeExchangeLimiter *keyedLimiter
	keyringBindingLimiter *keyedLimiter
	androidAssetLinks     string
	appleAppSite          string
	mfaPushLimiter        *keyedLimiter
	sendAsCooldown        *keyedLimiter
	// kypulseConfirmCooldown spaces KyPulse confirmation mails per user|address.
	kypulseConfirmCooldown *keyedLimiter
	// notificationTestCooldown meters POST /api/notifications/test per user:
	// the one endpoint an authenticated caller can use to trigger the serial
	// push fanout on demand. See notificationTestCooldownFor.
	notificationTestCooldown *keyedLimiter
	nativeRelayCheckCooldown *keyedLimiter
	deliverabilityCooldown   *keyedLimiter
	dnsResolver              mailmsg.DNSResolver // replaced by tests
	dkimNow                  func() time.Time    // replaced by tests
	captchaVerifier          captcha.Verifier
	captchaProvider          captcha.Provider
	captchaSiteKey           string

	// powVerifier is the same object as captchaVerifier when the configured
	// provider is pow, held additionally under its concrete type because the
	// challenge endpoint and the sweeper need Issue/SweepExpired, which are
	// not on the Verifier interface. nil for every other provider.
	powVerifier   *captcha.PoWVerifier
	powChallenges *keyedLimiter
	powDifficulty *powEscalation

	// loginRateLimiter is an INSTANCE-WIDE token bucket on POST /api/auth/login,
	// not a per-IP one.
	//
	// loginLockout below is keyed on username+IP, and the username is
	// attacker-chosen with unbounded cardinality, so it bounds guessing at any one
	// account and nothing about total work. Every attempt with an unknown username
	// deliberately runs scrypt (equalizeLoginTiming), tens of milliseconds of CPU
	// for a 200-byte request, so a rotating username could peg every CPU on a box
	// that also runs an LLM.
	//
	// Instance-wide is the point: a per-IP limit is defeated by more IPs, and the
	// CPU being protected is shared.
	loginRateLimiter *keyedLimiter
	// loginIPLockout is a second, coarser lockout keyed on the client IP ALONE,
	// so a caller cycling through usernames from one address runs out of budget.
	loginIPLockout *failureLockout
	// accountFriction counts failed sign-ins per username from any address; past
	// accountFrictionFailures the name needs a proof at the PoW ceiling (#477).
	// accountFrictionAny is held while any name is under it. See needsAccountFriction.
	accountFriction    *failureLockout
	accountFrictionAny *failureLockout
	// exemptNetworks is the office-network allowlist (RATE_LIMIT_EXEMPT_CIDRS
	// plus the admin setting) whose requests may skip per-IP limits, each by
	// drawing on that limit's shared office budget below. See officeDraw.
	exemptNetworks atomic.Pointer[netallow.List]
	// officePoW, officeLoginParams (shared by login-params and the SSO meter)
	// and officeLogin (in failures, standing in for loginIPLockout) are the
	// office budgets, one key each. See exempt_networks.go.
	officePoW         *keyedLimiter
	officeLoginParams *keyedLimiter
	officeLogin       *keyedLimiter
	exemptNetworksEnv string
	// exemptStored is the stored list exemptNetworks was last built from (followExemptNetworks).
	exemptStored atomic.Pointer[string]
	// cfgStamp is config.yaml as this process last read or wrote it (followConfig).
	cfgStamp fileIdentity

	// classifier and globalStore back the Ollama version/update-check block on the
	// Prompt Tuning page and its admin-notification email. classifier is nil until
	// SetClassifier is called (see app.go); globalStore is the install-wide (not
	// per-user) state.Store rooted at stateDir itself, used to dedupe the
	// upgrade-available email to one per newly-seen upstream release, and to read
	// the daemon process's published health report (health.MergeDaemonReport) —
	// which is the same store the daemon writes it to, since both processes are
	// rooted at the same state directory.
	classifier    *classifier.HTTPClient
	globalStore   *state.Store
	sendComplaint state.ComplaintSender
	// sesVerifier enables SNS intake only; feedback policy uses globalStore.
	sesVerifier *sesfeedback.Verifier
	// shared is globalStore when this server is a PostgreSQL replica (UseSharedState): the
	// security state every replica shares lives there. nil keeps it in memory.
	shared *state.Store
	// instanceID is this process's replica instance (claimant of its scheduled-send work) and
	// instanceLive asks whether another is live; both unset on SQLite.
	instanceID   string
	instanceLive func(ctx context.Context, id string) (bool, error)
	// draining is set at SIGTERM (StartDraining); ready caches /readyz's store ping.
	draining      atomic.Bool
	ready         readiness
	backup        *backup.Service
	ssoStore      *sso.Store
	nativeDomains *sso.NativeDomainStore
	nativeMail    bool
	// tenancy is the multi-tenant side store, staffOrg its staff org (tenancy design K3,
	// K7) and cells the KyIdentity home regions it serves (KY_CELLS, MH9). nil in single
	// mode, where nothing parses or checks org_id.
	tenancy  *sql.DB
	staffOrg string
	cells    []string
	// objects holds the cells' message bodies (MH11); nil in single mode.
	objects *vol.Object
	kycal   *kycalendar.Client
	// sealedKeys are KyPost's calendar sending keys (docs/calendar-sealed-send.md); nil is off.
	sealedKeys *kycalendar.SealedKeys
	// calendarAsks bounds how often KyCalendar asks for one person's guests.
	calendarAsks *keyedLimiter
	kydrive      *kydrive.Client
	kymessage    *suitepair.Client
	// kymessageStatus caches colleagues' status from KyMessages for a minute.
	kymessageStatus statusCache
	kypulse         *suitepair.Client
	suiteApps       sync.Map // user ID -> suiteAppsEntry
	suitePeople     suitePeopleCache
	driveStatuses   sync.Map // user ID -> driveStatusEntry
	aiDisabled      bool
	aiOffReason     string
	ssoLifecycle    *sso.LifecycleStore
	ollamaMu        sync.Mutex
	ollamaStatus    ollamaVersionStatus
	serverMu        sync.Mutex
	serverStatus    serverVersionStatus

	// releaseFloorLogged names subjects whose floor refusal was already logged.
	releaseFloorLogged sync.Map
	// repairBackoff paces retries for subjects whose native provisioning failed
	// at a given directory (revision, digest). Key: issuer + "\x00" + subject.
	repairBackoff sync.Map
	// repairFailingSince is when each subject's repair first failed in this process,
	// cleared when it succeeds or leaves the work list. Same key.
	repairFailingSince sync.Map
	// provisionKick wakes the provisioning worker; inlineProvision and inlineProvisionRate bound provisioning started by a directory event, which provisioning runs.
	provisionKick       chan struct{}
	inlineProvision     chan struct{}
	inlineProvisionPG   chan struct{}
	inlineProvisionRate *keyedLimiter
	provisioning        provisionJobs

	// maskedIdle is when each account was last seen without masked addresses.
	maskedIdle sync.Map

	linuxClientMu     sync.Mutex
	linuxClientStatus linuxClientStatus

	// Per-user resources, lazily created and cached. userMu also guards the
	// subscriberID -> userID index used by the unauthenticated native
	// pairing registration endpoint, and the deviceID -> userID index used
	// by ongoing per-device auth (deviceAuthFromRequest).
	userMu        sync.Mutex
	userStores    map[string]*state.Store
	userContacts  map[string]*contacts.Store
	userSendAs    map[string]*sendas.Store
	userGroups    map[string]*groups.Store
	userRules     map[string]*rules.Store
	userMailCache map[string]*mailcache.Store
	// userStoreFlight coalesces concurrent cold opens per (kind, userID) outside userMu.
	userStoreFlight map[userStoreFlightKey]*userStoreFlight
	// userLastSeen stamps the last request that touched each user's cached
	// stores above, so sweepIdleUserStores knows what to reclaim.
	userLastSeen map[string]time.Time
	userMail     map[string]*serverMailEntry
	subIndex     map[string]string
	deviceIndex  map[string]string
	// deviceReserving counts registrations that have reserved a device ID but
	// not yet written its row, so sweepDeviceIndex — which decides what is
	// residue by looking at disk — does not delete a reservation that simply
	// has not reached disk yet. Guarded by userMu, like deviceIndex.
	deviceReserving map[string]int
	// deviceRescan throttles full device-index rebuilds. A rebuild opens every
	// account's SQLite store, and an unauthenticated caller can force a cache
	// miss on every request just by varying the device id.
	deviceRescan *keyedLimiter
	// trackDevices wakes StartDeviceTracker: the shared list of phones is not complete.
	trackDevices chan struct{}
	// deviceUnlistedLimiter limits, per address, the unknown phones that cost no strike
	// because that list is not complete.
	deviceUnlistedLimiter *keyedLimiter
	// livePhones' present or last search, guarded by livePhonesMu.
	livePhonesMu   sync.Mutex
	livePhonesScan *phoneScan

	// wkdStore is the single instance-level WKD domain-claim store, injected
	// once at construction (NewServer) and shared with the poller process —
	// see wkdPublishStore's doc comment below and wkdpublish.Store's doc
	// comment for why sharing one instance matters.
	wkdStore *wkdpublish.Store

	// Listener state, resolved by Prepare from WEB_PORT and TLS_CERT_FILE/
	// TLS_KEY_FILE. tlsConfig is nil for a plain-HTTP listener; prepareErr is
	// non-nil when either is broken, and Serve refuses to start rather than
	// falling back to a default port or cleartext. See tls.go.
	tlsConfig   *tls.Config
	prepareErr  error
	tlsCertFile string
	tlsKeyFile  string

	// Pin sources beyond the served certificate (KYPOST_TLS_CERT_FILE,
	// KYPOST_TLS_PIN_PROBE), resolved by Prepare — see pairingSPKIPin.
	pinCertFile string
	pinProbe    bool

	// Negative cache for the outbound certificate probe behind the pairing
	// link's pin — see probedSPKIPin. Only failures are remembered, and only
	// so a deployment whose router will not hairpin does not pay the dial
	// timeout on every refresh of a 90-second pairing code.
	pinProbeMu       sync.Mutex
	pinProbeHost     string
	pinProbeFailedAt time.Time
	// pinProbeRoots overrides the system certificate pool for that probe.
	// nil everywhere but tests, which point it at an httptest server's CA.
	pinProbeRoots *x509.CertPool

	// httpServer is the live *http.Server backing Run/Serve, constructed by
	// Prepare so that a Shutdown call arriving before Serve's goroutine has
	// even been scheduled still has a real server to act on instead of racing
	// a lazy initialization (see Prepare's doc comment).
	httpServer *http.Server

	// nameChecks tracks sign-in name checks running in the background
	// (rememberIdentityName, startNameCheck); Shutdown cancels and waits.
	nameChecks sync.WaitGroup
	// beforeIdentityNameLock is a test hook between a sign-in's release of the directory and
	// its write of the name.
	beforeIdentityNameLock func()
	onIdentityName         func() // test hook: a sign-in hands its name over, on its own goroutine
	nameCheckMu            sync.Mutex
	nameCheckRunning       map[string]context.CancelFunc
	nameCheckClosed        bool
}

func NewServer(cfg config.Config, logger *logging.Logger, healthSvc *health.Service, usersStore *users.Store, onConfigUpdated func(config.Config), wkdStore *wkdpublish.Store) *Server {
	configDir := config.ConfigDir()
	stateDir := config.StateDir()
	imapConfigKeyPath := config.SecretFile("IMAP_CONFIG_KEY_FILE", "imap-config.key")
	totpSecretKeyPath := config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")
	pgpPrivateKeyPath := config.SecretFile("PGP_PRIVATE_KEY_FILE", "pgp-private-key.key")
	pickupStoreKeyPath := config.SecretFile("PICKUP_STORE_KEY_FILE", "pickup-store.key")
	// Generated and persisted like every other key above when PAIRING_SECRET is
	// unset; the env var still wins so a multi-replica deployment can share one.
	// See resolvePairingSecret.
	pairingSecretKeyPath := config.SecretFile("PAIRING_SECRET_FILE", "pairing.key")
	pairingSecret := resolvePairingSecret(pairingSecretKeyPath, logger)
	// Never rotated: devices hold its public half. Replicas must share SECRET_DIR.
	relayIdentity := loadRelayIdentity(config.SecretFile("RELAY_IDENTITY_KEY_FILE", "relay-identity.key"), logger)

	// Same key file the TOTP secrets are sealed under, and for the same reason:
	// both are second-factor material that must not be usable from a copy of
	// the config volume alone. HKDF's info string keeps the two uses apart.
	recoveryCodeDigest, err := mfa.NewRecoveryCodeDigester(totpSecretKeyPath)
	if err != nil {
		// Refusing to start is the honest answer. Without the key, a recovery
		// code can neither be minted nor redeemed, and the only alternative to
		// stopping is storing them unkeyed — which is the state this key exists
		// to end. Unreachable in practice: SECRET_DIR is the volume the process
		// already needs to write for TOTP, PGP and pickup.
		panic("cannot load the recovery-code digest key: " + err.Error())
	}

	warnOnRetiredProxyEnv(logger)

	// Pay the login timing-equalization derivation here, in the api process,
	// before anything can serve — see warmLoginTimingHash.
	warmLoginTimingHash(logger)

	captchaProvider := resolveCaptchaProvider(os.Getenv("CAPTCHA_PROVIDER"))
	warnIfPoWDefaultMayLockOutPlainHTTP(logger, captchaProvider, os.Getenv("CAPTCHA_PROVIDER"))
	captchaSiteKey := strings.TrimSpace(os.Getenv("CAPTCHA_SITE_KEY"))
	captchaCfg := captcha.Config{
		Provider:  captchaProvider,
		SiteKey:   captchaSiteKey,
		SecretKey: strings.TrimSpace(os.Getenv("CAPTCHA_SECRET_KEY")),
	}
	var maxNumberErr error
	if captchaProvider == captcha.ProviderPoW {
		captchaCfg.HMACKey = resolvePoWSecret(
			config.SecretFile("POW_SECRET_FILE", "pow.key"), logger)
		captchaCfg.MaxNumber, maxNumberErr = config.PoWMaxNumber.Get()
	}
	captchaVerifier, err := captcha.NewVerifier(captchaCfg)
	if err = cmp.Or(maxNumberErr, err, hostedCaptchaRefusal(captchaProvider)); err != nil {
		// Misconfigured CAPTCHA must fail closed on login (see handleLogin)
		// rather than silently running unprotected, but must not prevent the
		// server itself from starting.
		logger.Error("captcha misconfigured; login CAPTCHA will reject all attempts until fixed", "error", err.Error())
		captchaVerifier = misconfiguredCaptchaVerifier{err: err}
	}
	// Held under its concrete type too — see the powVerifier field comment.
	powVerifier, _ := captchaVerifier.(*captcha.PoWVerifier)

	globalStore, err := state.New(stateDir)
	if err != nil {
		// Two things ride on this store, and neither is a reason to refuse to
		// start: the Ollama-update-notification dedup (losing it means a
		// possible duplicate email) and reading the daemon's published health
		// report for /api/health (losing it means the endpoint reports only
		// this process's own half again, as it did before health/daemon.go).
		//
		// Deliberately not fatal to health either. Making /api/health fail on a
		// store this process could not open would take an otherwise-serving API
		// offline for a fault no restart fixes, and the loud error here is the
		// signal for that fault.
		logger.Error("failed to open global state store; ollama update emails may repeat and /api/health cannot see the daemon", "error", err.Error())
		globalStore = nil
	}

	// app.Run refused a bad value at startup; only a caller that skipped it gets the default.
	ssoStartRate, err := config.SSOStartPerMinute()
	if err != nil {
		ssoStartRate = config.DefaultSSOStartPerMinute
	}
	s := &Server{
		ssoStartLimiter:          newKeyedLimiter(float64(ssoStartRate), float64(ssoStartRate)/60),
		ssoStates:                issuedSSOStates{perClient: 2 * ssoStartRate},
		provisionKick:            make(chan struct{}, 1),
		inlineProvision:          make(chan struct{}, inlineProvisionSlots),
		inlineProvisionPG:        make(chan struct{}, max(1, syncWebhookConcurrency()/2)),
		inlineProvisionRate:      newKeyedLimiter(inlineProvisionBurst, 1),
		provisioning:             provisionJobs{max: provisionQueueMax},
		cfg:                      cfg,
		onConfigUpdated:          onConfigUpdated,
		ipHasher:                 iphash.New(),
		logger:                   logger,
		health:                   healthSvc,
		users:                    usersStore,
		configDir:                configDir,
		stateDir:                 stateDir,
		configPath:               filepath.Join(configDir, "config.yaml"),
		imapConfigKeyPath:        imapConfigKeyPath,
		totpSecretKeyPath:        totpSecretKeyPath,
		pgpPrivateKeyPath:        pgpPrivateKeyPath,
		recoveryCodeDigest:       recoveryCodeDigest,
		sessions:                 map[string]Session{},
		mfaChallenges:            mfa.NewStore(),
		pairingSecret:            pairingSecret,
		stepUps:                  map[string]ssoStepUp{},
		singleUse:                newSingleUseTokens(),
		serverBaseURL:            strings.TrimRight(strings.TrimSpace(os.Getenv("SERVER_BASE_URL")), "/"),
		orgBlocksPortal:          orgBlocksPortalURL(strings.TrimSpace(os.Getenv("KYPOST_ORG_BLOCKS_PORTAL_URL"))),
		orgBlockBootFloor:        time.Now().Unix(),
		nativePushDispatcher:     processor.NewNativePushDispatcher(logger, cfg.Notifications.PublicKey, cfg.Notifications.PrivateKeyPath, globalStore),
		pickupStore:              pgpmail.NewPickupStore(filepath.Join(stateDir, "pickup"), pickupStoreKeyPath),
		userStores:               map[string]*state.Store{},
		userContacts:             map[string]*contacts.Store{},
		userSendAs:               map[string]*sendas.Store{},
		userGroups:               map[string]*groups.Store{},
		userRules:                map[string]*rules.Store{},
		userMailCache:            map[string]*mailcache.Store{},
		userLastSeen:             map[string]time.Time{},
		userMail:                 map[string]*serverMailEntry{},
		subIndex:                 map[string]string{},
		deviceIndex:              map[string]string{},
		deviceReserving:          map[string]int{},
		loginLockout:             newLoginLockout(),
		reviewPairingLockout:     newLoginLockout(),
		mcpLockout:               newFailureLockout(mcpMaxFailuresPerIP, mcpLockoutFor),
		mcpUserLockout:           newFailureLockout(mcpMaxFailuresPerUser, mcpLockoutFor),
		mcpCallLimiter:           newKeyedLimiter(mcpCallBurst, mcpCallRefillPerSec),
		mfaLockout:               newFailureLockout(mfaMaxFailures, mfaLockoutFor),
		passwordChangeLockout:    newFailureLockout(passwordChangeMaxFailures, passwordChangeLockoutFor),
		imapLoginLockout:         newFailureLockout(imapLoginMaxFailures, imapLoginLockoutFor),
		imapListSlots:            make(chan struct{}, maxIMAPListings),
		syncWebhookSlots:         make(chan struct{}, syncWebhookConcurrency()),
		syncRoutineSlots:         make(chan struct{}, max(1, syncWebhookConcurrency()-1)),
		deviceLockout:            newFailureLockout(deviceMaxFailures, deviceLockoutFor),
		deviceSecretCache:        newDeviceSecretCache(),
		wkdLimiter:               newKeyedLimiter(wkdRateBurst, wkdRateRefillPerSec),
		forwardConfirmLimiter:    newKeyedLimiter(10, 0.5),
		calendarAsks:             newKeyedLimiter(60, 60.0/3600),
		orgsSoon:                 newKeyedLimiter(orgsSoonBurst, orgsSoonRefillPerSec),
		sesLimiter:               newKeyedLimiter(sesRateBurst, sesRateRefillPerSec),
		accountWriteLimiter:      newKeyedLimiter(accountWriteBurst, accountWriteRefillPerSec),
		keyErrorLogAccount:       newKeyedLimiter(5, 5.0/60),
		keyErrorLog:              newKeyedLimiter(1, 1.0/60),
		peopleLimiter:            newKeyedLimiter(30, 2),
		kydriveLimiter:           newKeyedLimiter(kydriveBurst, kydriveRefillPerSec),
		kymessageLimiter:         newKeyedLimiter(kymessageBurst, kymessageRefillPerSec),
		pushPollLimiter:          newKeyedLimiter(pushPollBurst, pushPollRefillPerSec),
		tlsPinLimiter:            newKeyedLimiter(tlsPinRateBurst, tlsPinRefillPerSec),
		relayIdentity:            relayIdentity,
		loginParamsLimiter:       newKeyedLimiter(loginParamsBurst, loginParamsRefillPerSec),
		nativeStartLimiter:       newKeyedLimiter(nativeStartRateBurst, nativeStartRefillPerSec),
		nativeExchangeLimiter:    newKeyedLimiter(nativeOIDCRateBurst, nativeOIDCRateRefillPerSec),
		keyringBindingLimiter:    newKeyedLimiter(keyringBindingRateBurst, keyringBindingRefillPerSec),
		trackDevices:             make(chan struct{}, 1),
		deviceUnlistedLimiter:    newKeyedLimiter(deviceUnlistedBurst, deviceUnlistedRefillPerSec),
		deviceRescan:             newKeyedLimiter(1, 1/deviceRescanInterval.Seconds()),
		mfaPushLimiter:           newMfaPushLimiter(),
		sendAsCooldown:           newCooldown(sendAsVerificationCooldownFor),
		kypulseConfirmCooldown:   newCooldown(sendAsVerificationCooldownFor),
		notificationTestCooldown: newCooldown(notificationTestCooldownFor),
		nativeRelayCheckCooldown: newCooldown(30 * time.Second),
		deliverabilityCooldown:   newCooldown(10 * time.Second),
		dnsResolver:              net.DefaultResolver,
		dkimNow:                  time.Now,
		captchaVerifier:          captchaVerifier,
		captchaProvider:          captchaProvider,
		captchaSiteKey:           captchaSiteKey,
		powVerifier:              powVerifier,
		powChallenges:            newPowChallengeLimiter(),
		powDifficulty:            newPowEscalation(),
		loginRateLimiter:         newKeyedLimiter(loginKDFBurstSeconds, loginKDFDutyCycle),
		loginIPLockout:           newFailureLockout(loginIPMaxFailures, loginIPLockoutFor),
		accountFriction:          newFailureLockout(accountFrictionFailures, powEscalationDecay),
		accountFrictionAny:       newFailureLockout(1, powEscalationDecay),
		officePoW:                newOfficeRequestBudget(),
		officeLoginParams:        newOfficeRequestBudget(),
		officeLogin:              newOfficeLoginBudget(),
		globalStore:              globalStore,
		wkdStore:                 wkdStore,
		ssoStore:                 sso.NewStoreWithState(configDir, stateDir),
		nativeDomains:            sso.NewNativeDomainStore(configDir),
		ssoLifecycle:             sso.NewLifecycleStore(configDir),
	}
	// CheckEnv refused a bad topic or configuration set at startup; nil keeps feedback off.
	s.sesVerifier, _ = config.SESVerifier()
	s.androidAssetLinks, _ = config.AndroidAssetLinks()
	s.appleAppSite, _ = config.AppleAppSiteAssociation()
	s.ssoLifecycle.Purged = s.purgedMailboxes
	if globalStore != nil {
		bc, err := config.LoadBackupConfig()
		if err != nil {
			panic(fmt.Errorf("backup config: %w", err))
		}
		s.backup, err = backup.New(backup.Dirs{Config: configDir, State: stateDir, Secret: config.SecretDir()}, bc, globalStore, appversion.String())
		if err != nil {
			panic(err)
		}
	}
	s.loadExemptNetworks()
	return s
}

// misconfiguredCaptchaVerifier stands in for a Verifier that failed to
// construct (e.g. CAPTCHA_PROVIDER set but CAPTCHA_SECRET_KEY missing), so
// login fails closed with a clear error instead of silently running with no
// CAPTCHA check at all.
type misconfiguredCaptchaVerifier struct{ err error }

func (m misconfiguredCaptchaVerifier) Verify(context.Context, string, string) (bool, error) {
	return false, m.err
}

// SetPoller wires the background mail poller into the server so admin
// endpoints (e.g. a manual "poll now" trigger) can reach it. Set once at
// startup, alongside the poller's own construction in app.go.
func (s *Server) SetPoller(p *processor.Poller) {
	s.poller = p
}

// wkdPublishStore returns the instance-level WKD domain-claim store. Domain
// ownership is a property of the domain, not of a user, so there is exactly one
// store (and one TXT record) per domain for the whole instance, rooted at the
// state directory itself.
//
// What makes concurrent mutation safe is the store's own inter-process FILE
// lock, not the shared instance: supervisord runs `--mode server` and
// `--mode daemon` as separate processes, so a Go mutex — shared instance or
// not — never serialized an admin request against the daemon's periodic
// claim re-check. app.go still injects one instance into both api.NewServer
// and processor.New, but that is a convenience (one warm in-memory copy), not
// a correctness requirement; see wkdpublish.Store's doc comment. An error here
// only means "not wired" (e.g. a test server built without a wkdStore), not an
// I/O failure.
func (s *Server) wkdPublishStore() (*wkdpublish.Store, error) {
	if s.wkdStore == nil {
		return nil, fmt.Errorf("wkd publish store not configured")
	}
	return s.wkdStore, nil
}

// routes builds the API's full HTTP surface, split into one function per area
// rather than one 130-line block so the auth posture of a group — which
// middleware wraps it, and which endpoints deliberately have none — can be read
// at a glance. Tests dispatch through this same registration, middleware
// included, instead of calling handlers directly.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	s.routesAuth(mux)
	s.routesAdmin(mux)
	s.routesMail(mux)
	s.routesOrgMailBlocks(mux)
	s.routesContacts(mux)
	s.routesPGP(mux)
	s.routesNotifications(mux)
	s.routesRules(mux)
	s.routesAgents(mux)
	s.routesFrontend(mux)

	// The paired KyDrive origin can change at run time, so the policy is per response.
	return withPoolBusy(withGzip(withSecurityHeaders(withDeadline(mux, requestDeadline), s.contentSecurityPolicy, s.kydrive.Origin)), s.logFailure(mux))
}

// routesAuth registers sign-in, session, and second-factor endpoints.
// The pre-session ones (login, the MFA challenge completions, captcha
// routesAuth registers sign-in, session, and second-factor endpoints.
// The pre-session ones (login, the MFA challenge completions, captcha
// config, the proof-of-work challenge) are deliberately unwrapped: they run
// before a session exists.
func (s *Server) routesAuth(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login", withPublicRoute(s.offInMulti(s.handleLogin)))
	mux.HandleFunc("GET /api/auth/captcha-config", withPublicRoute(s.handleCaptchaConfig))
	mux.HandleFunc("GET /api/auth/sso-config", withPublicRoute(s.handleSSOConfig))
	mux.HandleFunc("POST /api/auth/login-route", withPublicRoute(s.offInMulti(s.withSameOrigin(s.handleSSOLoginRoute))))
	mux.HandleFunc("GET /api/auth/oidc/login", withPublicRoute(s.handleSSOLogin))
	mux.HandleFunc("POST /api/auth/oidc/login", withPublicRoute(s.withSameOrigin(s.handleSSOLogin)))
	mux.HandleFunc("GET /auth/sso/login", withPublicRoute(s.handleSSOLogin))
	mux.HandleFunc("GET /api/auth/oidc/wait", withPublicRoute(s.handleMailboxWait))
	mux.HandleFunc("POST /api/auth/native/oidc/start", withPublicRoute(s.handleNativeOIDCStart))
	mux.HandleFunc("POST /api/auth/native/oidc/exchange", withPublicRoute(s.handleNativeOIDCExchange))
	mux.HandleFunc("GET /auth/android/callback", withPublicRoute(s.handleNativeCallback("android")))
	mux.HandleFunc("GET /auth/ios/callback", withPublicRoute(s.handleNativeCallback("ios")))
	mux.HandleFunc("GET /.well-known/assetlinks.json", withPublicRoute(s.handleAssetLinks))
	mux.HandleFunc("GET /.well-known/apple-app-site-association", withPublicRoute(s.handleAppleAppSiteAssociation))
	mux.HandleFunc("POST /api/auth/sso/keyring-binding", s.withNativeSetupAuth(s.handleKeyringBinding, s.withAuth(s.withSameOrigin(s.handleKeyringBinding))))
	mux.HandleFunc("GET /api/auth/oidc/callback", withPublicRoute(s.handleSSOCallback))
	mux.HandleFunc("GET /auth/sso/callback", withPublicRoute(s.handleSSOCallback))
	mux.HandleFunc("POST /api/auth/oidc/backchannel-logout", withPublicRoute(s.handleSSOBackchannelLogout))
	mux.HandleFunc("POST /api/auth/oidc/step-up", s.withAuth(s.handleSSOStepUpStart))
	mux.HandleFunc("GET /api/auth/oidc/step-up/{id}", s.withAuth(s.handleSSOStepUpStatus))
	mux.HandleFunc("DELETE /api/auth/oidc/step-up/{id}", s.withAuth(s.handleSSOStepUpCancel))
	mux.HandleFunc("POST /api/settings/sso/link", s.withAuth(s.handleSSOLinkStart))
	mux.HandleFunc("POST /api/settings/sso/unlink", s.withAuth(s.handleSSOUnlink))
	// Pre-login, unauthenticated: tells the browser how to derive its auth
	// secret so the password never has to be transmitted. See login_params.go
	// for why the response cannot reveal whether the account exists.
	mux.HandleFunc("GET /api/auth/login-params", withPublicRoute(s.offInMulti(s.handleLoginParams)))
	mux.HandleFunc("GET /api/auth/pow-challenge", withPublicRoute(s.handlePoWChallenge))
	mux.HandleFunc("POST /api/auth/mfa/totp", withPublicRoute(s.handleMFATOTP))
	mux.HandleFunc("POST /api/auth/mfa/recovery-code", withPublicRoute(s.handleMFARecoveryCode))
	mux.HandleFunc("POST /api/auth/mfa/push/poll", withPublicRoute(s.withPushPollRateLimit(s.handlePushPoll)))
	mux.HandleFunc("POST /api/auth/mfa/push/finish", withPublicRoute(s.withPushPollRateLimit(s.handlePushFinish)))
	mux.HandleFunc("POST /api/mfa/push/respond", withDeviceAuth(s.handlePushRespond))
	mux.HandleFunc("GET /api/mfa/status", s.withAuth(s.handleMFAStatus))
	mux.HandleFunc("POST /api/mfa/totp/setup", s.withAuth(s.handleMFASetup))
	mux.HandleFunc("POST /api/mfa/totp/confirm", s.withAuth(s.handleMFAConfirm))
	mux.HandleFunc("POST /api/mfa/totp/disable", s.withAuth(s.handleMFADisable))
	mux.HandleFunc("POST /api/mfa/recovery-codes/regenerate", s.withAuth(s.handleMFARecoveryCodesRegenerate))
	mux.HandleFunc("PUT /api/mfa/push/enabled", s.withAuth(withActionDigest(s.handleMFAPushEnabled)))
	mux.HandleFunc("GET /api/auth/me", withSelfAuth(s.handleMe))
	mux.HandleFunc("GET /api/auth/csrf", withSelfAuth(s.handleCSRFToken))
	mux.HandleFunc("POST /api/auth/logout", s.withAuth(s.handleLogout))
	mux.HandleFunc("GET /api/auth/password", s.withAuth(s.handlePasswordSnapshot))
	mux.HandleFunc("POST /api/auth/password", s.withAuth(s.handleChangePassword))
	// Full re-authentication (credential + second factor) for an existing
	// session. Authorises nothing on its own — see auth_stepup.go.
	mux.HandleFunc("POST /api/auth/step-up", s.withAuth(withActionDigest(s.handleAuthStepUp)))
}

// routesAdmin registers instance administration and observability:
// health, users, config, logs, tuning, the classifier/Ollama controls, and
// the pre-login setup hint.
func (s *Server) routesAdmin(mux *http.ServeMux) {
	if s.multiTenant() {
		mux.HandleFunc("GET /api/admin/tenancy/purge-status", s.withPlatformAdmin(s.handlePurgeStatus))
		mux.HandleFunc("GET /api/admin/customer-domains", s.withPlatformAdmin(s.handleCustomerDomains))
		mux.HandleFunc("POST /api/admin/customer-domains/{id}/reset-keys", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleCustomerDomainReset))))
		mux.HandleFunc("POST /api/admin/customer-domains/{id}/hold-sending", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleCustomerDomainHold))))
		mux.HandleFunc("POST /api/admin/customer-domains/{id}/release-sending", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleCustomerDomainRelease))))
	}
	mux.HandleFunc("GET /api/admin/backup/status", s.withPlatformAdmin(s.handleBackupStatus))
	mux.HandleFunc("GET /api/admin/kycalendar", s.withPlatformAdmin(s.handleAdminKyCalendar))
	mux.HandleFunc("GET /api/admin/kydrive", s.withPlatformAdmin(s.handleAdminKyDrive))
	mux.HandleFunc("GET /api/admin/kymessage", s.withPlatformAdmin(s.handleAdminKyMessage))
	mux.HandleFunc("GET /api/admin/native-recovery/status", s.withPlatformAdmin(s.handleNativeRecoveryStatus))
	mux.HandleFunc("POST /api/admin/native-recovery/repair", s.withPlatformAdmin(withActionDigest(s.handleNativeRecoveryRepair)))
	mux.HandleFunc("POST /api/admin/native-recovery/release", s.withPlatformAdmin(withActionDigestLimit(maxNativeRecoveryUploadBytes, s.handleNativeRecoveryRelease)))
	mux.HandleFunc("POST /api/admin/native-recovery/part", s.withPlatformAdmin(s.handleNativeRecoveryPart))
	mux.HandleFunc("POST /api/admin/native-recovery/confirm", s.withPlatformAdmin(withActionDigestLimit(maxNativeRecoveryConfirmBytes, s.handleNativeRecoveryConfirm)))
	mux.HandleFunc("POST /api/admin/native-recovery/challenge", s.withPlatformAdmin(withActionDigest(s.handleNativeRecoveryChallenge)))
	mux.HandleFunc("POST /api/admin/native-recovery/evidence", s.withPlatformAdmin(withActionDigestLimit(maxNativeRecoveryUploadBytes, s.handleNativeRecoveryEvidence)))
	mux.HandleFunc("GET /api/admin/mail-domain", s.withPlatformAdmin(s.handleNativeMailDomain))
	mux.HandleFunc("PUT /api/admin/mail-domain", s.withPlatformAdmin(withActionDigest(s.handleNativeMailDomain)))
	mux.HandleFunc("POST /api/admin/mail-domain/verify", s.withPlatformAdmin(withActionDigest(s.handleNativeMailDomainVerify)))
	mux.HandleFunc("GET /api/admin/mail-domains", s.withPlatformAdmin(s.handleNativeMailDomains))
	mux.HandleFunc("POST /api/admin/mail-domains", s.withPlatformAdmin(withActionDigest(s.handleNativeMailDomains)))
	mux.HandleFunc("POST /api/admin/mail-domains/{domain}/verify", s.withPlatformAdmin(withActionDigest(s.handleNativeMailDomainsVerify)))
	mux.HandleFunc("DELETE /api/admin/mail-domains/{domain}", s.withPlatformAdmin(withActionDigest(s.handleNativeMailDomainsRetire)))
	mux.HandleFunc("GET /api/admin/mail-addresses", s.withOrgAdmin(s.handleNativeMailAddresses))
	mux.HandleFunc("POST /api/admin/mail-addresses", s.withOrgAdmin(withActionDigest(s.handleNativeMailAddresses)))
	mux.HandleFunc("DELETE /api/admin/mail-addresses/{address}", s.withOrgAdmin(withActionDigest(s.handleNativeMailAddressRelease)))
	mux.HandleFunc("POST /api/admin/mail-addresses/{address}/reassign", s.withOrgAdmin(withActionDigest(s.handleNativeMailAddressReassign)))
	mux.HandleFunc("GET /api/domain-addresses", s.withAuth(s.withAccountHolder(s.handleDomainAddresses)))
	mux.HandleFunc("POST /api/domain-addresses", s.withAuth(s.withAccountHolder(withActionDigest(s.handleNativeMailAddresses))))
	mux.HandleFunc("POST /api/domain-addresses/{address}/release", s.withAuth(s.withAccountHolder(withActionDigest(s.handleNativeMailAddressRelease))))
	mux.HandleFunc("POST /api/domain-addresses/{address}/reassign", s.withAuth(s.withAccountHolder(withActionDigest(s.handleNativeMailAddressReassign))))
	mux.HandleFunc("GET /api/admin/mailboxes", s.withOrgAdmin(s.handleNativeMailboxes))
	mux.HandleFunc("POST /api/admin/mailboxes", s.withOrgAdmin(withActionDigest(s.handleNativeMailboxes)))
	mux.HandleFunc("POST /api/admin/mailboxes/{id}/disable", s.withOrgAdmin(withActionDigest(s.handleNativeMailboxDisable)))
	mux.HandleFunc("POST /api/admin/mailboxes/{id}/enable", s.withOrgAdmin(withActionDigest(s.handleNativeMailboxEnable)))
	mux.HandleFunc("GET /api/admin/mailboxes/{id}/members", s.withOrgAdmin(s.handleMailboxMembers))
	mux.HandleFunc("POST /api/admin/mailboxes/{id}/members", s.withOrgAdmin(withActionDigest(s.handleMailboxMembers)))
	mux.HandleFunc("GET /api/admin/receiving/quarantine", s.withPlatformAdmin(s.handleQuarantineList))
	mux.HandleFunc("GET /api/admin/receiving/cloudflare", s.withPlatformAdmin(s.handleCloudflareReceivingStatus))
	mux.HandleFunc("GET /api/admin/receiving/blocks", s.withPlatformAdmin(s.handleSenderBlocksList))
	mux.HandleFunc("POST /api/admin/receiving/blocks", s.withPlatformAdmin(withActionDigest(s.handleSenderBlockAdd)))
	mux.HandleFunc("DELETE /api/admin/receiving/blocks/{id}", s.withPlatformAdmin(withActionDigest(s.handleSenderBlockRemove)))
	mux.HandleFunc("POST /api/admin/receiving/quarantine/{gateway}/{id}/release", s.withPlatformAdmin(withActionDigest(s.handleQuarantineRelease)))
	mux.HandleFunc("POST /api/admin/receiving/quarantine/{gateway}/{id}/discard", s.withPlatformAdmin(withActionDigest(s.handleQuarantineDiscard)))
	mux.HandleFunc("GET /api/admin/mail-relay", s.withPlatformAdmin(s.handleNativeMailRelay))
	mux.HandleFunc("PUT /api/admin/mail-relay", s.withPlatformAdmin(withActionDigest(s.handleNativeMailRelay)))
	mux.HandleFunc("POST /api/admin/mail-relay/test", s.withPlatformAdmin(withActionDigest(s.handleNativeMailRelayTest)))
	mux.HandleFunc("GET /api/admin/mail-relay/deliverability", s.withPlatformAdmin(s.handleNativeMailDeliverability))
	mux.HandleFunc("POST /api/admin/mail-relay/dkim/rotate", s.withPlatformAdmin(withActionDigest(s.handleDKIMRotate)))
	mux.HandleFunc("POST /api/admin/mail-relay/dkim/confirm", s.withPlatformAdmin(withActionDigest(s.handleDKIMConfirm)))

	mux.HandleFunc("POST /api/admin/backup/run", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupRun))))
	mux.HandleFunc("POST /api/admin/backup/drill", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupDrill))))
	mux.HandleFunc("POST /api/admin/backup/export-capsule", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupExport))))
	mux.HandleFunc("POST /api/admin/backup/pair-remote", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupPair))))
	mux.HandleFunc("DELETE /api/admin/backup/pairing", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupUnpair))))
	mux.HandleFunc("POST /api/admin/backup/pin-key", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupPinKey))))
	mux.HandleFunc("PUT /api/admin/backup/schedule", s.withPlatformAdmin(s.capsulesOffInMulti(withActionDigest(s.handleBackupSchedule))))
	mux.HandleFunc("/api/health", withPublicRoute(s.handleHealth))
	mux.HandleFunc("GET /livez", withPublicRoute(s.handleLivez))
	mux.HandleFunc("GET /readyz", withPublicRoute(s.handleReadyz))
	mux.HandleFunc("GET /healthz", withPublicRoute(s.suiteHealthHandler().ServeHTTP))
	mux.HandleFunc("POST /api/admin/mail/poll-now", s.withRefusedAdmin(s.handlePollNow))
	mux.HandleFunc("GET /api/installer/network", withPublicRoute(s.handleInstallerNetwork))
	mux.HandleFunc("/api/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("GET /api/config", s.withAuth(s.handleConfig))
	mux.HandleFunc("PUT /api/config", s.withPlatformAdmin(s.handleConfig))
	mux.HandleFunc("GET /api/mail-defaults", s.withAuth(s.offInMulti(s.handleMailDefaults)))
	mux.HandleFunc("PUT /api/mail-defaults", s.withRefusedAdmin(s.handleMailDefaults))
	mux.HandleFunc("GET /api/admin/sso", s.withPlatformAdmin(s.handleAdminSSOGet))
	mux.HandleFunc("PUT /api/admin/sso", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleAdminSSOPut))))
	mux.HandleFunc("GET /api/admin/rate-limit-networks", s.withPlatformAdmin(s.handleExemptNetworksGet))
	mux.HandleFunc("GET /api/admin/encryption-policy", s.withPlatformAdmin(s.handleEncryptionPolicyGet))
	mux.HandleFunc("PUT /api/admin/encryption-policy", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleEncryptionPolicyPut))))
	mux.HandleFunc("PUT /api/admin/rate-limit-networks", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleExemptNetworksPut))))
	mux.HandleFunc("POST /api/sync/webhook", withTokenAuth(s.handleSyncWebhook))
	mux.HandleFunc("POST /api/sync/hr-mailbox", withTokenAuth(s.handleHRMailbox))
	mux.HandleFunc("POST /api/calendar/itip/send", withPublicRoute(s.handleITIPSend))
	mux.HandleFunc("POST /api/calendar/enrolled", withPublicRoute(s.handleCalendarEnrolled))
	mux.HandleFunc("POST /api/calendar/itip/sealed", withPublicRoute(s.handleITIPSealed))
	mux.HandleFunc("POST /api/calendar/recipients", withPublicRoute(s.handleCalendarRecipients))
	mux.HandleFunc("POST /api/calendar/itip/states", withPublicRoute(s.handleCalendarStates))
	mux.HandleFunc("POST /api/calendar/booking/sealed", withPublicRoute(s.handleBookingSealed))
	mux.HandleFunc("POST /api/calendar/rsvp", s.withMailAuth(s.withMailbox(opensMail(s.handleCalendarRSVP))))
	mux.HandleFunc("POST /api/calendar/tasks/state", withPublicRoute(s.handleTaskState))
	mux.HandleFunc("GET /api/mail/flags", s.withMailAuth(s.withMailbox(s.handleListFlags)))
	mux.HandleFunc("GET /api/mail/flags/{ref}", s.withMailAuth(s.handleFlagRef))
	mux.HandleFunc("GET /api/settings/kycalendar", s.withAuth(s.handleKyCalendarSettings))
	mux.HandleFunc("PUT /api/settings/kycalendar", s.withAuth(s.handleKyCalendarSettings))
	mux.HandleFunc("GET /api/settings/mail", s.withMailAuth(s.handleMailSettings))
	mux.HandleFunc("PUT /api/settings/mail", s.withAuth(s.handleMailSettings))
	mux.HandleFunc("POST /api/suite/kypulse/alert", withPublicRoute(s.handleKyPulseAlert))
	mux.HandleFunc("GET /api/addresses", s.withAuth(s.handleAddresses))
	// withMailAuth: a paired phone reads mail to private addresses too. Changing them stays session-only.
	mux.HandleFunc("GET /api/addresses/keys", s.withMailAuth(s.handleAddressKeys))
	mux.HandleFunc("PUT /api/addresses/plus", s.withAuth(s.handleAddresses))
	mux.HandleFunc("POST /api/addresses/masked", s.withAuth(s.handleMaskedCreate))
	mux.HandleFunc("PUT /api/addresses/masked/{address}", s.withAuth(s.handleMaskedUpdate))
	mux.HandleFunc("PUT /api/addresses/masked/{address}/key", s.withAuth(s.handleAddressKeyPublish))
	mux.HandleFunc("DELETE /api/addresses/masked/{address}", s.withAuth(s.handleMaskedUpdate))
	mux.HandleFunc("GET /api/admin/masked-domains", s.withPlatformAdmin(s.handleMaskedDomains))
	mux.HandleFunc("PUT /api/admin/masked-domains", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleMaskedDomains))))
	mux.HandleFunc("GET /api/settings/kypulse", s.withAuth(s.handleKyPulseSettings))
	mux.HandleFunc("PUT /api/settings/kypulse", s.withAuth(s.handleKyPulseSettings))
	mux.HandleFunc("POST /api/settings/kypulse/recipients", s.withAuth(s.handleKyPulseRecipientAdd))
	mux.HandleFunc("POST /api/settings/kypulse/recipients/resend", s.withAuth(s.handleKyPulseRecipientResend))
	mux.HandleFunc("DELETE /api/settings/kypulse/recipients", s.withAuth(s.handleKyPulseRecipientRemove))
	// The signed link in the confirmation mail: GET only shows the button.
	mux.HandleFunc("GET /kypulse/confirm", withTokenAuth(s.handleKyPulseConfirmPage))
	mux.HandleFunc("POST /kypulse/confirm", withTokenAuth(s.handleKyPulseConfirm))
	mux.HandleFunc("GET /api/suite/apps", s.withAuth(s.handleSuiteApps))
	mux.HandleFunc("GET /api/suite/people", s.withAuth(s.handleSuitePeople))
	mux.HandleFunc("GET /api/kydrive/status", s.withMailAuth(s.handleKyDriveStatus))
	mux.HandleFunc("POST /api/kydrive/upload-tickets", s.withMailAuth(s.handleKyDriveTicket))
	mux.HandleFunc("POST /api/kydrive/links", s.withMailAuth(s.handleKyDriveLink))
	mux.HandleFunc("POST /api/kydrive/copies", s.withMailAuth(s.handleKyDriveCopy))
	mux.HandleFunc("POST /api/kydrive/recipients", s.withMailAuth(s.handleKyDriveRecipients))
	mux.HandleFunc("POST /api/kydrive/save-attachment", s.withMailAuth(s.withMailbox(opensMail(s.handleKyDriveSaveAttachment))))
	mux.HandleFunc("POST /api/kydrive/view-attachment", s.withMailAuth(s.withMailbox(opensMail(s.handleKyDriveViewAttachment))))
	mux.HandleFunc("POST /api/kymessage/people", s.withMailAuth(s.handleKyMessagePeople))
	mux.HandleFunc("POST /api/kymessage/chat", s.withMailAuth(s.handleKyMessageChat))
	mux.HandleFunc("POST /api/kymessage/status", s.withMailAuth(s.handleKyMessageStatus))
	mux.HandleFunc("GET /api/labels", s.withAuth(s.handleLabels))
	mux.HandleFunc("GET /api/decisions", s.withAuth(s.withMailbox(s.handleDecisions)))
	mux.HandleFunc("GET /api/logs", s.withPlatformAdmin(s.handleLogs))
	mux.HandleFunc("GET /api/logs/list", s.withPlatformAdmin(s.handleLogsList))
	mux.HandleFunc("GET /api/users", s.withOrgAdmin(s.handleUsersList))
	mux.HandleFunc("POST /api/users", s.withRefusedAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersCreate))))
	mux.HandleFunc("PUT /api/users/{id}", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersUpdate))))
	mux.HandleFunc("POST /api/users/{id}/reset-password", s.withRefusedAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersResetPassword))))
	mux.HandleFunc("POST /api/users/{id}/deactivate", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersDeactivate))))
	mux.HandleFunc("POST /api/users/{id}/reactivate", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersReactivate))))
	mux.HandleFunc("POST /api/users/{id}/clear-mfa", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUsersClearMFA))))
	mux.HandleFunc("PUT /api/users/{id}/key-setup", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUserKeySetup))))
	mux.HandleFunc("PUT /api/users/{id}/send-quota", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUserSendQuota))))
	mux.HandleFunc("POST /api/users/{id}/send-pause/lift", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleSendPauseLift))))
	mux.HandleFunc("POST /api/users/{id}/suppressions/remove", s.withOrgAdmin(withActionDigest(s.withAdminStepUp(s.handleUserSuppressionRemove))))
	mux.HandleFunc("GET /api/admin/send-pauses", s.withPlatformAdmin(s.handleSendPauses))
	mux.HandleFunc("POST /api/admin/send-pauses/lift", s.withPlatformAdmin(withActionDigest(s.withAdminStepUp(s.handleBreakerLift))))
	mux.HandleFunc("GET /api/send/suppressions", s.withAuth(s.handleOwnSuppressions))
	mux.HandleFunc("DELETE /api/send/suppressions/{address}", s.withAuth(s.withSameOrigin(s.handleOwnSuppressionRemove)))
	// SNS signs the body; the verifier checks it before anything else.
	mux.HandleFunc("POST /api/ses/sns", withTokenAuth(s.withSESRateLimit(s.handleSESNotification)))
	mux.HandleFunc("POST /api/feedback/direct", withTokenAuth(s.withSESRateLimit(s.handleDirectFeedback)))
	mux.HandleFunc("GET /api/users/{id}/imap-config", s.withRefusedAdmin(s.handleAdminUserIMAPConfig))
	mux.HandleFunc("PUT /api/users/{id}/imap-config", s.withRefusedAdmin(withActionDigest(s.withAdminStepUp(s.handleAdminUserIMAPConfig))))
	mux.HandleFunc("DELETE /api/users/{id}/imap-config", s.withRefusedAdmin(withActionDigest(s.withAdminStepUp(s.handleAdminUserIMAPConfig))))
	mux.HandleFunc("GET /api/ollama/version", s.withAuth(s.handleOllamaVersion))
	mux.HandleFunc("GET /api/server/version", s.withPlatformAdmin(s.handleServerVersion))
	mux.HandleFunc("GET /api/tuning", s.withAuth(s.handleTuning))
	mux.HandleFunc("PUT /api/tuning", s.withAuth(s.handleTuning))
	mux.HandleFunc("GET /api/labels/preferences", s.withAuth(s.handleLabelPreferences))
	mux.HandleFunc("PUT /api/labels/preferences", s.withAuth(s.handleLabelPreferences))
	mux.HandleFunc("GET /api/setup", withPublicRoute(s.handleSetup))
}

// routesMail registers mailbox reading and sending, plus IMAP/SMTP
// account setup. The read/act paths use withMailAuth so paired mobile
// devices reach them without a web session; credential setup stays on
// withAuth (web UI only).
func (s *Server) routesMail(mux *http.ServeMux) {
	// Mailbox-scoped routes accept X-KyPost-Mailbox (withMailbox); the list of
	// the caller's mailboxes is per user and ignores it.
	mux.HandleFunc("GET /api/mailboxes", s.withMailAuth(s.handleMailboxes))
	mux.HandleFunc("GET /api/export/folders", s.withMailAuth(s.withMailbox(s.handleExportFolders)))
	mux.HandleFunc("POST /api/export", s.withMailAuth(withActionDigest(s.handleExportStart)))
	mux.HandleFunc("GET /api/export/{token}", s.withMailAuth(s.handleExportDownload))
	mux.HandleFunc("GET /api/export/{token}/messages", s.withMailAuth(s.handleExportMessages))
	mux.HandleFunc("DELETE /api/export/{token}", s.withMailAuth(s.handleExportEnd))
	mux.HandleFunc("GET /api/import", s.withMailAuth(s.handleImportStatus))
	mux.HandleFunc("POST /api/import", s.withMailAuth(withActionDigest(s.handleImportStart)))
	mux.HandleFunc("POST /api/import/cancel", s.withMailAuth(s.handleImportCancel))
	mux.HandleFunc("POST /api/import/{token}", s.withMailAuth(s.handleImportUpload))
	mux.HandleFunc("POST /api/import/imap", s.withMailAuth(withActionDigest(s.handleIMAPImportStart)))
	mux.HandleFunc("POST /api/import/imap/{token}/folders", s.withMailAuth(s.handleIMAPImportFolders))
	mux.HandleFunc("POST /api/import/imap/{token}/start", s.withMailAuth(s.handleIMAPImportRun))
	mux.HandleFunc("GET /api/inbox", s.withMailAuth(admittedOnce(s.withMailboxRead(s.handleInbox))))
	mux.HandleFunc("GET /api/inbox/conversations", s.withMailAuth(admittedOnce(s.withMailbox(opensMail(s.handleInboxConversations)))))
	mux.HandleFunc("GET /api/inbox/folders", s.withMailAuth(admittedOnce(s.withMailboxRead(s.handleInboxFolders))))
	mux.HandleFunc("POST /api/inbox/folders", s.withMailAuth(s.withMailbox(s.handleInboxFolders)))
	mux.HandleFunc("PUT /api/inbox/folders", s.withMailAuth(s.withMailbox(s.handleInboxFolders)))
	mux.HandleFunc("DELETE /api/inbox/folders", s.withMailAuth(s.withMailbox(s.handleInboxFolders)))
	mux.HandleFunc("POST /api/inbox/actions", s.withMailAuth(s.withSharedJunk(s.withMailbox(s.handleInboxActions))))
	mux.HandleFunc("GET /api/snoozes", s.withMailAuth(s.withMailbox(opensMail(s.handleSnoozes))))
	mux.HandleFunc("GET /api/mail/search", s.withMailAuth(admittedOnce(s.withMailbox(s.handleMailSearch))))
	mux.HandleFunc("GET /api/imap/config", s.withAuth(s.offInMulti(s.handleIMAPConfig)))
	mux.HandleFunc("POST /api/imap/config", s.withAuth(s.offInMulti(s.handleIMAPConfig)))
	mux.HandleFunc("DELETE /api/imap/config", s.withAuth(s.offInMulti(s.handleIMAPConfig)))
	mux.HandleFunc("POST /api/imap/test", s.withAuth(s.offInMulti(s.handleIMAPTest)))
	mux.HandleFunc("POST /api/mail/draft", withUploadDeadline(s.withMailAuth(s.withMailbox(s.takesMail(maxMailRequestBytes, s.handleMailDraft)))))
	mux.HandleFunc("GET /api/mail/outbox/{id}", s.withMailAuth(s.withMailbox(s.handleNativeOutboxStatus)))
	mux.HandleFunc("GET /api/scheduled", s.withMailAuth(s.withMailbox(s.handleScheduledList)))
	mux.HandleFunc("POST /api/scheduled/{id}/cancel", s.withMailAuth(s.withMailbox(s.handleScheduledCancel)))
	mux.HandleFunc("POST /api/mail/send", withUploadDeadline(s.withMailAuth(s.withMailbox(s.takesMail(maxMailRequestBytes, s.handleMailSend)))))
	// Send path for end-to-end keys: the browser has already encrypted and
	// signed, the server only relays over SMTP. See pgp_send_client.go.
	mux.HandleFunc("POST /api/mail/send-pgp", withUploadDeadline(s.withMailAuth(s.withMailbox(s.takesMail(maxClientCiphertextBytes, s.handleMailSendPGP)))))
	// Read path for end-to-end keys: lazy per-message ciphertext fetch, since
	// the inbox DTO cannot carry it. See pgp_client_read.go.
	mux.HandleFunc("GET /api/mail/body", s.withMailAuth(admittedOnce(s.withMailboxRead(opensMail(s.handleMailBody)))))
	mux.HandleFunc("GET /api/mail/pgp-payload", s.withMailAuth(admittedOnce(s.withMailboxRead(opensMail(s.handlePGPPayload)))))
	// Archive re-encryption (Spec A P6): client-driven v4 -> v6 ciphertext replacement.
	mux.HandleFunc("GET /api/mail/pgp-reencrypt/candidates", s.withMailAuth(s.withMailbox(opensMail(s.handlePGPReencryptCandidates))))
	mux.HandleFunc("GET /api/mail/pgp-reencrypt/raw", s.withMailAuth(s.withMailbox(opensMail(s.handlePGPReencryptRaw))))
	mux.HandleFunc("POST /api/mail/pgp-reencrypt/replace", withUploadDeadline(s.withMailAuth(s.withMailbox(s.takesMail(maxClientCiphertextBytes, opensMail(s.handlePGPReencryptReplace))))))
	mux.HandleFunc("GET /api/mail/send-as", s.withAuth(s.handleSendAs))
	mux.HandleFunc("POST /api/mail/send-as", s.withAuth(s.handleSendAs))
	mux.HandleFunc("DELETE /api/mail/send-as/{id}", s.withAuth(s.handleSendAsByID))
	mux.HandleFunc("POST /api/mail/send-as/{id}/confirm", s.withAuth(s.handleSendAsConfirm))
	mux.HandleFunc("POST /api/mail/spam-reports", s.withMailAuth(s.spamReport(state.SubmitReport)))
	mux.HandleFunc("POST /api/mail/spam-reports/state", s.withMailAuth(s.spamReport(state.ReadReport)))
	mux.HandleFunc("POST /api/mail/spam-reports/cancel", s.withMailAuth(s.spamReport(state.CancelReport)))
	mux.HandleFunc("GET /api/mail/junk-senders", s.withAuth(s.handleJunkSenders))
	mux.HandleFunc("DELETE /api/mail/junk-senders", s.withAuth(s.withSameOrigin(s.handleJunkSenders)))
	mux.HandleFunc("GET /api/mail/blocks", s.withAuth(s.handleMailBlocks))
	mux.HandleFunc("POST /api/mail/blocks", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailBlocks))))
	mux.HandleFunc("DELETE /api/mail/blocks/{id}", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailBlocks))))
	mux.HandleFunc("GET /api/mail/forwarding", s.withAuth(s.handleMailForwarding))
	mux.HandleFunc("PUT /api/mail/forwarding", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailForwarding))))
	mux.HandleFunc("POST /api/mail/forwarding/destinations", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailForwarding))))
	mux.HandleFunc("POST /api/mail/forwarding/destinations/{id}/resend", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailForwarding))))
	mux.HandleFunc("DELETE /api/mail/forwarding/destinations/{id}", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleMailForwarding))))
	mux.HandleFunc("GET /forwarding/confirm", withPublicRoute(s.handleForwardingPage))
	mux.HandleFunc("POST /api/forwarding/confirm", withPublicRoute(s.handleForwardingConfirm))
	mux.HandleFunc("POST /api/forwarding/feedback", withTokenAuth(s.handleForwardFeedback))
	mux.HandleFunc("GET /api/mail/signatures", s.withMailAuth(s.handleSignatures))
	mux.HandleFunc("PUT /api/mail/signatures", s.withAuth(withActionDigestLimit(256<<10, s.withSettingStepUp(false, s.handleSignatures))))
	mux.HandleFunc("GET /api/mail/sender-name", s.withMailAuth(s.handleSenderName))
	mux.HandleFunc("PUT /api/mail/sender-name", s.withAuth(withActionDigest(s.withSettingStepUp(false, s.handleSenderName))))
	mux.HandleFunc("GET /api/mail/send-delay", s.withMailAuth(s.handleSendDelay))
	mux.HandleFunc("PUT /api/mail/send-delay", s.withAuth(s.handleSendDelay))
	mux.HandleFunc("GET /api/mail/out-of-office", s.withMailAuth(s.handleOutOfOffice))
	mux.HandleFunc("PUT /api/mail/out-of-office", s.withAuth(withActionDigest(s.withSettingStepUp(true, s.handleOutOfOffice))))
	mux.HandleFunc("GET /api/mail/attachments", s.withMailAuth(admittedOnce(s.withMailbox(opensMail(s.handleMailAttachmentList)))))
	mux.HandleFunc("GET /api/mail/attachment", s.withMailAuth(admittedOnce(s.withMailbox(opensMail(s.handleMailAttachmentDownload)))))
}

// routesAgents registers AI agent access: token management for the signed-in
// user, the MCP endpoint the tokens open (bearer only, see withMCPAuth) and
// the public skill that teaches an agent to use it.
func (s *Server) routesAgents(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/agent-tokens", s.withAuth(s.handleListAgentTokens))
	mux.HandleFunc("POST /api/agent-tokens", s.withAuth(s.withSameOrigin(withActionDigest(s.handleCreateAgentToken))))
	mux.HandleFunc("PUT /api/agent-tokens/{id}", s.withAuth(s.withSameOrigin(withActionDigest(s.handleSetAgentTokenScope))))
	mux.HandleFunc("POST /api/agent-tokens/{id}/renew", s.withAuth(s.withSameOrigin(withActionDigest(s.handleRenewAgentToken))))
	mux.HandleFunc("DELETE /api/agent-tokens/{id}", s.withAuth(s.withSameOrigin(s.handleDeleteAgentToken)))
	mux.Handle("/mcp", s.withMCPAuth(s.mcpHandler()))
	mux.HandleFunc("GET /agent/skills/kypost/SKILL.md", withPublicRoute(s.handleAgentSkill))
}

func (s *Server) routesContacts(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/client/version", withDeviceAuth(s.handleClientVersion))
	if s.multiTenant() {
		mux.HandleFunc("GET /api/native/contact-book", s.withNativeBookMember(s.handleContactBook))
		mux.HandleFunc("PUT /api/native/contact-book", withUploadDeadline(s.withNativeBookMember(s.handleContactBook)))
		mux.HandleFunc("GET /api/native/contact-book/photos/{ref}", s.withNativeBookMember(s.bookPhoto))
		mux.HandleFunc("POST /api/native/contact-book/photos", withUploadDeadline(s.withNativeBookMember(s.bookPhoto)))
		mux.HandleFunc("POST /api/native/contact-book/photos/discard", s.withNativeBookMember(s.discardBookPhotos))
		mux.HandleFunc("GET /api/contact-book/photos/{ref}", s.withBookMember(s.bookPhoto))
		mux.HandleFunc("POST /api/contact-book/photos", withUploadDeadline(s.withBookMember(s.withSameOrigin(s.bookPhoto))))
		mux.HandleFunc("POST /api/contact-book/photos/discard", s.withBookMember(s.withSameOrigin(s.discardBookPhotos)))
		mux.HandleFunc("GET /api/contact-book", s.withBookMember(s.handleContactBook))
		mux.HandleFunc("PUT /api/contact-book", s.withBookMember(s.withSameOrigin(s.handleContactBook)))
		mux.HandleFunc("POST /api/contact-book/confirm", s.withBookMember(s.withSameOrigin(withActionDigest(s.confirmBookKey))))
		mux.HandleFunc("GET /api/contacts/{id}/photo", s.withBookMember(s.handleContactPhoto))
	} else {
		mux.HandleFunc("GET /api/contacts", s.withAuth(s.handleContacts))
		mux.HandleFunc("POST /api/contacts", s.withAuth(s.handleContacts))
		mux.HandleFunc("POST /api/contacts/dedupe", s.withMailAuth(s.handleContactsDedupe))
		mux.HandleFunc("GET /api/contacts/search", s.withAuth(s.handleContactsSearch))
		mux.HandleFunc("POST /api/contacts/bulk-delete", s.withAuth(s.handleContactsBulkDelete))
		mux.HandleFunc("GET /api/contacts/export", s.withAuth(s.handleContactsExport))
		mux.HandleFunc("POST /api/contacts/import", withUploadDeadline(s.withAuth(s.handleContactsImport)))
		mux.HandleFunc("GET /api/contacts/{id}", s.withAuth(s.handleContactByID))
		mux.HandleFunc("PUT /api/contacts/{id}", s.withAuth(s.handleContactByID))
		mux.HandleFunc("DELETE /api/contacts/{id}", s.withAuth(s.handleContactByID))
		mux.HandleFunc("GET /api/contacts/sync", withDeviceAuth(s.handleContactsSync))
		mux.HandleFunc("POST /api/contacts/sync", withDeviceAuth(s.handleContactsSync))
		mux.HandleFunc("POST /api/contacts/{id}/photo", withUploadDeadline(s.withAuth(s.handleContactPhoto)))
		mux.HandleFunc("GET /api/contacts/{id}/photo", s.withMailAuth(s.handleContactPhoto))
		mux.HandleFunc("DELETE /api/contacts/{id}/photo", s.withAuth(s.handleContactPhoto))
		mux.HandleFunc("POST /api/contacts/{id}/self", s.withAuth(s.handleContactSelf))
		mux.HandleFunc("POST /api/contacts/{id}/pgp-key/confirm", s.withAuth(s.withSameOrigin(withActionDigest(s.handleContactPGPKeyConfirm))))
		mux.HandleFunc("GET /api/groups", s.withMailAuth(s.handleGroups))
		mux.HandleFunc("POST /api/groups", s.withAuth(s.handleGroups))
		mux.HandleFunc("PUT /api/groups/{id}", s.withAuth(s.handleGroupByID))
		mux.HandleFunc("DELETE /api/groups/{id}", s.withAuth(s.handleGroupByID))
	}
}

// routesPGP registers key management, recipient/keyserver lookup,
// discovery settings, WKD publishing, and the two token-gated public
// endpoints (QR key exchange and one-time pickup links).
func (s *Server) routesPGP(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/pgp/identity/generate", s.withAuth(s.handlePGPIdentityGenerate))
	mux.HandleFunc("POST /api/pgp/identity/import", s.withAuth(s.handlePGPIdentityImport))
	mux.HandleFunc("GET /api/pgp/identity", s.withAuth(s.handlePGPIdentity))
	mux.HandleFunc("GET /api/pgp/incoming", s.withAuth(s.handlePGPIncoming))
	mux.HandleFunc("PUT /api/pgp/incoming", s.withAuth(withActionDigest(s.handlePGPIncoming)))
	// End-to-end key handling: the browser wraps and unwraps the private half, the
	// server only stores an opaque envelope. See pgp_client_keys.go.
	//
	// These are withMailAuth, not withAuth: a paired mobile device authenticates
	// with per-device credentials and no session cookie, and it needs to unwrap its
	// own key exactly as much as the browser does. Session-only gating here locked
	// every native client out of the feature built for it.
	mux.HandleFunc("GET /api/pgp/bootstrap", s.withMailAuth(s.handlePGPBootstrap))
	mux.HandleFunc("GET /api/pgp/identity/wrapped", s.withMailAuth(s.handlePGPWrappedKey))
	// These two WRITE key material: identity/client replaces the account's public
	// key (and clears the server-sealed private half), and rewrap replaces the
	// wrapped envelope. They are session-only for the same reason export-legacy
	// below is — a device secret is not a re-verified password — and a stolen
	// device secret could otherwise substitute the key all future mail is encrypted
	// to, or wipe the private half irrecoverably.
	// withPGPActionDigest: an account with no password confirms these writes
	// with KySignOn, whose grant is bound to the exact request. pgp_stepup.go.
	mux.HandleFunc("POST /api/pgp/identity/pqc", s.withNativeSetupAuth(s.handlePGPUpgradePQC, s.withAuth(withPGPActionDigest(s.handlePGPUpgradePQC))))
	mux.HandleFunc("POST /api/pgp/identity/client", s.withNativeSetupAuth(s.handlePGPIdentityClient, s.withAuth(withPGPActionDigest(s.handlePGPIdentityClient))))
	mux.HandleFunc("POST /api/pgp/identity/rewrap", s.withAuth(withPGPActionDigest(s.handlePGPRewrapKey)))
	// Envelope slots (recovery code today, enrolled devices later): write, read
	// and delete one non-password sealing of the private key. Session-only for
	// the same reason as the two routes above — a device secret must not be able
	// to mint a sealing of the account key, which is the enforcement point the
	// planned passphrase-only tier depends on.
	mux.HandleFunc("PUT /api/pgp/identity/envelope/{slot}", s.withAuth(withPGPActionDigest(s.handlePGPPutEnvelopeSlot)))
	mux.HandleFunc("GET /api/pgp/identity/envelope/{slot}", s.withAuth(s.handlePGPGetEnvelopeSlot))
	mux.HandleFunc("DELETE /api/pgp/identity/envelope/{slot}", s.withAuth(withPGPActionDigest(s.handlePGPDeleteEnvelopeSlot)))
	// Device-authenticated, not session-authenticated: neither withAuth nor
	// withMailAuth fits a caller that IS a device. Both scope themselves to the
	// verified device record rather than to anything in the request. See
	// pgp_device_enrollment.go.
	mux.HandleFunc("POST /api/pgp/device/enrollment-key", withDeviceAuth(s.handlePGPPublishEnrollmentKey))
	mux.HandleFunc("GET /api/pgp/device/envelope", withDeviceAuth(s.handlePGPDeviceEnvelope))
	mux.HandleFunc("POST /api/pgp/device/enrollment-state", withDeviceAuth(s.handlePGPDeviceEnrollmentState))
	// export-legacy stays session-only on purpose. It is the one endpoint
	// that returns a private key in the clear, and it re-verifies the account
	// password before doing so — a device secret is not that password, and a
	// paired device must not be able to exchange itself for the key.
	mux.HandleFunc("POST /api/pgp/identity/export-legacy", s.withAuth(s.handlePGPExportLegacyKey))
	mux.HandleFunc("DELETE /api/pgp/identity", s.withAuth(withPGPActionDigest(s.handlePGPIdentity)))
	mux.HandleFunc("GET /api/pgp/keyserver/lookup", s.withAuth(s.handlePGPKeyserverLookup))
	// withMailAuth: mobile compose calls this to warn about keyless recipients
	// before sending. It reads the caller's own contacts to answer the same
	// question the send path answers by refusing, only asked earlier.
	// (recipients/resolve below stays unusable here — it 409s for anything but a
	// client-protected account.)
	mux.HandleFunc("POST /api/pgp/recipients/check", s.withMailAuth(s.handlePGPRecipientsCheck))
	// Returns the recipients' actual public keys, for client-protected
	// accounts whose browser does the encrypting. See pgp_resolve_handler.go.
	mux.HandleFunc("POST /api/pgp/recipients/resolve", s.withMailAuth(s.handlePGPRecipientsResolve))
	// GET is withMailAuth so a paired device can honor autoEncryptWhenKeyKnown;
	// the PUT below stays session-only because a device secret is not a
	// re-verified password and this is a policy write.
	mux.HandleFunc("GET /api/pgp/discovery/settings", s.withMailAuth(s.handlePGPDiscoverySettings))
	mux.HandleFunc("PUT /api/pgp/discovery/settings", s.withAuth(s.handlePGPDiscoverySettings))
	mux.HandleFunc("GET /api/pgp/discovery/suppressions", s.withAuth(s.handlePGPDiscoverySuppressions))
	mux.HandleFunc("DELETE /api/pgp/discovery/suppressions/{email}", s.withAuth(s.handlePGPDiscoverySuppressionByEmail))
	mux.HandleFunc("POST /api/pgp/discovery/suppress-contact", s.withAuth(s.handlePGPDiscoverySuppressContact))
	mux.HandleFunc("GET /api/pgp/wkd/domains", s.withPlatformAdmin(s.handleWKDDomains))
	mux.HandleFunc("POST /api/pgp/wkd/domains", s.withPlatformAdmin(s.handleWKDDomains))
	mux.HandleFunc("POST /api/pgp/wkd/domains/{domain}/verify", s.withPlatformAdmin(s.handleWKDDomainVerify))
	mux.HandleFunc("DELETE /api/pgp/wkd/domains/{domain}", s.withPlatformAdmin(s.handleWKDDomainDelete))
	mux.HandleFunc("GET /api/pgp/qr/token", s.withMailAuth(s.handlePGPQRToken))
	mux.HandleFunc("GET /api/pgp/qr/key", withTokenAuth(s.handlePGPQRKey))
	// Public by protocol: Web Key Directory exists so any sender's client can
	// fetch a published key without credentials. withWKDRateLimit bounds it,
	// but a rate limit is not an auth model, which is why the marker is here.
	mux.HandleFunc("GET /.well-known/openpgpkey/", withPublicRoute(s.withWKDRateLimit(s.handleWKD)))
	mux.HandleFunc("GET /pickup/{id}", withTokenAuth(s.handlePickup))
	// Client-sealed pickup: the browser encrypts, the server stores an opaque
	// blob, and the key travels in the link fragment it never receives.
	// See pickup_client_sealed.go.
	mux.HandleFunc("POST /pickup/{id}/open", withTokenAuth(s.handlePickupOpen))
	// POST, matching /open above and for the same reason: this is the call that
	// burns the message, so it must not be reachable by a crawler, a prefetch,
	// a link-preview fetch, or a HEAD probe.
	mux.HandleFunc("POST /pickup/{id}/blob", withTokenAuth(s.handlePickupBlob))
	mux.HandleFunc("POST /api/pgp/pickup", withUploadDeadline(s.withMailAuth(s.takesMail(maxSealedPickupBytes, s.handlePickupCreate))))
}

// routesNotifications registers web push, native device pairing, and the
// App Pull queue. The register/deregister/pull endpoints authenticate with
// per-device credentials rather than a session, so they carry no middleware
// here and check inside the handler.
func (s *Server) routesNotifications(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/notifications/native/devices/{deviceId}/mfa", s.withAuth(withActionDigest(s.handleNativeDeviceMFA)))
	mux.HandleFunc("GET /api/notifications/preferences", s.withAuth(s.handleNotificationPreferences))
	mux.HandleFunc("PUT /api/notifications/preferences", s.withAuth(s.handleNotificationPreferences))
	mux.HandleFunc("GET /api/notifications/vapid-public-key", s.withAuth(s.handleNotificationVAPIDPublicKey))
	mux.HandleFunc("POST /api/notifications/subscriptions", s.withAuth(s.handleNotificationSubscriptions))
	mux.HandleFunc("DELETE /api/notifications/subscriptions", s.withAuth(s.handleNotificationSubscriptions))
	mux.HandleFunc("POST /api/notifications/test", s.withAuth(s.handleNotificationTest))
	mux.HandleFunc("POST /api/notifications/pairing", s.withAuth(withActionDigest(s.handleNotificationPairing)))
	mux.HandleFunc("POST /api/notifications/review-pairing", withPublicRoute(s.offInMulti(s.handleReviewPairing)))
	mux.HandleFunc("POST /api/auth/native/signon", withTokenAuth(s.handleNativeSignOn))
	// withTokenAuth, not withDeviceAuth: registration creates the device, so
	// there is no device secret to authenticate with yet. The credential is the
	// single-use signed pairing token from the scanned QR, verified by
	// decodeAndVerifyPairingToken.
	mux.HandleFunc("POST /api/notifications/native/register", withTokenAuth(s.handleNotificationNativeRegister))
	mux.HandleFunc("GET /api/notifications/native/pairing-status", withDeviceAuth(s.handleNativePairingStatus))
	mux.HandleFunc("GET /api/notifications/native/pending", s.withAuth(s.handleNativePendingDevices))
	mux.HandleFunc("POST /api/notifications/native/pending/{deviceId}/approve", s.withAuth(withActionDigest(s.handleNativePendingApprove)))
	mux.HandleFunc("POST /api/notifications/native/pending/{deviceId}/deny", s.withAuth(s.handleNativePendingDeny))
	mux.HandleFunc("GET /api/notifications/native/devices", s.withAuth(s.handleNotificationNativeDevices))
	mux.HandleFunc("DELETE /api/notifications/native/devices", s.withAuth(s.handleNotificationNativeDevices))
	mux.HandleFunc("POST /api/notifications/native/unpair", s.withAuth(s.handleNotificationNativeUnpair))
	mux.HandleFunc("POST /api/notifications/native/deregister", withDeviceAuth(s.handleNotificationNativeDeregister))
	mux.HandleFunc("POST /api/notifications/native/refresh", withDeviceAuth(s.handleNotificationNativeRefresh))
	mux.HandleFunc("GET /api/notifications/native/tls-pin", withPublicRoute(s.withTLSPinRateLimit(s.handleNativeTLSPin)))
	mux.HandleFunc("PUT /api/notifications/native/mode", s.withAuth(s.handleNotificationNativeMode))
	mux.HandleFunc("GET /api/notifications/native/pull", withDeviceAuth(s.handleNotificationNativePull))
}

// routesRules registers the filter-rule builder and the Sieve editor.
func (s *Server) routesRules(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/rules", s.withMailAuth(s.handleRules))
	mux.HandleFunc("POST /api/rules", s.withAuth(s.withSameOrigin(withActionDigestLimit(1<<20, s.handleRules))))
	mux.HandleFunc("PUT /api/rules/{id}", s.withAuth(s.withSameOrigin(withActionDigestLimit(1<<20, s.handleRuleByID))))
	mux.HandleFunc("DELETE /api/rules/{id}", s.withAuth(s.withSameOrigin(withActionDigestLimit(1<<20, s.handleRuleByID))))
	mux.HandleFunc("POST /api/rules/reorder", s.withAuth(s.withSameOrigin(withActionDigestLimit(1<<20, s.handleRulesReorder))))
	mux.HandleFunc("GET /api/rules/{id}/sieve", s.withMailAuth(s.handleRuleSieve))
	mux.HandleFunc("PUT /api/rules/{id}/sieve", s.withAuth(s.withSameOrigin(withActionDigestLimit(1<<20, s.handleRuleSieve))))
	mux.HandleFunc("POST /api/rules/run", s.withMailAuth(s.withMailbox(opensMail(s.handleRulesRun))))
}

// routesFrontend registers the SPA fallback. "/" is the least specific
// pattern, so Go's mux only reaches it when nothing else matches.
func (s *Server) routesFrontend(mux *http.ServeMux) {
	mux.HandleFunc("/", withPublicRoute(s.handleFrontend))
}

// Prepare constructs the underlying *http.Server (Addr + Handler) without
// starting it. Callers that coordinate a graceful Shutdown with a signal
// handler (see runServer/runAll in internal/app/app.go) MUST call Prepare
// synchronously — before launching any goroutine that calls Serve — so a
// shutdown signal arriving immediately after startup always has a non-nil
// *http.Server to call Shutdown on. Constructing it lazily inside the Serve
// goroutine races instead: Shutdown could run first and either panic on a nil
// server or silently do nothing.
//
// Serve and Run call Prepare automatically if it wasn't already called.
func (s *Server) Prepare() {
	// No import job survives a restart; its upload may have.
	s.sweepImportUploads()
	s.bindUnboundSSOLinks()
	// Settings saved before KySignOn detection carry no mark; confirm it once.
	if cfg := s.ssoStore.Load(); cfg.Enabled && !cfg.KySignOn {
		go s.refreshSSOKySignOn(context.Background())
	}
	port, portErr := config.WebPort.Get()
	// Timeouts are set explicitly because net/http's zero values mean "no limit":
	// without them a connection that dribbles one header line every few seconds is
	// held open indefinitely, and the shipped compose file publishes this port
	// directly with no reverse proxy in front to absorb it. WriteTimeout is
	// deliberately generous rather than absent — large attachment downloads stream
	// through this same server.
	//
	// ReadTimeout stays tight because it covers the whole request INCLUDING the
	// body, and almost every route reads at most a few KB. The handful that accept
	// a multi-megabyte upload extend it per-request via withUploadDeadline.
	// MaxHeaderBytes is set explicitly because net/http's default is 1 MiB and
	// it is a TOTAL per-connection budget with no per-header limit — one request
	// may carry a single 1,024,000-byte header value. Any handler that retains
	// something derived from a header (deviceAuthFromRequest's lockout key was
	// the concrete case) then holds a caller-chosen megabyte, and the compose
	// file publishes this port directly with a mem_limit well below what a few
	// thousand of those cost. 64 KiB is far above any real request here: the
	// largest legitimate headers are the session cookie pair and an
	// Authorization line.
	s.httpServer = &http.Server{
		Addr:              ":" + strconv.Itoa(port),
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	if portErr != nil {
		s.prepareErr = portErr
		return
	}

	// Optional inbound TLS — see tls.go. The error is stashed rather than returned
	// because Prepare has no error return; Serve surfaces it and refuses to start.
	// It must NOT degrade to plain HTTP: an operator who configured a certificate
	// believes this port is encrypted, and quietly serving cleartext is worse than
	// not starting.
	certFile, keyFile, err := tlsFilesFromEnv()
	if err == nil {
		s.tlsConfig, err = newTLSConfig(certFile, keyFile)
	}
	if err != nil {
		s.prepareErr = fmt.Errorf("tls configuration: %w", err)
		return
	}
	if s.tlsConfig != nil {
		s.httpServer.TLSConfig = s.tlsConfig
		s.tlsCertFile, s.tlsKeyFile = certFile, keyFile
	}

	if s.pinCertFile, s.pinProbe, err = pinSourcesFromEnv(); err != nil {
		s.prepareErr = err
		return
	}
	if s.pinProbe && s.pinCertFile == "" {
		s.logger.Warn("KYPOST_TLS_PIN_PROBE=true: pairing links and TLS pin rollover will pin whatever certificate this host's outbound connection to SERVER_BASE_URL is shown; anyone controlling that path with a certificate this host trusts can get their key accepted by paired devices. Prefer KYPOST_TLS_CERT_FILE where a certificate can be mounted")
	}
}

// Serve binds the address configured on the prepared *http.Server and blocks
// until Shutdown (or Close) stops it, at which point it returns nil —
// http.ErrServerClosed is the expected result of a graceful stop. Prepare is
// called automatically if it hasn't been already, but callers that need
// race-free Shutdown coordination should call Prepare themselves first.
func (s *Server) Serve() error {
	if s.httpServer == nil {
		s.Prepare()
	}
	// Fatal here rather than a fallback to a default port or cleartext.
	if s.prepareErr != nil {
		return s.prepareErr
	}

	var err error
	if s.tlsConfig != nil {
		s.logger.Info("api server starting", "addr", s.httpServer.Addr, "scheme", "https")
		// Paths are already in TLSConfig.GetCertificate; passing empty strings
		// tells net/http to use it, which is what makes renewal reload work.
		err = s.httpServer.ListenAndServeTLS("", "")
	} else {
		s.logger.Info("api server starting", "addr", s.httpServer.Addr, "scheme", "http")
		err = s.httpServer.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Run is a convenience wrapper for callers that don't need to call Shutdown
// from elsewhere: it prepares and serves in one blocking call.
func (s *Server) Run() error {
	s.Prepare()
	return s.Serve()
}

// Shutdown gracefully stops the HTTP server: it stops accepting new connections
// immediately and drains ordinary requests up to ctx's deadline, then waits
// for detached backups (including audit) for at most depositBudget and, beside
// that, for the canceled imports for at most importStopWait.
// Safe to call even if Prepare was never invoked (a no-op) or before Serve's
// goroutine has started — the eventual Serve call observes the server is
// already shutting down and returns promptly instead of blocking on Accept.
func (s *Server) Shutdown(ctx context.Context) error {
	defer s.closeIPHasher()
	if s.httpServer == nil {
		return nil
	}
	httpErr := s.httpServer.Shutdown(ctx)
	s.cancelImports()
	s.stopNameChecks()
	// Beside the two waits below, not before them: together they must stay within the api's
	// stopwaitsecs (supervisord.conf).
	var imports sync.WaitGroup
	imports.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), importStopWait)
		defer cancel()
		if !s.waitForImports(ctx) {
			s.logger.Warn("mail import still running at shutdown")
		}
	})
	defer imports.Wait()
	provisionCtx, stopped := context.WithTimeout(context.Background(), provisionStopWait)
	s.stopProvisioning(provisionCtx)
	stopped()
	backupCtx, cancel := context.WithTimeout(context.Background(), depositBudget)
	defer cancel()
	return errors.Join(httpErr, s.waitForBackups(backupCtx))
}

func (s *Server) hashIP(raw string) string {
	if s == nil || s.ipHasher == nil {
		return ""
	}
	return s.ipHasher.Hash(raw)
}

func (s *Server) closeIPHasher() {
	if s != nil && s.ipHasher != nil {
		s.ipHasher.Close()
	}
}

// StartPickupSweeper runs PickupStore.Sweep on an interval for the process
// lifetime, mirroring processor.Poller's ticker/cancel pattern. Call once after
// NewServer, e.g. `go srv.StartPickupSweeper(context.Background())`.
func (s *Server) StartPickupSweeper(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// pickupLinkTTL, not a separate longer number. The notification email tells the
			// recipient the link "expires in 7 days or as soon as it's opened", and a
			// record is unusable past its ExpiresAt anyway — so a 30-day sweep only meant
			// the message sat on disk for 23 days after the last moment anyone could read
			// it.
			if err := s.pickupStore.Sweep(pickupLinkTTL); err != nil {
				s.logger.Error("pickup sweep failed", "error", err.Error())
			}
		}
	}
}

// StartEnvelopeSweeper reclaims expired wrapped-envelope rows for every
// account, hourly, alongside the other maintenance passes.
//
// users.Store compacts on any write already, which covers every account that is
// being used. This covers the one that is not: a device envelope expires,
// nothing else about that account ever changes, and the row stays in users.json
// forever — invisible to WrappedEnvelopes(), invisible to the 32-slot cap, and
// inside the file every authenticated request reads through. Compaction-on-write
// is opportunistic; this is what makes the TTL a guarantee.
//
// Hourly against a seven-day TTL is deliberately coarse. Nothing reads an
// expired row, so the only thing the interval controls is how long dead bytes
// sit on disk, and a tighter one would take the global users.json lock more
// often to reclaim the same bytes.
func (s *Server) StartEnvelopeSweeper(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			removed, err := s.users.SweepExpiredEnvelopes()
			if err != nil {
				s.logger.Error("expired envelope sweep failed", "error", err.Error())
				continue
			}
			if removed > 0 {
				s.logger.Info("reclaimed expired pgp envelope slots", "removed", strconv.Itoa(removed))
			}
		}
	}
}

// StartContactPhotoSweeper reclaims contact-photo files no live contact
// references, for every user, on the same hourly cadence as the pickup sweep.
//
// Photo filenames are content hashes, so two contacts with the same picture
// share one file and no handler can safely delete on unlink — clearing one
// contact's photo would blank the other's. DELETE .../photo therefore only
// clears the reference, and the bytes come back only through this sweep.
//
// One user's failure is logged and skipped rather than aborting the pass, so a
// single corrupt contacts file cannot stop every other account being reclaimed.
func (s *Server) StartContactPhotoSweeper(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			users, err := s.users.List()
			if err != nil {
				s.logger.Error("contact photo sweep could not list users", "error", err.Error())
				continue
			}
			for _, u := range users {
				if err := s.sweepContactPhotos(ctx, u.ID); err != nil {
					s.logger.Error("contact photo sweep failed",
						"user_id", u.ID, "error", err.Error())
				}
			}
		}
	}
}

// StartSessionSweeper reclaims sessions that passed their idle timeout or
// absolute lifetime without anyone presenting them again. Call once after
// NewServer.
//
// Without it, s.sessions only ever shrinks when a token is presented again
// (currentUser), logged out, or revoked — so every session belonging to a user
// who simply closed the tab is pinned for the process lifetime. Every other
// bounded map in this package already has a sweep; the one holding live
// credentials was the exception.
func (s *Server) StartSessionSweeper(ctx context.Context) {
	ticker := time.NewTicker(sessionSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sweepSessions(time.Now())
			s.logSaturatedLockouts()
		}
	}
}

// logSaturatedLockouts reports any lockout table that has hit its hard cap: a
// flood in progress, which may be forgiving partial strikes or, if every entry
// is a live lockout, answering new callers 429. See loginLockoutHardCap.
func (s *Server) logSaturatedLockouts() {
	if s.logger == nil {
		return
	}
	for name, lockout := range map[string]*failureLockout{
		"login":           s.loginLockout,
		"login_ip":        s.loginIPLockout,
		"review_pairing":  s.reviewPairingLockout,
		"mcp":             s.mcpLockout,
		"mcp_user":        s.mcpUserLockout,
		"mfa":             s.mfaLockout,
		"password_change": s.passwordChangeLockout,
		"device":          s.deviceLockout,
	} {
		if lockout != nil && lockout.Saturated() {
			s.logger.Error("lockout table saturated",
				"table", name,
				"hard_cap", strconv.Itoa(lockout.HardCap()),
				"effect", "stalest unlocked entries are evicted for new callers; if only live lockouts remain, new callers receive 429")
		}
	}
}

// sweepSessions drops every session dead as of now. Split out so tests can
// drive it directly instead of waiting on the ticker.
func (s *Server) sweepSessions(now time.Time) int {
	if s.shared != nil {
		return 0 // expired rows go with the elected coordination cleanup
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	removed := 0
	for token, sess := range s.sessions {
		if s.sessionExpired(sess, now) {
			delete(s.sessions, token)
			removed++
		}
	}
	return removed
}

// mfaChallengeSweepInterval is a var rather than an inline literal so tests can
// shrink it, mirroring sendAsCooldownSweepInterval below. Challenges live five
// minutes (mfa.challengeTTL), so sweeping every minute keeps the map's steady
// state to roughly one interval's worth of abandonments.
var mfaChallengeSweepInterval = time.Minute

// StartMFAChallengeSweeper reclaims login challenges that expired without
// anyone completing (or abandoning through) them. Call once after NewServer.
//
// Without it, mfa.Store only ever shrank when a challenge was presented again,
// consumed, or explicitly purged — so every login that reached the
// second-factor prompt and stopped there was pinned for the process lifetime.
func (s *Server) StartMFAChallengeSweeper(ctx context.Context) {
	ticker := time.NewTicker(mfaChallengeSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mfaChallenges.SweepExpired(time.Now())
		}
	}
}

// sendAsCooldownSweepInterval is a var rather than an inline literal (unlike
// StartPickupSweeper's ticker) solely so tests can shrink it to observe a
// real tick without waiting out the production interval; production always
// runs with the 1-hour default below.
var cooldownSweepInterval = 1 * time.Hour

// StartCooldownSweeper runs sweep on every cooldown map for the process
// lifetime, mirroring StartPickupSweeper. Call once after NewServer.
//
// Every instance, from one ticker. It used to sweep only sendAsCooldown,
// because that was the instance whose bug prompted the sweep; the copies made
// before the sweep existed never got one.
func (s *Server) StartCooldownSweeper(ctx context.Context) {
	ticker := time.NewTicker(cooldownSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, c := range []*keyedLimiter{s.sendAsCooldown, s.kypulseConfirmCooldown, s.notificationTestCooldown, s.nativeRelayCheckCooldown, s.deliverabilityCooldown, s.mfaPushLimiter, s.mcpCallLimiter} {
				c.sweep()
			}
		}
	}
}

// handleHealth serves this process's health, overlaid with the daemon's.
//
// The overlay is the whole point. Under supervisord the poller is a different
// process with its own in-memory health.Service, so the classifier and
// native-push flags served here were the API's own — permanently false, because
// nothing in the API process classifies mail or sends a push. A container whose
// poller had been dead for a week answered this endpoint with "healthy" and
// rendered "Working" on the health page. See health.MergeDaemonReport.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	st := s.mergedHealthStatus()
	status := http.StatusOK
	if !st.Healthy {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, st)
}

func (s *Server) mergedHealthStatus() health.Status {
	st := s.health.GetStatus()
	// Merged unconditionally, including when there is no store to read from.
	//
	// A nil globalStore means state.New failed at startup for the very
	// directory the daemon keeps its checkpoints and per-user state in, so
	// "this process cannot see the daemon" is exactly as true then as when the
	// daemon has stopped writing — and skipping the overlay would answer
	// "healthy" on it, which is the failure this endpoint was changed to stop
	// telling. MergeDaemonReport already reads an empty report as unhealthy, so
	// failing closed is just handing it the empty one.
	//
	// The blast radius of doing so is a 503 here and a red container
	// healthcheck. Nothing restarts on it: monitorHealth (app.go) watches the
	// in-memory status, not this merged one.
	raw := ""
	if s.globalStore != nil {
		raw = s.globalStore.DaemonHealth()
	}
	st = health.MergeDaemonReport(st, raw, time.Now())
	return st
}

// currentPollTick is the stored tick's time, or the daemon's last poll cycle
// when that is later and vouches for userID: a fresh report, the user not among
// those it missed and that list complete. A stored tick older than two refreshes
// is left as it is: a polled mailbox's is rewritten about hourly
// (state.PollTickRefresh plus the quiet recheck), so this account was not polled,
// for example because it was deactivated (those are not listed).
func (s *Server) currentPollTick(userID, tickAt string) string {
	st := s.mergedHealthStatus()
	if st.DaemonStale || st.PollCycleUTC == "" || st.PollMissedMore || slices.Contains(st.PollMissed, userID) {
		return tickAt
	}
	at, err := time.Parse(time.RFC3339, tickAt)
	cycle, cerr := time.Parse(time.RFC3339, st.PollCycleUTC)
	if err != nil || cerr != nil || !cycle.After(at) || time.Since(at) > 2*state.PollTickRefresh {
		return tickAt
	}
	return st.PollCycleUTC
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	cfg := s.cfg
	s.cfgMu.RUnlock()
	store, err := s.storeFor(r)
	if err != nil {
		writeOpenError(w, "user state", err)
		return
	}
	processedSince := time.Now().UTC().Add(-1 * time.Hour)
	// A failed checkpoint read is reported as such rather than rendered as an
	// empty string, which on this page is indistinguishable from "never polled".
	checkpoint, err := store.Checkpoint()
	if err != nil {
		s.logger.Error("status: checkpoint read failed", "error", err.Error())
		checkpoint = ""
	}
	resp := map[string]any{
		"version":                 appversion.String(),
		"databaseBackend":         dbbackend.Name(),
		"scanIntervalSeconds":     cfg.Scan.IntervalSeconds,
		"rateLimits":              cfg.RateLimits,
		"checkpoint":              checkpoint,
		"checkpointReadFailed":    err != nil,
		"emailsProcessedLastHour": store.ProcessedSince(processedSince),
		"serverTimeUtc":           time.Now().UTC().Format(time.RFC3339),
		"stateDiskBytes":          store.DiskUsageBytes(),
		"lastCleanupUtc":          store.LastCleanup(),
	}

	// Poll freshness. `healthy` above tracks IMAP reachability, which a daemon
	// that has stopped ticking altogether still satisfies, so without this the
	// page cannot tell a working poller from a stopped one. Reported as the
	// tick's own timestamp rather than an age, so the client measures against
	// serverTimeUtc and a skewed browser clock is visible instead of silent.
	if tick, ok, heldSince, tickErr := store.LastPollTick(); tickErr != nil {
		s.logger.Error("status: poll tick read failed", "error", tickErr.Error())
	} else {
		if ok {
			if ac, authed := authFromContext(r); authed {
				tick.AtUTC = s.currentPollTick(ac.UserID, tick.AtUTC)
			}
			resp["lastPollTick"] = tick
		}
		if heldSince != "" {
			// The checkpoint is deliberately not advancing because messages are
			// waiting to be retried. Routine for a tick; an hour of it is a
			// classifier that never came back.
			resp["checkpointHeldSinceUtc"] = heldSince
		}
	}

	// Messages currently waiting to be retried, and how long the oldest has
	// been waiting.
	//
	// checkpointHeldSinceUtc above says the poller is holding position; this
	// says how much mail is behind that hold and how stuck it is. The two
	// answer different questions, and only this one distinguishes "one message
	// is being retried right now" from "forty messages have been retried since
	// this morning" — the second being a stuck IMAP account rather than a
	// blip. Anything here is retired by the poller's attempt cap eventually, so
	// a number that only grows is the signal.
	if deferred, oldest, defErr := store.DeferralStats(); defErr != nil {
		s.logger.Error("status: deferral stats read failed", "error", defErr.Error())
	} else {
		resp["deferredMessages"] = deferred
		if oldest != "" {
			resp["oldestDeferredUtc"] = oldest
		}
	}

	// Messages whose processing failed in the last 24h. One row per affected
	// message, not per retry attempt, so this counts mail rather than effort.
	if failed, failErr := store.FailedDecisionsSince(time.Now().UTC().Add(-24 * time.Hour)); failErr != nil {
		s.logger.Error("status: failed-decision count failed", "error", failErr.Error())
	} else {
		resp["failedLast24h"] = failed
	}
	// Classifier admission depth. Without this the only symptom of a backlog
	// the model cannot drain is mail that quietly classifies late — the poll
	// tick reports success either way, and the health check only watches IMAP.
	//
	// Reported only when this process is the one doing the classifying. Under
	// supervisord it is not: `--mode server` builds its own classifier client
	// for the version check (ollama_version.go) and never classifies a message
	// with it, so its queue is structurally empty and publishing it renders a
	// permanent "0 queued, 0 in flight" over whatever the daemon is actually
	// struggling with. An absent field is a UI that shows nothing; a zero is a
	// UI that shows "fine".
	if s.classifier != nil && s.poller != nil {
		resp["classifier"] = s.classifier.Stats()
	}

	// How this server resolved the caller's address, and whether it believed the
	// forwarded headers to do it.
	//
	// Nothing logs the client IP (deliberately — see log_privacy_test.go), so an
	// operator standing up a reverse proxy has no other way to confirm the lockouts
	// key off real callers. Getting it wrong is silent and cuts both ways: a
	// forgeable value defeats every rate limit, and a CONSTANT value makes the
	// per-IP lockout one shared bucket where 50 failures from anyone locks out
	// sign-in for everyone.
	//
	// Safe to return: the caller's own address, plus a deployment property. Behind a
	// correct proxy clientIp is YOUR public address and proxyHeadersTrusted is true;
	// a loopback or bridge address means every user shares one lockout key.
	resp["clientIp"] = clientIP(r)
	resp["proxyHeadersTrusted"] = proxyHeadersTrusted(r)
	if ac, ok := authFromContext(r); ok && s.multiTenant() && ac.Role == users.RoleAdmin && s.isStaff(ac) {
		resp["externalSendBudget"] = map[string]any{"scope": "cell", "available": false}
		if limit, err := config.ExternalCellRecipientsPerDay.Get(); err == nil {
			if budget, err := s.globalStore.ExternalCellUsage(r.Context(), limit, config.ExternalCellReserve(limit), time.Now()); err == nil {
				resp["externalSendBudget"] = budget
			}
		}
		if usage, err := s.orgGate().MaskedCreations(r.Context()); err == nil {
			resp["maskedAddressCreations"] = usage
		}
		if s.objects != nil {
			if lost, err := s.globalStore.LostBodies(); err != nil {
				s.logger.Error("status: lost message count read failed", "error", err.Error())
			} else {
				resp["lostMessageBodies"] = lost
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// imapConfigPayload aliases mailmsg.IMAPConfigPayload, which moved to package
// mailmsg so the mail poller can read stored IMAP/SMTP credentials without an
// api->processor->api import cycle.
type imapConfigPayload = mailmsg.IMAPConfigPayload

type mailRequest struct {
	Subject string
	Body    string
	// EncodedBody is the request body encoded before it enters any outbound
	// MIME message. Body remains raw for drafts and pickup storage.
	EncodedBody string
	Mode        string
	To          []string
	CC          []string
	BCC         []string
	Attachments []mailmsg.Attachment
	Encrypt     bool
	Sign        bool
	// PGPDraft is a browser-encrypted PGP/MIME draft, appended verbatim.
	PGPDraft string
	// AllowPickupFallback opts in to the one-time pickup link for recipients
	// with no usable PGP key. Absent means refuse: that fallback stores the
	// message's plaintext server-side for seven days and mails the link in
	// the clear, so it is a downgrade the sender has to choose out loud.
	AllowPickupFallback bool
	From                string
	ReplyToMessageID    string
	ReplyToMailbox      string
	// CalendarReplyICS is the request's raw calendarReply.ics; send validates
	// it into CalendarReply (validated, CRLF-normalised), drafts ignore it.
	CalendarReplyICS *string
	CalendarReply    []byte
	// SendAt, when set, schedules the send instead (send only; drafts ignore it).
	SendAt time.Time
	// SendDelay asks for the user's Send delay; a client that never sets it
	// keeps sending at once. Delayed is set when the hold applies.
	SendDelay, Delayed bool
}

// Size limits for one outgoing message.
//
// maxMailRequestBytes is the hard cap on the request body — what a user
// experiences as "how big an upload is allowed" — and is the one fixed by hand.
// maxMailAttachmentBytes is DERIVED from it: attachments travel base64-encoded
// inside the JSON body, so a decoded budget above (request cap × 3/4) can never
// be reached and only produces a confusing error at the wrong layer.
// mailRequestOverheadBytes reserves 1 MiB for JSON scaffolding, recipients,
// subject and body, far more than those need.
//
// The client-side-encrypted paths (maxClientCiphertextBytes,
// maxSealedPickupBytes) deliberately track the INBOUND message cap instead: they
// carry an already-armored ciphertext sized by what the browser produced, and
// are bounded so a send cannot exceed what a receive can handle.
const (
	maxMailRequestBytes      = 25 << 20
	mailRequestOverheadBytes = 1 << 20
	// 3/4 undoes base64's 4/3 expansion.
	maxMailAttachmentBytes = (maxMailRequestBytes - mailRequestOverheadBytes) / 4 * 3
)

// The two size-refusal messages, derived from the constants above rather than
// written out. The attachment message previously read "max 25 MB total" as a
// hardcoded string while the constant it described was a separate literal —
// so changing one silently made the other a lie to the user's face.
var (
	mailTooLargeMessage        = mailTooLarge(maxMailRequestBytes)
	attachmentsTooLargeMessage = fmt.Sprintf(
		"attachments too large (max %d MB total)", maxMailAttachmentBytes>>20)
)

func mailTooLarge(limit int64) string {
	return fmt.Sprintf("message too large (max %d MB including attachments)", limit>>20)
}

// pgpRecipientPlan splits an encrypted send's To/CC/BCC recipients by PGP key
// availability and status. To/CC recipients with a usable key share one
// ciphertext, matching how a normal email is visible to every To/CC recipient.
// BCC recipients are kept separate so each can be encrypted individually in
// buildPGPDeliveries — sharing a ciphertext, and its embedded recipient key IDs,
// would deanonymize them. Recipients with no key on file, or whose key is
// revoked or expired, land in withoutKeyEmails and fall back to the plaintext
// pickup-link notification.
type pgpRecipientPlan struct {
	toCCEmails       []string
	toCCKeys         []string
	bccEmails        []string
	bccKeys          []string
	withoutKeyEmails []string
	// keyChangedEmails are recipients whose PINNED key no longer matches what
	// discovery returns. Kept apart from withoutKeyEmails because the two mean
	// opposite things: "no key on file" is an absence the pickup fallback exists
	// to cover, while a broken pin is the TOFU control firing — the one signal
	// that a key substitution may be in progress. Folding them together made the
	// fallback mail the plaintext of exactly the messages the pin was protecting.
	keyChangedEmails []string
}

// pgpDelivery is one PGP/MIME ciphertext and the SMTP recipient(s) it
// should be delivered to in a single transaction.
type pgpDelivery struct {
	Recipients []string
	Ciphertext []byte
}

func (s *Server) handleFrontend(w http.ResponseWriter, r *http.Request) {
	// An /api/ path that reached the catch-all is one the mux did not
	// register. Serving index.html for it — 200, a page of HTML — makes a
	// mistyped endpoint indistinguishable from a working one, and forces every
	// client to sniff the body to find out which it got.
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": "unknown api endpoint",
			"path":  r.URL.Path,
		})
		return
	}

	frontendDir := config.FrontendDir()
	indexPath := filepath.Join(frontendDir, "index.html")

	requestPath := path.Clean("/" + r.URL.Path)
	relPath := strings.TrimPrefix(requestPath, "/")

	if relPath != "" {
		// os.Root, not a lexical prefix check: os.Stat and http.ServeFile
		// follow symlinks, so a link under frontendDir pointing at
		// /kypost/private satisfies any string comparison you can write.
		if root, err := os.OpenRoot(frontendDir); err == nil {
			defer root.Close()
			if info, err := root.Stat(relPath); err == nil && !info.IsDir() {
				if f, err := root.Open(relPath); err == nil {
					defer f.Close()
					// Vite content-hashes asset filenames, so anything under
					// assets/ is immutable by construction.
					if strings.HasPrefix(relPath, "assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					} else if relPath == "index.html" {
						s.setAppShellHeaders(w)
					}
					// http.ServeContent falls back to mime.TypeByExtension,
					// whose builtin table has no .woff2 and whose only other
					// source is /etc/mime.types — absent from debian-slim. The
					// self-hosted fonts would otherwise be sniffed and served
					// as application/octet-stream.
					if strings.HasSuffix(relPath, ".woff2") {
						w.Header().Set("Content-Type", "font/woff2")
					}
					if strings.HasSuffix(relPath, ".wasm") {
						serveWasm(w, r, root, relPath, info, f)
						return
					}
					http.ServeContent(w, r, info.Name(), info.ModTime(), f)
					return
				}
			}
		}
	}

	// index.html names the current hashed bundles: browsers revalidate it, so a
	// tab opened after an upgrade loads the new build.
	if _, err := os.Stat(indexPath); err == nil {
		s.setAppShellHeaders(w)
		http.ServeFile(w, r, indexPath)
		return
	}

	http.Error(w, "frontend assets not found; build frontend and set FRONTEND_DIR", http.StatusNotFound)
}

// appShellIntegrityPolicy refuses, in the hosted build, any script the app shell loads without
// SRI: that build is one script hashed into index.html (frontend vite.config.ts ky-sri). Other
// builds load unhashed, code-split chunks and send no policy.
var appShellIntegrityPolicy = map[bool]string{true: "blocked-destinations=(script)"}[config.HostedBuild]

func (s *Server) setAppShellHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Security-Policy", appShellPolicy(s.contentSecurityPolicy()))
	if appShellIntegrityPolicy != "" {
		w.Header().Set("Integrity-Policy", appShellIntegrityPolicy)
	}
}

// pinnedPageScript is, in the hosted build, the SRI value of the static script file a
// server-rendered page loads; it sets the page's Integrity-Policy.
// Elsewhere it is "". An unreadable file is an error: no pin, no page.
func pinnedPageScript(w http.ResponseWriter, file string) (integrity string, err error) {
	if appShellIntegrityPolicy == "" {
		return "", nil
	}
	js, err := os.ReadFile(filepath.Join(config.FrontendDir(), file))
	if err != nil {
		return "", err
	}
	sum := sha512.Sum384(js)
	w.Header().Set("Integrity-Policy", appShellIntegrityPolicy)
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// hostedCaptchaRefusal refuses Turnstile in the hosted build: its loader is unversioned, so it
// cannot carry SRI, and the hosted Integrity-Policy would block it in the browser anyway.
func hostedCaptchaRefusal(p captcha.Provider) error {
	if appShellIntegrityPolicy != "" && p == captcha.ProviderTurnstile {
		return errors.New("CAPTCHA_PROVIDER=turnstile is not available in the hosted build: its script cannot be pinned; use pow or friendly")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")

	gw, ok := w.(gzipWriter)
	if !ok {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
		return
	}

	body, err := json.Marshal(v)
	if err != nil {
		// Identical to what the Encoder path does with an unmarshalable value:
		// send the status and nothing else. Nothing useful is left to say once
		// the value itself will not serialize.
		w.WriteHeader(status)
		return
	}
	if len(body) < minGzipBytes {
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	gw.Header().Set("Content-Encoding", "gzip")
	gw.WriteHeader(status)
	zw := gzip.NewWriter(gw)
	defer func() { _ = zw.Close() }()
	_, _ = zw.Write(body)
}

func randomToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) handleInstallerNetwork(w http.ResponseWriter, r *http.Request) {
	scheme := "http"
	if isRequestSecure(r) {
		scheme = "https"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"clientIp": clientIP(r), "proxyHeadersTrusted": proxyHeadersTrusted(r), "scheme": scheme})
}

// SetFeedbackSigner configures the native outbox before listeners start.
func (s *Server) SetFeedbackSigner(signer mailmsg.FeedbackSigner) { s.feedbackSigner = signer }

// SetDomainKey hands over the key of customers' DKIM keys before the sweepers start.
func (s *Server) SetDomainKey(key []byte) { s.domainKey = key }

// SetDKIMPublisher hands over the writer of customers' DKIM records before the sweepers start.
// It is set where customers' domains are off too, because the erasure of an organization
// removes its records.
func (s *Server) SetDKIMPublisher(p tenancy.DKIMPublisher) { s.dkimPublisher = p }
