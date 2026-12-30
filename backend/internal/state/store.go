package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Store is one account's state, backed by SQLite.
//
// There is no in-memory copy of the data and no mutex: every method reads or
// writes the database directly, so two Stores over the same directory — the
// normal case, since the api and daemon are separate processes — always agree.
type Store struct {
	baseDir string
	db      *sql.DB
	// unlocked, in tests, runs as a named lock's connection is about to be discarded.
	unlocked func()
	// sesCellEval is when SendRefusal last read the cell's SES rates (Unix seconds).
	sesCellEval atomic.Int64
	// sesSwept is when SweepSES last ran (Unix seconds).
	sesSwept atomic.Int64
	closed   atomic.Bool
	// shared is the user-state scope of a shared_v2 store (shared.go), nil
	// on the per-user layout.
	shared *dbbackend.Scope
}

// Native notification delivery modes. "push" (the default) sends via the
// Cloudflare/Firebase relay; "pull" bypasses the relay entirely and instead
// queues notifications server-side for the mobile app to fetch over plain HTTP.
const (
	DeliveryModePush = "push"
	DeliveryModePull = "pull"
)

// maxPullNotifications bounds the per-user pull queue so an offline device can
// never grow the state file without limit; the oldest entries are dropped.
const maxPullNotifications = 100

type Decision struct {
	MessageID string `json:"messageId"`
	Sender    string `json:"sender"`
	SentTo    string `json:"sentTo,omitempty"`
	Subject   string `json:"subject"`
	Label     string `json:"label"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	AtUTC     string `json:"atUtc"`
}

type NotificationSubscription struct {
	Endpoint  string `json:"endpoint"`
	Auth      string `json:"auth"`
	P256DH    string `json:"p256dh"`
	UserAgent string `json:"userAgent,omitempty"`
	UpdatedAt string `json:"updatedAt"`
	// The sign-in of the web session that stored it, as NativeDevice has. Empty without one.
	SSOIssuer   string `json:"-"`
	SSOClientID string `json:"-"`
	SSOSubject  string `json:"-"`
	SSOSID      string `json:"-"`
	SSOIssuedAt int64  `json:"-"`
	// SessionMark names that web session, any kind of sign-in. It is no credential.
	SessionMark string `json:"-"`
}

type NativeDevice struct {
	DeviceID     string `json:"deviceId"`
	Platform     string `json:"platform"`
	PushToken    string `json:"pushToken"`
	DeviceName   string `json:"deviceName,omitempty"`
	AppVersion   string `json:"appVersion,omitempty"`
	UserAgent    string `json:"userAgent,omitempty"`
	RegisteredAt string `json:"registeredAt"`
	UpdatedAt    string `json:"updatedAt"`
	// UserID is a self-describing/defense-in-depth stamp of the owning user;
	// per-user isolation is already structural via the state directory layout.
	UserID string `json:"userId,omitempty"`
	// MFAApprover reports whether this device may approve/deny push-2FA login
	// challenges. New pairings set it true. Devices paired before this field
	// existed decode as false and are handled by the graceful-default rule at
	// challenge-fanout time (see api.approverDevices).
	MFAApprover bool `json:"mfaApprover"`
	// Transport specifies the push delivery transport: "fcm", "apns", or "unifiedpush".
	// Empty/absent means derive from Platform: "ios"/"macos" -> "apns", else "fcm".
	Transport string `json:"transport,omitempty"`
	// P256DH and Auth are the WebPush (RFC 8291) subscription keys the
	// UnifiedPush connector generated for this endpoint. Present only for
	// Transport == "unifiedpush"; without them the payload would have to go to
	// the distributor's broker in the clear, and the connector drops anything it
	// cannot decrypt. Mirrors NotificationSubscription's fields for browser push.
	P256DH string `json:"p256dh,omitempty"`
	Auth   string `json:"auth,omitempty"`
	// EnrollmentPublicKey is this device's X-Wing (v6) or P-256 public key for encrypted-mail
	// enrollment, published by the device under its own pairing credential. A
	// public key is not a capability: it lets a browser seal TO this device and
	// confers nothing by itself, which is why a device may publish its own while
	// only a session may mint the sealing. Devices paired before this existed
	// decode as empty, meaning "not enrolled and cannot be" until they publish.
	EnrollmentPublicKey string `json:"enrollmentPublicKey,omitempty"`
	EnrollmentKeyAt     string `json:"enrollmentKeyAt,omitempty"`
	// Codec support reported with this enrollment key, not proof of possession or persistence.
	EnrollmentEnvelopeVersions []int `json:"enrollmentEnvelopeVersions"`
	// OpenPGP codecs reported by the device, independent of envelope transport.
	OpenPGP []string `json:"openpgp"`
	// EncryptionEnrolled is DEVICE-REPORTED: whether the device can still open
	// its local envelope. It is not a record of what the browser did, because
	// those diverge — reinstalling the app destroys the keystore key, as does a
	// biometric-enrollment change on some configurations. A marker that only ever
	// turned on would tell the user a device is protected when it can read
	// nothing, so the device restates it on every registration call.
	EncryptionEnrolled bool `json:"encryptionEnrolled"`
	// EnrolledVersion, EnrolledGeneration and EnrolledFingerprint are what the
	// server delivered to this device, written at delivery and only ever
	// confirmed by the device's acknowledgement (EncryptionEnrolled). The
	// device cannot write them, so no acknowledgement can create an enrollment
	// the account did not deliver. A send from a device whose recorded
	// generation is no longer the account's current one is refused until it
	// enrolls again.
	EnrolledVersion     int    `json:"enrolledVersion,omitempty"`
	EnrolledGeneration  uint64 `json:"enrolledGeneration,omitempty"`
	EnrolledFingerprint string `json:"enrolledFingerprint,omitempty"`
	// SecretHash is the hash of this device's own pairing secret, minted once
	// at registration — users.HashDeviceSecret format; an untagged legacy scrypt
	// hash (devices paired before HashDeviceSecret) never verifies and
	// the device must re-pair.
	// Verify only through users.VerifyDeviceSecret, which rejects the legacy form. The raw
	// secret is never stored, and this must never reach an API response — see
	// Redacted().
	SecretHash string `json:"secretHash,omitempty"`
	// Hosted SSO binding and expiry metadata (unix seconds). Empty/0 in single-tenant mode.
	SSOIssuer     string `json:"-"`
	SSOClientID   string `json:"-"`
	SSOSubject    string `json:"-"`
	SSOSID        string `json:"-"`
	SSOIssuedAt   int64  `json:"-"`
	ExpiresAt     int64  `json:"-"`
	HardExpiresAt int64  `json:"-"`
	// Only a fresh native OIDC exchange with key delivery grants encrypted book access.
	// Ordinary push updates use SetNativeDevicePush. Replacement registrations get no grant.
	BookOrg string `json:"-"`
	// NativeSignIn is written only by this server: no request field reaches it.
	NativeSignIn NativeSignInKeys `json:"-"`
}

// NativeSignInKeys says how a phone that signed in natively stands with the account's mail
// keys. A key change clears the enrollment record, so that record alone cannot tell a phone
// that never had keys from one still holding older ones; this can.
//
// Below 0 the phone is making the account's keys itself, or a write of them ended unclear. That
// counts like NativeSignInMayHoldKeys.
type NativeSignInKeys int

// All read the row as it was, so they belong in the statement that clears the delivery record.
const (
	// forgetDelivery: a phone at 1 with a delivery on record got it from an older server that did
	// not move it to 0. Clearing the record must not make it look keyless again.
	forgetDelivery = `native_signin = CASE WHEN native_signin = 1 AND enrolled_version <> 0 THEN 0 ELSE native_signin END`
	// removeCopy ends a phone's right to confirm keys by itself. An iPhone may hold them since its
	// sign-in without having said so; an Android phone gets them only by a delivery.
	removeCopy = `native_signin = CASE WHEN native_signin = 1 AND enrolled_version = 0 AND platform <> 'ios' THEN 1 ELSE 0 END`
	// Below 0 the value counts running key writes: -1 is one, -2 two.
	keyWriteStarts = `native_signin = CASE WHEN native_signin = 1 THEN -1 ELSE native_signin - 1 END`
	keyWriteFailed = `native_signin = CASE WHEN native_signin = -1 THEN 1 ELSE native_signin + 1 END`
)

const (
	// NativeSignInNone is every phone that did not sign in natively, and any phone that has had
	// an enrollment delivery. It holds the account on the older key until it confirms.
	NativeSignInNone NativeSignInKeys = 0
	// NativeSignInNoKeys has no mail keys yet, so it holds nothing back (PGPV6Ready).
	NativeSignInNoKeys NativeSignInKeys = 1
	// NativeSignInOwnKeys got its mail keys without a delivery and proved them; after a key
	// change it fetches and proves them again itself.
	NativeSignInOwnKeys NativeSignInKeys = 2
	// NativeSignInMayHoldKeys has been handed a copy it can open, or made the keys itself, and has
	// not confirmed. It counts like NativeSignInNone, so a key change cannot leave it behind unseen.
	NativeSignInMayHoldKeys NativeSignInKeys = 3
)

const (
	// HostedNativeDeviceIdleTTL and HostedNativeDeviceHardTTL cap native device
	// credentials in hosted multi-tenant mode (14d sliding idle / 30d absolute, counted
	// from the sign-in the device came from).
	HostedNativeDeviceIdleTTL     = 14 * 24 * time.Hour
	HostedNativeDeviceHardTTL     = 30 * 24 * time.Hour
	HostedNativeDeviceSlideWindow = 5 * time.Minute
)

// HostedNativeDeviceBounds returns the effective (idleExp, hardExp) unix seconds
// for dev in hosted multi-tenant mode. The hard end is never later than 30 days after its
// sign-in token, whatever the row says: KyIdentity can only sign out what it still
// remembers. A device without a sign-in fails closed, as no logout can name it.
func HostedNativeDeviceBounds(dev NativeDevice) (idleExp, hardExp int64, ok bool) {
	if dev.SSOSubject == "" || dev.SSOIssuedAt <= 0 {
		return 0, 0, false
	}
	idleExp, hardExp, ok = storedDeviceBounds(dev)
	hardExp = min(hardExp, dev.SSOIssuedAt+int64(HostedNativeDeviceHardTTL/time.Second))
	return min(idleExp, hardExp), hardExp, ok
}

// storedDeviceBounds reads the row's own limits. Pre-existing rows without explicit columns
// fall back to RegisteredAt+30d / UpdatedAt+14d; untimestamped rows fail closed.
func storedDeviceBounds(dev NativeDevice) (idleExp, hardExp int64, ok bool) {
	if dev.ExpiresAt > 0 && dev.HardExpiresAt > 0 {
		return min(dev.ExpiresAt, dev.HardExpiresAt), dev.HardExpiresAt, true
	}
	reg, err := time.Parse(time.RFC3339, strings.TrimSpace(dev.RegisteredAt))
	if err != nil {
		return 0, 0, false
	}
	hardExp = reg.Add(HostedNativeDeviceHardTTL).Unix()
	if dev.HardExpiresAt > 0 && dev.HardExpiresAt < hardExp {
		hardExp = dev.HardExpiresAt
	}
	lastActive := reg
	if upd, uerr := time.Parse(time.RFC3339, strings.TrimSpace(dev.UpdatedAt)); uerr == nil && upd.After(reg) {
		lastActive = upd
	}
	idleExp = min(lastActive.Add(HostedNativeDeviceIdleTTL).Unix(), hardExp)
	if dev.ExpiresAt > 0 && dev.ExpiresAt < idleExp {
		idleExp = dev.ExpiresAt
	}
	return idleExp, hardExp, true
}

// Redacted returns a copy of d with SecretHash cleared, safe to serialize into
// an API response.
func (d NativeDevice) Redacted() NativeDevice {
	d.SecretHash = ""
	// The WebPush auth secret is a forgery capability: with it and the endpoint
	// URL, anyone can encrypt a notification this device will accept. P256DH is
	// the device's own public key and stays.
	d.Auth = ""
	return d
}

// PullNotification is one queued notification awaiting an App Pull fetch. Seq
// is a per-user monotonic cursor the client advances so it never re-fetches a
// notification it has already seen.
type PullNotification struct {
	Seq       int64             `json:"seq"`
	Title     string            `json:"title"`
	Body      string            `json:"body"`
	Data      map[string]string `json:"data,omitempty"`
	CreatedAt string            `json:"createdAt"`
	// DeviceIDs are the devices this notification was addressed to; nil means
	// every device. A push-MFA challenge goes to approver devices only, and
	// the pull queue must not widen that to every paired device. Not part of
	// the wire shape: the client sees only what was addressed to it.
	DeviceIDs []string `json:"-"`
	// Since, when set, marks a repeat of a new-mail notification first recorded
	// then: on the shared layout it adds nothing for a device that already has
	// an entry for the message (Data's messageId and mailbox) from then on, nor
	// one the cap would already have trimmed. Not stored; ignored on today's
	// layout, which never repeats.
	Since time.Time `json:"-"`
}

type stateFile struct {
	PushAuthScope               string                     `json:"pushAuthScope,omitempty"`
	LastCheckpoint              string                     `json:"lastCheckpoint"`
	Processed                   map[string]string          `json:"processed"`
	Notifications               []NotificationSubscription `json:"notifications,omitempty"`
	NativeDevices               []NativeDevice             `json:"nativeDevices,omitempty"`
	SubscriberID                string                     `json:"subscriberId,omitempty"`
	NativeDeliveryMode          string                     `json:"nativeDeliveryMode,omitempty"`
	PullNotifications           []PullNotification         `json:"pullNotifications,omitempty"`
	PullSeq                     int64                      `json:"pullSeq,omitempty"`
	AICreditsExhausted          bool                       `json:"aiCreditsExhausted,omitempty"`
	AICreditsExhaustedAt        string                     `json:"aiCreditsExhaustedAt,omitempty"`
	OllamaUpdateNotifiedVersion string                     `json:"ollamaUpdateNotifiedVersion,omitempty"`
}

// New opens (creating if needed) the account's state database, applies the
// schema, and imports any pre-SQLite JSON files exactly once.
//
// Serving shared_v2 an account's store is its user-state scope, which a first
// open without a mailbox creates (openTenant).
func New(baseDir string) (*Store, error) {
	if s, shared, err := openTenant(context.Background(), baseDir, true); shared || err != nil {
		return s, err
	}
	return newWithMailSource(context.Background(), baseDir, "imap", false)
}

func newWithMailSource(ctx context.Context, baseDir, source string, existing bool) (*Store, error) {
	expected := ""
	if existing {
		expected = source
	} else if !dbbackend.Postgres() || !vol.OpenDocument(filepath.Join(baseDir, "state.db")).IsTable() {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return nil, err
		}
	}
	db, err := openDB(ctx, filepath.Join(baseDir, "state.db"), expected)
	if err != nil {
		return nil, err
	}
	s := &Store{baseDir: baseDir, db: db}
	if err := preflightPushAuthKeyStore(ctx, db, s.path()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !existing {
		if err := migrateJSONIfPresent(db, s.path(), s.decisionsPath()); err != nil {
			_ = db.Close()
			return nil, err
		}
		// Initialize once: normal opens preserve native bindings, while legacy or
		// recreated state is IMAP and cannot adopt unrelated numeric native IDs.
		if _, err := db.Exec("INSERT OR IGNORE INTO meta(key,value) VALUES('mail_source',?)", source); err != nil {
			_ = db.Close()
			return nil, err
		}
		if source != "imap" {
			if err := s.BindMailSource(source); err != nil {
				_ = db.Close()
				return nil, err
			}
		}
	}

	if err := sealStoredPushAuth(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := sealMigratedStateFile(s.path() + ".migrated"); err != nil {
		_ = db.Close()
		return nil, err
	}

	// Close the handle when the last reference to this Store goes away.
	//
	// A Store is cached and handed out as a bare pointer (api.Server's per-user
	// store cache) and the cache evicts on an idle timer. Closing at eviction closes
	// a live *sql.DB out from under whoever is still holding it — a long attachment
	// stream, a slow IMAP-backed handler, a goroutine that outlived its request —
	// and every query they make afterwards fails with "database is closed". The
	// evictor has a timestamp, not a reference count.
	//
	// Reachability IS the reference count, and the runtime already tracks it.
	// Eviction now just drops the map entry; the fd and its WAL are released once
	// nothing can reach the Store. Close stays for callers that know they are the
	// last owner (tests, shutdown) and is idempotent, so the two cannot conflict.
	//
	// The cleanup captures db, never s: capturing the Store would keep it reachable
	// forever and the cleanup would never run.
	runtime.AddCleanup(s, func(db *sql.DB) { _ = db.Close() }, db)
	return s, nil
}

// Close releases the database handle.
//
// Optional: New registers a runtime cleanup that closes the handle once the
// Store becomes unreachable, so a cache that simply forgets a Store leaks
// nothing. Call this only where the caller genuinely owns the last reference and
// wants the fd back now. Safe to call twice, and safe while another goroutine
// still holds the Store — which is why the idle-store eviction does NOT call it.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// BaseDir returns the store's state directory.
func (s *Store) BaseDir() string {
	if s == nil {
		return ""
	}
	return s.baseDir
}

// Closed reports whether Close has been called on this handle.
func (s *Store) Closed() bool {
	return s == nil || s.closed.Load()
}

// path/decisionsPath name the legacy JSON files. They exist only so the
// migration knows where to look.
func (s *Store) path() string          { return filepath.Join(s.baseDir, "state.json") }
func (s *Store) decisionsPath() string { return filepath.Join(s.baseDir, "decisions.json") }

// tx runs fn inside a single write transaction, rolling back on error. A
// read-modify-write inside one transaction cannot interleave with another
// process's, which is what the old file lock plus read-refresh-mutate-write
// dance only approximated.
func (s *Store) tx(fn func(tx *sql.Tx) error) error {
	return s.txContext(context.Background(), fn)
}

func (s *Store) txContext(ctx context.Context, fn func(tx *sql.Tx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		_ = t.Rollback()
		return err
	}
	return t.Commit()
}

// ---- checkpoint / processed ------------------------------------------------

// Checkpoint returns the last recorded poll checkpoint.
//
// The error is returned rather than logged-and-swallowed: returning "" on a read
// failure makes a broken database indistinguishable from a fresh one, and the
// caller's "no checkpoint yet" branch means "start from the beginning of the
// mailbox" — so a transient SQLITE_BUSY becomes a full re-scan, and a corrupt
// database a full re-scan on every single tick, forever.
func (s *Store) Checkpoint() (string, error) {
	v, err := s.metaGet(metaCheckpoint)
	if err != nil {
		return "", fmt.Errorf("read checkpoint (%s): %w", s.baseDir, err)
	}
	return v, nil
}

func (s *Store) SetCheckpoint(value string) error {
	return s.metaSet(metaCheckpoint, value)
}

// ResetUIDNamespace forgets the processed set, deferrals and woken-message pins,
// whose UIDs now name other messages, and restarts the checkpoint in one transaction, so a
// tick that dies afterwards does not forget the messages it went on to retire.
func (s *Store) ResetUIDNamespace(checkpoint string) error {
	if s.shared != nil {
		return s.resetUIDNamespaceShared(checkpoint)
	}
	return s.tx(func(tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM processed`, `DELETE FROM deferrals`, `UPDATE snoozes SET inbox_id = '' WHERE woken_at > 0`} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return setMeta(tx, metaCheckpoint, checkpoint)
	})
}

// PollTick is the outcome of one completed poll tick, persisted so the health
// page can answer "is mail actually being polled?".
//
// Nothing else could answer it. /api/health reports whether IMAP is reachable,
// which a daemon that has stopped ticking entirely still satisfies, and the
// per-tick counts existed only as a log line. The fields mirror that line.
type PollTick struct {
	AtUTC       string `json:"atUtc"`
	Fetched     int    `json:"fetched"`
	Processed   int    `json:"processed"`
	SkippedSeen int    `json:"skippedSeen"`
	Failed      int    `json:"failed"`
	// Deferred is how many messages this tick deliberately left for a later one
	// (transient classifier failure, spent rate budget, unreadable processed
	// set). Non-zero means the checkpoint is being held back on purpose.
	Deferred int `json:"deferred"`
	// RateLimited is the subset of Deferred that hit the per-user rate budget,
	// which is a configuration answer rather than a fault.
	RateLimited bool `json:"rateLimited"`
	// CheckpointHeld records that the checkpoint did NOT advance to the highest
	// UID fetched, because doing so would have retired the deferred messages.
	CheckpointHeld bool `json:"checkpointHeld"`
}

// PollTickRefresh is how old a stored idle tick may get before another idle
// tick rewrites it. In between, an idle tick writes nothing: the daemon's poll
// cycle (health.Status.PollCycleUTC) says the poller is current.
const PollTickRefresh = time.Hour

// idle reports a tick that found and did nothing.
func (t PollTick) idle() bool {
	t.AtUTC = ""
	return t == PollTick{}
}

// repeats reports whether t says nothing the stored tick does not: both idle,
// and the stored one less than PollTickRefresh older.
func (t PollTick) repeats(raw string) bool {
	var last PollTick
	if !t.idle() || json.Unmarshal([]byte(raw), &last) != nil || !last.idle() {
		return false
	}
	now, err := time.Parse(time.RFC3339, t.AtUTC)
	at, lerr := time.Parse(time.RFC3339, last.AtUTC)
	return err == nil && lerr == nil && !now.Before(at) && now.Sub(at) < PollTickRefresh
}

// RecordPollTick stores the outcome of a completed tick, and maintains the
// sticky "checkpoint held since" timestamp in the same transaction. An idle
// tick that repeats the stored one writes nothing (PollTickRefresh).
//
// Only COMPLETED ticks are recorded. A tick that aborts early (unreadable
// checkpoint, failed IMAP fetch) deliberately leaves the previous record in
// place, so the reported age grows — "last poll 40 minutes ago" is the signal,
// and overwriting it with a fresher timestamp for a tick that fetched nothing
// would hide exactly the outage worth seeing.
func (s *Store) RecordPollTick(t PollTick) error {
	if t.AtUTC == "" {
		t.AtUTC = time.Now().UTC().Format(time.RFC3339)
	}
	blob, err := json.Marshal(t)
	if err != nil {
		return err
	}
	// Read outside the write transaction, so an idle tick takes no write lock. An
	// idle stored tick was not held, so checkpoint_held_since is already clear.
	if t.idle() {
		if raw, err := s.metaGet(metaLastPollTick); err != nil || t.repeats(raw) {
			return err
		}
	}
	return s.metaTx(true, func(m metaRW) error {
		// Sticky: set on the first tick that holds the checkpoint, cleared as
		// soon as one doesn't. A single held tick is routine; one held for an
		// hour is a classifier that never came back.
		if t.CheckpointHeld {
			held, err := m.get(metaCheckpointHeldSince)
			if err != nil {
				return err
			}
			if held == "" {
				if err := m.set(metaCheckpointHeldSince, t.AtUTC); err != nil {
					return err
				}
			}
		} else if err := m.set(metaCheckpointHeldSince, ""); err != nil {
			return err
		}
		return m.set(metaLastPollTick, string(blob))
	})
}

// LastPollTick returns the most recently recorded tick, whether one exists, and
// the sticky timestamp since which the checkpoint has been held back ("" when
// it is advancing normally).
func (s *Store) LastPollTick() (tick PollTick, ok bool, heldSince string, err error) {
	raw, err := s.metaGet(metaLastPollTick)
	if err != nil {
		return PollTick{}, false, "", fmt.Errorf("read last poll tick (%s): %w", s.baseDir, err)
	}
	heldSince, err = s.metaGet(metaCheckpointHeldSince)
	if err != nil {
		return PollTick{}, false, "", fmt.Errorf("read checkpoint held since (%s): %w", s.baseDir, err)
	}
	if strings.TrimSpace(raw) == "" {
		return PollTick{}, false, heldSince, nil
	}
	if err := json.Unmarshal([]byte(raw), &tick); err != nil {
		// A record this process cannot parse is not a reason to fail the whole
		// status page; report "never ticked" and let the age speak.
		return PollTick{}, false, heldSince, nil
	}
	return tick, true, heldSince, nil
}

// FailedDecisionsSince counts decisions recorded as failures since a cutoff.
//
// Meaningful only because a deferred failure is recorded once per message
// rather than once per attempt (see the poller's recordMessageFailure) — this
// counts affected messages, not retry attempts.
func (s *Store) FailedDecisionsSince(since time.Time) (int, error) {
	var n int
	if s.shared != nil {
		return n, s.row(sharedFailedDecisions, []any{since.Unix()}, &n)
	}
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM decisions WHERE status = 'failed' AND at_unix IS NOT NULL AND at_unix >= ?`,
		since.Unix()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count failed decisions (%s): %w", s.baseDir, err)
	}
	return n, nil
}

// LastCleanup returns when Cleanup last completed, or "" if it never has.
func (s *Store) LastCleanup() string {
	v, _ := s.metaGet(metaLastCleanup)
	return v
}

// DiskUsageBytes reports what this account's state costs on disk.
//
// The WAL is included because it is not a rounding error: it holds committed
// pages until a checkpoint folds them back, so a busy mailbox can carry tens of
// megabytes there that a plain stat of state.db does not see. A missing file
// contributes zero rather than failing — the -wal and -shm files exist only
// while the database is open.
func (s *Store) DiskUsageBytes() int64 {
	if dbbackend.Postgres() {
		return dbbackend.SchemaBytes(s.db) // zero when unreadable, as a missing file is
	}
	var total int64
	base := filepath.Join(s.baseDir, "state.db")
	for _, name := range []string{base, base + "-wal", base + "-shm"} {
		if info, err := os.Stat(name); err == nil {
			total += info.Size()
		}
	}
	return total
}

// Seen reports whether a message has already been classified.
//
// The error is returned rather than swallowed into false, because false means
// "not yet processed" and the caller acts on it by processing the message.
// SQLITE_BUSY past the busy_timeout is reachable here, since the api and daemon
// processes contend on this file, so swallowing it means reclassifying mail that
// was already done: duplicate IMAP keyword writes, duplicate Decision rows, and
// a push notification per already-read message on every paired device. "I don't
// know" is not "no".
func (s *Store) Seen(id string) (bool, error) {
	var n int
	if s.shared != nil {
		err := s.row(sharedSeen, []any{id}, &n)
		return n > 0, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM processed WHERE message_id = ?`, id).Scan(&n); err != nil {
		return false, fmt.Errorf("read processed (%s): %w", s.baseDir, err)
	}
	return n > 0, nil
}

func markProcessed(e execer, id string) error {
	_, err := e.Exec(
		`INSERT INTO processed(message_id, seen_at) VALUES(?, ?)
		 ON CONFLICT(message_id) DO UPDATE SET seen_at = excluded.seen_at`,
		id, time.Now().UTC().Unix())
	return err
}

// MarkProcessed records that a message has been classified. One row, not a
// rewrite of every message id ever seen.
//
// Prefer RecordProcessedDecision when the caller is also writing the decision
// that retires the message: the two together are one state change, and this
// entry point cannot enforce that.
func (s *Store) MarkProcessed(id string) error {
	if s.shared != nil {
		return s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error { return s.markProcessedShared(ctx, tx, id) })
	}
	return markProcessed(s.db, id)
}

// RecordProcessedDecision writes d to the audit log AND retires d.MessageID in
// ONE transaction.
//
// Every terminal path in the poller ends in exactly these two writes, and they
// used to be two separate statements — issued in opposite orders on different
// branches, with the errors dropped on some of them. Both orders lose:
//
//   - decision first, marker fails: the next tick reprocesses the message, so
//     the audit log grows a duplicate row and every paired device gets a second
//     notification for mail the user already has.
//   - marker first, decision fails: the message is retired with no record that
//     anything happened to it. It is never looked at again and the audit log,
//     which is the only account of what this server did to someone's mail,
//     silently omits it.
//
// SQLITE_BUSY past the busy_timeout is reachable here — the api and daemon
// processes contend on this file — so neither failure is hypothetical. One
// transaction makes "recorded and retired" the only two outcomes.
func (s *Store) RecordProcessedDecision(d Decision) error {
	return s.RecordProcessedDecisionUnder(nil, d)
}

// RecordProcessedDecisionUnder is RecordProcessedDecision while l (nil for none) is still
// held, renewed in the same transaction; a lost lease is ErrLeaseLost and writes nothing.
func (s *Store) RecordProcessedDecisionUnder(l *Lease, d Decision) error {
	if s.shared != nil {
		return s.recordShared(l, &d, d.MessageID)
	}
	return s.tx(func(tx *sql.Tx) error {
		if l != nil {
			if err := renewLease(context.Background(), tx, l); err != nil {
				return err
			}
		}
		if err := insertDecision(tx, d); err != nil {
			return err
		}
		if err := markProcessed(tx, d.MessageID); err != nil {
			return err
		}
		// Retiring a message ends any deferral of it, and this is the one place
		// every terminal path in the poller goes through — so the ledger cannot
		// drift from the processed set by a caller forgetting to clear it.
		_, err := tx.Exec(`DELETE FROM deferrals WHERE message_id = ?`, d.MessageID)
		return err
	})
}

func (s *Store) ProcessedSince(since time.Time) int {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM processed WHERE seen_at >= ?`, since.Unix()).Scan(&n)
	if s.shared != nil {
		err = s.row(sharedProcessedSince, []any{since.Unix()}, &n)
	}
	if err != nil {
		slog.Error("state read failed", "field", "processed", "dir", s.baseDir, "error", err.Error())
		return 0
	}
	return n
}

// Cleanup drops processed ids and decisions older than keepDays.
//
// A decision whose at_utc does not parse has at_unix NULL and is kept, which
// is what the previous implementation did (it kept anything it could not
// parse rather than dropping it).
func (s *Store) Cleanup(keepDays int) error {
	cutoff := time.Now().Add(-time.Duration(keepDays) * 24 * time.Hour)
	if s.shared != nil {
		return s.cleanupShared(cutoff)
	}
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM processed WHERE seen_at < ?`, cutoff.Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM decisions WHERE at_unix IS NOT NULL AND at_unix < ?`, cutoff.Unix()); err != nil {
			return err
		}
		// Orphaned deferrals: a message the user deleted from the mailbox never
		// comes back, so nothing retries it, nothing retires it, and its row
		// would otherwise sit in the ledger forever inflating the deferred count
		// an operator is meant to read as "work still pending". The attempt cap
		// retires anything genuinely stuck long before this window.
		if _, err := tx.Exec(`DELETE FROM deferrals WHERE first_at < ?`, cutoff.Unix()); err != nil {
			return err
		}
		// A prediction older than the decision log can no longer be corrected
		// from the reader in any way the user would connect to it.
		if _, err := tx.Exec(`DELETE FROM sorter_predictions WHERE at_unix < ?`, cutoff.Unix()); err != nil {
			return err
		}
		if err := pruneWoken(tx, time.Now()); err != nil {
			return err
		}
		// Recorded in the same transaction as the deletes it describes, so the
		// timestamp can never claim a cleanup that rolled back.
		return setMeta(tx, metaLastCleanup, time.Now().UTC().Format(time.RFC3339))
	})
}

// ---- deferrals -------------------------------------------------------------

// RecordDeferral counts one more tick that left messageID unprocessed, and
// returns the running total INCLUDING this attempt.
//
// The caller uses the returned count to decide whether to keep deferring or
// give up: a deferral holds the poll checkpoint below the message, so a
// failure that never clears would hold it forever. See the deferrals table.
//
// The error is returned rather than swallowed because a caller that cannot
// count attempts cannot enforce the cap, and silently returning 1 forever is
// exactly the unbounded behaviour this exists to prevent.
func (s *Store) RecordDeferral(messageID string) (int, error) {
	if s.shared != nil {
		attempts, err := s.recordDeferralShared(messageID)
		if err != nil {
			return 0, fmt.Errorf("record deferral: %w", err)
		}
		return attempts, nil
	}
	now := time.Now().UTC().Unix()
	var attempts int
	err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(
			`INSERT INTO deferrals(message_id, attempts, first_at, last_at) VALUES(?, 1, ?, ?)
			 ON CONFLICT(message_id) DO UPDATE SET
			   attempts = deferrals.attempts + 1,
			   last_at  = excluded.last_at`,
			messageID, now, now); err != nil {
			return err
		}
		// Read back inside the same transaction: two processes poll nothing in
		// parallel today, but "increment then read" across two statements is the
		// shape that stops being true quietly.
		return tx.QueryRow(`SELECT attempts FROM deferrals WHERE message_id = ?`, messageID).Scan(&attempts)
	})
	if err != nil {
		return 0, fmt.Errorf("record deferral (%s): %w", s.baseDir, err)
	}
	return attempts, nil
}

// ClearDeferral forgets a message's deferral history. Called when the message
// finally succeeds, and when it is retired — in both cases the row has no
// further meaning, and leaving it behind would make a message that failed once
// months ago start its next deferral part-way to the cap.
func (s *Store) ClearDeferral(messageID string) error {
	_, err := s.db.Exec(`DELETE FROM deferrals WHERE message_id = ?`, messageID)
	if s.shared != nil {
		_, err = s.exec(sharedClearDeferral, messageID)
	}
	if err != nil {
		return fmt.Errorf("clear deferral (%s): %w", s.baseDir, err)
	}
	return nil
}

// DeferralAttempts reports how many ticks have already deferred messageID, and
// zero when it is not deferred.
func (s *Store) DeferralAttempts(messageID string) (int, error) {
	var attempts int
	var err error
	if s.shared != nil {
		err = s.row(sharedDeferralAttempts, []any{messageID}, &attempts)
	} else {
		err = s.db.QueryRow(`SELECT attempts FROM deferrals WHERE message_id = ?`, messageID).Scan(&attempts)
	}
	if err == sql.ErrNoRows || errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read deferral (%s): %w", s.baseDir, err)
	}
	return attempts, nil
}

// DeferralStats reports how many messages are currently deferred and when the
// oldest of them was first deferred (RFC3339, "" when none are).
//
// This is the operator-visible half of the retry contract: messages being
// retried is normal, and the same number stuck for six hours is not.
func (s *Store) DeferralStats() (count int, oldestUTC string, err error) {
	var oldest sql.NullInt64
	if s.shared != nil {
		err = s.row(sharedDeferralStats, nil, &count, &oldest)
	} else {
		err = s.db.QueryRow(`SELECT COUNT(*), MIN(first_at) FROM deferrals`).Scan(&count, &oldest)
	}
	if err != nil {
		return 0, "", fmt.Errorf("read deferral stats (%s): %w", s.baseDir, err)
	}
	if oldest.Valid {
		oldestUTC = time.Unix(oldest.Int64, 0).UTC().Format(time.RFC3339)
	}
	return count, oldestUTC, nil
}

// ---- decisions -------------------------------------------------------------

func insertDecision(e execer, d Decision) error {
	if d.AtUTC == "" {
		d.AtUTC = time.Now().UTC().Format(time.RFC3339)
	}
	var atUnix any
	if t, err := time.Parse(time.RFC3339, d.AtUTC); err == nil {
		atUnix = t.Unix()
	}
	_, err := e.Exec(
		`INSERT INTO decisions(message_id, sender, sent_to, subject, label, status, detail, at_utc, at_unix)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.MessageID, d.Sender, d.SentTo, d.Subject, d.Label, d.Status, d.Detail, d.AtUTC, atUnix)
	return err
}

// AddDecision appends one classification to the audit log — an INSERT, where
// the JSON version re-serialized and fsynced the entire history per message.
func (s *Store) AddDecision(d Decision) error {
	if s.shared != nil {
		return s.recordShared(nil, &d)
	}
	return insertDecision(s.db, d)
}

// AddDecisionUnder is AddDecision while l is still held (see RecordProcessedDecisionUnder).
func (s *Store) AddDecisionUnder(l *Lease, d Decision) error {
	if s.shared != nil {
		return s.recordShared(l, &d)
	}
	if l == nil {
		return s.AddDecision(d)
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := renewLease(context.Background(), tx, l); err != nil {
			return err
		}
		return insertDecision(tx, d)
	})
}

// HasDecisionWithStatus reports whether a decision with this status has
// already been recorded for messageID.
//
// This is what keeps a RETRIED message from writing the same row twice. A
// message left unmarked on purpose (a transient classifier outage) comes back
// on every poll tick until it succeeds, so an unconditional AddDecision on the
// failure path would append one row — and fire one push notification — per
// tick, for as long as the outage lasts, for every affected message.
//
// The processed set cannot answer this: the whole point of the deferral is
// that the message is NOT in it.
func (s *Store) HasDecisionWithStatus(messageID, status string) (bool, error) {
	var n int
	if s.shared != nil {
		err := s.row(sharedHasDecision,
			[]any{messageID, status}, &n)
		return n > 0, err
	}
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM decisions WHERE message_id = ? AND status = ?`,
		messageID, status).Scan(&n); err != nil {
		return false, fmt.Errorf("read decisions (%s): %w", s.baseDir, err)
	}
	return n > 0, nil
}

// FailureReported says whether messageID's failure was already recorded and
// notified. The shared layout keeps decisions for 24 hours only, so there the
// deferral, which lasts as long as the retries do, remembers it too.
func (s *Store) FailureReported(messageID string) (reported bool, err error) {
	if s.shared == nil {
		return s.HasDecisionWithStatus(messageID, "failed")
	}
	err = s.row(sharedFailureReported, []any{messageID}, &reported)
	return reported, err
}

// DecisionsStrict returns the most recent decisions, newest first.
//
// Ordered by id, not at_utc: the previous implementation returned the tail of
// an append-ordered slice, so a row written later carrying an earlier
// timestamp still came first. Preserved deliberately.
func (s *Store) DecisionsStrict(limit int) ([]Decision, error) {
	if s.shared != nil {
		return s.decisionsShared(limit)
	}
	query := `SELECT message_id, sender, sent_to, subject, label, status, detail, at_utc
	          FROM decisions ORDER BY id DESC`
	args := []any{}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		slog.Error("state read failed", "field", "decisions", "dir", s.baseDir, "error", err.Error())
		return nil, err
	}
	defer rows.Close()
	out := []Decision{}
	for rows.Next() {
		var d Decision
		if err := rows.Scan(&d.MessageID, &d.Sender, &d.SentTo, &d.Subject, &d.Label, &d.Status, &d.Detail, &d.AtUTC); err != nil {
			slog.Error("state read failed", "field", "decisions", "dir", s.baseDir, "error", err.Error())
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RedactDecisionSubjects blanks the subject of every decision for messageID: the
// backlog sweep calls it once the message is encrypted, so history keeps no plaintext.
func (s *Store) RedactDecisionSubjects(messageID string) error {
	if s.shared != nil {
		_, err := s.exec(sharedRedactDecisions, messageID)
		return err
	}
	_, err := s.db.Exec(`UPDATE decisions SET subject = '' WHERE message_id = ? AND subject <> ''`, messageID)
	return err
}

// RedactPullNotifications rewrites queued notifications for messageRef (the payload's
// messageId) to title and body, keeping only the content-free data keys.
func (s *Store) RedactPullNotifications(messageRef, title, body string) error {
	pattern, err := json.Marshal(messageRef)
	if err != nil {
		return err
	}
	if s.shared != nil {
		return s.redactPullNotificationsShared(messageRef, title, body, pattern)
	}
	return s.tx(func(tx *sql.Tx) error {
		// LIKE only narrows; the exact match is checked on the decoded payload.
		rows, err := tx.Query(`SELECT seq, data FROM pull_notifications WHERE data LIKE ?`, "%"+string(pattern)+"%")
		if err != nil {
			return err
		}
		type row struct {
			seq  int64
			data string
		}
		var hits []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.seq, &r.data); err != nil {
				_ = rows.Close()
				return err
			}
			hits = append(hits, r)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, r := range hits {
			raw, ok, err := redactedPullData(r.data, messageRef)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if _, err := tx.Exec(`UPDATE pull_notifications SET title = ?, body = ?, data = ? WHERE seq = ?`, title, body, raw, r.seq); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- subscriber id / delivery mode ----------------------------------------

func (s *Store) SubscriberID() string {
	v, err := s.metaGet(metaSubscriberID)
	if err != nil {
		slog.Error("state read failed", "field", "subscriberId", "dir", s.baseDir, "error", err.Error())
	}
	return v
}

func (s *Store) GetOrCreateSubscriberID() (string, error) {
	var id string
	err := s.metaTx(true, func(m metaRW) error {
		existing, err := m.get(metaSubscriberID)
		if err != nil {
			return err
		}
		if existing != "" {
			id = existing
			return nil
		}
		fresh, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		id = fresh
		return m.set(metaSubscriberID, fresh)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// RotateSubscriberID replaces this account's subscriber ID and returns the
// previous one, so the caller can evict it from any index that cached it.
//
// This is credential revocation, not housekeeping. A native pairing token is a
// stateless HMAC over {sub, exp, nonce, purpose} — nothing in it is tied to a
// session, a password or a device — so purging sessions, devices and the
// CardDAV credential did not reach a token that had already been minted. One
// held across an admin password reset still redeemed afterwards and minted a
// working device credential on an account the admin believed was secured.
//
// Rotating the subscriber ID invalidates every outstanding token at once: their
// Sub no longer resolves to any account. The subscriber ID is a pairing-time
// value: a paired device that a revocation keeps doesn't refer to it.
func (s *Store) RotateSubscriberID() (previous string, err error) {
	err = s.metaTx(true, func(m metaRW) error {
		existing, err := m.get(metaSubscriberID)
		if err != nil {
			return err
		}
		fresh, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		previous = existing
		now, err := m.now()
		if err != nil {
			return err
		}
		if err := m.set(metaSubscriberRotatedAt, strconv.FormatInt(now, 10)); err != nil {
			return err
		}
		return m.set(metaSubscriberID, fresh)
	})
	if err != nil {
		return "", err
	}
	return previous, nil
}

// Subscriber reads the subscriber ID, "" when there is none yet, and when a revocation last
// rotated it, in Unix milliseconds by the database's clock (0: never, or before that was
// recorded). It creates nothing.
func (s *Store) Subscriber() (id string, rotatedAt int64, err error) {
	err = s.metaTx(false, func(m metaRW) error {
		var at string
		if id, err = m.get(metaSubscriberID); err != nil { // before the time: a rotation in between shows in one of them
			return err
		}
		if at, err = m.get(metaSubscriberRotatedAt); err != nil || at == "" {
			return err
		}
		rotatedAt, err = strconv.ParseInt(at, 10, 64)
		return err
	})
	return id, rotatedAt, err
}

// normalizeDeliveryMode coerces any stored/requested value to a known mode,
// defaulting to push so an absent or unrecognized value never disables
// notifications.
func normalizeDeliveryMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), DeliveryModePull) {
		return DeliveryModePull
	}
	return DeliveryModePush
}

func (s *Store) NativeDeliveryMode() string {
	v, err := s.metaGet(metaDeliveryMode)
	if err != nil {
		slog.Error("state read failed", "field", "deliveryMode", "dir", s.baseDir, "error", err.Error())
	}
	return normalizeDeliveryMode(v)
}

func (s *Store) SetNativeDeliveryMode(mode string) error {
	return s.metaSet(metaDeliveryMode, normalizeDeliveryMode(mode))
}

// ---- pull notifications ----------------------------------------------------

// pullDeviceIDs is ids as stored in device_ids: a JSON list, or empty for every
// device.
func pullDeviceIDs(ids []string) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(ids)
	return string(raw), err
}

// EnqueuePullNotification appends to the App Pull queue, assigning the next
// sequence number and trimming to maxPullNotifications, all in one
// transaction so two processes cannot mint the same seq.
func (s *Store) EnqueuePullNotification(n PullNotification) error {
	if strings.TrimSpace(n.CreatedAt) == "" {
		n.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(n.Data)
	if err != nil {
		return err
	}
	if s.shared != nil {
		return s.enqueuePullShared(n, string(data))
	}
	deviceIDs, err := pullDeviceIDs(n.DeviceIDs)
	if err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		raw, err := metaString(tx, metaPullSeq)
		if err != nil {
			return err
		}
		// A missing or unparseable counter means "no notifications yet"; seq
		// stays 0 and the increment below starts the sequence at 1.
		var seq int64
		_, _ = fmt.Sscan(raw, &seq)
		seq++
		if _, err := tx.Exec(
			`INSERT INTO pull_notifications(seq, title, body, data, created_at, device_ids) VALUES(?, ?, ?, ?, ?, ?)`,
			seq, n.Title, n.Body, string(data), n.CreatedAt, deviceIDs); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`DELETE FROM pull_notifications WHERE seq <= (
			   SELECT MAX(seq) FROM pull_notifications
			 ) - ?`, maxPullNotifications); err != nil {
			return err
		}
		return setMeta(tx, metaPullSeq, fmt.Sprint(seq))
	})
}

// PullNotificationsAfterStrict returns the notifications after cursor that
// were addressed to deviceID, or to every device. The cursor is the global
// sequence, so a device skipping rows meant for others still advances past
// them.
func (s *Store) PullNotificationsAfterStrict(deviceID string, after int64) ([]PullNotification, int64, error) {
	cursor, stored, err := s.pullAfter(after)
	if err != nil {
		slog.Error("state read failed", "field", "pullNotifications", "dir", s.baseDir, "error", err.Error())
		return nil, cursor, err
	}
	out := []PullNotification{}
	for _, r := range stored {
		n := PullNotification{Seq: r.Seq, Title: r.Title, Body: r.Body, CreatedAt: r.CreatedAt}
		data, deviceIDs := r.Data, r.DeviceIDs
		if deviceIDs != "" {
			if err := json.Unmarshal([]byte(deviceIDs), &n.DeviceIDs); err != nil {
				return nil, cursor, fmt.Errorf("decode pull notification %d recipients: %w", n.Seq, err)
			}
			if !slices.Contains(n.DeviceIDs, deviceID) {
				continue
			}
		}
		if data != "" && data != "null" {
			// A notification whose payload will not decode has lost the
			// routing metadata the device acts on. Returning it anyway is
			// worse than returning nothing: the handler reports success and
			// the client advances its cursor past a notification it never
			// actually received.
			if err := json.Unmarshal([]byte(data), &n.Data); err != nil {
				return nil, cursor, fmt.Errorf("decode pull notification %d: %w", n.Seq, err)
			}
		}
		out = append(out, n)
	}
	return out, cursor, nil
}

// pullAfter reads the pull cursor and the stored notifications after after.
func (s *Store) pullAfter(after int64) (int64, []pullRow, error) {
	if s.shared != nil {
		return s.pullAfterShared(after)
	}
	var cursor int64
	if raw, err := metaString(s.db, metaPullSeq); err == nil {
		// Same as EnqueuePullNotification: unparseable means no cursor yet.
		_, _ = fmt.Sscan(raw, &cursor)
	}
	rows, err := s.db.Query(
		`SELECT seq, title, body, data, created_at, device_ids FROM pull_notifications WHERE seq > ? ORDER BY seq`, after)
	if err != nil {
		return cursor, nil, err
	}
	defer rows.Close()
	var out []pullRow
	for rows.Next() {
		var r pullRow
		if err := rows.Scan(&r.Seq, &r.Title, &r.Body, &r.Data, &r.CreatedAt, &r.DeviceIDs); err != nil {
			return cursor, nil, err
		}
		out = append(out, r)
	}
	return cursor, out, rows.Err()
}

// ---- web push subscriptions ------------------------------------------------

// subscriptionsWithoutSignInEnd is when a hosted subscription from before sign-ins were
// stored ends. A visit until then gives it one, and every subscription stored since has one
// (api.storeSessionSubscription), so only a browser not used until then loses its own.
var subscriptionsWithoutSignInEnd = time.Date(2027, time.January, 25, 0, 0, 0, 0, time.UTC)

// LiveNotificationSubscriptions lists the subscriptions that may be sent to. In hosted
// multi-tenant mode one ends HostedNativeDeviceHardTTL after its sign-in, as a phone does,
// and is removed here.
func (s *Store) LiveNotificationSubscriptions(hosted bool, now time.Time) ([]NotificationSubscription, error) {
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil || !hosted {
		return subs, err
	}
	return slices.DeleteFunc(subs, func(sub NotificationSubscription) bool {
		end := subscriptionsWithoutSignInEnd
		if sub.SSOIssuedAt > 0 {
			end = time.Unix(sub.SSOIssuedAt, 0).Add(HostedNativeDeviceHardTTL)
		}
		if now.Before(end) {
			return false
		}
		_, _ = s.EndNotificationSubscription(sub) // else the next listing does
		return true
	}), nil
}

// HoldsNotificationSubscription reports whether endpoint is still stored for this account.
func (s *Store) HoldsNotificationSubscription(endpoint string) (held bool, err error) {
	if s.shared != nil {
		err = s.row(sharedHoldsSubscription, []any{endpoint}, &held)
		return held, err
	}
	err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM notifications WHERE endpoint = ?)`, endpoint).Scan(&held)
	return held, err
}

// HoldsNativeDevice reports whether deviceID is still paired with that secret.
func (s *Store) HoldsNativeDevice(deviceID, secretHash string) (held bool, err error) {
	if s.shared != nil {
		err = s.row(sharedHoldsDevice, []any{deviceID, secretHash}, &held)
		return held, err
	}
	err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM native_devices WHERE device_id = ? AND secret_hash = ?)`, deviceID, secretHash).Scan(&held)
	return held, err
}

// EndNotificationSubscriptions removes the subscriptions match names.
func (s *Store) EndNotificationSubscriptions(match func(NotificationSubscription) bool) error {
	subs, err := s.ListNotificationSubscriptionsStrict()
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if !match(sub) {
			continue
		}
		if _, err := s.EndNotificationSubscription(sub); err != nil {
			return err
		}
	}
	return nil
}

// EndNotificationSubscription removes sub only while it is still what was read or stored: a
// later sign-in, or a later visit, may have stored the same endpoint since.
func (s *Store) EndNotificationSubscription(sub NotificationSubscription) (bool, error) {
	args := []any{sub.Endpoint, sub.SSOIssuer, sub.SSOClientID, sub.SSOSubject, sub.SSOSID, sub.SSOIssuedAt, sub.UpdatedAt}
	if s.shared != nil {
		n, err := s.exec(sharedEndSubscription, args...)
		return n > 0, err
	}
	res, err := s.db.Exec(`DELETE FROM notifications WHERE endpoint = ? AND sso_issuer = ? AND sso_client_id = ?
		AND sso_subject = ? AND sso_sid = ? AND sso_issued_at = ? AND updated_at = ?`, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) ListNotificationSubscriptionsStrict() ([]NotificationSubscription, error) {
	if s.shared != nil {
		return s.listSubscriptionsShared()
	}
	rows, err := s.db.Query(
		`SELECT endpoint, auth, p256dh, user_agent, updated_at, sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, session_mark FROM notifications ORDER BY seq`)
	if err != nil {
		slog.Error("state read failed", "field", "notifications", "dir", s.baseDir, "error", err.Error())
		return nil, err
	}
	out := []NotificationSubscription{}
	hasSealed := false
	for rows.Next() {
		var n NotificationSubscription
		if err := rows.Scan(&n.Endpoint, &n.Auth, &n.P256DH, &n.UserAgent, &n.UpdatedAt, &n.SSOIssuer, &n.SSOClientID, &n.SSOSubject, &n.SSOSID, &n.SSOIssuedAt, &n.SessionMark); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if strings.HasPrefix(n.Auth, pushAuthPrefix) {
			hasSealed = true
		}
		out = append(out, n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if hasSealed {
		scope, err := loadPushAuthScope(s.db)
		if err != nil {
			return nil, err
		}
		for i := range out {
			if out[i].Auth, err = openPushAuth(scope, "notifications", out[i].Endpoint, out[i].Auth); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// ErrRegistrationLimit is returned by the upserts below when a NEW registration
// would take the account past its cap. Refreshing a registration that already
// exists never returns it, so a device at the cap can still renew its token.
var ErrRegistrationLimit = errors.New("registration limit reached")

// MaxNotificationSubscriptions and MaxNativeDevices cap how many push
// destinations one account may register.
//
// Not a storage concern — a delivery one. Both fanouts are serial, each
// destination gets its own multi-second network timeout, and the whole thing
// runs inside the goroutine poller.tick's wg.Wait() awaits. So the number of
// rows here is a multiplier on how long one user's poll tick can take, and the
// tick does not finish until the slowest user does: an account that registered
// registrations without bound could hold up mail polling for everyone on the
// instance without ever doing anything an authenticated user is not allowed to
// do. The cap is what makes that multiplier finite.
//
// Sized for a person, not for a fleet: browsers, phones and tablets. Anyone
// legitimately past this has a deployment question, not a notification one.
const (
	MaxNotificationSubscriptions = 20
	MaxNativeDevices             = 20
)

// countRows reports how many rows table holds. Callers pass a *sql.Tx so the
// count and the insert it gates cannot interleave with another registration.
func countRows(q queryer, table string) (int, error) {
	var n int
	// table is a package-level constant string at every call site, never
	// request data.
	err := q.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
	return n, err
}

func (s *Store) UpsertNotificationSubscription(sub NotificationSubscription) error {
	if s.shared != nil {
		return s.upsertSubscriptionShared(sub)
	}
	return s.tx(func(tx *sql.Tx) error {
		// Counted inside the transaction that inserts, not by the handler
		// beforehand: a check followed by a separate write lets N concurrent
		// registrations all read "under the cap" and then all insert.
		var exists int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM notifications WHERE endpoint = ?`, sub.Endpoint).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			n, err := countRows(tx, "notifications")
			if err != nil {
				return err
			}
			if n >= MaxNotificationSubscriptions {
				return ErrRegistrationLimit
			}
		}
		var seq int64
		if err := tx.QueryRow(
			`SELECT COALESCE(MAX(seq), -1) + 1 FROM notifications`).Scan(&seq); err != nil {
			return err
		}
		var sealed string
		if sub.Auth != "" {
			scope, err := ensurePushAuthScope(tx)
			if err != nil {
				return err
			}
			sealed, err = sealPushAuth(scope, "notifications", sub.Endpoint, sub.Auth)
			if err != nil {
				return err
			}
		}
		_, err := tx.Exec(
			`INSERT INTO notifications(endpoint, auth, p256dh, user_agent, updated_at, seq,
			   sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, session_mark)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(endpoint) DO UPDATE SET
			   auth = excluded.auth, p256dh = excluded.p256dh,
			   user_agent = excluded.user_agent, updated_at = excluded.updated_at,
			   sso_issuer = excluded.sso_issuer, sso_client_id = excluded.sso_client_id,
			   sso_subject = excluded.sso_subject, sso_sid = excluded.sso_sid, sso_issued_at = excluded.sso_issued_at,
			   session_mark = excluded.session_mark`,
			sub.Endpoint, sealed, sub.P256DH, "", sub.UpdatedAt, seq,
			sub.SSOIssuer, sub.SSOClientID, sub.SSOSubject, sub.SSOSID, sub.SSOIssuedAt, sub.SessionMark)
		return err
	})
}

func (s *Store) RemoveNotificationSubscription(endpoint string) (bool, error) {
	if s.shared != nil {
		n, err := s.exec(sharedRemoveSubscription, endpoint)
		return n > 0, err
	}
	res, err := s.db.Exec(`DELETE FROM notifications WHERE endpoint = ?`, endpoint)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ---- native devices --------------------------------------------------------

const deviceColumns = `device_id, platform, push_token, device_name, app_version,
	user_agent, registered_at, updated_at, user_id, mfa_approver, transport, secret_hash,
	enrollment_public_key, enrollment_key_at, encryption_enrolled, p256dh, auth, enrollment_envelope_versions,
	enrolled_version, enrolled_generation, enrolled_fingerprint, openpgp,
	sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, expires_at, hard_expires_at, book_org, native_signin`

func scanDeviceRaw(rows interface{ Scan(...any) error }) (NativeDevice, error) {
	var d NativeDevice
	var approver, enrolled int
	var versions, openpgp string
	err := rows.Scan(&d.DeviceID, &d.Platform, &d.PushToken, &d.DeviceName, &d.AppVersion,
		&d.UserAgent, &d.RegisteredAt, &d.UpdatedAt, &d.UserID, &approver, &d.Transport, &d.SecretHash,
		&d.EnrollmentPublicKey, &d.EnrollmentKeyAt, &enrolled, &d.P256DH, &d.Auth, &versions,
		&d.EnrolledVersion, &d.EnrolledGeneration, &d.EnrolledFingerprint, &openpgp,
		&d.SSOIssuer, &d.SSOClientID, &d.SSOSubject, &d.SSOSID, &d.SSOIssuedAt, &d.ExpiresAt, &d.HardExpiresAt, &d.BookOrg, &d.NativeSignIn)
	if err != nil {
		return d, err
	}
	d.EnrollmentEnvelopeVersions, err = decodeEnrollmentVersions(versions)
	if err == nil {
		d.OpenPGP, err = decodeOpenPGP(openpgp)
	}
	d.MFAApprover = approver == 1
	d.EncryptionEnrolled = enrolled == 1
	return d, err
}

func insertDevice(e execer, scope string, d NativeDevice, seq int) error {
	args, err := deviceArgs(scope, d)
	if err != nil {
		return err
	}
	_, err = e.Exec(
		`INSERT INTO native_devices(`+deviceColumns+`, seq)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(device_id) DO UPDATE SET
		   platform = excluded.platform, push_token = excluded.push_token,
		   device_name = excluded.device_name, app_version = excluded.app_version,
		   user_agent = excluded.user_agent, registered_at = excluded.registered_at,
		   updated_at = excluded.updated_at, user_id = excluded.user_id,
		   mfa_approver = excluded.mfa_approver, transport = excluded.transport,
		   secret_hash = excluded.secret_hash,
		   enrollment_public_key = excluded.enrollment_public_key,
		   enrollment_key_at = excluded.enrollment_key_at,
		   enrollment_envelope_versions = excluded.enrollment_envelope_versions,
		   encryption_enrolled = excluded.encryption_enrolled,
		   p256dh = excluded.p256dh, auth = excluded.auth,
		   enrolled_version = excluded.enrolled_version,
		   enrolled_generation = excluded.enrolled_generation,
		   enrolled_fingerprint = excluded.enrolled_fingerprint, openpgp = excluded.openpgp,
		   sso_issuer = excluded.sso_issuer, sso_client_id = excluded.sso_client_id,
		   sso_subject = excluded.sso_subject, sso_sid = excluded.sso_sid,
		   sso_issued_at = excluded.sso_issued_at, expires_at = excluded.expires_at,
		   hard_expires_at = excluded.hard_expires_at, book_org = excluded.book_org,
		   native_signin = excluded.native_signin`,
		append(args, seq)...)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "devices_pkey" {
		return ErrDeviceElsewhere // kypost_catalog.note_device
	}
	return err
}

// ErrDeviceElsewhere refuses a device ID that another account on this database holds.
var ErrDeviceElsewhere = errors.New("the device ID belongs to another account")

// RenewNativeDeviceExpiry conditionally slides expires_at (and backfills hard_expires_at)
// only while deviceID still holds secretHash and prevExpiresAt. hard_expires_at only ever
// moves earlier.
func (s *Store) RenewNativeDeviceExpiry(ctx context.Context, deviceID, secretHash string, prevExpiresAt, hardExpiresAt, nextExpiresAt int64) (bool, error) {
	if s.shared != nil {
		var n int64
		err := s.stx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sharedRenewDevice, s.org(), s.sid(), nextExpiresAt, hardExpiresAt, deviceID, secretHash, prevExpiresAt)
			n = tag.RowsAffected()
			return err
		})
		return n == 1, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE native_devices SET expires_at = ?, hard_expires_at = ?
		 WHERE device_id = ? AND secret_hash = ? AND expires_at = ?
		   AND (hard_expires_at = 0 OR hard_expires_at >= ?)`,
		nextExpiresAt, hardExpiresAt, deviceID, secretHash, prevExpiresAt, hardExpiresAt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ListNativeDevicesStrict distinguishes an empty device set from a failed read.
func (s *Store) ListNativeDevicesStrict() ([]NativeDevice, error) {
	return s.listNativeDevices(context.Background())
}

func (s *Store) listNativeDevices(ctx context.Context) ([]NativeDevice, error) {
	if s.shared != nil {
		return s.devicesShared(ctx, `ORDER BY seq`)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceColumns+` FROM native_devices ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	out := []NativeDevice{}
	hasSealed := false
	for rows.Next() {
		d, err := scanDeviceRaw(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		if strings.HasPrefix(d.Auth, pushAuthPrefix) {
			hasSealed = true
		}
		out = append(out, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if hasSealed {
		scope, err := loadPushAuthScope(within{ctx, s.db})
		if err != nil {
			return nil, err
		}
		for i := range out {
			if out[i].Auth, err = openPushAuth(scope, "native_devices", out[i].DeviceID, out[i].Auth); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (s *Store) GetNativeDevice(deviceID string) (NativeDevice, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return NativeDevice{}, false, nil
	}
	if s.shared != nil {
		d, err := s.devicesShared(context.Background(), `AND device_id = $3`, deviceID)
		if err != nil || len(d) == 0 {
			return NativeDevice{}, false, err
		}
		return d[0], true, nil
	}
	rows, err := s.db.Query(`SELECT `+deviceColumns+` FROM native_devices WHERE device_id = ?`, deviceID)
	if err != nil {
		slog.Error("state read failed", "field", "nativeDevices", "dir", s.baseDir, "error", err.Error())
		return NativeDevice{}, false, err
	}
	if !rows.Next() {
		err := errors.Join(rows.Err(), rows.Close())
		if err != nil {
			slog.Error("state read failed", "field", "nativeDevices", "dir", s.baseDir, "error", err.Error())
			return NativeDevice{}, false, err
		}
		return NativeDevice{}, false, nil
	}
	d, err := scanDeviceRaw(rows)
	if closeErr := errors.Join(rows.Err(), rows.Close()); err == nil {
		err = closeErr
	}
	if err != nil {
		slog.Error("state read failed", "field", "nativeDevices", "dir", s.baseDir, "error", err.Error())
		return NativeDevice{}, false, err
	}
	if strings.HasPrefix(d.Auth, pushAuthPrefix) {
		scope, err := loadPushAuthScope(s.db)
		if err != nil {
			slog.Error("state read failed", "field", "nativeDevices", "dir", s.baseDir, "error", err.Error())
			return NativeDevice{}, false, err
		}
		d.Auth, err = openPushAuth(scope, "native_devices", d.DeviceID, d.Auth)
		if err != nil {
			slog.Error("state read failed", "field", "nativeDevices", "dir", s.baseDir, "error", err.Error())
			return NativeDevice{}, false, err
		}
	}
	return d, true, nil
}

// UpsertNativeDevice registers or refreshes a device. Two matching rules, in
// order:
//
//   - by device id: a re-registration must NOT undo an explicit MFAApprover
//     choice made through SetNativeDeviceMFAApprover, so the stored value wins
//     over whatever the caller passed.
//   - by push token + platform: the same physical device re-pairing without its
//     device id is one device, not two, so that row is updated in place. It
//     does not keep MFAApprover: a push token proves nothing about holding
//     the old device, and granting the approver right takes a step-up.
//
// Both matching branches rebuild the whole row from the caller's struct, so
// anything the device does not resend has to be carried forward explicitly —
// see enrollmentState, which does that for the enrollment columns exactly as
// the lines above do for MFAApprover.
func (s *Store) UpsertNativeDevice(device NativeDevice) error {
	device.NativeSignIn = NativeSignInNone
	if s.shared != nil {
		return s.upsertDeviceShared(device, true)
	}
	return s.tx(func(tx *sql.Tx) error { return s.upsertNativeDeviceTx(tx, device, true) })
}

// UpsertNativeDeviceByID preserves only an exact ID match. Multi-tenant
// registration uses this so a new server ID is never replaced by a token match.
func (s *Store) UpsertNativeDeviceByID(device NativeDevice) error {
	device.NativeSignIn = NativeSignInNone
	return s.upsertNativeDeviceByID(device)
}

// AddNativeSignInDevice stores the phone a native sign-in just made, under its new server ID,
// as one without mail keys. It is the only way in for that state.
func (s *Store) AddNativeSignInDevice(device NativeDevice) error {
	device.NativeSignIn = NativeSignInNoKeys
	return s.upsertNativeDeviceByID(device)
}

func (s *Store) upsertNativeDeviceByID(device NativeDevice) error {
	if s.shared != nil {
		return s.upsertDeviceShared(device, false)
	}
	return s.tx(func(tx *sql.Tx) error { return s.upsertNativeDeviceTx(tx, device, false) })
}

// prepareDevice normalizes an upserted device before either layout's merge.
func prepareDevice(device NativeDevice) (NativeDevice, error) {
	device.DeviceID = strings.TrimSpace(device.DeviceID)
	device.Platform = strings.ToLower(strings.TrimSpace(device.Platform))
	device.PushToken = strings.TrimSpace(device.PushToken)
	if device.DeviceID == "" {
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			return device, err
		}
		device.DeviceID = id
	}
	// Enrollment fields are never settable through this function, on ANY branch.
	//
	// applyTo carries them forward on the two branches that match an existing
	// row, but the new-device branch wrote whatever the caller passed — so the
	// constraint held by convention rather than by construction. No caller
	// currently sets them (the register request has no such field and the struct
	// literal omits them), but zeroing here makes the rule true rather than
	// merely observed, which is what the comment on enrollmentState claims.
	device.EnrollmentPublicKey = ""
	device.EnrollmentKeyAt = ""
	device.EnrollmentEnvelopeVersions = nil
	device.OpenPGP = nil
	device.EncryptionEnrolled = false
	device.EnrolledVersion, device.EnrolledGeneration, device.EnrolledFingerprint = 0, 0, ""

	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(device.RegisteredAt) == "" {
		device.RegisteredAt = now
	}
	device.UpdatedAt = now
	return device, nil
}

func (s *Store) upsertNativeDeviceTx(tx *sql.Tx, device NativeDevice, mergeToken bool) error {
	device, err := prepareDevice(device)
	if err != nil {
		return err
	}
	var scope string
	if device.Auth != "" {
		var scopeErr error
		scope, scopeErr = ensurePushAuthScope(tx)
		if scopeErr != nil {
			return scopeErr
		}
	}

	var existingSeq sql.NullInt64
	var existingRegistered, existingSecret, existingBookOrg string
	var existingNativeSignIn NativeSignInKeys
	var existingApprover int
	var existing enrollmentState
	var existingSSO deviceSSOState
	err = tx.QueryRow(
		`SELECT seq, registered_at, mfa_approver, secret_hash, book_org, native_signin,
		        enrollment_public_key, enrollment_key_at, encryption_enrolled, enrollment_envelope_versions,
		        enrolled_version, enrolled_generation, enrolled_fingerprint, openpgp,
		        sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, expires_at, hard_expires_at
		 FROM native_devices WHERE device_id = ?`,
		device.DeviceID).Scan(&existingSeq, &existingRegistered, &existingApprover, &existingSecret, &existingBookOrg, &existingNativeSignIn,
		&existing.publicKey, &existing.keyAt, &existing.enrolled, &existing.versions,
		&existing.version, &existing.generation, &existing.fingerprint, &existing.openpgp,
		&existingSSO.issuer, &existingSSO.clientID, &existingSSO.subject, &existingSSO.sid,
		&existingSSO.issuedAt, &existingSSO.expiresAt, &existingSSO.hardExpiresAt)
	if err == nil {
		if existingRegistered != "" {
			device.RegisteredAt = existingRegistered
		}
		device.MFAApprover = existingApprover == 1
		if err := existing.applyTo(&device); err != nil {
			return err
		}
		if device.SSOIssuer == "" && existingSecret != "" && existingSecret == device.SecretHash {
			device.BookOrg, device.NativeSignIn = existingBookOrg, existingNativeSignIn
		}
		existingSSO.preserveInto(&device)
		return insertDevice(tx, scope, device, int(existingSeq.Int64))
	}
	if err != sql.ErrNoRows {
		return err
	}

	if mergeToken && device.PushToken != "" {
		var matchID, matchRegistered, matchUserID string
		var matchSeq sql.NullInt64
		var match enrollmentState
		var matchSSO deviceSSOState
		err := tx.QueryRow(
			`SELECT device_id, registered_at, seq, user_id,
			        enrollment_public_key, enrollment_key_at, encryption_enrolled, enrollment_envelope_versions,
			        enrolled_version, enrolled_generation, enrolled_fingerprint, openpgp,
			        sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, expires_at, hard_expires_at
			 FROM native_devices
			 WHERE push_token = ? AND platform = ? ORDER BY seq LIMIT 1`,
			device.PushToken, device.Platform).Scan(&matchID, &matchRegistered, &matchSeq, &matchUserID,
			&match.publicKey, &match.keyAt, &match.enrolled, &match.versions,
			&match.version, &match.generation, &match.fingerprint, &match.openpgp,
			&matchSSO.issuer, &matchSSO.clientID, &matchSSO.subject, &matchSSO.sid,
			&matchSSO.issuedAt, &matchSSO.expiresAt, &matchSSO.hardExpiresAt)
		if err == nil {
			if _, err := tx.Exec(`DELETE FROM native_devices WHERE device_id = ?`, matchID); err != nil {
				return err
			}
			device.DeviceID = matchID
			device.RegisteredAt = matchRegistered
			// Never inherited here: this branch matches on a push token, which
			// proves nothing about holding the old device (the owner's sessions
			// can read it), and granting the approver right otherwise takes a
			// step-up. A re-paired phone is made an approver again explicitly.
			device.MFAApprover = false
			// Carry the owner forward too. Every other field the merge preserves
			// is listed above; user_id was not, so a caller that omitted it
			// blanked the row's owner. Harmless today because the single caller
			// always sets it — the same unenforced-constraint shape as the
			// enrollment fields.
			if strings.TrimSpace(device.UserID) == "" {
				device.UserID = matchUserID
			}
			if err := match.applyTo(&device); err != nil {
				return err
			}
			matchSSO.preserveInto(&device)
			return insertDevice(tx, scope, device, int(matchSeq.Int64))
		}
		if err != sql.ErrNoRows {
			return err
		}
	}

	// Neither match rule fired, so this is a genuinely new device and the only
	// branch the cap applies to — re-registering or refreshing an existing
	// device returned above and must keep working at the cap. Counted in this
	// transaction so concurrent registrations cannot both pass the check.
	n, err := countRows(tx, "native_devices")
	if err != nil {
		return err
	}
	if n >= MaxNativeDevices {
		return ErrRegistrationLimit
	}

	var nextSeq int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq), -1) + 1 FROM native_devices`).Scan(&nextSeq); err != nil {
		return err
	}
	return insertDevice(tx, scope, device, nextSeq)
}

func (s *Store) RemoveNativeDevice(deviceID string) (bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return false, nil
	}
	n, err := s.run(`DELETE FROM native_devices WHERE device_id = ?`,
		sharedRemoveDevice, deviceID)
	return n > 0, err
}

// RemoveNativeDeviceWithSecret is RemoveNativeDevice only while deviceID still has that
// secret: paired again since, it stays.
func (s *Store) RemoveNativeDeviceWithSecret(deviceID, secretHash string) (removed bool, err error) {
	n, err := s.run(`DELETE FROM native_devices WHERE device_id = ? AND secret_hash = ?`,
		sharedRemoveDevice+` AND secret_hash = $4`, deviceID, secretHash)
	return n > 0, err
}

// enrollmentState is the enrollment half of an existing device row, read before
// a re-registration overwrites it.
//
// A device re-registers on every app start and whenever its push token rotates,
// and it does not resend its enrollment key when it does — that key is published
// once, through a different route. Without this carry-forward an ordinary token
// refresh would silently erase the key mid-ceremony, and the browser would then
// seal to a key that no longer exists.
type enrollmentState struct {
	publicKey   string
	keyAt       string
	enrolled    int
	versions    string
	openpgp     string
	version     int
	generation  uint64
	fingerprint string
}

// deviceSSOState preserves native SSO linkage and expiry across ordinary
// push-token refreshes that do not supply SSO fields.
type deviceSSOState struct {
	issuer        string
	clientID      string
	subject       string
	sid           string
	issuedAt      int64
	expiresAt     int64
	hardExpiresAt int64
}

func (s deviceSSOState) preserveInto(d *NativeDevice) {
	if d.SSOIssuer != "" || s.issuer == "" {
		return
	}
	d.SSOIssuer = s.issuer
	d.SSOClientID = s.clientID
	d.SSOSubject = s.subject
	d.SSOSID = s.sid
	d.SSOIssuedAt = s.issuedAt
	d.ExpiresAt = s.expiresAt
	d.HardExpiresAt = s.hardExpiresAt
}

func (e enrollmentState) applyTo(d *NativeDevice) error {
	d.EnrollmentPublicKey = e.publicKey
	d.EnrollmentKeyAt = e.keyAt
	d.EncryptionEnrolled = e.enrolled == 1
	d.EnrolledVersion, d.EnrolledGeneration, d.EnrolledFingerprint = e.version, e.generation, e.fingerprint
	var err error
	d.EnrollmentEnvelopeVersions, err = decodeEnrollmentVersions(e.versions)
	if err == nil {
		d.OpenPGP, err = decodeOpenPGP(e.openpgp)
	}
	return err
}

// ErrInvalidEnrollmentVersions rejects malformed claims before any key write.
var ErrInvalidEnrollmentVersions = errors.New("envelopeVersions must contain 1 to 16 distinct integers from 2 to 65535")

// normalizeEnrollmentVersions treats a missing claim as no claim at all,
// never as the retired v2: such a device is offered nothing to seal.
func normalizeEnrollmentVersions(versions []int) ([]int, error) {
	if len(versions) == 0 {
		return []int{}, nil
	}
	if len(versions) > 16 {
		return nil, ErrInvalidEnrollmentVersions
	}
	out := slices.Clone(versions)
	slices.Sort(out)
	for i, v := range out {
		if v < 2 || v > 65535 || (i > 0 && out[i-1] == v) {
			return nil, ErrInvalidEnrollmentVersions
		}
	}
	return out, nil
}

func encodeEnrollmentVersions(versions []int) (string, error) {
	normalized, err := normalizeEnrollmentVersions(versions)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(normalized)
	return string(data), err
}

func decodeEnrollmentVersions(encoded string) ([]int, error) {
	var versions []int
	if err := json.Unmarshal([]byte(encoded), &versions); err != nil {
		return nil, err
	}
	return normalizeEnrollmentVersions(versions)
}

// SetNativeDeviceEnrollmentKey records a device's enrollment public key and
// returns the updated record.
//
// Unlike SetNativeDeviceMFAApprover, an absent device is an error rather than a
// quiet updated=false. The two are called from different places for different
// reasons: the approver flag is flipped by a session acting on a device it just
// listed, where a race with removal is ordinary. This is called by the device
// itself, under its own pairing credential, so the row is guaranteed to exist —
// its absence means the credential outlived the record it names, and silently
// doing nothing there would report a successful publish for a key the server
// did not keep.
func (s *Store) SetNativeDeviceEnrollmentKey(deviceID, publicKey, at string, versions []int, openpgp ...[]string) (NativeDevice, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return NativeDevice{}, fmt.Errorf("enrollment key: empty device id")
	}
	// Omitting the claim publishes none; an explicit empty list is malformed.
	if versions != nil && len(versions) == 0 {
		return NativeDevice{}, ErrInvalidEnrollmentVersions
	}
	encodedVersions, err := encodeEnrollmentVersions(versions)
	if err != nil {
		return NativeDevice{}, err
	}
	var caps []string
	if len(openpgp) > 0 {
		caps = openpgp[0]
	}
	encodedOpenPGP, err := encodeOpenPGP(caps)
	if err != nil {
		return NativeDevice{}, err
	}
	n, err := s.run(`UPDATE native_devices
		 SET enrollment_public_key = ?, enrollment_key_at = ?, enrollment_envelope_versions = ?, openpgp = ?, updated_at = ?
		 WHERE device_id = ?`, sharedSetEnrollmentKey,
		publicKey, at, encodedVersions, encodedOpenPGP, time.Now().UTC().Format(time.RFC3339), deviceID)
	if err != nil {
		return NativeDevice{}, err
	}
	if n == 0 {
		return NativeDevice{}, fmt.Errorf("enrollment key: no such device %q", deviceID)
	}
	d, ok, err := s.GetNativeDevice(deviceID)
	if err != nil {
		return NativeDevice{}, fmt.Errorf("enrollment key: read device %q after update: %w", deviceID, err)
	}
	if !ok {
		return NativeDevice{}, fmt.Errorf("enrollment key: device %q vanished after update", deviceID)
	}
	return d, nil
}

// DeviceEnrollment names one delivery: the envelope version and the material
// generation and active fingerprint the account had when it was sealed.
type DeviceEnrollment struct {
	Version     int
	Generation  uint64
	Fingerprint string
}

// RecordNativeDeviceDelivery writes what the server just delivered to the
// device, unconfirmed: the enrolled marker is cleared until the device
// acknowledges exactly this. A newer delivery supersedes an older one. From here on it is an
// ordinary enrolled phone, however it signed in: once delivered, it may hold keys, so it counts.
func (s *Store) RecordNativeDeviceDelivery(deviceID string, e DeviceEnrollment) error {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return fmt.Errorf("delivery: empty device id")
	}
	n, err := s.run(`UPDATE native_devices
		 SET encryption_enrolled = 0, enrolled_version = ?, enrolled_generation = ?, enrolled_fingerprint = ?, native_signin = 0, updated_at = ?
		 WHERE device_id = ?`, sharedRecordDelivery,
		e.Version, e.Generation, e.Fingerprint, time.Now().UTC().Format(time.RFC3339), deviceID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("delivery: no such device %q", deviceID)
	}
	return nil
}

// ConfirmNativeDeviceEnrollment sets the enrolled marker only when e is
// exactly what RecordNativeDeviceDelivery wrote for this device. It reports
// false, and changes nothing, for any other acknowledgement: a device can
// confirm a delivery, never invent one.
func (s *Store) ConfirmNativeDeviceEnrollment(deviceID string, e DeviceEnrollment, openpgp ...[]string) (bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" || e.Version == 0 || e.Fingerprint == "" {
		return false, nil
	}
	caps, err := optionalOpenPGP(openpgp)
	if err != nil {
		return false, err
	}
	n, err := s.run(`UPDATE native_devices SET encryption_enrolled = 1, openpgp = COALESCE(?, openpgp), updated_at = ?
		 WHERE device_id = ? AND enrolled_version = ? AND enrolled_generation = ? AND enrolled_fingerprint = ?`,
		sharedConfirmEnrollment,
		caps, time.Now().UTC().Format(time.RFC3339), deviceID, e.Version, e.Generation, e.Fingerprint)
	return n == 1, err
}

// NativeSignInMayHoldKeys moves a phone from "no keys", or from a running key write, to "may hold
// them". Call it before the keys leave the server. Every other value stays.
func (s *Store) NativeSignInMayHoldKeys(deviceID string) error {
	return s.moveSignIn(`native_signin = 3`, `(native_signin = 1 OR native_signin < 0)`, sharedMayHoldSignInKeys, deviceID)
}

// NativeSignInKeyWriteStarts counts one more running key write by a phone without keys, so that
// NativeSignInKeyWriteFailed can take back exactly this one.
func (s *Store) NativeSignInKeyWriteStarts(deviceID string) error {
	return s.moveSignIn(keyWriteStarts, `(native_signin = 1 OR native_signin < 0)`, sharedKeyWriteStarts, deviceID)
}

// NativeSignInKeyWriteFailed ends a key write that changed nothing. The phone is back at "no keys"
// once every running one failed; after one succeeded this changes nothing.
func (s *Store) NativeSignInKeyWriteFailed(deviceID string) error {
	return s.moveSignIn(keyWriteFailed, `native_signin < 0`, sharedKeyWriteFailed, deviceID)
}

func (s *Store) moveSignIn(set, from, shared, deviceID string) error {
	_, err := s.run(`UPDATE native_devices SET `+set+`, updated_at = ? WHERE device_id = ? AND `+from,
		shared, time.Now().UTC().Format(time.RFC3339), strings.TrimSpace(deviceID))
	return err
}

// ConfirmNativeSignInKeys enrolls a phone that got its mail keys with its native sign-in, so no
// delivery names them. It reports false, and changes nothing, for a phone in any other state.
// The caller has checked e against the account's current material and the phone's proof. It never
// goes back to an older generation.
func (s *Store) ConfirmNativeSignInKeys(deviceID string, e DeviceEnrollment, openpgp []string) (bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" || e.Version == 0 || e.Fingerprint == "" {
		return false, nil
	}
	caps, err := encodeOpenPGP(openpgp)
	if err != nil {
		return false, err
	}
	n, err := s.run(`UPDATE native_devices SET encryption_enrolled = 1, native_signin = 2, openpgp = ?, updated_at = ?,
		   enrolled_version = ?, enrolled_generation = ?, enrolled_fingerprint = ?
		 WHERE device_id = ? AND native_signin <> 0 AND enrolled_generation <= ?`, sharedConfirmSignInKeys,
		caps, time.Now().UTC().Format(time.RFC3339), e.Version, e.Generation, e.Fingerprint, deviceID, e.Generation)
	return n == 1, err
}

// ForgetNativeDeviceEnrollment is the owner ending a device's encryption by removing its
// sealing. Unlike the device's own "no", it also ends a phone's right to confirm keys itself
// (removeCopy): such a phone could otherwise re-open its own send gate.
func (s *Store) ForgetNativeDeviceEnrollment(deviceID string) error {
	deviceID = strings.TrimSpace(deviceID)
	n, err := s.run(`UPDATE native_devices
		 SET encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '',
		     `+removeCopy+`, updated_at = ?
		 WHERE device_id = ?`, sharedForgetEnrollment, time.Now().UTC().Format(time.RFC3339), deviceID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("forget enrollment: no such device %q", deviceID)
	}
	return nil
}

// SetNativeDeviceEncryptionEnrolled records the device's own answer to "can I
// still decrypt". Both directions must work — see EncryptionEnrolled. An absent
// device is an error, for the same reason as SetNativeDeviceEnrollmentKey.
// Saying no also forgets the delivery record, so the device needs a fresh
// delivery before it can be enrolled again; saying yes on its own leaves the
// record as it was.
func (s *Store) SetNativeDeviceEncryptionEnrolled(deviceID string, enrolled bool, openpgp ...[]string) error {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return fmt.Errorf("encryption enrolled: empty device id")
	}
	caps, err := optionalOpenPGP(openpgp)
	if err != nil {
		return err
	}
	query := `UPDATE native_devices SET encryption_enrolled = 1, openpgp = COALESCE(?, openpgp), updated_at = ? WHERE device_id = ?`
	shared := sharedSetEnrolled
	if !enrolled {
		query = `UPDATE native_devices
		 SET encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '',
		     ` + forgetDelivery + `, openpgp = COALESCE(?, openpgp), updated_at = ?
		 WHERE device_id = ?`
		shared = sharedClearEnrolled
	}
	n, err := s.run(query, shared, caps, time.Now().UTC().Format(time.RFC3339), deviceID)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("encryption enrolled: no such device %q", deviceID)
	}
	return nil
}

// ClearDeviceEnrollments resets the enrollment columns on every device in this
// user's store, returning how many rows changed.
//
// Called when the account's PGP identity is written or cleared. Every non-password
// envelope slot seals the OLD key, so users.Store clears PGPWrappedEnvelopes on
// each identity write — but the enrollment record lives here, in a different
// store that users.Store cannot reach, and was left behind. The result was a
// device reporting itself enrolled, with a stale published key, naming an
// envelope that no longer existed.
//
// That matters most in the flow it breaks: rotating the identity is the
// documented way to un-enroll a lost phone, because the server cannot reach the
// copy that phone re-sealed locally. Leaving the marker set meant the Security
// page went on showing that phone as protected right after the user acted to
// revoke it.
//
// The published key is cleared alongside the marker, not just the marker. It
// was published for a superseded identity, and forcing the device to re-publish
// makes re-enrollment start from device ground truth rather than from a server
// record nobody has re-verified.
//
// native_signin still tells a phone that holds the superseded keys from one that never had any.
//
// The pairing itself is untouched — push, sync and the approver flag all keep
// working. Rotation invalidates a sealing, not a device.
func (s *Store) ClearDeviceEnrollments() (int, error) {
	n, err := s.run(`UPDATE native_devices
		 SET enrollment_public_key = '', enrollment_key_at = '', enrollment_envelope_versions = '[]',
		     encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '',
		     `+forgetDelivery+`, updated_at = ?
		 WHERE enrollment_public_key != '' OR enrollment_key_at != ''
		    OR encryption_enrolled != 0 OR enrollment_envelope_versions NOT IN ('[]', '[2]')
		    OR enrolled_version != 0 OR enrolled_generation != 0 OR enrolled_fingerprint != ''`,
		sharedClearEnrollments,
		time.Now().UTC().Format(time.RFC3339))
	return int(n), err
}

// SetNativeDeviceMFAApprover flips a device's MFAApprover flag. It returns
// updated=false (and no error) when no device matches deviceID.
func (s *Store) SetNativeDeviceMFAApprover(deviceID string, approver bool) (bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return false, nil
	}
	n, err := s.run(`UPDATE native_devices SET mfa_approver = ?, updated_at = ? WHERE device_id = ?`,
		sharedSetMFAApprover,
		boolToInt(approver), time.Now().UTC().Format(time.RFC3339), deviceID)
	return n > 0, err
}

// SetNativeDevicePush replaces one device's push destination in place. Its
// secret, approver right, enrollment and id stay as they are. secretHash is
// the hash the caller's secret was verified against, so a re-pair that
// replaced the secret meanwhile is not updated. updated=false means no device
// matches deviceID and secretHash.
func (s *Store) SetNativeDevicePush(deviceID, secretHash, transport, pushToken, p256dh, auth string) (bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if s.shared != nil {
		n, err := s.setDevicePushShared(deviceID, secretHash, transport, pushToken, p256dh, auth)
		return n > 0, err
	}
	var sealed string
	if auth != "" {
		scope, err := ensurePushAuthScope(s.db)
		if err != nil {
			return false, err
		}
		sealed, err = sealPushAuth(scope, "native_devices", deviceID, auth)
		if err != nil {
			return false, err
		}
	}
	res, err := s.db.Exec(
		`UPDATE native_devices SET transport = ?, push_token = ?, p256dh = ?, auth = ?, user_agent = '', updated_at = ? WHERE device_id = ? AND secret_hash = ?`,
		transport, strings.TrimSpace(pushToken), p256dh, sealed, time.Now().UTC().Format(time.RFC3339), deviceID, secretHash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ---- AI credits / ollama version ------------------------------------------

// SetAICreditsExhausted marks that the classifier reported the weekly chat
// limit. It returns true only on the false->true transition so callers notify
// exactly once until the flag is reset.
func (s *Store) SetAICreditsExhausted(atUTC string) (bool, error) {
	transitioned := false
	err := s.metaTx(true, func(m metaRW) error {
		cur, err := m.get(metaAICreditsExhausted)
		if err != nil {
			return err
		}
		if cur == "1" {
			return nil
		}
		if strings.TrimSpace(atUTC) == "" {
			atUTC = time.Now().UTC().Format(time.RFC3339)
		}
		if err := m.set(metaAICreditsExhausted, "1"); err != nil {
			return err
		}
		transitioned = true
		return m.set(metaAICreditsAt, atUTC)
	})
	return transitioned, err
}

// ClearAICreditsExhausted resets the flag, returning true only on the
// true->false transition.
func (s *Store) ClearAICreditsExhausted() (bool, error) {
	transitioned := false
	err := s.metaTx(true, func(m metaRW) error {
		cur, err := m.get(metaAICreditsExhausted)
		if err != nil {
			return err
		}
		if cur != "1" {
			return nil
		}
		if err := m.set(metaAICreditsExhausted, "0"); err != nil {
			return err
		}
		transitioned = true
		return m.set(metaAICreditsAt, "")
	})
	return transitioned, err
}

func (s *Store) AICreditsExhausted() (bool, string) {
	flag, err := s.metaGet(metaAICreditsExhausted)
	if err != nil {
		slog.Error("state read failed", "field", "aiCredits", "dir", s.baseDir, "error", err.Error())
		return false, ""
	}
	at, _ := s.metaGet(metaAICreditsAt)
	return flag == "1", at
}

// ---- daemon health --------------------------------------------------------

// SetLostBodies records how many message bodies the last check found lost.
func (s *Store) SetLostBodies(n int) error { return s.metaSet(metaLostBodies, strconv.Itoa(n)) }

// LostBodies returns the last SetLostBodies, or 0 before the first.
func (s *Store) LostBodies() (int, error) {
	raw, err := s.metaGet(metaLostBodies)
	if err != nil || raw == "" {
		return 0, err
	}
	return strconv.Atoi(raw)
}

// SetDaemonHealth records the daemon process's latest health report, which the
// API process reads back through DaemonHealth to serve /api/health.
//
// The payload is opaque here on purpose: its shape and its staleness rule
// belong to internal/health (see health.DaemonReport), and this store has no
// business knowing what a classifier is. It is stored the same way the poll
// tick is — one JSON string under one meta key — because the writer is one
// process, the reader is another, and this database is already the thing they
// share.
func (s *Store) SetDaemonHealth(report string) error {
	return s.metaSet(metaDaemonHealth, report)
}

// DaemonHealth returns the last report the daemon wrote, or "" if it never has.
//
// A read failure is reported as "" rather than an error: the caller's answer to
// both is the same — no usable news from the daemon, which health.
// MergeDaemonReport treats as unhealthy — and an unreadable state database
// must not turn the health endpoint itself into a 500.
func (s *Store) DaemonHealth() string {
	raw, err := s.metaGet(metaDaemonHealth)
	if err != nil {
		slog.Error("state read failed", "field", "daemonHealth", "dir", s.baseDir, "error", err.Error())
		return ""
	}
	return raw
}

// SetOllamaUpdateNotified records that the admin has already been told about
// latestVersion. Returns notify=true only the first time a given version is
// recorded, so the periodic check emails once per newly-seen release.
func (s *Store) SetOllamaUpdateNotified(latestVersion string) (notify bool, err error) {
	return s.setUpdateNotified(metaOllamaNotified, latestVersion)
}

// SetServerUpdateNotified is the same one-email-per-newly-seen-version latch
// for KyPost-Server's own releases. It is a separate key from the Ollama one
// so the two notifications never suppress each other.
func (s *Store) SetServerUpdateNotified(latestVersion string) (notify bool, err error) {
	return s.setUpdateNotified(metaServerNotified, latestVersion)
}

func (s *Store) setUpdateNotified(key, latestVersion string) (notify bool, err error) {
	latestVersion = strings.TrimSpace(latestVersion)
	if latestVersion == "" {
		return false, nil
	}
	newlySeen := false
	err = s.metaTx(true, func(m metaRW) error {
		cur, err := m.get(key)
		if err != nil {
			return err
		}
		if cur == latestVersion {
			return nil
		}
		newlySeen = true
		return m.set(key, latestVersion)
	})
	return newlySeen, err
}

// RecordReplacementDecision commits both UID markers with the decision so a
// restarted poller cannot classify its own encrypted replacement a second time.
func (s *Store) RecordReplacementDecision(originalID string, d Decision) error {
	if s.shared != nil {
		return s.recordShared(nil, &d, originalID, d.MessageID)
	}
	return s.tx(func(tx *sql.Tx) error {
		if err := insertDecision(tx, d); err != nil {
			return err
		}
		if err := markProcessed(tx, originalID); err != nil {
			return err
		}
		if err := markProcessed(tx, d.MessageID); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM deferrals WHERE message_id IN (?, ?)`, originalID, d.MessageID)
		return err
	})
}
