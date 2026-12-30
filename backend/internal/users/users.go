// Package users provides the multi-user identity/role store, replacing the
// legacy single-admin admin.env file.
package users

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	// testing.Testing() keeps SetHashParamsForTest from weakening hashes in a
	// shipped binary (same guard as sso.SetTransport).
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"

	"github.com/Busnes-app/ky-primitives/password"
	"github.com/Busnes-app/ky-primitives/recoverycode"
	"golang.org/x/crypto/argon2"
)

type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// User is a single account record. Files/directories owned by a user are
// always keyed by ID, never Username, so a rename never requires moving data.
type User struct {
	// NativeSendEpoch fences local access/credential changes for all accounts.
	// Used by native sends and administrative recovery; retained persisted field name.
	// Private authority metadata; never included in Public().
	NativeSendEpoch    uint64           `json:"nativeSendEpoch,omitempty"`
	PGPKeyring         *PGPKeyringState `json:"pgpKeyring,omitempty"`
	PGPRevision        uint64           `json:"pgpRevision,omitempty"`
	ID                 string           `json:"id"`
	Username           string           `json:"username"`
	PasswordHash       string           `json:"passwordHash"`
	Role               Role             `json:"role"`
	Active             bool             `json:"active"`
	MustChangePassword bool             `json:"mustChangePassword"`
	CreatedAt          string           `json:"createdAt"`
	UpdatedAt          string           `json:"updatedAt"`
	DeactivatedAt      string           `json:"deactivatedAt,omitempty"`
	// DirectoryDeleted: the directory deleted the person's account, so the deactivation is not
	// one they come back from. A shared mailbox they own passes to a member. Private.
	DirectoryDeleted bool `json:"directoryDeleted,omitempty"`
	// Paused is set while the directory has this app turned off for the person's
	// organisation or for everyone. The person is refused everywhere, but nothing they hold
	// ends and their addresses stay. Only the directory sets and lifts it; a deactivation
	// replaces it.
	Paused bool `json:"paused,omitempty"`
	// CredentialGeneration rises with every real role change and every
	// deactivation, in the same account write. A browser session or AI agent
	// token is valid only under the generation it was issued with, so one from
	// before the change is refused for good, whether or not deleting it worked.
	// Absent (older records) is 0, like every older session and token, so an
	// upgrade signs nobody out. Private; never in Public().
	CredentialGeneration uint64 `json:"credentialGeneration,omitempty"`
	// CredentialCleanupPending is set in the write that raises
	// CredentialGeneration and cleared once the older sessions and agent tokens
	// are deleted; the API sweeper retries it until then, restarts included.
	CredentialCleanupPending bool `json:"credentialCleanupPending,omitempty"`
	// AddressKeysOwed is set in the write that deletes a key naming an address
	// secret, and cleared once the records of the account's address keys are
	// deleted too. Private; never in Public().
	AddressKeysOwed bool `json:"addressKeysOwed,omitempty"`
	// SendQuota overrides the install-wide quota for this account; nil uses it.
	SendQuota *config.SendQuota `json:"sendQuota,omitempty"`
	// KeySetupRequired is an administrator's "Require key setup": the account
	// must create or import its own PGP key whatever the server policy says.
	KeySetupRequired bool `json:"keySetupRequired,omitempty"`

	// TOTPSecretEnc is a cryptutil envelope sealed with the dedicated TOTP key,
	// set at enrollment; TOTPEnabled flips true on confirmation. Never exposed
	// via Public().
	TOTPEnabled       bool     `json:"totpEnabled,omitempty"`
	TOTPSecretEnc     string   `json:"totpSecretEnc,omitempty"`
	TOTPConfirmedAt   string   `json:"totpConfirmedAt,omitempty"`
	RecoveryCodesHash []string `json:"recoveryCodesHash,omitempty"`
	// LastUsedTOTPStep is the RFC 6238 time-step (Unix seconds / 30) of the most
	// recently accepted TOTP code, tracked across every login challenge. Steps
	// strictly increase, so rejecting step <= this blocks replay of a captured
	// code against a fresh challenge; a rejected code never advances it, so
	// retry-after-typo at the current step still works. Zero rejects nothing.
	LastUsedTOTPStep int64 `json:"lastUsedTotpStep,omitempty"`
	// PushMFAEnabled is reserved for a later push-2FA milestone; nothing in
	// Milestone 1 sets or reads it.
	PushMFAEnabled bool `json:"pushMfaEnabled,omitempty"`

	// OrgID is the account's KyIdentity org in a multi-tenant install, mirrored in
	// tenancy.db user_orgs. Absent from single-tenant users.json.
	OrgID string `json:"orgId,omitempty"`

	// Single Sign-On (SSO) fields.
	// NativeMailboxSource records prepared storage before native account publication.
	// Internal evidence only; no runtime selector or public response uses it yet.
	NativeMailboxIssuer string `json:"nativeMailboxIssuer,omitempty"`
	NativeMailboxSource string `json:"nativeMailboxSource,omitempty"`
	SSOSub              string `json:"ssoSub,omitempty"`
	SSOIssuer           string `json:"ssoIssuer,omitempty"`
	SSOUsername         string `json:"ssoUsername,omitempty"`
	SSOEmail            string `json:"ssoEmail,omitempty"`
	SSOLinkedAt         int64  `json:"ssoLinkedAt,omitempty"`
	// SSOLinkRevokedAt marks the link as no longer a credential without
	// forgetting which directory identity it names.
	//
	// SSOSub does two jobs at once: it is the proof handleSSOCallback signs a
	// caller in on, and it is the address the directory-sync webhook resolves
	// its events through. Erasing it to revoke the first destroys the second —
	// a later user.updated{active:true} for that same subject finds nothing and
	// the account can never be reactivated. So revocation sets this instead:
	// GetBySSOSub still resolves, and the login path refuses. Re-authorizing
	// the link clears it. See SSOLinkRevoked.
	SSOLinkRevokedAt int64 `json:"ssoLinkRevokedAt,omitempty"`

	// Login credential derivation.
	//
	// AuthDerivationPBKDF2: PasswordHash covers the AUTH SECRET the browser
	// derived, not the password — the server never receives the password.
	// LoginSalt and LoginIterations let the client reproduce that secret. This
	// exists because the client-side PGP key vault derives its wrapping key from
	// the same password (frontend/src/lib/keyVault.ts); sending the plaintext
	// password would have put every client-protected key within four lines of the
	// login handler.
	//
	// AuthDerivationLegacy (the empty string) means PasswordHash covers the
	// plaintext password. Nothing writes it any more and nothing verifies it:
	// such an account cannot sign in until an admin resets its password
	// (NeedsPasswordReset). Server-set passwords are derived server-side.
	AuthDerivation  string `json:"authDerivation,omitempty"`
	LoginSalt       string `json:"loginSalt,omitempty"`
	LoginIterations int    `json:"loginIterations,omitempty"`

	// PGP identity. The public key is not sensitive; the private key is stored one
	// of two ways, per PGPKeyProtection:
	//
	//   "client" — PGPPrivateKeyWrapped holds an envelope the BROWSER sealed under
	//     a key derived from the user's password (frontend/src/lib/keyVault.ts).
	//     The server cannot open it and has no code that tries.
	//
	//   "server" — LEGACY. PGPPrivateKeyEnc holds a cryptutil envelope sealed with
	//     a master key on the same volume, so anyone who can read that volume can
	//     decrypt every message. Retained only until the owner logs in and
	//     migrates; see MigratePGPKeyToClientProtection.
	//
	// Neither private field is ever exposed via Public().
	PGPFingerprint string `json:"pgpFingerprint,omitempty"`
	PGPKeyID       string `json:"pgpKeyId,omitempty"`
	PGPPublicKey   string `json:"pgpPublicKey,omitempty"`
	// Internal PQ certificate; the interoperable public identity stays v4.
	PGPPublicKeyV6    string `json:"pgpPublicKeyV6,omitempty"`
	PGPFingerprintV6  string `json:"pgpFingerprintV6,omitempty"`
	PGPKeyCreatedAtV6 string `json:"pgpKeyCreatedAtV6,omitempty"`
	// PGPPrivateKeyEnc is the legacy server-sealed private key. Empty for
	// any identity created or migrated since client-side protection landed.
	PGPPrivateKeyEnc string `json:"pgpPrivateKeyEnc,omitempty"`
	// PGPPrivateKeyWrapped is the client-wrapped private key envelope,
	// opaque to the server: it is stored, returned to the owning user, and
	// never interpreted here.
	PGPPrivateKeyWrapped string `json:"pgpPrivateKeyWrapped,omitempty"`
	// PGPWrappedEnvelopes holds every sealing of the private key OTHER than the
	// password one, which stays in PGPPrivateKeyWrapped above. Splitting them
	// this way is what lets existing users.json files load unchanged: the legacy
	// field is still the password envelope, and WrappedEnvelopes() presents both
	// as one set. Each entry is opaque here, exactly like PGPPrivateKeyWrapped.
	PGPWrappedEnvelopes       []WrappedEnvelope `json:"pgpWrappedEnvelopes,omitempty"`
	IncomingEncryptionPending bool              `json:"incomingEncryptionPending,omitempty"`
	PGPKeyProtection          string            `json:"pgpKeyProtection,omitempty"`
	PGPKeySource              string            `json:"pgpKeySource,omitempty"`
	PGPKeyCreatedAt           string            `json:"pgpKeyCreatedAt,omitempty"`
}

// PGP key protection modes. See User's PGP block.
const (
	PGPProtectionClient = "client"
	PGPProtectionServer = "server"
)

// PGPProtection returns the effective protection mode for u's identity. No
// explicit mode plus a legacy sealed key means "server", so pre-existing
// users.json files stay readable without a migration pass.
func (u User) PGPProtection() string {
	if u.PGPKeyProtection == PGPProtectionClient || u.PGPPrivateKeyWrapped != "" {
		return PGPProtectionClient
	}
	if u.PGPPrivateKeyEnc != "" {
		return PGPProtectionServer
	}
	return ""
}

// WrappedEnvelope is one sealing of an account's PGP private key.
//
// Several may exist for one identity, each sealed under a different
// key-encryption key — the account password, a recovery code, an enrolled
// device — so that losing any single one is survivable. Envelope is opaque to
// this server in exactly the sense PGPPrivateKeyWrapped is: stored, returned to
// the owning user, never interpreted.
type WrappedEnvelope struct {
	Slot     string `json:"slot"`
	Envelope string `json:"envelope"`
	AddedAt  string `json:"addedAt,omitempty"`
	// ExpiresAt is set only on device: slots, which carry a payload in flight
	// rather than a durable sealing. The device that the envelope is for cannot
	// delete it — deletion needs a session and the ceremony's last step runs on
	// the device — so an expiry is how the server stops holding a copy whose
	// journey is over. Empty means "never", which is right for password and
	// recovery slots.
	ExpiresAt string `json:"expiresAt,omitempty"`
	// Device slots also record what was delivered: the envelope version, the
	// material generation and active fingerprint the sealing was prepared
	// from, and the device key it was sealed to. See SetPGPDeviceEnvelope.
	Version            int    `json:"version,omitempty"`
	MaterialGeneration uint64 `json:"materialGeneration,omitempty"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	EnrollmentKey      string `json:"enrollmentKey,omitempty"`
}

// Envelope slot names. "password" is not writable through the slot API: it
// lives in PGPPrivateKeyWrapped and is written only by RewrapPGPPrivateKey,
// which carries the ErrNotClientProtected guard that endpoint needs.
const (
	EnvelopeSlotPassword     = "password"
	EnvelopeSlotRecovery     = "recovery"
	EnvelopeSlotDevicePrefix = "device:"
)

// maxDeviceSlotIDLen bounds the caller-chosen half of a device slot name. The
// name is echoed back to clients and used as a map-ish key, so it is bounded
// and kept free of whitespace rather than trusted.
const maxDeviceSlotIDLen = 128

// maxWrappedEnvelopeSlots bounds non-password sealings: one recovery slot plus
// device deliveries. With MaxWrappedEnvelopeBytes this permits at most 16 MiB
// of extra opaque material per account. Enforce the count only when adding a
// slot: replacing a sealing must still work at capacity.
const maxWrappedEnvelopeSlots = 32

// DeviceEnvelopeTTL bounds how long the server keeps a device: transport copy.
// Seven days matches the pickup-link retention window rather than introducing a
// third number; if one moves, both should. It is generous on purpose — enrolling
// at pairing completes in seconds, and this window only matters when the device
// is offline during a deferred enrollment. A device that misses it re-runs the
// ceremony; nothing is lost but the ceremony.
const DeviceEnvelopeTTL = 7 * 24 * time.Hour

// MaxWrappedEnvelopeBytes bounds every stored opaque envelope, including
// password changes, recovery and device delivery. API request limits allow
// additional space for JSON quoting and metadata; the store enforces this
// individual bound regardless of which route writes the field.
const MaxWrappedEnvelopeBytes = 512 << 10

// ErrWrappedEnvelopeTooLarge is returned for an envelope past
// MaxWrappedEnvelopeBytes.
var ErrWrappedEnvelopeTooLarge = fmt.Errorf("wrapped key envelope is too large: limit is %d bytes", MaxWrappedEnvelopeBytes)

// ValidateWrappedEnvelope bounds an opaque client-wrapped envelope. An empty
// envelope is allowed here: callers that require one check for it themselves.
func ValidateWrappedEnvelope(envelope string) error {
	if len(envelope) > MaxWrappedEnvelopeBytes {
		return ErrWrappedEnvelopeTooLarge
	}
	return nil
}

// ValidEnvelopeSlot reports whether slot may be written through the slot API.
func ValidEnvelopeSlot(slot string) bool {
	if slot == EnvelopeSlotRecovery {
		return true
	}
	id, ok := strings.CutPrefix(slot, EnvelopeSlotDevicePrefix)
	return ok && id != "" && len(id) <= maxDeviceSlotIDLen && !strings.ContainsAny(id, " \t\r\n")
}

// WrappedEnvelopes returns every sealing of this identity's private key, with
// PGPPrivateKeyWrapped synthesised as the password slot and listed first.
//
// A list entry claiming the password slot is ignored rather than merged: one
// slot has one writer, and honouring it here would let the slot API replace the
// password envelope without RewrapPGPPrivateKey's guard.
func (u User) WrappedEnvelopes() []WrappedEnvelope {
	out := make([]WrappedEnvelope, 0, len(u.PGPWrappedEnvelopes)+1)
	if strings.TrimSpace(u.PGPPrivateKeyWrapped) != "" {
		out = append(out, WrappedEnvelope{
			Slot:     EnvelopeSlotPassword,
			Envelope: u.PGPPrivateKeyWrapped,
		})
	}
	for _, e := range u.PGPWrappedEnvelopes {
		if e.Slot == EnvelopeSlotPassword || e.expired() {
			continue
		}
		out = append(out, e)
	}
	return out
}

// expired reports whether this envelope's TTL has passed. An unparseable
// ExpiresAt counts as expired: a timestamp the server cannot read is not
// evidence that a payload is still wanted, and failing closed here costs a
// re-run of the ceremony rather than leaving a blob around indefinitely.
func (e WrappedEnvelope) expired() bool {
	if e.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil {
		return true
	}
	return time.Now().UTC().After(t)
}

// HasServerReadableKey reports whether the server can still decrypt this user's
// mail on their behalf. Every server-side PGP operation must check this and
// refuse rather than assume — under client protection there is no usable key.
func (u User) HasServerReadableKey() bool {
	return u.PGPProtection() == PGPProtectionServer
}

// clone returns a deep copy of u for cached reads and authority snapshots.
// Copy every mutable slice and pointer; WrappedEnvelope contains only values,
// so cloning its slice leaves no nested aliases.
func (u User) clone() User {
	if u.SendQuota != nil {
		quota := *u.SendQuota
		u.SendQuota = &quota
	}
	if u.PGPKeyring != nil {
		ring := *u.PGPKeyring
		ring.KeyFingerprints = slices.Clone(ring.KeyFingerprints)
		ring.PrimaryFingerprints = slices.Clone(ring.PrimaryFingerprints)
		u.PGPKeyring = &ring
	}
	if u.RecoveryCodesHash != nil {
		u.RecoveryCodesHash = slices.Clone(u.RecoveryCodesHash)
	}
	if u.PGPWrappedEnvelopes != nil {
		u.PGPWrappedEnvelopes = slices.Clone(u.PGPWrappedEnvelopes)
	}
	return u
}

// Public is the JSON-safe view returned to API clients (no password hash).
type Public struct {
	ID                 string `json:"id"`
	Username           string `json:"username"`
	Role               Role   `json:"role"`
	Active             bool   `json:"active"`
	Paused             bool   `json:"paused,omitempty"`
	MustChangePassword bool   `json:"mustChangePassword"`
	CreatedAt          string `json:"createdAt"`
	UpdatedAt          string `json:"updatedAt"`
	DeactivatedAt      string `json:"deactivatedAt,omitempty"`
	TOTPEnabled        bool   `json:"totpEnabled,omitempty"`
	SSOSub             string `json:"ssoSub,omitempty"`
	SSOUsername        string `json:"ssoUsername,omitempty"`
	SSOEmail           string `json:"ssoEmail,omitempty"`
	SSOLinkedAt        int64  `json:"ssoLinkedAt,omitempty"`
	// SSOLinkRevoked ships alongside the subject rather than blanking it,
	// because "linked" and "can sign in with it" stopped being the same thing:
	// revocation keeps the subject so directory sync can still address the
	// account. A viewer shown the subject with no flag would read a revoked
	// link as live. See User.SSOLinkRevokedAt.
	SSOLinkRevoked   bool              `json:"ssoLinkRevoked,omitempty"`
	SendQuota        *config.SendQuota `json:"sendQuota,omitempty"`
	KeySetupRequired bool              `json:"keySetupRequired,omitempty"`
	PGPFingerprint   string            `json:"pgpFingerprint,omitempty"`
	PGPKeyID         string            `json:"pgpKeyId,omitempty"`
	PGPKeySource     string            `json:"pgpKeySource,omitempty"`
	PGPKeyCreatedAt  string            `json:"pgpKeyCreatedAt,omitempty"`
	// PGPKeyProtection tells the client whether it must unwrap the private
	// key itself ("client") or whether this is a legacy server-held key
	// ("server") the UI should prompt the user to migrate.
	PGPKeyProtection string `json:"pgpKeyProtection,omitempty"`
	// NeedsPasswordReset flags a legacy account an admin must reset.
	NeedsPasswordReset bool `json:"needsPasswordReset,omitempty"`
}

func (u User) Public() Public {
	return Public{
		ID:                 u.ID,
		Username:           u.Username,
		Role:               u.Role,
		Active:             u.Active,
		Paused:             u.Paused,
		MustChangePassword: u.MustChangePassword,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
		DeactivatedAt:      u.DeactivatedAt,
		TOTPEnabled:        u.TOTPEnabled,
		SSOSub:             u.SSOSub,
		SSOUsername:        u.SSOUsername,
		SSOEmail:           u.SSOEmail,
		SSOLinkedAt:        u.SSOLinkedAt,
		SSOLinkRevoked:     u.SSOLinkRevoked(),
		PGPFingerprint:     u.PGPFingerprint,
		PGPKeyID:           u.PGPKeyID,
		PGPKeySource:       u.PGPKeySource,
		PGPKeyCreatedAt:    u.PGPKeyCreatedAt,
		PGPKeyProtection:   u.PGPProtection(),
		SendQuota:          u.SendQuota,
		KeySetupRequired:   u.KeySetupRequired,
		NeedsPasswordReset: u.NeedsPasswordReset(),
	}
}

var (
	ErrNotFound              = errors.New("user not found")
	ErrUsernameTaken         = errors.New("username already in use")
	ErrSSOSubTaken           = errors.New("SSO subject already belongs to another account")
	ErrNativeAccountConflict = errors.New("native account publication conflicts with existing state; preserve storage and reconcile ownership")
	// ErrOrgIDWriteOnce refuses a write that would change an account's OrgID, or the
	// issuer or subject of an account that has one.
	ErrOrgIDWriteOnce = errors.New("an account's org binding is write-once")
	// ErrCustomerAdmin refuses an administrator outside the staff org.
	ErrCustomerAdmin = errors.New("only a staff-org account may be an administrator")
	// ErrLastActiveAdmin is returned when a write would leave the instance
	// with no active administrator. Enforced inside the store's write lock
	// rather than by the caller — see guardNotLastActiveAdmin.
	ErrLastActiveAdmin = errors.New("cannot remove the last active admin")
	// ErrNotClientProtected is returned when an operation that only makes
	// sense for a browser-held key is attempted against a server-custody
	// account.
	ErrNotClientProtected = errors.New("account is not client-protected")
	// ErrWouldDowngradeCustody is returned when storing a server-readable
	// identity would silently discard a browser-wrapped private key. There is
	// deliberately no downgrade path (docs/E2E_PGP.md); this enforces it.
	ErrWouldDowngradeCustody = errors.New("account uses a client-held key: delete the existing identity first")
	// ErrTOTPEnrollmentRestarted is the same shape for TOTP: the secret staged
	// when the caller validated a code is no longer the one stored, so the
	// enrolment it was proving is gone. Committing anyway would enable a secret
	// nobody proved possession of.
	ErrTOTPEnrollmentRestarted = errors.New("two-factor enrolment was restarted; begin again")
	ErrPasswordWeak            = fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	ErrUsernameInvalid         = errors.New("username must start with a letter or digit and may otherwise contain only letters, digits, dot, underscore and hyphen (max 64 characters)")
	// ErrInvalidEnvelopeSlot is returned for a slot name the slot API does not
	// write — an unknown name, or "password", which is owned by
	// RewrapPGPPrivateKey so that its ErrNotClientProtected guard cannot be
	// bypassed by writing the same envelope through a different door.
	ErrInvalidEnvelopeSlot = errors.New("invalid wrapped-envelope slot")
	// ErrNoPGPIdentity is returned when a slot write targets an account that has
	// no PGP identity to seal. A client error, not a server one — it fell through
	// to a 500 "user store error" before, which told the caller nothing and looked
	// like a fault on this side.
	ErrNoPGPIdentity = errors.New("no pgp identity to wrap")
	// ErrTooManyEnvelopeSlots is returned when adding a new slot would exceed
	// maxWrappedEnvelopeSlots. Never returned for a replace of an existing
	// slot — see that constant's comment.
	ErrTooManyEnvelopeSlots = fmt.Errorf("cannot add another wrapped-envelope slot: limit is %d", maxWrappedEnvelopeSlots)
)

// MinPasswordLen is the minimum length of any password this store accepts.
// Length is the only rule enforced: character-class requirements buy
// predictable substitutions rather than real entropy.
const MinPasswordLen = 14

// ValidatePassword enforces MinPasswordLen. Called by every store method that
// sets a password (Create, SetPassword) rather than by each handler, so a new
// call site cannot forget it. Length is counted in runes, not bytes.
func ValidatePassword(password string) error {
	if len([]rune(password)) < MinPasswordLen {
		return ErrPasswordWeak
	}
	return nil
}

// usernamePattern is the set of usernames this store will create.
//
// A username is a path segment on the CardDAV surface: dav_server.go builds
// principal and address-book URLs out of it and guards access by comparing the
// first path segment back against it, so "alice/bob" or ".." break that
// comparison. No cross-user access is reachable either way — the backend
// resolves the store from the authenticated UserID, never from the path.
//
// The leading character must be alphanumeric, ruling out "." and ".." (dot is
// legitimate in "first.last") and a leading hyphen, an argument-injection hazard
// wherever a username reaches a command line.
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidateUsername enforces usernamePattern. Called by Create rather than by
// the handler, so a future call site cannot forget it. Deliberately NOT applied
// to existing accounts on read: an install that already has a "first last"
// username keeps working.
func ValidateUsername(username string) error {
	if !usernamePattern.MatchString(strings.TrimSpace(username)) {
		return ErrUsernameInvalid
	}
	return nil
}

// NormalizeUsername folds a username to its comparison form. Usernames are
// stored as typed (minus surrounding whitespace) but compared
// case-insensitively, so "admin" and "Admin" cannot coexist as separate accounts
// on a system where the admin role reaches every user's configuration.
//
// Exported because anything keying per-account state off a client-supplied
// username must key it off the SAME string GetByUsername resolves. Keyed on the
// raw string, " Admin " and "admin" are one account to the lookup and two strike
// budgets to the login lockout, which makes three-strikes unbounded.
func NormalizeUsername(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

type usersFile struct {
	Version int    `json:"version"`
	Users   []User `json:"users"`
}

// Store is the on-disk users.json store.
//
// Every mutation is a read-modify-write of the whole file, and the file is
// written by BOTH processes supervisord starts: api (password changes, TOTP
// enrollment, recovery-code consumption) and daemon
// (processor/sendas_check.go's SetPGPIdentity). mu only serializes goroutines
// within one process, so every mutator additionally takes an inter-process file
// lock for the whole cycle — see fsutil.LockFile. Without it two
// overlapping mutations each read the same starting state and the second write
// silently discards the first: a lost password change, or a recovery code that
// stays usable after being consumed.
//
// Reads are served from a stat-guarded cache — see load.
type Store struct {
	mu               sync.RWMutex
	path             string
	accounts         *sql.DB
	holdSchema       string
	activeAccounts   *sql.Tx
	accountsContext  context.Context
	accountsReleases []func()
	orgTable         string

	// cached is the last parsed file, valid only while the file's mtime and size
	// still match cachedMod/cachedSize. Guarded by mu. Without it Get reparsed
	// every account's armored key material on every authenticated request —
	// api.currentUser calls it per request, deliberately, so a deactivation takes
	// effect immediately.
	//
	// mtime+size rather than an invalidation protocol because the file is written
	// by two processes and every writer goes through fsutil.AtomicWriteFile, which
	// renames a new inode into place; a rename always moves mtime. An in-process
	// hook could not see the daemon's writes at all.
	cached     usersFile
	cachedIdx  userIndex
	cachedMod  time.Time
	cachedSize int64
	cacheValid bool
	// currentRaw is the bytes WithCurrentUsers last decoded into current;
	// identical bytes decode identically, so no stamp is trusted. Guarded by mu.
	currentRaw []byte
	current    []User

	// StaffOrg is a multi-tenant install's staff org (tenancy design K7), set once
	// before the store is used; "" in single mode. With it set, only a staff-org
	// account may be an administrator.
	StaffOrg string
}

// orgInvariants are the multi-tenant account rules every write keeps (tenancy design K7
// and "Identity binding"), checked against the file on disk: OrgID never changes, an
// org-bound account keeps its issuer and subject, and no write makes an administrator
// outside the staff org. Single mode (no StaffOrg) checks nothing and reads nothing.
// ponytail: one extra read of users.json per write in multi mode; it goes with R's
// follow-up that moves accounts into PostgreSQL.
func (s *Store) orgInvariants(f usersFile) error {
	if s.StaffOrg == "" {
		return nil
	}
	old, err := s.readFileUnlocked()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	before := make(map[string]User, len(old.Users))
	for _, u := range old.Users {
		before[u.ID] = u
	}
	for _, u := range f.Users {
		b, ok := before[u.ID]
		if ok && (u.OrgID != b.OrgID || b.OrgID != "" && (u.SSOSub != b.SSOSub || u.SSOIssuer != b.SSOIssuer)) {
			return ErrOrgIDWriteOnce
		}
		if u.Role == RoleAdmin && u.OrgID != s.StaffOrg && (!ok || b.Role != RoleAdmin) {
			return ErrCustomerAdmin
		}
	}
	return nil
}

// userIndex resolves a lookup key to a position in usersFile.Users, replacing
// linear scans on a path api.currentUser takes for every authenticated request.
//
// Positions rather than *User: the slice aliases the cache (see load), so
// pointers would let a caller mutate the shared copy. Every read still goes
// through User.clone. Rebuilt only when the file changes.
type userIndex struct {
	byID       map[string]int
	byUsername map[string]int
	bySSOSub   map[string]int
}

func buildUserIndex(f usersFile) userIndex {
	idx := userIndex{
		byID:       make(map[string]int, len(f.Users)),
		byUsername: make(map[string]int, len(f.Users)),
		bySSOSub:   make(map[string]int, len(f.Users)),
	}
	for i, u := range f.Users {
		idx.byID[u.ID] = i
		// Folded with the same function GetByUsername folds the query with, so the
		// index cannot disagree with the lookup about what "the same account" means.
		// First writer wins on a duplicate, matching the scan this replaces.
		if key := NormalizeUsername(u.Username); key != "" {
			if _, exists := idx.byUsername[key]; !exists {
				idx.byUsername[key] = i
			}
		}
		if sub := strings.TrimSpace(u.SSOSub); sub != "" {
			if _, exists := idx.bySSOSub[sub]; !exists {
				idx.bySSOSub[sub] = i
			}
		}
	}
	return idx
}

func newStore(path string) *Store {
	s := &Store{path: path}
	if mount := mountedAccounts(path); mount != nil {
		s.accounts = mount.db
		s.orgTable = mount.orgTable
		s.holdSchema = mount.schema
	}
	return s
}

// load returns the current file contents, from cache when the file on disk is
// unchanged since it was last parsed.
//
// The returned usersFile's Users slice ALIASES the cache. Reach it through
// withCachedUsers, the only caller, so the alias cannot escape.
//
// Callers must NOT hold mu: this takes it, for reading and then possibly for
// writing. Mutators hold the file lock and call readFileUnlocked instead — a
// read-modify-write cycle must not start from a cached copy.
func (s *Store) load() (usersFile, userIndex, error) {
	if s.accounts != nil {
		f, err := readAccounts(context.Background(), s.accounts, "ORDER BY id")
		return f, buildUserIndex(f), err
	}

	info, err := os.Stat(s.path)
	if err != nil {
		return usersFile{}, userIndex{}, err
	}

	s.mu.RLock()
	if s.cacheValid && s.cachedSize == info.Size() && s.cachedMod.Equal(info.ModTime()) {
		f, idx := s.cached, s.cachedIdx
		s.mu.RUnlock()
		return f, idx, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	// Re-check under the write lock: another goroutine may have refreshed while
	// this one waited.
	if s.cacheValid && s.cachedSize == info.Size() && s.cachedMod.Equal(info.ModTime()) {
		return s.cached, s.cachedIdx, nil
	}
	f, err := s.readFileUnlocked()
	if err != nil {
		return usersFile{}, userIndex{}, err
	}
	// Built whether or not the caching below takes, so a read that raced a write
	// still gets an index consistent with the slice it is returned alongside.
	idx := buildUserIndex(f)
	// Stat again AFTER the read. A write that landed between the first stat and
	// the read would otherwise be cached under the pre-write stamp and served as
	// current for an unbounded time.
	if after, err := os.Stat(s.path); err == nil &&
		after.Size() == info.Size() && after.ModTime().Equal(info.ModTime()) {
		s.cached = f
		s.cachedIdx = idx
		s.cachedMod = info.ModTime()
		s.cachedSize = info.Size()
		s.cacheValid = true
	}
	return f, idx, nil
}

// invalidateCacheLocked drops the cached copy; callers must hold mu. Mostly
// belt-and-braces, since AtomicWriteFile moves the mtime anyway. It matters on
// a filesystem with coarse mtime granularity, where a write landing in the same
// tick as the cached stamp would otherwise be invisible.
func (s *Store) invalidateCacheLocked() {
	s.cacheValid = false
	s.cached = usersFile{}
}

// LoadOrMigrate opens CONFIG_DIR/users.json, creating it on first run by
// best-effort importing the legacy single-admin admin.env, or minting a fresh
// default admin if neither exists. There is no production data to preserve, so
// a clean reset is an acceptable fallback for a missing or unparseable legacy
// file.
func LoadOrMigrate(ctx context.Context, configDir, legacyAdminEnvPath string) (*Store, error) {
	path := filepath.Join(configDir, "users.json")
	store := newStore(path)
	if store.accounts != nil {
		if err := store.WithCurrentUsers(ctx, func([]User) error { return nil }); err != nil {
			return nil, err
		}
		return store, nil
	}

	if _, err := os.Stat(path); err == nil {
		if _, err := store.readFileUnlocked(); err != nil {
			return nil, err
		}
		return store, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if admin, ok := readLegacyAdminEnv(legacyAdminEnvPath); ok {
		now := time.Now().UTC().Format(time.RFC3339)
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			return nil, err
		}
		u := User{
			ID:                 id,
			Username:           admin["ADMIN_USER"],
			PasswordHash:       admin["ADMIN_PASS_HASH"],
			Role:               RoleAdmin,
			Active:             true,
			MustChangePassword: strings.EqualFold(admin["MUST_CHANGE_PASSWORD"], "true"),
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		// app.BootstrapAdmin writes the hash already derived; a hash without
		// login parameters stays legacy and needs an admin reset.
		if iterations, err := strconv.Atoi(admin["ADMIN_LOGIN_ITERATIONS"]); err == nil && u.PasswordHash != "" {
			if validateLoginSalt(admin["ADMIN_LOGIN_SALT"]) != nil || validateLoginIterations(iterations) != nil {
				return nil, errors.New("admin.env carries invalid ADMIN_LOGIN_SALT/ADMIN_LOGIN_ITERATIONS")
			}
			DerivedCredential{Hash: u.PasswordHash, Salt: admin["ADMIN_LOGIN_SALT"], Iterations: iterations}.apply(&u)
		}
		if u.PasswordHash == "" && admin["ADMIN_PASS"] != "" {
			cred, err := DeriveCredential(ctx, admin["ADMIN_PASS"])
			if err != nil {
				return nil, err
			}
			cred.apply(&u)
		}
		if u.Username == "" {
			u.Username = "admin"
		}
		if _, err := store.createInitial(usersFile{Version: 1, Users: []User{u}}); err != nil {
			return nil, err
		}
		return store, nil
	}

	// Fresh install with no legacy admin.env: mint a default admin. In the
	// container flow scripts/bootstrap.sh runs first and admin.env already exists,
	// so this path is mainly for running the server standalone.
	randomPassword, err := randomPassword()
	if err != nil {
		return nil, err
	}
	cred, err := DeriveCredential(ctx, randomPassword)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	u := User{
		ID:                 id,
		Username:           "admin",
		Role:               RoleAdmin,
		Active:             true,
		MustChangePassword: true,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	cred.apply(&u)
	won, err := store.createInitial(usersFile{Version: 1, Users: []User{u}})
	if err != nil {
		return nil, err
	}
	if won {
		// The password goes to a 0600 file, never to stderr. It used to be
		// printed here, which is the same mistake app.BootstrapAdmin's doc
		// comment exists to prevent, reached by the other door: run standalone
		// under systemd (or any process manager, or CI) and stderr is the
		// journal — centralized, retained, and readable by more people than
		// the config directory. MustChangePassword narrows the window; it does
		// not stop the password sitting in a log forever.
		pwPath, werr := WriteFirstRunPassword(configDir, u.Username, randomPassword)
		if werr != nil {
			// Fatal, and it has to be: users.json now exists, so the next
			// start will NOT re-bootstrap, and the only account on it has a
			// random password that was never handed to anyone.
			return nil, fmt.Errorf(
				"created %s but could not hand over the generated admin password (%w); "+
					"delete %s to bootstrap again, or set BOOTSTRAP_ADMIN_PASS",
				path, werr, path)
		}
		fmt.Fprintf(os.Stderr,
			"Generated first-run admin credentials\nUsername: %s\nPassword: written to %s (read it, then delete it)\n"+
				"Password change is required on first login\n",
			u.Username, pwPath)
	}
	return store, nil
}

// OpenExisting opens account authority without bootstrap or migration. Receiver
// helpers must never create an administrator when their shared volume is absent.
func OpenExisting(ctx context.Context, configDir string) (*Store, error) {
	path := filepath.Join(configDir, "users.json")
	if s := newStore(path); s.accounts != nil {
		if err := s.WithCurrentUsers(ctx, func([]User) error { return nil }); err != nil {
			return nil, err
		}
		return s, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("account authority must be an owner-only regular file")
	}
	s := newStore(path)
	if err := s.WithCurrentUsers(ctx, func([]User) error { return nil }); err != nil {
		return nil, err
	}
	return s, nil
}

type mailboxOwnersKey struct{}

// WithMailboxOwners carries owners, by mailbox ID, that a WithCurrentUsers fence already
// read, so work inside the fence (the incoming seal) never calls the Store again.
func WithMailboxOwners(ctx context.Context, owners map[string]User) context.Context {
	return context.WithValue(ctx, mailboxOwnersKey{}, owners)
}

// ConfigDir is the directory this account authority is in.
func (s *Store) ConfigDir() string { return filepath.Dir(s.path) }

// MailboxOwner is the owner WithMailboxOwners carried for mailboxID.
func MailboxOwner(ctx context.Context, mailboxID string) (User, bool) {
	owners, _ := ctx.Value(mailboxOwnersKey{}).(map[string]User)
	u, ok := owners[mailboxID]
	return u, ok
}

// WithCurrentUsers fences a fresh snapshot against every cooperating user
// mutation, including local deactivation. The callback must not call this Store
// or perform network I/O; directory fences precede this users fence.
func (s *Store) WithCurrentUsers(ctx context.Context, action func([]User) error) error {
	return s.withCurrentUsers(ctx, nil, false, action)
}

// WithCurrentUsersByIDs is WithCurrentUsers scoped to the named account IDs so
// table-mode hot paths query only those rows instead of scanning all accounts.
func (s *Store) WithCurrentUsersByIDs(ctx context.Context, ids []string, action func([]User) error) error {
	dedup := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		dedup = append(dedup, id)
	}
	return s.withCurrentUsers(ctx, dedup, true, action)
}

func (s *Store) withCurrentUsers(ctx context.Context, ids []string, filter bool, action func([]User) error) error {
	if action == nil {
		return errors.New("account authority action is required")
	}
	if s.accounts != nil {
		return s.accountSnapshotByIDs(ctx, ids, filter, action)
	}
	if err := s.lockContext(ctx); err != nil {
		return err
	}
	defer s.mu.Unlock()
	// Read-only: snapshots share the lock and exclude every (gated) writer.
	release, err := fsutil.LockFileShared(ctx, s.path)
	if err != nil {
		return err
	}
	defer release()
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	if s.currentRaw == nil || !bytes.Equal(b, s.currentRaw) {
		var f usersFile
		if err := json.Unmarshal(b, &f); err != nil {
			return err
		}
		if f.Version != 1 {
			return errors.New("unsupported account authority version")
		}
		s.currentRaw, s.current = b, f.Users
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var snapshot []User
	if filter {
		want := make(map[string]struct{}, len(ids))
		for _, id := range ids {
			want[id] = struct{}{}
		}
		snapshot = make([]User, 0, len(ids))
		for _, u := range s.current {
			if _, ok := want[u.ID]; ok {
				snapshot = append(snapshot, u.clone())
			}
		}
	} else {
		snapshot = slices.Clone(s.current)
		for i := range snapshot {
			snapshot[i] = snapshot[i].clone()
		}
	}
	return action(snapshot)
}

// withWriteLock is fsutil.LockFile through the gate, so a stream of
// WithCurrentUsers readers sharing the lock cannot starve a writer.
func withWriteLock(path string, fn func() error) error {
	release, err := fsutil.LockFileGated(context.Background(), path)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

func (s *Store) withWriteLock(ctx context.Context, action func() error) error {
	if s.accounts != nil {
		return s.accountWrite(ctx, action)
	}
	if ctx.Done() == nil {
		return withWriteLock(s.path, action)
	}
	release, err := fsutil.LockFileGated(ctx, s.path)
	if err != nil {
		return err
	}
	defer release()
	return action()
}

func (s *Store) lockContext(ctx context.Context) error {
	if ctx.Done() == nil {
		s.mu.Lock()
		return nil
	}
	for !s.mu.TryLock() {
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	return nil
}

// BootstrapPasswordFile is where a generated first-run admin password is left
// for the operator to read once, inside CONFIG_DIR.
const BootstrapPasswordFile = "first-run-password.txt"

// WriteFirstRunPassword hands a generated first-run admin password to the
// operator through a 0600 file in configDir, and returns its path.
//
// One implementation for both bootstrap paths — the container's
// `--mode bootstrap-admin` (app.BootstrapAdmin) and a standalone start that
// finds no users.json (LoadOrMigrate above) — because they used to disagree:
// the container wrote this file and the standalone path printed the password
// to stderr. An operator following SECURITY.md's "the password is never
// logged" had no way to tell which one they were running.
func WriteFirstRunPassword(configDir, username, password string) (string, error) {
	pwPath := filepath.Join(configDir, BootstrapPasswordFile)
	body := fmt.Sprintf("username: %s\npassword: %s\n\n"+
		"This password must be changed at first login. Delete this file once you have it.\n",
		username, password)
	if err := fsutil.AtomicWriteFile(pwPath, []byte(body), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", pwPath, err)
	}
	return pwPath, nil
}

// createInitial writes the very first users.json atomically, exclusively, and
// durably. The api and daemon processes start at the same time on first boot;
// if the other creates the file first, the loser adopts the winner's copy so
// both agree on the admin's user ID.
//
// The two fsyncs are the same pair fsutil.AtomicWriteFile documents, and they
// matter here for a reason that file cannot state: this is the ONLY copy of
// the account whose ID everything else on the volume is about to be keyed to.
// Exclusive creation was handled and durable creation was not, so a crash
// between the link and the writeback lost users.json while the state written
// alongside it survived — and the next boot would mint a DIFFERENT admin ID,
// orphaning all of it. Link rather than Rename is what makes the creation
// exclusive (Rename would clobber a file the other process just won): see
// fsutil.CreateExclusive.
func (s *Store) createInitial(f usersFile) (won bool, err error) {
	if f.Version == 0 {
		f.Version = 1
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return false, err
	}
	return fsutil.CreateExclusive(s.path, b, 0o600)
}

func randomPassword() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func readLegacyAdminEnv(path string) (map[string]string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(parts) != 2 {
			continue
		}
		out[parts[0]] = parts[1]
	}
	if out["ADMIN_USER"] == "" {
		return nil, false
	}
	return out, true
}

// readFileUnlocked reads and parses the file from disk, bypassing the read
// cache. It takes no lock of its own; the caller must already hold both mu and
// the file lock. Every mutator uses this rather than load(): a read-modify-write
// cycle must start from what is actually on disk, or it can serialize a cached
// copy back over another process's committed write.
func (s *Store) readFileUnlocked() (usersFile, error) {
	if s.accounts != nil {
		if s.activeAccounts != nil {
			return readAccounts(s.accountsContext, s.activeAccounts, "ORDER BY id")
		}
		return readAccounts(context.Background(), s.accounts, "ORDER BY id")
	}

	b, err := os.ReadFile(s.path)
	if err != nil {
		return usersFile{}, err
	}
	var f usersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return usersFile{}, err
	}
	return f, nil
}

// writeFileUnlocked persists f. Callers hold both mu and the file lock, and
// must invalidate the read cache — which this does, since every caller has to.
func (s *Store) writeFileUnlocked(f usersFile) error {
	if err := s.orgInvariants(f); err != nil {
		return err
	}
	if err := s.advanceNativeSendEpochs(&f); err != nil {
		return err
	}
	if f.Version == 0 {
		f.Version = 1
	}
	if s.accounts != nil {
		return s.writeAccounts(f)
	}
	// Encoder with HTML escaping OFF, not json.MarshalIndent.
	//
	// MarshalIndent escapes <, > and & to <, > and & — six bytes
	// on disk for one byte of input. Every size bound on the way in
	// (maxWrappedKeyBytes, the password handler's io.LimitReader) is applied to
	// the REQUEST body, i.e. the wrong side of this encoder, so a field of
	// literal '<' inflated 6x once it landed here. users.json is rewritten whole
	// under a global lock on every mutation, so that inflation is a direct
	// multiplier on how long every other request waits.
	//
	// The escaping bought nothing: this file is never interpolated into HTML.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return err
	}
	if err := fsutil.AtomicWriteFile(s.path, buf.Bytes(), 0o600); err != nil {
		return err
	}
	s.invalidateCacheLocked()
	return nil
}

// FirstAdmin returns the earliest-created active admin (FirstAdminFrom).
func (s *Store) FirstAdmin() (User, error) {
	all, err := s.List()
	if err != nil {
		return User{}, err
	}
	admin := FirstAdminFrom(all)
	if admin.ID == "" {
		return User{}, ErrNotFound
	}
	return admin, nil
}

// FirstAdminFrom returns the earliest-created active admin in all, or a
// zero-value User if there is none. Of two from the same second it is the first by
// username, as in List, so the order of all does not matter.
func FirstAdminFrom(all []User) User {
	var best User
	for _, u := range all {
		if u.Role != RoleAdmin || !u.Active {
			continue
		}
		if best.ID == "" || u.CreatedAt < best.CreatedAt || u.CreatedAt == best.CreatedAt && NormalizeUsername(u.Username) < NormalizeUsername(best.Username) {
			best = u
		}
	}
	return best
}

// LegacyHeir is the account that inherits the install's own single-user files on a start
// (app.migrateLegacySingleUserData): the first administrator, unless they have a native
// mailbox. A zero-value User when nobody does. A restore asks it too, so it is one rule.
func LegacyHeir(all []User) User {
	if u := FirstAdminFrom(all); u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
		return u
	}
	return User{}
}

// List returns every user (including deactivated ones), sorted by username. The
// returned slice is a deep copy: sorting f.Users in place would reorder the
// cached backing array while another goroutine ranges over it.
func (s *Store) List() ([]User, error) {
	var out []User
	err := s.withCachedUsers(func(all []User) {
		out = make([]User, 0, len(all))
		for _, u := range all {
			out = append(out, u.clone())
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return NormalizeUsername(out[i].Username) < NormalizeUsername(out[j].Username)
	})
	return out, nil
}

// withCachedUsers calls fn with the cached user records.
//
// The slice fn receives IS the cache's own backing array. It is passed to a
// callback rather than returned so it cannot escape: a reader that keeps, sorts,
// or writes through it corrupts what every subsequent request reads. fn must
// clone anything it keeps (see User.clone, which deep-copies every field a
// plain struct copy would still share with the cache — currently
// RecoveryCodesHash and PGPWrappedEnvelopes).
//
// Mutators do NOT use this; see readFileUnlocked.
func (s *Store) withCachedUsers(fn func(all []User)) error {
	f, _, err := s.load()
	if err != nil {
		return err
	}
	fn(f.Users)
	return nil
}

// withIndexedUsers is withCachedUsers for the two lookups that have a key, so
// they resolve by index instead of scanning. pos is -1 when the key is absent.
func (s *Store) withIndexedUsers(index func(userIndex) (int, bool), fn func(u User)) error {
	f, idx, err := s.load()
	if err != nil {
		return err
	}
	pos, ok := index(idx)
	if !ok || pos < 0 || pos >= len(f.Users) {
		return nil
	}
	fn(f.Users[pos])
	return nil
}

// Get returns a user by ID, served from the stat-guarded cache (see load).
// api.currentUser calls this on every authenticated request, so re-parsing
// every account's armored key material to answer "is this account still
// active?" was the hottest avoidable cost in the request path.
func (s *Store) Get(id string) (User, error) { return s.GetContext(context.Background(), id) }

// GetContext is Get within ctx, for a caller that may hold a fence.
func (s *Store) GetContext(ctx context.Context, id string) (User, error) {
	if s.accounts != nil {
		return s.accountLookup(ctx, "WHERE id=?", id)
	}

	found := false
	var out User
	err := s.withIndexedUsers(
		func(idx userIndex) (int, bool) { pos, ok := idx.byID[id]; return pos, ok },
		func(u User) { out, found = u.clone(), true },
	)
	if err != nil {
		return User{}, err
	}
	if !found {
		return User{}, ErrNotFound
	}
	return out, nil
}

// GetByUsername returns a user by username, compared case-insensitively —
// see NormalizeUsername.
func (s *Store) GetByUsername(username string) (User, error) {
	if s.accounts != nil {
		return s.accountLookup(context.Background(), "WHERE username=?", NormalizeUsername(username))
	}

	want := NormalizeUsername(username)
	found := false
	var out User
	err := s.withIndexedUsers(
		func(idx userIndex) (int, bool) { pos, ok := idx.byUsername[want]; return pos, ok },
		func(u User) { out, found = u.clone(), true },
	)
	if err != nil {
		return User{}, err
	}
	if !found {
		return User{}, ErrNotFound
	}
	return out, nil
}

// GetBySSOSub returns a user by their linked SSO subject identifier.
func (s *Store) GetBySSOSub(ssoSub string) (User, error) {
	sub := strings.TrimSpace(ssoSub)
	if sub == "" {
		return User{}, ErrNotFound
	}
	if s.accounts != nil {
		return s.accountLookup(context.Background(), "WHERE subject=?", sub)
	}
	found := false
	var out User
	err := s.withIndexedUsers(
		func(idx userIndex) (int, bool) { pos, ok := idx.bySSOSub[sub]; return pos, ok },
		func(u User) { out, found = u.clone(), true },
	)
	if err != nil {
		return User{}, err
	}
	if !found {
		return User{}, ErrNotFound
	}
	return out, nil
}

// GetBySSOSubIssuer resolves an identity only under the issuer that linked it:
// the same `sub` at another provider is another person. An unbound record
// (written before issuers were stored) matches nothing until
// BindUnboundSSOLinks adopts it.
func (s *Store) GetBySSOSubIssuer(issuer, sub string) (User, error) {
	if s.accounts != nil {
		u, err := s.accountLookup(context.Background(), "WHERE issuer=? AND subject=?", issuer, strings.TrimSpace(sub))
		if err == nil && u.NativeMailboxSource != "" && u.NativeMailboxIssuer != issuer {
			return User{}, ErrNativeAccountConflict
		}
		if !errors.Is(err, ErrNotFound) {
			return u, err
		}
		if _, e := s.GetBySSOSub(sub); !errors.Is(e, ErrNotFound) {
			if e != nil && !errors.Is(e, ErrNativeAccountConflict) {
				return User{}, e
			}
			return User{}, ErrNativeAccountConflict
		}
		return User{}, ErrNotFound
	}

	u, err := s.GetBySSOSub(sub)
	if err == nil && (issuer == "" || u.SSOIssuer != issuer || (u.NativeMailboxSource != "" && u.NativeMailboxIssuer != issuer)) {
		return User{}, ErrNativeAccountConflict
	}
	return u, err
}

// BindUnboundSSOLinks records an issuer on links stored without one: a native
// account's own issuer, otherwise the configured one. The old lookup already
// resolved unbound links for any issuer, so this grants nothing; it removes
// every other issuer. Idempotent; returns how many it bound.
func (s *Store) BindUnboundSSOLinks(issuer string) (int, error) {
	return s.updateSSOLinks(func(u *User) bool {
		if u.SSOIssuer != "" || (u.NativeMailboxIssuer == "" && issuer == "") {
			return false
		}
		u.SSOIssuer = cmp.Or(u.NativeMailboxIssuer, issuer)
		return true
	})
}

// RevokeSSOLinksNotFrom revokes every live link not bound to issuer, after the
// operator changes provider. Users re-link through the step-up link flow.
// Native accounts are skipped: their issuer is immutable and already fenced,
// and they cannot re-link.
func (s *Store) RevokeSSOLinksNotFrom(issuer string) (int, error) {
	now := time.Now().UTC().Unix()
	return s.updateSSOLinks(func(u *User) bool {
		if u.SSOIssuer == issuer || u.SSOLinkRevokedAt != 0 || u.NativeMailboxSource != "" {
			return false
		}
		u.SSOLinkRevokedAt = now
		return true
	})
}

func (s *Store) updateSSOLinks(fn func(*User) bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := 0
	err := s.withWriteLock(context.Background(), func() error {
		changed = 0
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		for i := range f.Users {
			if f.Users[i].SSOSub != "" && fn(&f.Users[i]) {
				f.Users[i].UpdatedAt = now
				changed++
			}
		}
		if changed == 0 {
			return nil
		}
		return s.writeFileUnlocked(f)
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// LinkSSO connects a user's account to an SSO identity.
func (s *Store) LinkSSO(userID, ssoSub, ssoUsername, ssoEmail string) error {
	return s.linkSSO("", userID, ssoSub, ssoUsername, ssoEmail)
}

func (s *Store) LinkSSOIssuer(issuer, userID, sub, username, email string) error {
	if issuer == "" {
		return ErrNativeAccountConflict
	}
	return s.linkSSO(issuer, userID, sub, username, email)
}

func (s *Store) linkSSO(issuer, userID, ssoSub, ssoUsername, ssoEmail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withWriteLock(context.Background(), func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		for _, u := range f.Users {
			if strings.TrimSpace(ssoSub) != "" && u.ID != userID && u.SSOSub == strings.TrimSpace(ssoSub) && (s.accounts == nil || u.SSOIssuer == issuer) {
				return ErrSSOSubTaken
			}
		}
		found := false
		for i := range f.Users {
			if f.Users[i].ID == userID {
				// A revoked link may move to the new issuer; a live one may not.
				if f.Users[i].NativeMailboxSource != "" || (f.Users[i].SSOIssuer != "" && f.Users[i].SSOIssuer != issuer && f.Users[i].SSOLinkRevokedAt == 0) {
					return ErrNativeAccountConflict
				}

				f.Users[i].SSOIssuer = issuer
				f.Users[i].SSOSub = strings.TrimSpace(ssoSub)
				f.Users[i].SSOUsername = strings.TrimSpace(ssoUsername)
				f.Users[i].SSOEmail = strings.TrimSpace(ssoEmail)
				f.Users[i].SSOLinkedAt = time.Now().UTC().Unix()
				// Authorizing a link is what un-revokes one. The write reaches
				// here only from linkSSOIdentity, which the callback runs only
				// after spending a step-up grant, so this is the user proving
				// the account credential and asking for the link back.
				f.Users[i].SSOLinkRevokedAt = 0

				f.Users[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				found = true
				break
			}
		}
		if !found {
			return ErrNotFound
		}
		return s.writeFileUnlocked(f)
	})
}

// RevokeSSOLink stops a linked identity being a credential, keeping the subject
// so the directory-sync webhook can still address the account. Revoking an
// unlinked or already-revoked account is a no-op. See User.SSOLinkRevokedAt.
func (s *Store) RevokeSSOLink(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withWriteLock(context.Background(), func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		for i := range f.Users {
			if f.Users[i].ID != userID {
				continue
			}
			if f.Users[i].SSOSub == "" || f.Users[i].SSOLinkRevokedAt != 0 {
				return nil // nothing linked, or already revoked
			}
			f.Users[i].SSOLinkRevokedAt = time.Now().UTC().Unix()
			f.Users[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			return s.writeFileUnlocked(f)
		}
		return ErrNotFound
	})
}

// UnlinkSSO removes any linked SSO identity from a user's account.
func (s *Store) UnlinkSSO(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withWriteLock(context.Background(), func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		found := false
		for i := range f.Users {
			if f.Users[i].ID == userID {
				if f.Users[i].NativeMailboxSource != "" {
					f.Users[i].SSOLinkRevokedAt = time.Now().UTC().Unix()
					f.Users[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
					return s.writeFileUnlocked(f)
				}

				f.Users[i].SSOIssuer = ""
				f.Users[i].SSOSub = ""
				f.Users[i].SSOUsername = ""
				f.Users[i].SSOEmail = ""
				f.Users[i].SSOLinkedAt = 0
				f.Users[i].SSOLinkRevokedAt = 0
				f.Users[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				found = true
				break
			}
		}
		if !found {
			return ErrNotFound
		}
		return s.writeFileUnlocked(f)
	})
}

// CreateSSOUser adds a new user provisioned via SSO.
func (s *Store) CreateSSOUser(username string, role Role, ssoSub, ssoUsername, ssoEmail string) (User, error) {
	return s.createSSOUser(context.Background(), "", username, role, ssoSub, ssoUsername, ssoEmail, "", "", nil)
}

// CreateSSOUserIssuer binds a newly provisioned identity to verified issuer evidence.
// org is the account's write-once OrgID, "" in a single-tenant install.
func (s *Store) CreateSSOUserIssuer(issuer, username string, role Role, sub, ssoUsername, email, org string) (User, error) {
	return s.CreateSSOUserIssuerContext(context.Background(), issuer, username, role, sub, ssoUsername, email, org)
}

// CreateSSOUserIssuerContext retains the provisioning fence's cancellation
// through account publication, including SERIALIZABLE retries and commit.
func (s *Store) CreateSSOUserIssuerContext(ctx context.Context, issuer, username string, role Role, sub, ssoUsername, email, org string) (User, error) {
	if issuer == "" {
		return User{}, ErrNativeAccountConflict
	}
	return s.createSSOUser(ctx, "", username, role, sub, ssoUsername, email, issuer, org, nil)
}

// PublishPreparedSSOUser is internal allocation: it publishes the account of storage that
// already exists. The caller holds the verified directory/domain fence and supplies a
// durable reserved ID. prepare returns the storage's source after checking again what the
// caller relied on. It runs inside the serializable account transaction (users.json locked
// in file mode), once per attempt, so it makes point reads only: no storage work, no
// network, no lock, and never a users.Store method (locks are not reentrant) but
// HoldPreparedStorage.
func (s *Store) PublishPreparedSSOUser(ctx context.Context, id, username string, role Role, issuer, sub, ssoUsername, email, org string, prepare func() (string, error)) (User, error) {
	if strings.TrimSpace(issuer) == "" || !fsutil.SafePathComponent(id) || sub == "" || prepare == nil {
		return User{}, ErrNativeAccountConflict
	}
	return s.createSSOUser(ctx, id, username, role, sub, ssoUsername, email, issuer, org, prepare)
}

func (s *Store) createSSOUser(ctx context.Context, id, username string, role Role, ssoSub, ssoUsername, ssoEmail, nativeIssuer, org string, prepare func() (string, error)) (User, error) {
	if err := ValidateUsername(username); err != nil {
		return User{}, err
	}
	if err := s.lockContext(ctx); err != nil {
		return User{}, err
	}
	defer s.mu.Unlock()
	var created User
	err := s.withWriteLock(ctx, func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		username = strings.TrimSpace(username)
		ssoSub = strings.TrimSpace(ssoSub)
		for _, u := range f.Users {
			if id != "" && u.ID == id {
				if prepare == nil || u.SSOSub != ssoSub || u.NativeMailboxIssuer != nativeIssuer || u.NativeMailboxSource == "" || u.OrgID != org {
					return ErrNativeAccountConflict
				}
				source, e := prepare()
				if e != nil {
					return e
				}
				if source != u.NativeMailboxSource {
					return ErrNativeAccountConflict
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				created = u
				return nil
			}
			if ssoSub != "" && u.SSOSub == ssoSub && (s.accounts == nil || u.SSOIssuer == nativeIssuer) {
				return ErrSSOSubTaken
			}
			if NormalizeUsername(u.Username) == NormalizeUsername(username) {
				return ErrUsernameTaken
			}
		}
		if id == "" {
			id, err = fsutil.NewUUIDv4()
			if err != nil {
				return err
			}
		}
		var source string
		if prepare != nil {
			source, err = prepare()
			if err != nil {
				return err
			}
			hash, e := hex.DecodeString(strings.TrimPrefix(source, "native:"))
			if !strings.HasPrefix(source, "native:") || e != nil || len(hash) != 32 {
				return ErrNativeAccountConflict
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		created = User{ID: id, Username: username, Role: role, Active: true, SSOSub: ssoSub, SSOUsername: strings.TrimSpace(ssoUsername), SSOEmail: strings.TrimSpace(ssoEmail), SSOLinkedAt: time.Now().UTC().Unix(), CreatedAt: now, UpdatedAt: now, NativeMailboxSource: source, SSOIssuer: nativeIssuer, OrgID: org}
		if source != "" {
			created.NativeMailboxIssuer = nativeIssuer
		}
		f.Users = append(f.Users, created)
		if err = s.writeFileUnlocked(f); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return created, nil
}

// Create adds a new user with the given username/password/role.
func (s *Store) Create(ctx context.Context, username, password string, role Role) (User, error) {
	if err := ValidateUsername(username); err != nil {
		return User{}, err
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var created User
	err := s.withWriteLock(context.Background(), func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		username = strings.TrimSpace(username)
		want := NormalizeUsername(username)
		for _, u := range f.Users {
			if NormalizeUsername(u.Username) == want {
				return ErrUsernameTaken
			}
		}
		cred, err := DeriveCredential(ctx, password)
		if err != nil {
			return err
		}
		id, err := fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		created = User{
			ID:                 id,
			Username:           username,
			Role:               role,
			Active:             true,
			MustChangePassword: true,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		cred.apply(&created)
		f.Users = append(f.Users, created)
		return s.writeFileUnlocked(f)
	})
	if err != nil {
		return User{}, err
	}
	return created, nil
}

// errNoChangeNeeded is returned by a mutate fn that found the stored value
// already correct. mutateGuarded then skips the write and returns the user
// unchanged, with no error — the caller cannot tell the difference, which is the
// point: it turns "set this bit" into a no-op when the bit is already set.
//
// Deliberately unexported and never surfaced: it is a control-flow signal, not a
// failure. ConsumeRecoveryCode's errRecoveryCodeNoMatch does the same job for
// the same reason.
var errNoChangeNeeded = errors.New("users: no change needed")

// compactExpiredEnvelopes drops the wrapped-envelope slots whose transport TTL
// has passed, reporting whether it removed any.
//
// Called from mutateGuarded so every write path compacts, rather than from the
// two envelope endpoints — the leak's whole character was that the expired rows
// were invisible to every reader, so the fix must not depend on someone
// remembering to look.
func compactExpiredEnvelopes(u *User) bool {
	kept := u.PGPWrappedEnvelopes[:0]
	for _, e := range u.PGPWrappedEnvelopes {
		if !e.expired() {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(u.PGPWrappedEnvelopes) {
		return false
	}
	u.PGPWrappedEnvelopes = kept
	return true
}

// SweepExpiredEnvelopes drops every user's expired wrapped-envelope rows in a
// single pass, returning how many it removed.
//
// mutateGuarded already compacts on any write, which handles every account that
// is being used. This is for the account that is not: a device envelope expires,
// nothing else about that account ever changes, and the row sits in users.json
// forever — invisible to WrappedEnvelopes(), invisible to the slot cap, and
// inside the file every authenticated request on the instance reads through.
// Compaction-on-write is opportunistic; this is the guarantee.
//
// ONE read-modify-write for every user, not one per user. The whole cost being
// reclaimed here is whole-file rewrites under a global cross-process lock, so a
// sweep that took that lock once per account would be a smaller version of the
// problem it exists to fix.
//
// It deliberately does NOT stamp UpdatedAt. The rows removed were already
// invisible to every reader and to the cap, so from any observer's point of
// view the account did not change; bumping the timestamp would report a
// modification that no one made and nothing can see.
func (s *Store) SweepExpiredEnvelopes() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	removed := 0
	err := s.withWriteLock(context.Background(), func() error {
		removed = 0
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		for i := range f.Users {
			before := len(f.Users[i].PGPWrappedEnvelopes)
			if compactExpiredEnvelopes(&f.Users[i]) {
				removed += before - len(f.Users[i].PGPWrappedEnvelopes)
			}
		}
		if removed == 0 {
			return nil
		}
		return s.writeFileUnlocked(f)
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// mutate re-reads the store, applies fn to the matching user, and persists
// the result. fn returns an error to abort without writing.
func (s *Store) mutate(id string, fn func(*User) error) (User, error) {
	return s.mutateGuarded(id, nil, fn)
}

// mutateGuarded is mutate with a whole-file precondition evaluated inside the
// same lock as the write. guard receives every user as freshly read from disk
// plus the target; returning an error aborts without writing.
//
// A precondition checked in the handler and enforced by a separate write is not
// a precondition: evaluating isLastActiveAdmin outside this lock lets two
// concurrent requests each see one other active admin and both proceed, leaving
// an instance with zero admins and no way back but hand-editing the volume.
func (s *Store) mutateGuarded(id string, guard func(all []User, target User) error, fn func(*User) error) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var updated User
	err := s.withWriteLock(context.Background(), func() error {
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		for i := range f.Users {
			if f.Users[i].ID != id {
				continue
			}
			if guard != nil {
				if err := guard(f.Users, f.Users[i]); err != nil {
					return err
				}
			}
			// Drop envelope slots whose transport TTL has passed, on whatever
			// write happens to come next.
			//
			// WrappedEnvelopes() filters them on READ and the slot cap counts
			// only live ones, so an expired row was invisible to every reader
			// and to the bound that exists to cap an account's share of this
			// file — but nothing removed it. Measured: 4 MiB per account per
			// week, permanently, with the visible slot count pinned at 33 and
			// no operator surface that could even see it. This is the one place
			// every write passes.
			beforePGP := pgpState(f.Users[i])
			incomingPending := f.Users[i].IncomingEncryptionPending
			compacted := compactExpiredEnvelopes(&f.Users[i])
			if err := fn(&f.Users[i]); err != nil {
				// A mutation that changes nothing must not cost a write. Every
				// write here is a whole-file marshal + fsync under this lock,
				// which every authenticated request contends with, so an
				// unthrottled endpoint that re-sets a field to the value it
				// already holds is a free instance-wide stall. See
				// ErrNoChangeNeeded.
				//
				// ...unless the compaction above actually removed something, in
				// which case there IS a change to persist and eliding the write
				// would leave the expired rows on disk forever.
				if errors.Is(err, errNoChangeNeeded) && !compacted {
					updated = f.Users[i]
					return nil
				}
				if !errors.Is(err, errNoChangeNeeded) {
					return err
				}
			}
			// The incoming key fence (incoming_hold.go): no key change while the IMAP
			// replacement job's reservation or any hold is live.
			if !strings.EqualFold(f.Users[i].PGPFingerprint, beforePGP.fingerprint) {
				if incomingPending {
					return ErrIncomingEncryptionPending
				}
				release, err := s.claimKeyChange(id)
				if err != nil {
					return err
				}
				defer release()
			}
			if pgpState(f.Users[i]) != beforePGP {
				if f.Users[i].PGPRevision >= MaxPGPRevision {
					return errors.New("PGP revision exhausted; update refused without changing data")
				}
				f.Users[i].PGPRevision++
			}
			f.Users[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.writeFileUnlocked(f); err != nil {
				return err
			}
			updated = f.Users[i]
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// SetRole updates a user's role.
func (s *Store) SetRole(id string, role Role) (User, error) {
	guard := guardNotLastActiveAdmin
	if role == RoleAdmin {
		// Promoting to admin can never remove the last one.
		guard = nil
	}
	return s.mutateGuarded(id, guard, func(u *User) error {
		if u.Role != role {
			u.Role = role
			u.RaiseCredentialGeneration()
		}
		return nil
	})
}

// RaiseCredentialGeneration ends every session and agent token issued before
// this write; the clean-up that deletes them is owed until cleared.
func (u *User) RaiseCredentialGeneration() {
	u.CredentialGeneration++
	u.CredentialCleanupPending = true
}

// ClearCredentialCleanup records that the credentials from before generation are
// deleted. A later raise owes its own clean-up, so it is left pending.
func (s *Store) ClearCredentialCleanup(id string, generation uint64) error {
	_, err := s.mutate(id, func(u *User) error {
		if u.CredentialGeneration == generation {
			u.CredentialCleanupPending = false
		}
		return nil
	})
	return err
}

// SetSendQuota overrides the account's sending quota; nil returns it to the
// install-wide one.
func (s *Store) SetSendQuota(id string, q *config.SendQuota) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.SendQuota = q
		return nil
	})
}

// SetKeySetupRequired sets or clears an administrator's key-setup requirement.
func (s *Store) SetKeySetupRequired(id string, required bool) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.KeySetupRequired = required
		return nil
	})
}

// SetPassword sets a server-known password (an admin reset), stored derived
// like every other credential. If requireChange is true the user must change it
// again on next login.
func (s *Store) SetPassword(ctx context.Context, id, newPassword string, requireChange bool, expectedRevision *uint64) (User, error) {
	if err := ValidatePassword(newPassword); err != nil {
		return User{}, err
	}
	cred, err := DeriveCredential(ctx, newPassword)
	if err != nil {
		return User{}, err
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if u.PGPKeyring != nil && !requireChange {
			return ErrPGPKeyringUpgradeRequired
		}
		cred.apply(u)
		u.MustChangePassword = requireChange
		return nil
	})
}

// ClearMustChangePassword clears the first-login password-change requirement
// without touching the password hash. Used by the password-change flow's
// callers and available for administrative bookkeeping.
func (s *Store) ClearMustChangePassword(id string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.MustChangePassword = false
		return nil
	})
}

// Deactivate soft-deletes a user: their sessions stop being accepted and
// they can no longer log in, but their data is retained.
func (s *Store) Deactivate(id string) (User, error) {
	return s.mutateGuarded(id, guardNotLastActiveAdmin, func(u *User) error {
		if u.Active {
			u.RaiseCredentialGeneration()
		}
		u.Active, u.Paused = false, false
		u.DeactivatedAt = time.Now().UTC().Format(time.RFC3339)
		return nil
	})
}

// SetPaused sets or lifts User.Paused. A deactivated account stays as it is: a pause never
// brings back somebody who lost their access.
func (s *Store) SetPaused(id string, paused bool) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.Paused = paused && u.Active
		return nil
	})
}

// guardNotLastActiveAdmin refuses a write that would leave the instance with no
// active admin. Evaluated inside mutateGuarded's lock against the file as just
// read, so concurrent callers cannot each observe the other's admin as still
// active and both proceed.
func guardNotLastActiveAdmin(all []User, target User) error {
	if target.Role != RoleAdmin || !target.Active {
		return nil
	}
	for _, u := range all {
		if u.ID != target.ID && u.Role == RoleAdmin && u.Active {
			return nil
		}
	}
	return ErrLastActiveAdmin
}

// Reactivate restores a previously deactivated user.
func (s *Store) Reactivate(id string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.Active = true
		u.DeactivatedAt, u.DirectoryDeleted = "", false
		return nil
	})
}

// SetDirectoryDeleted sets User.DirectoryDeleted on a deactivated account.
func (s *Store) SetDirectoryDeleted(id string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.DirectoryDeleted = !u.Active
		return nil
	})
}

// SetPendingTOTPSecret stores a sealed TOTP secret during enrollment without
// enabling TOTP. It clears any previously confirmed state so a re-enrollment
// always starts clean.
func (s *Store) SetPendingTOTPSecret(id, secretEnc string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.TOTPSecretEnc = secretEnc
		u.TOTPEnabled = false
		u.TOTPConfirmedAt = ""
		u.RecoveryCodesHash = nil
		return nil
	})
}

// EnableTOTP marks TOTP confirmed and stores the recovery codes' digests.
// It errors if no pending secret has been staged.
// expectSecretEnc is the secret the caller actually VALIDATED a code against,
// compared here inside mutate (compare-and-swap).
//
// Without it this was a TOCTOU with a window measured in seconds, not
// instructions: handleMFAConfirm validates against a snapshot and then spends
// eleven KDF derivations (one re-auth plus ten recovery-code hashes) before
// committing, while POST /api/mfa/totp/setup is session-only and re-stages the
// secret with no lockout. A stolen session that fires setup inside that window
// gets its own secret committed by the victim's confirm — the victim is told
// enrolment succeeded and handed ten working recovery codes, while the live
// second factor belongs to the attacker. Nothing clears TOTP state on a
// password change, so it survives the owner's own remediation.
func (s *Store) EnableTOTP(id, expectSecretEnc, confirmedAt string, recoveryHashes []string) (User, error) {
	if expectSecretEnc == "" {
		return User{}, errors.New("no validated totp secret to confirm")
	}
	return s.mutate(id, func(u *User) error {
		if u.TOTPSecretEnc == "" {
			return errors.New("no pending totp secret to confirm")
		}
		if u.TOTPSecretEnc != expectSecretEnc {
			return ErrTOTPEnrollmentRestarted
		}
		u.TOTPEnabled = true
		u.TOTPConfirmedAt = confirmedAt
		u.RecoveryCodesHash = recoveryHashes
		return nil
	})
}

// DisableTOTP clears all TOTP and recovery-code state.
func (s *Store) DisableTOTP(id string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.TOTPEnabled = false
		u.TOTPSecretEnc = ""
		u.TOTPConfirmedAt = ""
		u.RecoveryCodesHash = nil
		u.PushMFAEnabled = false
		return nil
	})
}

// SetPushMFAEnabled flips the push-2FA flag. Preconditions (TOTP enabled, a
// paired approver device present) are enforced by the API handler; this store
// method only persists the bit.
func (s *Store) SetPushMFAEnabled(id string, enabled bool) (User, error) {
	return s.mutate(id, func(u *User) error {
		if u.PushMFAEnabled == enabled {
			return errNoChangeNeeded
		}
		u.PushMFAEnabled = enabled
		return nil
	})
}

// ErrTOTPStepNotNewer is returned by SetLastUsedTOTPStep when step is not
// strictly greater than the account's currently recorded LastUsedTOTPStep —
// i.e. the caller is attempting to record a replayed or out-of-order code.
var ErrTOTPStepNotNewer = errors.New("totp step is not newer than last recorded step")

// SetLastUsedTOTPStep atomically checks-and-records the RFC 6238 time-step of an
// accepted TOTP code, for replay protection scoped to the account rather than to
// a single challenge (see mfa.Store.ConsumeTOTPStep for that narrower guard). It
// writes, and reports success, only when step is strictly greater than the
// stored value; otherwise it returns ErrTOTPStepNotNewer without writing. Check
// and write share one mutate lock, closing the TOCTOU window where two
// concurrent requests bearing the same captured code — each against its own
// fresh challenge — could both pass a stale check before either recorded it.
func (s *Store) SetLastUsedTOTPStep(id string, step int64) (User, error) {
	return s.mutate(id, func(u *User) error {
		if step <= u.LastUsedTOTPStep {
			return ErrTOTPStepNotNewer
		}
		u.LastUsedTOTPStep = step
		return nil
	})
}

// SetPGPIdentity stores a legacy, SERVER-READABLE PGP identity: the armored
// public key plus a private key sealed with the server's own master key.
//
// Server custody is retired: production never calls this. It seeds the legacy
// state that the client-custody migration (OpenPrivateKey) still reads.
func (s *Store) SetPGPIdentity(id, fingerprint, keyID, armoredPublicKey, privateKeyEnc, source, createdAt string) (User, error) {
	return s.mutate(id, func(u *User) error {
		// Refuse to overwrite a client-held identity with a server-readable one:
		// clearing PGPPrivateKeyWrapped here would silently downgrade custody and
		// destroy the browser envelope, the opposite of what docs/E2E_PGP.md promises.
		if u.PGPProtection() == PGPProtectionClient {
			return ErrWouldDowngradeCustody
		}
		u.PGPFingerprint = fingerprint
		u.PGPKeyID = keyID
		u.PGPPublicKey = armoredPublicKey
		u.PGPPrivateKeyEnc = privateKeyEnc
		u.PGPPrivateKeyWrapped = ""
		u.PGPKeyProtection = PGPProtectionServer
		u.PGPKeySource = source
		u.PGPKeyCreatedAt = createdAt
		// Same reasoning as SetPGPIdentityClientProtected's clear below, restated
		// rather than inherited so the two preconditions cannot drift apart. This
		// path is only reachable for an account with no slots to begin with (the
		// guard above refuses a client-protected account, and only a
		// client-protected account can ever hold one), but clearing here means a
		// future writer of this method cannot reintroduce the gap by relying on
		// that invariant instead of restating it.
		u.PGPWrappedEnvelopes = nil
		return nil
	})
}

// SetPGPIdentityClientProtected stores an end-to-end PGP identity. wrapped is an
// opaque envelope the browser produced under a key derived from the user's
// password; this store never interprets it. Clearing PGPPrivateKeyEnc is the
// point — after this call no copy of the private key on this server is one this
// server can open.
func (s *Store) SetPGPIdentityClientProtected(id, fingerprint, keyID, armoredPublicKey, wrapped, source, createdAt string, expectedRevision *uint64) (User, error) {
	if err := ValidateWrappedEnvelope(wrapped); err != nil {
		return User{}, err
	}
	if strings.TrimSpace(wrapped) == "" {
		return User{}, errors.New("wrapped private key is required for client-protected identities")
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if u.PGPKeyring != nil {
			return ErrPGPKeyringUpgradeRequired
		}
		previousFingerprint := u.PGPFingerprint
		u.PGPFingerprint = fingerprint
		u.PGPKeyID = keyID
		u.PGPPublicKey = armoredPublicKey
		u.PGPPrivateKeyWrapped = wrapped
		u.PGPPrivateKeyEnc = ""
		u.PGPKeyProtection = PGPProtectionClient
		u.PGPKeySource = source
		u.PGPKeyCreatedAt = createdAt
		// Every non-password slot seals the OLD key. Keeping them across an
		// identity replacement would leave a recovery code that opens a key this
		// account no longer advertises — the user is told their mail is
		// recoverable, and it is not.
		//
		// Only when the identity actually CHANGED, though. This used to drop them
		// unconditionally, so re-posting the same fingerprint — a retried request,
		// a client that re-runs setup, a rewrap that routes through here —
		// destroyed a live recovery sealing that was still perfectly valid, with a
		// 200 and no log line. The fingerprint needed to tell the two apart is the
		// argument right here.
		if !strings.EqualFold(strings.TrimSpace(previousFingerprint), strings.TrimSpace(fingerprint)) {
			u.PGPWrappedEnvelopes = nil
		}
		return nil
	})
}

// ErrPGPIdentityChanged refuses a sealing created for a replaced identity.
var ErrPGPIdentityChanged = errors.New("PGP identity changed; reload and try again")

// RewrapPGPPrivateKey replaces only the wrapped private key envelope, leaving
// the identity (fingerprint, public key, provenance) untouched. Used when the
// user changes their password: the wrapping key is derived from that password,
// so the browser unwraps with the old one and rewraps with the new one.
// A non-empty expectedFingerprint is checked under the mutation lock.
func (s *Store) RewrapPGPPrivateKey(id, wrapped, expectedFingerprint string, expectedRevision *uint64) (User, error) {
	return s.rewrapPGPPrivateKey(id, wrapped, expectedFingerprint, expectedRevision, false)
}

// RewrapPGPKeyring restores only the password sealing of existing complete material.
func (s *Store) RewrapPGPKeyring(id, wrapped, expectedFingerprint string, expectedRevision *uint64) (User, error) {
	return s.rewrapPGPPrivateKey(id, wrapped, expectedFingerprint, expectedRevision, true)
}

func (s *Store) rewrapPGPPrivateKey(id, wrapped, expectedFingerprint string, expectedRevision *uint64, keyring bool) (User, error) {
	if err := ValidateWrappedEnvelope(wrapped); err != nil {
		return User{}, err
	}
	if strings.TrimSpace(wrapped) == "" {
		return User{}, errors.New("wrapped private key is required")
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if keyring {
			if u.PGPKeyring == nil || (u.PGPKeyring.Version != 1 && u.PGPKeyring.Version != 2) || u.MustChangePassword || (!u.UsesDerivedAuth() && u.HasLocalCredential()) || expectedFingerprint == "" {
				return ErrPGPKeyringUpgradeRequired
			}
		} else if u.PGPKeyring != nil {
			return ErrPGPKeyringUpgradeRequired
		}
		if expectedFingerprint != "" && !strings.EqualFold(u.PGPFingerprint, expectedFingerprint) {
			return ErrPGPIdentityChanged
		}
		if u.PGPFingerprint == "" {
			return errors.New("no pgp identity to rewrap")
		}
		// Rewrap exists for a password change on an account that is ALREADY
		// client-protected. Reaching it with a server-custody account instead cleared
		// PGPPrivateKeyEnc — the only copy of the private key anyone could open — while
		// leaving the identity advertised, so every message ever encrypted to it became
		// permanently unreadable and senders kept encrypting to a key nobody held.
		if u.PGPProtection() != PGPProtectionClient {
			return ErrNotClientProtected
		}
		u.PGPPrivateKeyWrapped = wrapped
		u.PGPKeyProtection = PGPProtectionClient
		return nil
	})
}

// SetPGPWrappedEnvelope adds or replaces one non-password sealing of the
// private key. envelope is opaque here, exactly as in RewrapPGPPrivateKey.
//
// Replacing writes in place rather than appending: two entries for one slot
// would leave the unlock path with no deterministic answer about which sealing
// a given secret opens. expectedFingerprint is optional for older clients;
// a supplied value must match under the mutation lock.
func (s *Store) SetPGPWrappedEnvelope(id, slot, envelope, addedAt, expectedFingerprint string, expectedRevision *uint64) (User, error) {
	// Device slots have one writer, SetPGPDeviceEnvelope, which binds the
	// delivery to the device key, version and material generation.
	if strings.HasPrefix(slot, EnvelopeSlotDevicePrefix) {
		return User{}, ErrInvalidEnvelopeSlot
	}
	return s.setPGPWrappedEnvelope(id, slot, envelope, addedAt, expectedFingerprint, expectedRevision, false)
}

// SetPGPKeyringRecovery changes only the recovery sealing of existing material.
func (s *Store) SetPGPKeyringRecovery(id, envelope, addedAt, expectedFingerprint string, expectedRevision *uint64) (User, error) {
	return s.setPGPWrappedEnvelope(id, EnvelopeSlotRecovery, envelope, addedAt, expectedFingerprint, expectedRevision, true)
}

func (s *Store) setPGPWrappedEnvelope(id, slot, envelope, addedAt, expectedFingerprint string, expectedRevision *uint64, keyring bool) (User, error) {
	if err := ValidateWrappedEnvelope(envelope); err != nil {
		return User{}, err
	}
	if !ValidEnvelopeSlot(slot) {
		return User{}, ErrInvalidEnvelopeSlot
	}
	if strings.TrimSpace(envelope) == "" {
		return User{}, errors.New("wrapped envelope is required")
	}
	expiresAt := ""
	if strings.HasPrefix(slot, EnvelopeSlotDevicePrefix) {
		expiresAt = time.Now().UTC().Add(DeviceEnvelopeTTL).Format(time.RFC3339)
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if keyring {
			if u.PGPKeyring == nil || (u.PGPKeyring.Version != 1 && u.PGPKeyring.Version != 2) || u.MustChangePassword || (!u.UsesDerivedAuth() && u.HasLocalCredential()) || expectedFingerprint == "" || slot != EnvelopeSlotRecovery {
				return ErrPGPKeyringUpgradeRequired
			}
		} else if u.PGPKeyring != nil {
			return ErrPGPKeyringUpgradeRequired
		}
		if expectedFingerprint != "" && !strings.EqualFold(u.PGPFingerprint, expectedFingerprint) {
			return ErrPGPIdentityChanged
		}
		if u.PGPFingerprint == "" {
			return ErrNoPGPIdentity
		}
		// Same guard, and same reason, as RewrapPGPPrivateKey: a server-custody
		// account has no browser-held envelope, so an additional "sealing of the
		// key" would seal nothing the user can open, while making the account look
		// recoverable.
		if u.PGPProtection() != PGPProtectionClient {
			return ErrNotClientProtected
		}
		for i := range u.PGPWrappedEnvelopes {
			if u.PGPWrappedEnvelopes[i].Slot == slot {
				u.PGPWrappedEnvelopes[i].Envelope = envelope
				u.PGPWrappedEnvelopes[i].AddedAt = addedAt
				u.PGPWrappedEnvelopes[i].ExpiresAt = expiresAt
				return nil
			}
		}
		// Past this point the slot is new, not a replace — the cap applies.
		// Only live entries count, so an expired slot frees headroom: a device
		// that enrolled once and went quiet must not cost the user a slot forever.
		live := 0
		for _, e := range u.PGPWrappedEnvelopes {
			if !e.expired() {
				live++
			}
		}
		if live >= maxWrappedEnvelopeSlots {
			return ErrTooManyEnvelopeSlots
		}
		u.PGPWrappedEnvelopes = append(u.PGPWrappedEnvelopes, WrappedEnvelope{
			Slot: slot, Envelope: envelope, AddedAt: addedAt, ExpiresAt: expiresAt,
		})
		return nil
	})
}

// DeletePGPWrappedEnvelope removes one non-password sealing — a revoked device,
// or a recovery code the user is replacing.
//
// Deleting an absent slot succeeds: the caller's goal is that the slot is gone,
// and it already is. Refusing the password slot is what keeps this from being a
// way to make an account permanently unopenable.
func (s *Store) DeletePGPWrappedEnvelope(id, slot string, expectedRevision *uint64) (User, error) {
	if !ValidEnvelopeSlot(slot) {
		return User{}, ErrInvalidEnvelopeSlot
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		kept := u.PGPWrappedEnvelopes[:0]
		for _, e := range u.PGPWrappedEnvelopes {
			if e.Slot != slot {
				kept = append(kept, e)
			}
		}
		// Deleting a slot that is not there is a no-op, so it must not cost a
		// whole-file marshal + fsync under the global lock every authenticated
		// request contends with. It did: this returned nil unconditionally and
		// so always wrote, measured at 393 rewrites/s from one looping caller.
		if len(kept) == len(u.PGPWrappedEnvelopes) {
			return errNoChangeNeeded
		}
		u.PGPWrappedEnvelopes = kept
		return nil
	})
}

// ClearPGPIdentity removes a user's PGP identity entirely. The records of the
// address keys calculated from it are the caller's to delete (AddressKeysOwed).
func (s *Store) ClearPGPIdentity(id string, expectedRevision *uint64) (User, error) {
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if u.PGPKeyring != nil && u.PGPKeyring.AddressSecret != "" {
			u.AddressKeysOwed = true
		}
		u.PGPKeyring = nil
		u.PGPFingerprint = ""
		u.PGPKeyID = ""
		u.PGPPublicKey = ""
		u.PGPPublicKeyV6, u.PGPFingerprintV6, u.PGPKeyCreatedAtV6 = "", "", ""
		u.PGPPrivateKeyEnc = ""
		u.PGPPrivateKeyWrapped = ""
		u.PGPKeyProtection = ""
		u.PGPKeySource = ""
		u.PGPKeyCreatedAt = ""
		// No identity survives this call, so no slot can seal a key this account
		// still advertises. Same rationale as SetPGPIdentityClientProtected.
		u.PGPWrappedEnvelopes = nil
		return nil
	})
}

// ClearAddressKeysOwed records that the account's address keys are deleted.
func (s *Store) ClearAddressKeysOwed(id string) error {
	_, err := s.mutate(id, func(u *User) error {
		u.AddressKeysOwed = false
		return nil
	})
	return err
}

// ReplaceRecoveryCodes overwrites the stored recovery-code hashes (used when a
// user regenerates their codes).
func (s *Store) ReplaceRecoveryCodes(id string, recoveryHashes []string) (User, error) {
	return s.mutate(id, func(u *User) error {
		u.RecoveryCodesHash = recoveryHashes
		return nil
	})
}

// errRecoveryCodeNoMatch aborts the mutate without a write when a recovery
// code fails to match, so a wrong attempt never bumps UpdatedAt.
var errRecoveryCodeNoMatch = errors.New("recovery code no match")

// ConsumeRecoveryCode verifies candidate against the user's stored recovery
// hashes; on the first match it removes that hash (one-time use) and persists.
// It returns matched=false with a nil error and no write when nothing matches.
//
// digest is the caller's keyed digest function (mfa.NewRecoveryCodeDigester,
// held by api.Server). It is a parameter rather than something this package
// calls, because it is keyed on a file in SECRET_DIR and this store owns
// CONFIG_DIR: reading that key here would put the pepper and the peppered
// value on one volume, which is the whole thing the key is for.
//
// Matching is one keyed HMAC per stored code, so it runs inside the write lock
// and needs no derivation slot. Pre-digest (scrypt) codes never match.
func (s *Store) ConsumeRecoveryCode(_ context.Context, id, candidate string, digest func(string) string) (User, bool, error) {
	u, err := s.mutate(id, func(u *User) error {
		i, ok := recoverycode.MatchCode(candidate, u.RecoveryCodesHash, digest)
		if !ok {
			return errRecoveryCodeNoMatch
		}
		u.RecoveryCodesHash = slices.Delete(u.RecoveryCodesHash, i, i+1)
		return nil
	})
	if errors.Is(err, errRecoveryCodeNoMatch) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	return u, true, nil
}

// verifyAccountHash verifies u's stored credential, warning (by id, never the
// hash) when it is in a retired format and so can never verify. An empty hash
// is an account with no password (SSO-only), not a retired one.
func verifyAccountHash(ctx context.Context, u User, candidate string) (bool, error) {
	if u.PasswordHash != "" && !IsArgon2idHash(u.PasswordHash) {
		slog.Warn("password check refused: stored hash is not Argon2id; an admin must reset this password in Admin → Users", "user_id", u.ID)
	}
	return verifyHash(ctx, u.PasswordHash, candidate)
}

// IsArgon2idHash reports whether encoded is in the only format verifyHash
// accepts. Anything else (pre-Argon2id scrypt$ hashes included) never verifies.
func IsArgon2idHash(encoded string) bool { return strings.HasPrefix(encoded, argon2idPrefix) }

const argon2idPrefix = "$argon2id$"

// VerifySecretHash checks a candidate secret against a hash produced by
// HashPassword — the generic counterpart to VerifyAuthSecret, for secrets other
// than a User's login credential (e.g. an app-specific CardDAV password).
func VerifySecretHash(ctx context.Context, encoded, candidate string) (bool, error) {
	return verifyHash(ctx, encoded, candidate)
}

// deviceSecretPrefix tags the SHA-256 device-secret format.
const deviceSecretPrefix = "sha256:"

// HashDeviceSecret hashes a native device's pairing secret.
//
// Plain SHA-256, not a password KDF. A KDF exists to price guesses at a
// low-entropy human-chosen secret; a device secret is 24 bytes from
// crypto/rand (api.randomToken), unguessable by construction, and is checked on
// every request a paired device makes.
//
// Do NOT use this for anything a human types or chooses; that needs
// HashPassword.
func HashDeviceSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return deviceSecretPrefix + hex.EncodeToString(sum[:])
}

// VerifyDeviceSecret checks a candidate device secret against a stored hash in
// constant time. Untagged values go through verifyHash, so a pre-HashDeviceSecret
// scrypt hash never verifies (that device must re-pair). The untagged branch
// derives and so takes a slot; a busy-slot error there means "not checked".
func VerifyDeviceSecret(ctx context.Context, stored, candidate string) (bool, error) {
	encoded, ok := strings.CutPrefix(stored, deviceSecretPrefix)
	if !ok {
		return verifyHash(ctx, stored, candidate)
	}
	want, err := hex.DecodeString(encoded)
	if err != nil || len(want) != sha256.Size {
		return false, nil
	}
	got := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(got[:], want) == 1, nil
}

// hashParams are the Argon2id cost parameters for every new hash. RFC 9106's
// second option (64 MiB, t=3, p=4); the library's budget bounds how many run
// at once and kdfSlots bounds it again inside this process.
//
// The cost is paid on every login attempt, including unknown usernames
// (timing equalization). That is only safe because login is throttled
// instance-wide, per-IP and per-account — see api.handleLogin. Do not raise it
// without rechecking those bounds.
var hashParams = password.DefaultParams()

// HashParams reports the Argon2id cost parameters new hashes are written with.
func HashParams() password.Params { return hashParams }

// SetHashParamsForTest lowers the Argon2id cost so a test suite that mints
// hundreds of hashes finishes. Refuses outside a test binary and refuses
// parameters the library would not verify.
func SetHashParamsForTest(p password.Params) (restore func()) {
	if !testing.Testing() {
		panic("users.SetHashParamsForTest called outside a test binary")
	}
	if err := p.Validate(); err != nil {
		panic(fmt.Sprintf("users.SetHashParamsForTest: %v", err))
	}
	previous := hashParams
	hashParams = p
	return func() { hashParams = previous }
}

// mapBusy turns the library's admission error into this package's, so every
// caller keeps one error to check.
func mapBusy(err error) error {
	if errors.Is(err, password.ErrBusy) {
		return fmt.Errorf("%w: %v", ErrKDFBusy, err)
	}
	return err
}

// verifyHash checks candidate against an Argon2id PHC hash. Any other value
// (empty, or a retired scrypt$ hash) is checked against dummyHash and reported
// false, so it costs exactly what a wrong password does: timing must not reveal
// whether an account exists or what format it holds. A failure against an
// older-cost hash also verifies the dummy, so it costs at least a current-cost
// verify under any load. An unreadable hash is a wrong credential, never an
// error; an error means "not checked".
func verifyHash(ctx context.Context, encoded, candidate string) (bool, error) {
	known := IsArgon2idHash(encoded)
	var pad string
	if !known || NeedsRehash(encoded) {
		h, err := dummyHash(ctx)
		if err != nil {
			return false, err
		}
		if known {
			pad = h
		} else {
			encoded = h
		}
	}
	var (
		ok  bool
		err error
	)
	if slotErr := withKDFSlot(ctx, func() {
		ok, err = password.Verify(candidate, encoded)
		if pad != "" && !ok {
			_, _ = password.Verify(candidate, pad)
		}
	}); slotErr != nil {
		return false, slotErr
	}
	if errors.Is(err, password.ErrMalformed) {
		return false, nil
	}
	return known && ok, mapBusy(err)
}

// dummy caches a throwaway Argon2id hash at the current hashParams (nothing
// verifies against it) and what one verify at that cost takes now. Re-derived
// when hashParams changes, so it always costs what a current-cost hash does.
var dummy struct {
	sync.Mutex
	hash     string
	cost     time.Duration
	params   password.Params
	sampled  time.Time // when cost was last measured
	sampling bool
}

// floorSampleEvery is how stale the floor may get before the next failed check
// re-measures it.
const floorSampleEvery = 5 * time.Second

func dummyHash(ctx context.Context) (string, error) {
	h, _, err := loadDummy(ctx)
	return h, err
}

// DummyVerifyCost is what one Argon2id verify at the current cost takes now:
// the floor a failed credential check is padded to, so an account holding a
// cheaper (older-cost) hash cannot be told apart by timing. A floor older than
// floorSampleEvery is re-measured in the background. Every caller asks the same
// way whatever account it checked, so how the floor moves reveals nothing
// about that account.
func DummyVerifyCost(ctx context.Context) (time.Duration, error) {
	h, cost, err := loadDummy(ctx)
	if err != nil {
		return 0, err
	}
	dummy.Lock()
	start := !dummy.sampling && time.Since(dummy.sampled) >= floorSampleEvery
	if start {
		dummy.sampling = true
	}
	dummy.Unlock()
	if start {
		go sampleFloor(h)
	}
	return cost, nil
}

// sampleFloor measures one verify of the dummy and folds it into the floor. It
// holds every KDF slot while it measures, so the sample sees the host's load but
// never a credential check it would otherwise slow and be slowed by. Slots not
// all free within KDFMaxQueueWait skip the sample; the next failed check asks
// again.
func sampleFloor(h string) {
	ctx, cancel := context.WithTimeout(context.Background(), KDFMaxQueueWait)
	defer cancel()
	held := 0
	defer func() {
		for ; held > 0; held-- {
			<-kdfSlots
		}
	}()
	for held < MaxConcurrentKDF && ctx.Err() == nil {
		select {
		case kdfSlots <- struct{}{}:
			held++
		case <-ctx.Done():
		}
	}
	var d time.Duration
	if held == MaxConcurrentKDF {
		start := time.Now()
		_, _ = password.Verify("probe", h)
		d = time.Since(start)
	}
	dummy.Lock()
	defer dummy.Unlock()
	dummy.sampling = false
	if held == MaxConcurrentKDF && dummy.hash == h {
		foldFloorSample(d)
	}
}

// foldFloorSample folds one current-cost measurement into the floor; the caller
// holds dummy's lock. A startup measurement goes stale as soon as load rises,
// so the floor jumps to a slower sample at once and decays toward faster ones
// by an eighth of the gap.
func foldFloorSample(d time.Duration) {
	if d > dummy.cost {
		dummy.cost = d
	} else {
		dummy.cost -= (dummy.cost - d) / 8
	}
	dummy.sampled = time.Now()
}

// loadDummy derives outside the mutex so a cold cache leaves every caller
// under the KDF slot's cancellation and queue-wait bounds. Concurrent cold
// callers may each derive; the slots bound that, and the last one wins.
func loadDummy(ctx context.Context) (string, time.Duration, error) {
	params := hashParams
	dummy.Lock()
	h, cost, cached := dummy.hash, dummy.cost, dummy.params
	dummy.Unlock()
	if h != "" && cached == params {
		return h, cost, nil
	}
	h, err := HashPassword(ctx, "kypost-timing-equalization-dummy")
	if err != nil {
		return "", 0, err
	}
	if slotErr := withKDFSlot(ctx, func() {
		start := time.Now()
		_, err = password.Verify("probe", h)
		cost = time.Since(start)
	}); slotErr != nil {
		return "", 0, slotErr
	}
	if err != nil {
		return "", 0, mapBusy(err)
	}
	dummy.Lock()
	dummy.hash, dummy.cost, dummy.params, dummy.sampled = h, cost, params, time.Now()
	dummy.Unlock()
	return h, cost, nil
}

// HashPassword derives an Argon2id PHC hash for a human-chosen secret. Holds
// one derivation slot for the duration (kdf.go) and returns ErrKDFBusy when
// none comes free.
func HashPassword(ctx context.Context, secret string) (string, error) {
	var (
		hash string
		err  error
	)
	if slotErr := withKDFSlot(ctx, func() {
		hash, err = password.HashWith(secret, hashParams)
	}); slotErr != nil {
		return "", slotErr
	}
	return hash, mapBusy(err)
}

// argon2VersionSegment is the version segment a hash this package's Argon2id
// dependency actually produced must carry — built from the same
// golang.org/x/crypto/argon2 constant ky-primitives derives with, rather than
// a hardcoded "v=19", so this cannot drift from what the library accepts.
var argon2VersionSegment = fmt.Sprintf("v=%d", argon2.Version)

// NeedsRehash reports whether a stored hash should be re-derived from the
// verified plaintext: an Argon2id hash WEAKER THAN hashParams ON ANY AXIS —
// memory, time, or threads.
// A hash stronger on EVERY axis is left alone. Read the two together: a hash at
// four times the configured memory but one pass instead of three is weaker on
// an axis and is re-derived at the current parameters, which is deliberate and
// is not the same statement as "stronger on any axis is left alone".
//
// There is no overall-strength comparison, because the axes do not trade off
// linearly and nothing in this deployment sets them independently anyway
// (hashParams is a package variable only SetHashParamsForTest writes).
// Malformed or foreign is false; rehashing something this package did not
// write is a guess.
//
// This compares the embedded cost against hashParams itself rather than
// delegating to password.NeedsRehash: that library call measures against its
// own baked-in default, not whatever this process is actually configured to
// write, so it disagrees with reality whenever hashParams differs from
// password.DefaultParams() — which in production it never does, but under
// SetHashParamsForTest it always does. Verified empirically against v0.5.0:
// a hash minted with HashWith at a lowered Params is reported stale by
// password.NeedsRehash even though it exactly matches the cost this process
// currently writes.
func NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != argon2VersionSegment {
		return false
	}
	mem, t, threads, ok := parseArgon2Params(parts[3])
	if !ok {
		return false
	}
	// Out-of-band costs are refused by the library's own band, so a hash
	// carrying one is not a hash password.Verify would read — reporting
	// "upgrade me" about it would make an account that already fails to
	// authenticate look like a working one due for a rehash. Validate() rather
	// than a second copy of the bounds, so this cannot drift from what the
	// library accepts.
	if (password.Params{Memory: mem, Time: t, Threads: threads}).Validate() != nil {
		return false
	}
	return mem < hashParams.Memory || t < hashParams.Time || threads < hashParams.Threads
}

// parseArgon2Params reads "m=<n>,t=<n>,p=<n>" strictly, mirroring
// ky-primitives' unexported parseParams: every field is parsed with strconv,
// then re-rendered in canonical form and compared byte-for-byte against
// segment. A lenient fmt.Sscanf here would accept exactly what the library
// documents rejecting — trailing garbage, a fourth field, leading zeros, a
// leading sign — and NeedsRehash reporting true about a string
// password.Verify would call malformed makes a broken hash look like a
// working account due for an upgrade rather than one that already fails to
// authenticate.
//
// This is only the SHAPE. The library's parseParams also enforces the accepted
// band, and NeedsRehash calls Params.Validate for that; a well-formed
// "m=1024,t=3,p=4" parses here and is refused there.
func parseArgon2Params(segment string) (mem, t uint32, threads uint8, ok bool) {
	fields := strings.Split(segment, ",")
	if len(fields) != 3 {
		return 0, 0, 0, false
	}
	var values [3]uint64
	// Each field is parsed at the bit size of the type it lands in, so the
	// conversions below cannot truncate. p used to be parsed at 32 bits and
	// range-checked afterwards, which is the same behaviour and was flagged as
	// an unchecked narrowing — a bound the parser enforces is one no reader or
	// analyzer has to connect to a separate `if`.
	bits := [3]int{32, 32, 8}
	for i, prefix := range [3]string{"m=", "t=", "p="} {
		if !strings.HasPrefix(fields[i], prefix) {
			return 0, 0, 0, false
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(fields[i], prefix), 10, bits[i])
		if err != nil {
			return 0, 0, 0, false
		}
		values[i] = v
	}
	mem, t, threads = uint32(values[0]), uint32(values[1]), uint8(values[2])
	if canonical := fmt.Sprintf("m=%d,t=%d,p=%d", mem, t, threads); canonical != segment {
		return 0, 0, 0, false
	}
	return mem, t, threads, true
}

// RehashPassword re-derives u's password hash at the current cost parameters,
// given the already-verified auth secret. It verifies the candidate again inside
// the write lock: this function's whole job is overwriting a credential, and
// re-checking under the lock is what makes a bug at the call site fail closed
// instead of setting the account's password to whatever string was passed in.
//
// The NEW hash is derived first, outside mutate. s.mu is the same mutex the
// read cache takes, and mutateGuarded holds a cross-process flock on top of it,
// so everything in that closure stalls api.currentUser — i.e. every
// authenticated request in both processes. Two derivations in there was ~330 ms
// of whole-store stall per rehash, and this path now fires for every account on
// its first sign-in after a cost change, which is a herd. One
// derivation still runs under the lock, because the fail-closed re-verify has
// to read the hash it is about to replace.
//
// MustChangePassword and every other field are left untouched: this is not a
// password change, and it must be invisible to the user. It leaves u as the account was
// written, which verifiedCredential was just checked against; on an error u is unchanged.
func (s *Store) RehashPassword(ctx context.Context, u *User, verifiedCredential string) error {
	hash, err := HashPassword(ctx, verifiedCredential)
	if err != nil {
		return err
	}
	written, err := s.mutate(u.ID, func(u *User) error {
		ok, err := VerifyAuthSecret(ctx, *u, verifiedCredential)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("refusing to rehash: candidate does not match the stored hash")
		}
		if !NeedsRehash(u.PasswordHash) {
			return nil
		}
		u.PasswordHash = hash
		return nil
	})
	if err == nil {
		*u = written
	}
	return err
}

// Login credential derivation modes. See User's AuthDerivation field.
const (
	// AuthDerivationLegacy is the zero value: PasswordHash covers the plaintext
	// password. Never verified; the account needs an admin password reset.
	AuthDerivationLegacy = ""
	// AuthDerivationPBKDF2 means PasswordHash covers a client-derived auth
	// secret and the password never leaves the browser.
	AuthDerivationPBKDF2 = "pbkdf2-sha256-v1"
)

// MinAuthSecretHexLen is the shortest client-derived auth secret this store will
// accept, as hex. The server can no longer measure the password's length — that
// is the point — so it measures what it does receive: the browser derives 32
// bytes (64 hex chars), and anything shorter is a client that is not doing the
// derivation. MinPasswordLen is enforced in the browser before derivation, and
// by this store where an admin or bootstrap hands it a password.
const MinAuthSecretHexLen = 64

// ErrAuthSecretMalformed is returned when a client-supplied auth secret is not
// the shape the browser produces.
var ErrAuthSecretMalformed = fmt.Errorf("auth secret must be at least %d hex characters", MinAuthSecretHexLen)

// ValidateAuthSecret checks a client-derived auth secret's shape.
func ValidateAuthSecret(secret string) error {
	if len(secret) < MinAuthSecretHexLen {
		return ErrAuthSecretMalformed
	}
	if _, err := hex.DecodeString(secret); err != nil {
		return ErrAuthSecretMalformed
	}
	return nil
}

// UsesDerivedAuth reports whether u authenticates with a client-derived secret
// rather than a transmitted password.
func (u User) UsesDerivedAuth() bool {
	return u.AuthDerivation == AuthDerivationPBKDF2
}

// SSOLinkRevoked reports whether this account's linked identity has been cut off
// as a credential. The subject is still stored — it is how directory sync
// addresses the account — but no login may be resolved through it until the user
// re-authorizes the link.
func (u User) SSOLinkRevoked() bool {
	return u.SSOSub != "" && u.SSOLinkRevokedAt != 0
}

// NeedsPasswordReset reports an account still holding a legacy plaintext-password
// hash. It cannot sign in; an admin password reset converts it.
func (u User) NeedsPasswordReset() bool {
	return u.HasLocalCredential() && !u.UsesDerivedAuth()
}

// HasLocalCredential reports whether this account stores a password or derived
// auth secret of its own. An auto-provisioned SSO account has neither: its link
// is not a bypass of some other credential, it is the only one. Nothing may
// revoke that link, because there is no way back in afterwards — a re-link needs
// a step-up, and a step-up needs the credential this account does not have.
func (u User) HasLocalCredential() bool {
	return u.PasswordHash != ""
}

// VerifyAuthSecret checks a client-derived auth secret against u's stored hash,
// the only account credential this server accepts. A legacy (plaintext-hash)
// account is refused without derivation work; callers on unauthenticated paths
// equalize timing themselves.
// A non-nil error means the credential was NOT examined (ErrKDFBusy, or ctx
// cancelled); it never means "wrong".
func VerifyAuthSecret(ctx context.Context, u User, candidate string) (bool, error) {
	if !u.UsesDerivedAuth() {
		return false, nil
	}
	return verifyAccountHash(ctx, u, candidate)
}

// SetDerivedAuth replaces id's credential with a client-derived auth secret,
// recording the salt and iteration count the client used so a later login can
// reproduce it. requireChange mirrors SetPassword's flag. The PGP-key envelope
// is written in the same mutation when rewrapped is non-empty — see
// SetDerivedAuthAndRewrapPGP.
func (s *Store) SetDerivedAuth(ctx context.Context, id, authSecret, loginSalt string, iterations int, requireChange bool) (User, error) {
	return s.SetDerivedAuthAndRewrapPGP(ctx, id, authSecret, loginSalt, iterations, requireChange, "", nil)
}

// SetDerivedAuthAndRewrapPGP replaces id's credential AND, when rewrapped is
// non-empty, the client-wrapped PGP private key envelope — both inside one
// mutation, or neither.
//
// The two writes have to be atomic. The envelope is sealed under a key derived
// from the account password, so a password change that lands without the
// matching rewrap leaves it openable only with a password the user no longer
// has — permanently, since a later rewrap re-derives from the CURRENT password.
// The only way back is deleting the identity and losing every message encrypted
// to it.
func (s *Store) SetDerivedAuthAndRewrapPGP(ctx context.Context, id, authSecret, loginSalt string, iterations int, requireChange bool, rewrapped string, expectedRevision *uint64) (User, error) {
	return s.setDerivedAuthAndRewrapPGP(ctx, id, authSecret, loginSalt, iterations, requireChange, rewrapped, expectedRevision, false)
}

// ChangeKeyringPassword preserves all public, recovery and historical metadata.
// Only an existing ring with a current revision can opt into this writer.
func (s *Store) ChangeKeyringPassword(ctx context.Context, id string, credential PGPKeyringCredential, wrapped string, expectedRevision *uint64) (User, error) {
	return s.setDerivedAuthAndRewrapPGP(ctx, id, credential.AuthSecret, credential.LoginSalt, credential.Iterations, false, wrapped, expectedRevision, true)
}

func (s *Store) setDerivedAuthAndRewrapPGP(ctx context.Context, id, authSecret, loginSalt string, iterations int, requireChange bool, rewrapped string, expectedRevision *uint64, keyring bool) (User, error) {
	if err := ValidateAuthSecret(authSecret); err != nil {
		return User{}, err
	}
	if err := validateLoginSalt(loginSalt); err != nil {
		return User{}, err
	}
	if err := validateLoginIterations(iterations); err != nil {
		return User{}, err
	}
	if err := ValidateWrappedEnvelope(rewrapped); err != nil {
		return User{}, err
	}
	hash, err := HashPassword(ctx, authSecret)
	if err != nil {
		return User{}, err
	}
	return s.mutatePGP(id, expectedRevision, func(u *User) error {
		if keyring {
			if u.PGPKeyring == nil || (u.PGPKeyring.Version != 1 && u.PGPKeyring.Version != 2) || u.MustChangePassword || !u.UsesDerivedAuth() || strings.TrimSpace(rewrapped) == "" {
				return ErrPGPKeyringUpgradeRequired
			}
		} else if u.PGPKeyring != nil && (rewrapped != "" || (!requireChange && !u.MustChangePassword)) {
			return ErrPGPKeyringUpgradeRequired
		}
		if rewrapped != "" {
			// Only a client-protected identity has an envelope to replace, and
			// silently ignoring a rewrap for an account that does not is how a
			// caller ends up believing the key was re-sealed when it was not.
			if u.PGPProtection() != PGPProtectionClient {
				return ErrNotClientProtected
			}
			u.PGPPrivateKeyWrapped = rewrapped
			u.PGPKeyProtection = PGPProtectionClient
		}
		u.PasswordHash = hash
		u.AuthDerivation = AuthDerivationPBKDF2
		u.LoginSalt = loginSalt
		u.LoginIterations = iterations
		u.MustChangePassword = requireChange
		return nil
	})
}

// MinLoginIterations is the floor on a client-declared PBKDF2 work factor. The
// client chooses it — it does the derivation — so the server bounds it. Without
// a floor a modified or downgraded client could declare 1 iteration and register
// a credential derived at effectively no cost, indistinguishable downstream from
// a proper one.
const MinLoginIterations = 100_000

// MaxLoginIterations is the ceiling, and it exists for the opposite reason to
// the floor.
//
// This value is not a cost the server pays; it is a cost the BROWSER pays, on
// every sign-in, forever, because the credential is pinned to whatever was
// stored here. A client that declares 10^12 does not attack the server — it
// bricks the account, and the account cannot be fixed from the client that can
// no longer sign in to it.
//
// It must equal MAX_ITERATIONS in frontend/src/lib/authSecret.ts, which refuses
// to derive above it. That was the whole bug: the server enforced only the
// floor, so it would happily store a work factor its own client then rejected
// as unsupported, and the two halves of one contract disagreed about which
// credentials were usable. TestLoginIterationCeilingMatchesFrontend pins them
// together.
const MaxLoginIterations = 12_000_000

// validateLoginIterations bounds a client-declared work factor at both ends.
// One function so every write path — SetDerivedAuthAndRewrapPGP, admin.env
// import and SetLoginIterationsForTest — applies the same bounds.
func validateLoginIterations(iterations int) error {
	// loginIterations is below the floor only under SetLoginIterationsForTest.
	if floor := min(MinLoginIterations, loginIterations); iterations < floor {
		return fmt.Errorf("login iterations must be at least %d", floor)
	}
	if iterations > MaxLoginIterations {
		return fmt.Errorf("login iterations must be at most %d", MaxLoginIterations)
	}
	return nil
}

// MinLoginSaltBytes and MaxLoginSaltBytes bound the DECODED salt.
//
// The frontend calls atob() on this value before deriving, so a salt that is
// not valid base64 does not produce a weaker credential — it produces a client
// that throws on sign-in for an account that has no other way in. Both salts
// this server ever issues (newLoginSalt in the browser, syntheticLoginSalt on
// the server) are 16 bytes, so the range is generous in both directions and
// exists to reject shapes, not to second-guess sizes.
const (
	MinLoginSaltBytes = 16
	MaxLoginSaltBytes = 64
)

// validateLoginSalt checks that salt is the base64 the client will try to
// decode, at a length that could plausibly be a salt.
func validateLoginSalt(salt string) error {
	salt = strings.TrimSpace(salt)
	if salt == "" {
		return errors.New("login salt is required for derived auth")
	}
	raw, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return errors.New("login salt must be standard base64")
	}
	if len(raw) < MinLoginSaltBytes || len(raw) > MaxLoginSaltBytes {
		return fmt.Errorf("login salt must decode to between %d and %d bytes", MinLoginSaltBytes, MaxLoginSaltBytes)
	}
	return nil
}

// ErrIncomingEncryptionPending prevents deleting/replacing a key while mail is being
// encrypted to it: an incoming key hold, or a recoverable IMAP replacement that still
// depends on its private material.
var ErrIncomingEncryptionPending = errors.New("incoming mail is being encrypted to this key; try again shortly, or finish or reconcile pending incoming encryption, before deleting or replacing the PGP identity")

func (s *Store) ReserveIncomingEncryption(id, fingerprint string, expectedRevision uint64) (User, error) {
	return s.mutate(id, func(u *User) error {
		if u.PGPRevision != expectedRevision || !strings.EqualFold(u.PGPFingerprint, fingerprint) {
			return ErrPGPRevisionChanged
		}
		if u.IncomingEncryptionPending {
			return errNoChangeNeeded
		}
		u.IncomingEncryptionPending = true
		return nil
	})
}

func (s *Store) ReleaseIncomingEncryption(id string) error {
	_, err := s.mutate(id, func(u *User) error {
		if !u.IncomingEncryptionPending {
			return errNoChangeNeeded
		}
		u.IncomingEncryptionPending = false
		return nil
	})
	return err
}

// RemoveUsers deletes the accounts' records in one write (the multi-tenant org purge,
// tenancy design "Purge" step 5): their password hashes, sealed TOTP secrets, recovery
// codes and PGP keys go with them. Missing IDs are ignored; it returns how many it removed.
func (s *Store) RemoveUsers(ids []string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	err := s.withWriteLock(context.Background(), func() error {
		removed = 0
		f, err := s.readFileUnlocked()
		if err != nil {
			return err
		}
		n := len(f.Users)
		f.Users = slices.DeleteFunc(f.Users, func(u User) bool { return slices.Contains(ids, u.ID) })
		if removed = n - len(f.Users); removed == 0 {
			return nil
		}
		return s.writeFileUnlocked(f)
	})
	return removed, err
}
