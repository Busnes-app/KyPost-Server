package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	_ "modernc.org/sqlite"
)

// SQLite replaces the JSON files this package used to keep.
//
// The old shape was: read the whole file, mutate in memory, re-serialize the
// whole file, fsync it, rename it — under an flock, because the api and daemon
// processes both write. That made MarkProcessed and AddDecision, which run
// once per classified message, rewrite the entire processed set and the entire
// decision history every time. It also needed every reader to re-read from
// disk to see the other process's writes, an invariant that had to be
// remembered at each of a dozen accessors and was twice forgotten.
//
// SQLite removes all of that: writes touch a row, readers see committed data,
// and WAL plus busy_timeout gives real multi-process concurrency instead of a
// hand-rolled advisory lock. fsutil.LockFile is no longer used here.
//
// The driver is modernc.org/sqlite (pure Go, no cgo) — the Docker build has no
// C toolchain in the final stage and cross-compiles, so a cgo driver would
// break the image.
const (
	// busyTimeoutMS is how long a writer waits for another process's write
	// transaction before returning SQLITE_BUSY. The api and daemon contend on
	// the same file; a poll tick classifying a message must not fail because
	// the api happened to be registering a device.
	busyTimeoutMS = 5000
)

// dsn builds the connection string. WAL is what lets a reader proceed while a
// writer holds the write lock, which is the normal state here with two
// processes. foreign_keys is on for correctness even though the current schema
// declares none — a later table that does declare one should not have to
// remember to turn it on.
// _txlock=immediate is load-bearing, not tuning.
//
// database/sql's Begin issues a plain BEGIN, which SQLite starts DEFERRED: the
// transaction opens as a reader and only tries to take the write lock at the
// first write. If another connection already holds it, that upgrade fails with
// SQLITE_BUSY_SNAPSHOT (517) — and busy_timeout deliberately does NOT retry an
// upgrade, because the reader's snapshot may already be stale. The result is a
// hard error under exactly the api-and-daemon contention this store exists to
// survive.
//
// BEGIN IMMEDIATE takes the write lock up front, so contention becomes a wait
// that busy_timeout handles instead of an error. Pinned by
// TestConcurrentPairingCodeConsumedOnce.
func dsn(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	uri := (&url.URL{Scheme: "file", Path: absolute}).String()
	return fmt.Sprintf(
		"%s?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(%d)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)",
		uri, busyTimeoutMS,
	), nil
}

// schema is applied on every open. Every statement is IF NOT EXISTS, so this
// doubles as the migration path for a new table.
const schema = `
CREATE TABLE IF NOT EXISTS backup_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, action TEXT NOT NULL,
 actor TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

-- Message IDs already classified. seen_at is unix seconds rather than RFC3339
-- so Cleanup and ProcessedSince are index range scans instead of a full parse
-- of every row.
CREATE TABLE IF NOT EXISTS processed (
	message_id TEXT PRIMARY KEY,
	seen_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS processed_seen_at ON processed(seen_at);

-- The classification audit log. id preserves append order, which is what
-- Decisions orders by: the JSON version returned the tail of an append-ordered
-- slice, so a row written later with an earlier at_utc still sorted first, and
-- that behaviour is preserved here.
--
-- at_utc is stored verbatim (it is returned to callers as-is) alongside
-- at_unix, which is NULL when at_utc does not parse. Cleanup filters on
-- at_unix IS NOT NULL AND at_unix < cutoff, so an unparseable timestamp
-- survives cleanup exactly as it did before.
CREATE TABLE IF NOT EXISTS decisions (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	message_id TEXT NOT NULL DEFAULT '',
	sender     TEXT NOT NULL DEFAULT '',
	sent_to    TEXT NOT NULL DEFAULT '',
	subject    TEXT NOT NULL DEFAULT '',
	label      TEXT NOT NULL DEFAULT '',
	status     TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '',
	at_utc     TEXT NOT NULL DEFAULT '',
	at_unix    INTEGER
);
CREATE INDEX IF NOT EXISTS decisions_at_unix ON decisions(at_unix);
-- HasDecisionWithStatus runs on the poll path for every message whose
-- processing failed, on every tick it keeps failing. Without this it is a full
-- scan of up to 30 days of audit rows each time.
CREATE INDEX IF NOT EXISTS decisions_message_id ON decisions(message_id);

CREATE TABLE IF NOT EXISTS notifications (
	endpoint   TEXT PRIMARY KEY,
	auth       TEXT NOT NULL DEFAULT '',
	p256dh     TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT '',
	seq        INTEGER NOT NULL
);

-- seq preserves the insertion order ListNativeDevices used to return, since it
-- read back an appended slice.
CREATE TABLE IF NOT EXISTS native_devices (
	device_id     TEXT PRIMARY KEY,
	platform      TEXT NOT NULL DEFAULT '',
	push_token    TEXT NOT NULL DEFAULT '',
	device_name   TEXT NOT NULL DEFAULT '',
	app_version   TEXT NOT NULL DEFAULT '',
	user_agent    TEXT NOT NULL DEFAULT '',
	registered_at TEXT NOT NULL DEFAULT '',
	updated_at    TEXT NOT NULL DEFAULT '',
	user_id       TEXT NOT NULL DEFAULT '',
	mfa_approver  INTEGER NOT NULL DEFAULT 0,
	transport     TEXT NOT NULL DEFAULT '',
	secret_hash   TEXT NOT NULL DEFAULT '',
	seq           INTEGER NOT NULL,
	-- Enrollment columns. New databases get them here; existing ones get them
	-- from additiveColumns below, which is the path that actually matters.
	enrollment_public_key TEXT NOT NULL DEFAULT '',
	enrollment_key_at     TEXT NOT NULL DEFAULT '',
	enrollment_envelope_versions TEXT NOT NULL DEFAULT '[]',
	openpgp TEXT NOT NULL DEFAULT '["v4"]',
	encryption_enrolled   INTEGER NOT NULL DEFAULT 0,
	enrolled_version      INTEGER NOT NULL DEFAULT 0,
	enrolled_generation   INTEGER NOT NULL DEFAULT 0,
	enrolled_fingerprint  TEXT NOT NULL DEFAULT '',
	-- WebPush (RFC 8291) subscription keys, UnifiedPush only. Same story as the
	-- enrollment columns above: additiveColumns is the path that matters.
	p256dh    TEXT NOT NULL DEFAULT '',
	auth      TEXT NOT NULL DEFAULT '',
	-- Hosted SSO session binding and sliding/absolute expiry (unix seconds; empty/0 in single-tenant).
	sso_issuer      TEXT NOT NULL DEFAULT '',
	sso_client_id   TEXT NOT NULL DEFAULT '',
	sso_subject     TEXT NOT NULL DEFAULT '',
	sso_sid         TEXT NOT NULL DEFAULT '',
	sso_issued_at   INTEGER NOT NULL DEFAULT 0,
	expires_at      INTEGER NOT NULL DEFAULT 0,
	hard_expires_at INTEGER NOT NULL DEFAULT 0,
	book_org TEXT NOT NULL DEFAULT '',
	native_signin INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS native_devices_push ON native_devices(push_token, platform);

CREATE TABLE IF NOT EXISTS pull_notifications (
	seq        INTEGER PRIMARY KEY,
	title      TEXT NOT NULL DEFAULT '',
	body       TEXT NOT NULL DEFAULT '',
	data       TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT '',
	-- JSON list of addressed device IDs, '' for every device. Added after the
	-- table shipped: additiveColumns is the path that matters.
	device_ids TEXT NOT NULL DEFAULT ''
);

-- Messages the poller deliberately left unprocessed so a later tick can retry
-- them, and how many ticks have already tried.
--
-- Deferring holds the poll checkpoint below the message (see
-- imapadapter.ClampCheckpoint), so a failure that never clears would hold it
-- forever and re-fetch a growing batch on every tick. This table is what makes
-- the deferral bounded: the poller retires a message once attempts reaches its
-- cap, and deletes the row the moment the message succeeds or is retired.
--
-- first_at is kept alongside last_at because "deferred 40 times" and "deferred
-- since 06:00" answer different operator questions, and the second one is what
-- /api/health reports.
CREATE TABLE IF NOT EXISTS deferrals (
	message_id TEXT PRIMARY KEY,
	attempts   INTEGER NOT NULL DEFAULT 0,
	first_at   INTEGER NOT NULL,
	last_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deferrals_first_at ON deferrals(first_at);

-- The embedding sorter's memory (see internal/sorter). Vectors only: no
-- sender, subject or body text is stored here.
--
-- sorter_predictions is what the sorter said about a recently classified
-- message, so that a later keyword change can be recognised as a correction.
-- check_hash is sha256(sender NUL subject) of the message as the IMAP adapter
-- formats it; a correction must present the same hash, which keeps a reused UID
-- (these rows are not scoped by UIDVALIDITY) from teaching the sorter about the wrong mail.
-- Pruned by Cleanup with the decisions.
CREATE TABLE IF NOT EXISTS sorter_predictions (
	message_id TEXT PRIMARY KEY,
	check_hash TEXT NOT NULL,
	model      TEXT NOT NULL,
	vec        BLOB NOT NULL,
	predicted  TEXT NOT NULL,
	at_unix    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sorter_predictions_at ON sorter_predictions(at_unix);

-- One row per message the user re-labelled away from the sorter's answer: the
-- training data that makes the sorter theirs. Not aged out with the decisions
-- (it is the point of keeping it); bounded per label instead, see
-- MaxSorterCorrectionsPerLabel. model names the embedding that produced vec so
-- a model upgrade ignores incompatible rows instead of mixing vector spaces.
CREATE TABLE IF NOT EXISTS sorter_corrections (
	message_id TEXT PRIMARY KEY,
	label      TEXT NOT NULL,
	model      TEXT NOT NULL,
	vec        BLOB NOT NULL,
	at_unix    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sorter_corrections_label ON sorter_corrections(label, at_unix);

-- Mail frozen for a later send; used only in the install-wide state.db. sealed
-- (the job) and summary (subject, To) are AES-GCM under scheduled-send.key;
-- sealed is NULL once a row is final. See scheduled_sends.go.
CREATE TABLE IF NOT EXISTS scheduled_sends (
	id           TEXT PRIMARY KEY,
	user_id      TEXT NOT NULL,
	mailbox      TEXT NOT NULL,
	send_at      INTEGER NOT NULL,
	status       TEXT NOT NULL,
	reason       TEXT NOT NULL DEFAULT '',
	sealed       BLOB,
	summary      BLOB NOT NULL,
	next_attempt INTEGER NOT NULL DEFAULT 0,
	created_at   INTEGER NOT NULL,
	-- When the row last entered returning; bounds draft-save retries.
	returning_since INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS scheduled_sends_due ON scheduled_sends(status, send_at);
CREATE INDEX IF NOT EXISTS scheduled_sends_user ON scheduled_sends(user_id, status);

-- Sends charged to each user's quota over the last day; used only in the
-- install-wide state.db. See send_ledger.go.
CREATE TABLE IF NOT EXISTS send_ledger (
	id         TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL,
	at         INTEGER NOT NULL,
	recipients INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS send_ledger_user ON send_ledger(user_id, at);

-- SES bounce and complaint feedback; used only in the install-wide state.db.
-- See ses_feedback.go.
CREATE TABLE IF NOT EXISTS ses_messages (
	message_id   TEXT PRIMARY KEY,
	user_id      TEXT NOT NULL,
	org_id       TEXT NOT NULL DEFAULT '',
	at           INTEGER NOT NULL,
	recipients   INTEGER NOT NULL,
	-- 0 once a staff lift restarts that breaker's rates: account, org, cell
	counted      INTEGER NOT NULL DEFAULT 1,
	org_counted  INTEGER NOT NULL DEFAULT 1,
	cell_counted INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ses_messages_user ON ses_messages(user_id, at);
CREATE INDEX IF NOT EXISTS ses_messages_org ON ses_messages(org_id, at);
CREATE INDEX IF NOT EXISTS ses_messages_at ON ses_messages(at);
CREATE TABLE IF NOT EXISTS ses_events (
	id         TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL,
	message_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	address    TEXT NOT NULL DEFAULT '', -- lowercased; counts distinct complainants
	at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ses_events_message ON ses_events(message_id);
CREATE INDEX IF NOT EXISTS ses_events_user ON ses_events(user_id, at);
CREATE INDEX IF NOT EXISTS ses_events_at ON ses_events(at);
CREATE TABLE IF NOT EXISTS ses_suppressions (
	user_id TEXT NOT NULL,
	address TEXT NOT NULL,
	reason  TEXT NOT NULL,
	at      INTEGER NOT NULL,
	PRIMARY KEY (user_id, address)
);
CREATE TABLE IF NOT EXISTS ses_pending (
	id         TEXT PRIMARY KEY,
	message_id TEXT NOT NULL,
	kind       TEXT NOT NULL,
	address    TEXT NOT NULL,
	at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ses_pending_message ON ses_pending(message_id);
CREATE INDEX IF NOT EXISTS ses_pending_at ON ses_pending(at);
CREATE INDEX IF NOT EXISTS ses_suppressions_at ON ses_suppressions(at);
CREATE TABLE IF NOT EXISTS ses_pauses (
	user_id   TEXT PRIMARY KEY, -- an account, org:<id>, domain:<name> or cell
	paused    INTEGER NOT NULL,
	at        INTEGER NOT NULL,
	lifted_at INTEGER NOT NULL,
	lifts     INTEGER NOT NULL DEFAULT 0,
	reason    TEXT NOT NULL,
	lifted_by TEXT NOT NULL
);

-- Snoozed mail, keyed by RFC 5322 Message-ID because a move renumbers an IMAP
-- UID. woken_at=0 means still snoozed; once woken, inbox_id is the message's
-- id in INBOX and the row pins it to the top of the inbox. See snoozes.go.
CREATE TABLE IF NOT EXISTS snoozes (
	message_id TEXT PRIMARY KEY,
	wake_at    INTEGER NOT NULL,
	inbox_id   TEXT NOT NULL DEFAULT '',
	woken_at   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS snoozes_wake ON snoozes(woken_at, wake_at);

-- AI agent tokens for /mcp; used only in the install-wide state.db. hash is
-- users.HashDeviceSecret of the token's secret, never the secret itself.
-- last_used_at=0 means never used. See agent_tokens.go.
CREATE TABLE IF NOT EXISTS agent_tokens (
	id           TEXT PRIMARY KEY,
	user_id      TEXT NOT NULL,
	label        TEXT NOT NULL,
	hash         TEXT NOT NULL,
	scope        TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER NOT NULL DEFAULT 0,
	expires_at   INTEGER NOT NULL DEFAULT 0,
	credential_generation INTEGER NOT NULL DEFAULT 0,
	pairing_id   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS agent_tokens_user ON agent_tokens(user_id);

-- KyCalendar sealed sends (calendar_sealed.go): the client's random message ID, its user, the
-- native outbox job that carries it (mailbox '' for an IMAP send, which keeps nothing) and
-- the payload's expiry in Unix seconds. No content. Deduplicates until expires_at, then the
-- sweeper ends and compacts the job and deletes the row. Version 2 has more columns
-- (additiveColumns) and keeps the end for 30 days.
CREATE TABLE IF NOT EXISTS calendar_sealed_sends (
	message_id TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL,
	mailbox    TEXT NOT NULL,
	job        TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS calendar_sealed_sends_expiry ON calendar_sealed_sends(expires_at);
-- The limits of calendar mail to guests outside Krotri (calendar_limits.go): a guest's open
-- invitations, and what was counted in the last 24 hours. event and address are keyed hashes.
CREATE TABLE IF NOT EXISTS calendar_open_invites (
	event   TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	org     TEXT NOT NULL,
	address TEXT NOT NULL,
	repeats INTEGER NOT NULL,
	ends    INTEGER NOT NULL,
	reached INTEGER NOT NULL,
	changes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS calendar_open_invites_user ON calendar_open_invites(user_id);
CREATE INDEX IF NOT EXISTS calendar_open_invites_ends ON calendar_open_invites(ends);
CREATE TABLE IF NOT EXISTS calendar_invite_counts (
	id      TEXT PRIMARY KEY,
	kind    TEXT NOT NULL,
	event   TEXT NOT NULL,
	user_id TEXT NOT NULL,
	org     TEXT NOT NULL,
	address TEXT NOT NULL,
	at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS calendar_invite_counts_at ON calendar_invite_counts(at);
-- Out-of-office replies: one row per original message answered (key is a
-- hash of the mailbox and Message-ID) and per sender last answered. See
-- out_of_office.go.
CREATE TABLE IF NOT EXISTS ooo_messages (
	message_key TEXT PRIMARY KEY,
	at          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ooo_senders (
	sender TEXT PRIMARY KEY,
	period TEXT NOT NULL,
	at     INTEGER NOT NULL
);

-- What PostgreSQL replicas share beyond the data (coordination.go). Written only
-- in the global state.db and only on PostgreSQL; SQLite keeps this in memory.
-- Times are database milliseconds.
CREATE TABLE IF NOT EXISTS security_windows (key TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS security_windows_expiry ON security_windows(expires_at);
CREATE TABLE IF NOT EXISTS spent_challenges (salt TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS spent_challenges_expiry ON spent_challenges(expires_at);
CREATE TABLE IF NOT EXISTS replay_ids (id TEXT PRIMARY KEY, attempt TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS replay_ids_expiry ON replay_ids(expires_at);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash  TEXT PRIMARY KEY,
	user_id     TEXT NOT NULL,
	sso_subject TEXT NOT NULL DEFAULT '',
	data        TEXT NOT NULL,
	expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS session_revocations (user_id TEXT PRIMARY KEY, gen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS auth_challenges (
	key        TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL DEFAULT '',
	data       BLOB NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_challenges_expiry ON auth_challenges(expires_at);
CREATE TABLE IF NOT EXISTS import_jobs (
	user_id     TEXT PRIMARY KEY,
	instance_id TEXT NOT NULL,
	data        TEXT NOT NULL,
	active      INTEGER NOT NULL DEFAULT 0,
	cancel      INTEGER NOT NULL DEFAULT 0,
	updated_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS replica_instances (
	instance_id TEXT PRIMARY KEY,
	boot_id     TEXT NOT NULL,
	volume_id   TEXT NOT NULL,
	role        TEXT NOT NULL,
	started_at  INTEGER NOT NULL
);
-- Pending unauthenticated native Android OIDC + keyring_pk flows (18 min TTL, root state.db).
-- Stores only SHA-256(keyring_pk); the prefix_* columns are written empty (kept for rolling deploys).
CREATE TABLE IF NOT EXISTS sso_native_flows (
	state           TEXT PRIMARY KEY,
	nonce           TEXT NOT NULL,
	code_challenge  TEXT NOT NULL,
	keyring_pk_hash TEXT NOT NULL,
	redirect_uri    TEXT NOT NULL,
	prefix_leaf     TEXT NOT NULL,
	prefix_mid      TEXT NOT NULL,
	prefix_agg      TEXT NOT NULL,
	created_at      INTEGER NOT NULL,
	expires_at      INTEGER NOT NULL
);
DROP INDEX IF EXISTS sso_native_flows_leaf;
DROP INDEX IF EXISTS sso_native_flows_mid;
DROP INDEX IF EXISTS sso_native_flows_agg;
UPDATE sso_native_flows SET prefix_leaf = '', prefix_mid = '', prefix_agg = '' WHERE prefix_leaf <> '' OR prefix_mid <> '' OR prefix_agg <> '';
-- An older replica still writing a prefix during a rolling deploy fails instead (its start
-- answers an error; its eviction rolls back with the insert).
CREATE TRIGGER IF NOT EXISTS sso_native_flows_no_prefix_insert BEFORE INSERT ON sso_native_flows
WHEN NEW.prefix_leaf <> '' OR NEW.prefix_mid <> '' OR NEW.prefix_agg <> ''
BEGIN SELECT RAISE(ABORT, 'sso_native_flows stores no address prefix'); END;
CREATE TRIGGER IF NOT EXISTS sso_native_flows_no_prefix_update BEFORE UPDATE ON sso_native_flows
WHEN NEW.prefix_leaf <> '' OR NEW.prefix_mid <> '' OR NEW.prefix_agg <> ''
BEGIN SELECT RAISE(ABORT, 'sso_native_flows stores no address prefix'); END;
CREATE INDEX IF NOT EXISTS sso_native_flows_expiry ON sso_native_flows(expires_at);
-- 100-day revocation tombstones for removed native devices (root state.db), keeping
-- per-user native_devices live-only while allowing verified secret checks to return device_revoked.
CREATE TABLE IF NOT EXISTS revoked_native_devices (
	device_id   TEXT PRIMARY KEY,
	user_id     TEXT NOT NULL,
	secret_hash TEXT NOT NULL,
	revoked_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	row_live    INTEGER NOT NULL DEFAULT 0,
	sign_in_again INTEGER NOT NULL DEFAULT 0,
	sso_sid     TEXT NOT NULL DEFAULT '',
	sso_issued_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS revoked_native_devices_user ON revoked_native_devices(user_id);
CREATE INDEX IF NOT EXISTS revoked_native_devices_expiry ON revoked_native_devices(expires_at);
` + sqliteExternalCellSchema + newDomainSchema + directFeedbackSchema + domainMessagesSchema + reportsSchema

func openDB(ctx context.Context, path, existingSource string) (*sql.DB, error) {
	pg := dbbackend.Postgres()
	if existingSource != "" {
		var err error
		if pg, err = dbbackend.Held(path); err != nil {
			return nil, fmt.Errorf("open state db: %w", err)
		}
	}
	if !pg {
		return openSQLiteDB(path, existingSource)
	}
	db, err := dbbackend.Open(path, dbbackend.Options{Kind: Kind, DDL: pgSchema, Create: existingSource == "", Context: ctx})
	if err != nil {
		if errors.Is(err, dbbackend.ErrNotFound) {
			return nil, fmt.Errorf("existing native state unavailable; restore acknowledged storage: %w", err)
		}
		return nil, fmt.Errorf("open state db: %w", err)
	}
	if existingSource != "" {
		var source string
		if err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='mail_source'").Scan(&source); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("existing native state unavailable; restore acknowledged storage: %w", err)
		}
		if source != existingSource {
			_ = db.Close()
			return nil, ErrMailSource
		}
	}
	return db, nil
}

func openSQLiteDB(path, existingSource string) (*sql.DB, error) {
	uri, err := dsn(path)
	if err != nil {
		return nil, err
	}
	if existingSource != "" {
		uri = strings.Replace(uri, "_pragma=journal_mode(WAL)&", "", 1) + "&mode=rw"
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, fmt.Errorf("open state db: %w", err)
	}
	// One connection. SQLite serializes writers anyway, and a single conn
	// removes any chance of two pooled connections interleaving inside what a
	// caller believes is one transaction.
	db.SetMaxOpenConns(1)
	if existingSource != "" {
		var source string
		if err := db.QueryRow("SELECT value FROM meta WHERE key='mail_source'").Scan(&source); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("existing native state unavailable; restore acknowledged storage: %w", err)
		}
		if source != existingSource {
			_ = db.Close()
			return nil, ErrMailSource
		}
		if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply state schema: %w", err)
	}
	if err := applyAdditiveColumns(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Asked first: an UPDATE takes the write lock even when it changes nothing.
	var kept bool
	err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM native_devices WHERE user_agent <> '') OR EXISTS(SELECT 1 FROM notifications WHERE user_agent <> '')`).Scan(&kept)
	if err == nil && kept {
		_, err = db.Exec(purgeUserAgents)
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("empty stored user agents: %w", err)
	}
	return db, nil
}

// additiveColumns are columns added to a table after that table shipped.
//
// The schema const is CREATE TABLE IF NOT EXISTS, which makes it a migration
// path for a whole new TABLE and for nothing else: an existing install already
// has native_devices, so the IF NOT EXISTS fires, the new columns are never
// created, and every query naming them fails with "no such column" — which on
// this table means mail sync, contacts sync, App Pull and push MFA all break at
// once on upgrade. Columns therefore have to be added separately, here.
//
// SQLite has no ADD COLUMN IF NOT EXISTS, so each is applied only when
// pragma_table_info shows it missing. Every column must carry a non-NULL
// DEFAULT: SQLite rejects adding a NOT NULL column without one, and the default
// is also what an existing row decodes as — "" and 0 mean "not enrolled", which
// is the truth for a device paired before enrollment existed.
var additiveColumns = []struct{ table, column, ddl string }{
	// 1 while the revoked device's row may still exist; quota eviction skips such tombstones.
	{"revoked_native_devices", "row_live", "INTEGER NOT NULL DEFAULT 0"},
	// 1 when only the sign-in ended, not the person's access (RevokedNativeDevice.SignInAgain).
	{"revoked_native_devices", "sign_in_again", "INTEGER NOT NULL DEFAULT 0"},
	// "" is a device without a sign-in, or a tombstone from before this was kept.
	{"revoked_native_devices", "sso_sid", "TEXT NOT NULL DEFAULT ''"},
	{"revoked_native_devices", "sso_issued_at", "INTEGER NOT NULL DEFAULT 0"},
	{"native_devices", "enrollment_public_key", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "enrollment_key_at", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "enrollment_envelope_versions", "TEXT NOT NULL DEFAULT '[]'"},
	{"native_devices", "openpgp", `TEXT NOT NULL DEFAULT '["v4"]'`},
	{"native_devices", "encryption_enrolled", "INTEGER NOT NULL DEFAULT 0"},
	// What the device last acknowledged holding. 0 and "" are the truth for a
	// device that acknowledged only the legacy boolean, or nothing.
	{"native_devices", "enrolled_version", "INTEGER NOT NULL DEFAULT 0"},
	{"native_devices", "enrolled_generation", "INTEGER NOT NULL DEFAULT 0"},
	{"native_devices", "enrolled_fingerprint", "TEXT NOT NULL DEFAULT ''"},
	// A UnifiedPush device paired before the WebPush key exchange existed
	// decodes as "" — which is the truth: it sent no keys, so it keeps
	// receiving the unencrypted payload its client build can read.
	{"native_devices", "p256dh", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "auth", "TEXT NOT NULL DEFAULT ''"},
	{"notifications", "sso_issuer", "TEXT NOT NULL DEFAULT ''"},
	{"notifications", "sso_client_id", "TEXT NOT NULL DEFAULT ''"},
	{"notifications", "sso_subject", "TEXT NOT NULL DEFAULT ''"},
	{"notifications", "sso_sid", "TEXT NOT NULL DEFAULT ''"},
	{"notifications", "sso_issued_at", "INTEGER NOT NULL DEFAULT 0"},
	{"notifications", "session_mark", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "sso_issuer", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "sso_client_id", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "sso_subject", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "sso_sid", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "sso_issued_at", "INTEGER NOT NULL DEFAULT 0"},
	{"native_devices", "expires_at", "INTEGER NOT NULL DEFAULT 0"},
	{"native_devices", "book_org", "TEXT NOT NULL DEFAULT ''"},
	{"native_devices", "hard_expires_at", "INTEGER NOT NULL DEFAULT 0"},
	// 0 counts as an ordinary paired phone (NativeSignInKeys).
	{"native_devices", "native_signin", "INTEGER NOT NULL DEFAULT 0"},
	// A notification queued before recipients were recorded decodes as "",
	// addressed to every device, which is what the queue meant at the time.
	{"pull_notifications", "device_ids", "TEXT NOT NULL DEFAULT ''"},
	// The replica instance that claimed a sending or drafting row; "" is a SQLite process.
	{"scheduled_sends", "claimant", "TEXT NOT NULL DEFAULT ''"},
	{"ses_events", "complaint_principal", "TEXT"},
	// Version 2 of KyCalendar's sealed send (CalendarSend); event '' is a row of version 1.
	{"calendar_sealed_sends", "event", "TEXT NOT NULL DEFAULT ''"},
	{"calendar_sealed_sends", "state", "TEXT NOT NULL DEFAULT ''"},
	{"calendar_sealed_sends", "code", "TEXT NOT NULL DEFAULT ''"},
	{"calendar_sealed_sends", "queued", "INTEGER NOT NULL DEFAULT 0"},
	{"calendar_sealed_sends", "claimed_at", "INTEGER NOT NULL DEFAULT 0"},
	{"calendar_sealed_sends", "busy_since", "INTEGER NOT NULL DEFAULT 0"},
	{"calendar_sealed_sends", "arrival", "INTEGER NOT NULL DEFAULT 0"},
	{"calendar_sealed_sends", "kind", "TEXT NOT NULL DEFAULT ''"},
	{"spam_report_intents", "move_next_attempt_at", "BIGINT NOT NULL DEFAULT 0"},
	{"spam_report_cancel_fences", "move_next_attempt_at", "BIGINT NOT NULL DEFAULT 0"},
	{"send_ledger", "external_recipients", "INTEGER NOT NULL DEFAULT 0"},
	// How often the claim was taken up again; one from before counts as never.
	{"calendar_sealed_sends", "generation", "INTEGER NOT NULL DEFAULT 0"},
	{"agent_tokens", "expires_at", "INTEGER NOT NULL DEFAULT 0"},
	// A token created before generations existed decodes as 0, as does its account.
	{"agent_tokens", "credential_generation", "INTEGER NOT NULL DEFAULT 0"},
	// "" is a token from before this was recorded; see AgentToken.PairingID.
	{"agent_tokens", "pairing_id", "TEXT NOT NULL DEFAULT ''"},
}

func applyAdditiveColumns(db *sql.DB) error {
	// One transaction around probe-and-add, because the api and daemon
	// processes both open every state.db at startup.
	//
	// Probing with pragma_table_info and then ALTERing in a separate implicit
	// transaction is a check-then-act across processes: on the first boot after
	// an upgrade both see the column missing, one adds it, and the other fails
	// with "duplicate column name". That is a SQL LOGIC error, not SQLITE_BUSY,
	// so neither busy_timeout nor _txlock=immediate helps — it propagates out of
	// state.New to log.Fatal and takes the losing process down. supervisord
	// restarts it and the retry succeeds, so it self-heals, but a startup crash
	// per install is avoidable for one Begin.
	//
	// dsn() sets _txlock=immediate, so this Begin takes the write lock up front;
	// the second process then blocks on it and afterwards reads a pragma that
	// already shows the column present.
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin additive column migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, c := range additiveColumns {
		var n int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`,
			c.table, c.column).Scan(&n); err != nil {
			return fmt.Errorf("inspect %s.%s: %w", c.table, c.column, err)
		}
		if n > 0 {
			continue
		}
		// Table and column names are constants in this file, never user input.
		if _, err := tx.Exec(fmt.Sprintf(
			`ALTER TABLE %s ADD COLUMN %s %s`, c.table, c.column, c.ddl)); err != nil {
			return fmt.Errorf("add column %s.%s: %w", c.table, c.column, err)
		}
	}
	return tx.Commit()
}

// metaString reads a meta key, returning "" when absent.
func metaString(q queryer, key string) (string, error) {
	var v string
	err := q.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

func setMeta(e execer, key, value string) error {
	_, err := e.Exec(
		`INSERT INTO meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// within is a database whose statements belong to ctx, for the helpers above.
type within struct {
	ctx context.Context
	db  *sql.DB
}

func (w within) QueryRow(query string, args ...any) *sql.Row {
	return w.db.QueryRowContext(w.ctx, query, args...)
}

func (w within) Exec(query string, args ...any) (sql.Result, error) {
	return w.db.ExecContext(w.ctx, query, args...)
}

// queryer/execer let the helpers above run against either the *sql.DB or an
// open *sql.Tx, so a mutation and its reads stay in one transaction.
type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

const (
	metaCheckpoint          = "checkpoint"
	metaSubscriberID        = "subscriber_id"
	metaSubscriberRotatedAt = "subscriber_rotated_at"
	metaDeliveryMode        = "native_delivery_mode"
	metaPullSeq             = "pull_seq"
	metaAICreditsExhausted  = "ai_credits_exhausted"
	metaAICreditsAt         = "ai_credits_exhausted_at"
	metaOllamaNotified      = "ollama_update_notified_version"
	metaServerNotified      = "server_update_notified_version"
	// Poll observability. The health check watches IMAP reachability, not the
	// poller, so a daemon that has stopped ticking looks identical to a healthy
	// one from /api/health — these are what tell the two apart.
	metaLastPollTick        = "last_poll_tick"
	metaCheckpointHeldSince = "checkpoint_held_since"
	metaLastCleanup         = "last_cleanup_at"
	// The daemon's own subsystem health, written here because the API process
	// cannot see the daemon process's in-memory health.Service. See
	// health/daemon.go.
	metaDaemonHealth = "daemon_health"
	// How many message bodies the last hourly check found lost (api/body_sweep.go).
	metaLostBodies = "lost_bodies"
	// Bumped in the same transaction as every change to sorter_corrections, so
	// the daemon retrains a user's sorter only when the API process (or it) has
	// actually recorded something new.
	metaSorterGeneration = "sorter_generation"
	metaMailSource       = "mail_source"
)

// OpenReadOnly inspects an existing bootstrapped database without migrations,
// imports, metadata writes or creating instance storage. SQLite may maintain
// existing live WAL shared-memory companions, as for other advisory inspectors.
//
// A caller that may hold a fence passes its context: the reads keep the holder's place in the
// queue for connections. The end of that context does not stop them.
func OpenReadOnly(baseDir string, holder ...context.Context) (*Store, error) {
	ctx := context.Background()
	if len(holder) > 0 {
		ctx = dbbackend.SameTurn(holder[0])
	}
	return OpenReadOnlyContext(ctx, baseDir)
}

// unread keeps why a read didn't answer when the wait ran out, which says nothing about the state.
func unread(text string, err error) error {
	for _, cause := range []error{dbbackend.ErrPoolWait, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, cause) {
			return fmt.Errorf("%s: %w", text, cause)
		}
	}
	return errors.New(text)
}

// OpenReadOnlyContext is OpenReadOnly whose reads end with ctx, for a caller that others wait for.
func OpenReadOnlyContext(ctx context.Context, baseDir string) (*Store, error) {
	if s, shared, err := openTenant(ctx, baseDir, false); err != nil {
		return nil, unread("existing instance state unavailable", err)
	} else if shared {
		return s, nil
	}
	path := filepath.Join(baseDir, "state.db")
	var db *sql.DB
	var err error
	pg, err := dbbackend.Held(path)
	if err != nil {
		return nil, unread("existing instance state unavailable", err)
	}
	if pg {
		if db, err = dbbackend.Open(path, dbbackend.Options{Kind: Kind, ReadOnly: true, Context: ctx}); err != nil {
			return nil, unread("existing instance state unavailable", err)
		}
	} else {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("existing instance state unavailable")
		}
		uri := (&url.URL{Scheme: "file", Path: path}).String() + "?mode=ro&_pragma=query_only(ON)&_pragma=busy_timeout(5000)"
		if db, err = sql.Open("sqlite", uri); err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
	}
	var source string
	if err = db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='mail_source'").Scan(&source); err == nil {
		rows, e := db.QueryContext(ctx, "SELECT id,action FROM backup_audit LIMIT 0")
		err = e
		if rows != nil {
			_ = rows.Close()
		}
	}
	if err != nil || source == "" {
		_ = db.Close()
		return nil, unread("existing bootstrapped state schema unavailable", err)
	}
	return &Store{baseDir: baseDir, db: db}, nil
}
