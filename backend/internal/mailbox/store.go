// Package mailbox owns permanent raw mail and transactional delivery receipts.
// Runtime native access requires explicit mode and current ownership admission.
package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	_ "modernc.org/sqlite"
)

var (
	ErrOwner    = errors.New("mailbox owner differs from durable identity; reconcile provisioning")
	ErrConflict = errors.New("mailbox delivery receipt conflict; retain the holding copy and investigate")
	ErrCapacity = errors.New("mailbox capacity reached; preserve holding mail and review live-byte and retained-record limits before retry")
	ErrNotFound = errors.New("mailbox message or folder not found")
	ErrCursor   = errors.New("mailbox cursor outside durable history; perform a full resynchronization")
)

type Owner struct{ Issuer, Subject, Mailbox string }
type Limits struct {
	MessageBytes, PayloadBytes int64
	Records                    int
}

// checkReserve refuses growth of n bytes that would cut into the drive
// reserve, allowing for SQLite's WAL copy, indexes and pages (twice the bytes
// plus 1 MiB). Exempt paths pass exempt: their bytes are already accounted.
// Exact replays and idempotent re-commits return before reaching it.
func (s *Store) checkReserve(n int64, exempt bool) error {
	if exempt || s.postgres { // shared_v2 stores are postgres too
		return nil // on Postgres storage lives in the DB and object store, not s.dir
	}
	if err := fsutil.CheckDriveReserve(s.dir, 2*n+1<<20); err != nil {
		return fmt.Errorf("%w: %w", ErrCapacity, err)
	}
	return nil
}

// DefaultQuotaBytes is the native mailbox quota when the operator sets none.
const DefaultQuotaBytes = 5 << 30

// NativeLimits is every native mailbox's profile: a 25 MiB message, the
// deployment's quota and 1,000,000 retained records (tombstones included).
func NativeLimits(quota int64) Limits {
	return Limits{MessageBytes: mailmsg.MaxInboundMessageBytes, PayloadBytes: quota, Records: 1_000_000}
}

func (l Limits) valid() bool {
	return l.MessageBytes > 0 && l.MessageBytes <= mailmsg.MaxInboundMessageBytes && l.PayloadBytes >= l.MessageBytes && l.Records > 0
}

// Usage is a mailbox's live payload bytes and retained records, the two
// counters its limits are checked against.
type Usage struct{ Bytes, Records int64 }

// Fits reports whether one more message of size bytes fits under limits.
// A quota lowered below the usage refuses new mail and keeps what is stored.
func (u Usage) Fits(limits Limits, size int64) bool {
	return u.Records < int64(limits.Records) && size <= limits.PayloadBytes-u.Bytes
}

// Recipient records the frozen envelope binding, including its routing generation.
type Recipient struct {
	Address    string
	Generation int64
}
type Receipt struct {
	Gateway, Delivery, Sender string
	Recipients                []Recipient
	CopyID                    string `json:"-"`
	// CopyDigest is the gateway's original digest. Without CopyID it is
	// used only to match an existing legacy receipt.
	CopyDigest string `json:"-"`
	// Folder is INBOX when empty, or Junk. It is not part of the receipt
	// identity: an exact replay returns the original wherever it was filed.
	Folder string `json:"-"`
	// CalendarLooked says that the receiving process searched the mail for its calendar part. The
	// stored message keeps that as a mark (imapadapter.CalendarLooked).
	CalendarLooked bool `json:"-"`
}
type Message struct {
	ID                                          int64
	Folder, Sender, Subject, To, CC, BCC, AtUTC string
	Seen, Starred, Draft                        bool
	Labels                                      []string
	// Size is the stored raw message's length in bytes.
	Size int64
	// PGP is set on the shared_v2 layout when the stored bytes are
	// OpenPGP-encrypted, so search skips them before fetching (always false on
	// per-user databases, which read the body to find out).
	PGP bool
}
type Change struct {
	Revision, ID int64
	Folder       string
	Removed      bool
}
type Store struct {
	db                  *sql.DB
	owner               Owner
	limits              Limits
	dir                 string
	namespace           string
	referenceGeneration string
	postgres            bool
	table               bool
	objects             *vol.Object // nil in single mode: every body stays in raw
	bodyPrefix          string
	shared              *dbbackend.Scope // non-nil: the shared_v2 kypost_mail layout (shared.go)
}

const schema = `
CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK(id=1), issuer TEXT NOT NULL, subject TEXT NOT NULL, mailbox TEXT NOT NULL, message_bytes INTEGER NOT NULL, payload_bytes INTEGER NOT NULL, records INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS namespace (id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incoming_replacements (source_id INTEGER PRIMARY KEY REFERENCES messages(id), marker TEXT NOT NULL UNIQUE, source_hash TEXT NOT NULL, ciphertext_hash TEXT NOT NULL, replacement_id INTEGER NOT NULL UNIQUE REFERENCES messages(id));
CREATE TABLE IF NOT EXISTS folders (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS labels (name TEXT PRIMARY KEY COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, folder TEXT NOT NULL REFERENCES folders(name), raw BLOB, digest TEXT NOT NULL, sender TEXT NOT NULL, subject TEXT NOT NULL, sent_to TEXT NOT NULL, cc TEXT NOT NULL, bcc TEXT NOT NULL, at_utc TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0, starred INTEGER NOT NULL DEFAULT 0, draft INTEGER NOT NULL DEFAULT 0, labels TEXT NOT NULL DEFAULT '[]', copy_id TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS message_folder_ids ON messages(folder,id) WHERE raw IS NOT NULL;
CREATE INDEX IF NOT EXISTS message_folder_digests ON messages(folder,digest) WHERE raw IS NOT NULL;
CREATE TABLE IF NOT EXISTS shared_reads (member TEXT NOT NULL, message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE, PRIMARY KEY(member,message_id));
CREATE INDEX IF NOT EXISTS shared_reads_message ON shared_reads(message_id);
CREATE TABLE IF NOT EXISTS imported (message_id INTEGER PRIMARY KEY REFERENCES messages(id));
CREATE TABLE IF NOT EXISTS import_verdicts (message_id INTEGER PRIMARY KEY REFERENCES messages(id), label TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS receipts (gateway TEXT NOT NULL, delivery TEXT NOT NULL, envelope TEXT NOT NULL, digest TEXT NOT NULL, message_id INTEGER NOT NULL REFERENCES messages(id), PRIMARY KEY(gateway,delivery));
CREATE INDEX IF NOT EXISTS receipts_message_id ON receipts(message_id);
CREATE TABLE IF NOT EXISTS changes (revision INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, folder TEXT NOT NULL, removed INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS changes_message_rev ON changes(message_id,revision);
CREATE TABLE IF NOT EXISTS usage (id INTEGER PRIMARY KEY CHECK(id=1), records INTEGER NOT NULL, payload_bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY, ciphertext BLOB NOT NULL, sent_bytes INTEGER NOT NULL, sent_reserved INTEGER NOT NULL, sent_id INTEGER REFERENCES messages(id), created_at INTEGER NOT NULL DEFAULT (unixepoch()));
CREATE TABLE IF NOT EXISTS outbox_independent (job TEXT PRIMARY KEY REFERENCES outbox(id));
CREATE TABLE IF NOT EXISTS outbox_deliveries (job TEXT NOT NULL REFERENCES outbox(id), sequence INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('queued','submitting','accepted','retryable','failed','uncertain','quarantined')), claim TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(job,sequence));
CREATE TRIGGER IF NOT EXISTS outbox_insert AFTER INSERT ON outbox BEGIN UPDATE usage SET records=records+1+NEW.sent_reserved,payload_bytes=payload_bytes+length(NEW.ciphertext)+NEW.sent_bytes WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS outbox_update AFTER UPDATE ON outbox BEGIN UPDATE usage SET records=records+NEW.sent_reserved-OLD.sent_reserved,payload_bytes=payload_bytes+length(NEW.ciphertext)-length(OLD.ciphertext)+NEW.sent_bytes-OLD.sent_bytes WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS outbox_delivery_insert AFTER INSERT ON outbox_deliveries BEGIN UPDATE usage SET records=records+1 WHERE id=1; END;

CREATE TRIGGER IF NOT EXISTS mailbox_insert AFTER INSERT ON messages BEGIN UPDATE usage SET records=records+1,payload_bytes=payload_bytes+coalesce(length(NEW.raw),0) WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS mailbox_raw_update AFTER UPDATE OF raw ON messages BEGIN UPDATE usage SET payload_bytes=payload_bytes-coalesce(length(OLD.raw),0)+coalesce(length(NEW.raw),0) WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS mailbox_delete AFTER DELETE ON messages BEGIN UPDATE usage SET records=records-1,payload_bytes=payload_bytes-coalesce(length(OLD.raw),0) WHERE id=1; END;
CREATE TABLE IF NOT EXISTS bodies (message_id INTEGER PRIMARY KEY REFERENCES messages(id), object TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, sha256 BLOB NOT NULL, missing_since INTEGER NOT NULL DEFAULT 0, missing_tries INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS body_tombstones (object TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS body_orphans (object TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS body_insert AFTER INSERT ON bodies BEGIN UPDATE usage SET payload_bytes=payload_bytes+NEW.size WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS body_update AFTER UPDATE OF size ON bodies BEGIN UPDATE usage SET payload_bytes=payload_bytes-OLD.size+NEW.size WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS body_delete AFTER DELETE ON bodies BEGIN UPDATE usage SET payload_bytes=payload_bytes-OLD.size WHERE id=1; END;
` + outboxFeedbackSchema + junkSchema

func Open(dir string, owner Owner, limits Limits) (*Store, error) {
	return placed(open(context.Background(), dir, owner, limits, "", dbbackend.Postgres()))
}

// placed attaches the multi start's object storage to a runtime store.
func placed(s *Store, err error) (*Store, error) {
	if err == nil {
		if err = s.placeBodies(); err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	return s, err
}

// openSQLiteStore is Open on SQLite whatever the backend: the copies' SQLite form.
func openSQLiteStore(dir string, owner Owner, limits Limits, source string) (*Store, error) {
	return open(context.Background(), dir, owner, limits, source, false)
}

// OpenExisting refuses missing or differently bound databases before migrations.
// Runtime callers supply the acknowledged source, never a guessed namespace.
// Serving shared_v2 it opens the owner's rows; dir then names nothing.
func OpenExisting(dir string, owner Owner, limits Limits, source string) (*Store, error) {
	return OpenExistingContext(context.Background(), dir, owner, limits, source)
}

// OpenExistingContext is OpenExisting for a caller that holds a fence: it reads
// a table-backed mailbox within ctx, and an upgrade it finds missing keeps ctx's turn. The store does not keep ctx.
func OpenExistingContext(ctx context.Context, dir string, owner Owner, limits Limits, source string) (*Store, error) {
	if !strings.HasPrefix(source, "native:") {
		return nil, ErrPreparation
	}
	pg, err := dbbackend.Held(filepath.Join(dir, "mailbox.db"))
	if err != nil {
		return nil, err
	}
	if pg {
		if s, shared, err := openOwnerShared(ctx, owner, limits, source); shared || err != nil {
			return s, err
		}
	}
	return placed(open(ctx, dir, owner, limits, source, pg))
}

func open(ctx context.Context, dir string, owner Owner, limits Limits, source string, pg bool) (*Store, error) {
	if !validText(owner.Issuer, 2048) || !validText(owner.Subject, 512) || !fsutil.SafePathComponent(owner.Mailbox) || !limits.valid() {
		return nil, errors.New("invalid mailbox identity or limits")
	}
	table := pg && vol.OpenDocument(filepath.Join(dir, preparationFile)).IsTable()
	if !table {
		if source == "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
		}
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("mailbox directory must be owner-only")
		}
	}
	path, err := filepath.Abs(filepath.Join(dir, "mailbox.db"))
	if err != nil {
		return nil, err
	}
	var db *sql.DB
	if pg {
		if db, err = dbbackend.Open(path, dbbackend.Options{Kind: Kind, DDL: pgSchema, Create: source == "", Context: ctx}); err != nil {
			if errors.Is(err, dbbackend.ErrNotFound) {
				return nil, ErrPreparation
			}
			return nil, err
		}
	} else {
		u := url.URL{Scheme: "file", Path: path}
		query := "?_txlock=immediate&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=secure_delete(ON)"
		if source != "" {
			query += "&mode=rw"
		} else {
			query += "&_pragma=journal_mode(WAL)"
		}
		if db, err = sql.Open("sqlite", u.String()+query); err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
	}
	s := &Store{db: db, owner: owner, limits: limits, dir: dir, postgres: pg, table: table}
	initialized := false
	if source != "" {
		var storedOwner Owner
		var storedLimits Limits
		if pg {
			var refCount, refID, usageCount, folderCount, idxCount int
			var refToken, stampTriggerDef string
			err = db.QueryRowContext(ctx, `SELECT i.issuer,i.subject,i.mailbox,i.message_bytes,i.payload_bytes,i.records,
 n.token,
 (SELECT count(*) FROM reference_generation),
 coalesce((SELECT min(token) FROM reference_generation),''),
 coalesce((SELECT min(id) FROM reference_generation),0),
 (SELECT count(*) FROM usage WHERE id=1),
 (SELECT count(*) FROM folders WHERE name IN ('INBOX','Drafts','Sent','Trash','Junk','Archive')),
 (SELECT count(*) FROM pg_index idx
  JOIN pg_class c ON c.oid=idx.indexrelid
  JOIN pg_namespace ns ON ns.oid=c.relnamespace
  WHERE ns.nspname=current_schema()
    AND c.relname IN ('receipts_message_id','changes_message_rev')
    AND idx.indisvalid),
 coalesce((SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t
  JOIN pg_class c ON c.oid=t.tgrelid
  JOIN pg_namespace ns ON ns.oid=c.relnamespace
  WHERE ns.nspname=current_schema()
    AND c.relname='messages'
    AND t.tgname='mailbox_stamp'
    AND NOT t.tgisinternal),'')
FROM identity i JOIN namespace n ON n.id=i.id WHERE i.id=1`).Scan(
				&storedOwner.Issuer, &storedOwner.Subject, &storedOwner.Mailbox,
				&storedLimits.MessageBytes, &storedLimits.PayloadBytes, &storedLimits.Records,
				&s.namespace, &refCount, &refToken, &refID, &usageCount, &folderCount,
				&idxCount, &stampTriggerDef,
			)
			if err != nil {
				_ = db.Close()
				return nil, preparationUnread(err)
			}
			if storedOwner != owner || storedLimits != limits || s.namespace == "" || (&Client{store: s}).MailSourceIdentity() != source {
				_ = db.Close()
				return nil, ErrPreparation
			}
			if refCount > 0 {
				if refCount != 1 || refID != 1 || !validReferenceGeneration(refToken) {
					_ = db.Close()
					return nil, ErrPreparation
				}
				if usageCount == 1 && folderCount == 6 && idxCount == 2 && mailboxStampNarrowed(stampTriggerDef) {
					s.referenceGeneration = refToken
					initialized = true
				}
			}
		} else {
			err = db.QueryRow("SELECT issuer,subject,mailbox,message_bytes,payload_bytes,records FROM identity WHERE id=1").Scan(&storedOwner.Issuer, &storedOwner.Subject, &storedOwner.Mailbox, &storedLimits.MessageBytes, &storedLimits.PayloadBytes, &storedLimits.Records)
			if err == nil {
				err = db.QueryRow("SELECT token FROM namespace WHERE id=1").Scan(&s.namespace)
			}
			if err != nil || storedOwner != owner || storedLimits != limits || s.namespace == "" || (&Client{store: s}).MailSourceIdentity() != source {
				_ = db.Close()
				return nil, ErrPreparation
			}
			if _, err = db.Exec("PRAGMA journal_mode=WAL"); err != nil {
				_ = db.Close()
				return nil, err
			}
		}
	}
	if !initialized {
		if err := s.initialize(ctx); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	if !table {
		if err := fsutil.SyncDir(dir); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

// initializeHook observes Store.initialize invocations in tests.
var initializeHook func()

// initializeBeforeCommitHook inspects Store.initialize's open transaction
// immediately before commit in tests.
var initializeBeforeCommitHook func(*sql.Tx)

func mailboxStampNarrowed(triggerDef string) bool {
	return strings.Contains(triggerDef, "AFTER INSERT OR DELETE OR UPDATE OF folder, raw, draft, labels ON ")
}

func ensurePGSchemaPatch(tx *sql.Tx) error {
	var hasReceiptsIdx, hasChangesIdx bool
	var stampTriggerDef string
	if err := tx.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM pg_index idx
  JOIN pg_class c ON c.oid=idx.indexrelid
  JOIN pg_namespace ns ON ns.oid=c.relnamespace
  WHERE ns.nspname=current_schema() AND c.relname='receipts_message_id' AND idx.indisvalid),
 EXISTS(SELECT 1 FROM pg_index idx
  JOIN pg_class c ON c.oid=idx.indexrelid
  JOIN pg_namespace ns ON ns.oid=c.relnamespace
  WHERE ns.nspname=current_schema() AND c.relname='changes_message_rev' AND idx.indisvalid),
 coalesce((SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t
  JOIN pg_class c ON c.oid=t.tgrelid
  JOIN pg_namespace ns ON ns.oid=c.relnamespace
  WHERE ns.nspname=current_schema()
    AND c.relname='messages'
    AND t.tgname='mailbox_stamp'
    AND NOT t.tgisinternal),'')`).Scan(&hasReceiptsIdx, &hasChangesIdx, &stampTriggerDef); err != nil {
		return err
	}
	if !hasReceiptsIdx {
		if _, err := tx.Exec(pgReceiptsIndexDDL); err != nil {
			return err
		}
	}
	if !hasChangesIdx {
		if _, err := tx.Exec(pgChangesIndexDDL); err != nil {
			return err
		}
	}
	if !mailboxStampNarrowed(stampTriggerDef) {
		if _, err := tx.Exec(pgMailboxStampDDL); err != nil {
			return err
		}
	}
	return nil
}

// initialize keeps ctx's turn for a connection but not its end: cut off, a longer upgrade would
// start again at every open.
func (s *Store) initialize(ctx context.Context) error {
	if initializeHook != nil {
		initializeHook()
	}
	tx, err := s.db.BeginTx(dbbackend.SameTurn(ctx), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if s.postgres {
		if err = ensurePGSchemaPatch(tx); err != nil {
			return err
		}
	} else { // dbbackend.Open ran pgSchema
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		for _, column := range []string{"missing_since", "missing_tries"} {
			var has int
			if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('bodies') WHERE name=?", column).Scan(&has); err != nil {
				return err
			}
			if has == 0 {
				if _, err := tx.Exec("ALTER TABLE bodies ADD COLUMN " + column + " INTEGER NOT NULL DEFAULT 0"); err != nil {
					return err
				}
			}
		}
		var hasCopyID int
		if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('messages') WHERE name='copy_id'").Scan(&hasCopyID); err != nil {
			return err
		}
		if hasCopyID == 0 {
			if _, err := tx.Exec("ALTER TABLE messages ADD COLUMN copy_id TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO identity VALUES(1,?,?,?,?,?,?)", s.owner.Issuer, s.owner.Subject, s.owner.Mailbox, s.limits.MessageBytes, s.limits.PayloadBytes, s.limits.Records); err != nil {
		return err
	}
	var initialized int
	if err = tx.QueryRow("SELECT count(*) FROM usage WHERE id=1").Scan(&initialized); err != nil {
		return err
	}
	if initialized == 0 {
		if _, err = tx.Exec(`INSERT INTO usage SELECT 1,
 (SELECT count(*) FROM messages)+(SELECT count(*)+coalesce(sum(sent_reserved),0) FROM outbox)+(SELECT count(*) FROM outbox_deliveries),
 (SELECT coalesce(sum(length(raw)),0) FROM messages)+(SELECT coalesce(sum(size),0) FROM bodies)+(SELECT coalesce(sum(length(ciphertext)+sent_bytes),0) FROM outbox)`); err != nil {
			return err
		}
	}
	var owner Owner
	var limits Limits
	if err = tx.QueryRow("SELECT issuer,subject,mailbox,message_bytes,payload_bytes,records FROM identity WHERE id=1").Scan(&owner.Issuer, &owner.Subject, &owner.Mailbox, &limits.MessageBytes, &limits.PayloadBytes, &limits.Records); err != nil {
		return err
	}
	if owner != s.owner {
		return ErrOwner
	}
	if limits != s.limits {
		return errors.New("mailbox limits differ from durable configuration")
	}
	var namespaces int
	if err = tx.QueryRow("SELECT count(*) FROM namespace").Scan(&namespaces); err != nil {
		return err
	}
	if namespaces == 0 {
		token, e := fsutil.NewUUIDv4()
		if e != nil {
			return e
		}
		if _, err = tx.Exec("INSERT INTO namespace VALUES(1,?)", token); err != nil {
			return err
		}
	}
	if err = tx.QueryRow("SELECT token FROM namespace WHERE id=1").Scan(&s.namespace); err != nil {
		return err
	}
	if s.referenceGeneration, err = referenceGenerationOn(tx, s.postgres); err != nil {
		return err
	}
	if s.referenceGeneration == "" {
		s.referenceGeneration, err = fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		if !s.postgres { // pgSchema has the table
			if _, err = tx.Exec(referenceGenerationSchema); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("INSERT INTO reference_generation VALUES(1,?)", s.referenceGeneration); err != nil {
			return err
		}
	}
	for _, folder := range []string{"INBOX", "Drafts", "Sent", "Trash", "Junk", "Archive"} {
		if _, err = tx.Exec("INSERT OR IGNORE INTO folders VALUES(?)", folder); err != nil {
			return err
		}
	}
	if initializeBeforeCommitHook != nil {
		initializeBeforeCommitHook(tx)
	}
	return tx.Commit()
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Owner() Owner { return s.owner }

func validText(value string, max int) bool {
	return value != "" && len(value) <= max && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}
func validFolder(folder string) bool {
	if !validText(folder, 255) {
		return false
	}
	for _, part := range strings.Split(folder, "/") {
		if strings.TrimSpace(part) != part || part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
func canonicalReceipt(r Receipt) (string, error) {
	if !validText(r.Gateway, 128) || !validText(r.Delivery, 256) || len(r.Recipients) == 0 || len(r.Recipients) > 100 {
		return "", errors.New("invalid mailbox delivery receipt")
	}
	if r.Sender != "" {
		a, err := mail.ParseAddress(r.Sender)
		if err != nil || a.Address != r.Sender {
			return "", errors.New("invalid envelope sender")
		}
	}
	// Copy before sorting: the caller's frozen binding list remains untouched.
	r.Recipients = append([]Recipient(nil), r.Recipients...)
	sort.Slice(r.Recipients, func(i, j int) bool { return r.Recipients[i].Address < r.Recipients[j].Address })
	for i, p := range r.Recipients {
		a, err := mail.ParseAddress(p.Address)
		if err != nil || a.Address != p.Address || p.Generation <= 0 || (i > 0 && r.Recipients[i-1].Address == p.Address) {
			return "", errors.New("invalid frozen recipient")
		}
	}
	data, err := json.Marshal(r)
	return string(data), err
}

// Import atomically commits exact bytes, metadata, change and immutable receipt.
// An exact replay returns the original ID even after the user moved/deleted mail.
func (s *Store) Import(ctx context.Context, receipt Receipt, input io.Reader) (int64, error) {
	envelope, err := canonicalReceipt(receipt)
	if err != nil {
		return 0, err
	}
	folder := "INBOX"
	if receipt.Folder == "Junk" {
		folder = "Junk"
	} else if receipt.Folder != "" && receipt.Folder != "INBOX" {
		return 0, errors.New("invalid delivery folder")
	}
	if receipt.CopyID != "" || receipt.CopyDigest != "" {
		if len(receipt.CopyDigest) != 64 {
			return 0, ErrConflict
		}
		ctx = context.WithValue(ctx, deliveryCopyKey{}, deliveryCopy{receipt.CopyID, receipt.CopyDigest, receipt.CalendarLooked})
	}
	return s.append(ctx, folder, input, receipt.Gateway, receipt.Delivery, envelope, false, nil)
}

// ImportSealed is Import for a copy the multi-mode edge already sealed to the owner's key
// (ingress.CopyOwner): sealed is stored byte for byte, never sealed again, under digest,
// the received bytes' SHA-256, so replays and the receipt match as for Import.
func (s *Store) ImportSealed(ctx context.Context, receipt Receipt, sealed []byte, digest string, members []string) (int64, error) {
	if len(digest) != 64 {
		return 0, ErrConflict
	}
	return s.Import(context.WithValue(ctx, presealedKey{}, presealed{digest, members}), receipt, bytes.NewReader(sealed))
}

type presealedKey struct{}
type deliveryCopyKey struct{}
type deliveryCopy struct {
	id, digest     string
	calendarLooked bool
}

// marks are the labels only the store itself sets (imapadapter.ShownKeywords hides them).
func (c deliveryCopy) marks() []string {
	if c.calendarLooked {
		return []string{imapadapter.CalendarKeyword}
	}
	return []string{}
}

// StampedCopyLimit bounds stored encoding overhead for an admitted message.
// The receiving limit still applies to the original MIME. Quotas charge the
// actual stored bytes, including OpenPGP armor and the receipt.
func StampedCopyLimit(messageLimit int64) int64 {
	return 2*messageLimit + (128 << 10) + receipt.MaxHeader
}

type presealed struct {
	digest  string
	members []string
}

func copyReadLimit(limit int64, copyID string) int64 {
	if copyID != "" {
		return StampedCopyLimit(limit)
	}
	return limit
}

// HasReceipt reports whether the mailbox holds delivery (gateway, delivery)'s receipt.
func (s *Store) HasReceipt(ctx context.Context, gateway, delivery string) (bool, error) {
	if s.shared != nil {
		return s.hasReceiptShared(ctx, gateway, delivery)
	}
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM receipts WHERE gateway=? AND delivery=?", gateway, delivery).Scan(&n)
	return n > 0, err
}

// Append stores a local Drafts/Sent copy without an SMTP delivery receipt.
func (s *Store) Append(ctx context.Context, folder string, input io.Reader, draft bool) (int64, error) {
	if !validFolder(folder) {
		return 0, errors.New("invalid folder")
	}
	return s.append(ctx, folder, input, "", "", "", draft, nil)
}

// append stores one message. An imported message (imported set) takes its
// state from meta and is refused with ErrDuplicate (and the holding ID) while
// the folder holds a live copy of the same bytes; the imported table keeps it
// from the poller for good.
func (s *Store) append(ctx context.Context, folder string, input io.Reader, gateway, delivery, envelope string, draft bool, imported *ImportMeta) (int64, error) {
	copy, _ := ctx.Value(deliveryCopyKey{}).(deliveryCopy)
	limit := copyReadLimit(s.limits.MessageBytes, copy.id)
	raw, err := mailmsg.BoundedRead(input, limit)
	if err != nil {
		return 0, err
	}
	digest := copy.digest
	if copy.id == "" {
		hash := sha256.Sum256(raw)
		digest = hex.EncodeToString(hash[:])
	}
	// Received and imported mail is sealed before anything is written; digest stays
	// the received bytes' so exact replays and import duplicates still match.
	sealed := false
	var members []string
	if pre, ok := ctx.Value(presealedKey{}).(presealed); ok && gateway != "" {
		sealed, digest, members = true, pre.digest, pre.members // ImportSealed: the edge sealed it
	} else if gateway != "" || imported != nil {
		var release func()
		sealCtx := ctx
		if imported != nil && ownCopyFolder(folder) {
			// An import into Sent or Drafts is the account's own copy: sealed
			// whatever the incoming policy says; too large is skipped, as received
			// mail is. digest stays the imported bytes', so duplicates still match.
			sealCtx = OwnCopy(ctx)
		}
		sealed, raw, members, release, err = s.sealIncoming(sealCtx, raw, limit)
		// Held through the commit below: the key cannot change before the message lands.
		defer release()
		if err != nil {
			return 0, err
		}
	} else if ownCopyFolder(folder) {
		// The account's own Sent or Drafts copy: sealed like received mail, large
		// files left out of the copy so it fits (sealOwnCopy).
		var release func()
		sealed, raw, release, _, err = s.sealOwnCopy(ctx, raw, limit)
		defer release()
		if err != nil {
			return 0, err
		}
	}
	// Apply an import-time verdict to sealed deliveries, hosted deliveries (keyed,
	// keyless, or pre-encrypted), and same-cell local deliveries; other plaintext
	// deliveries stay the poller's.
	verdict, sorted := verdictFor(ctx, s.owner)
	verdict.marks = copy.marks()
	// A keyless owner's mail in multi mode: body to object storage whatever its size and
	// the subject sealed, both under the org data key, so no row holds it in plaintext.
	atRest := !sealed && s.objects != nil && (gateway != "" || imported != nil)
	sorted = sorted && (sealed || verdict.Hosted || gateway == LocalDeliveryGateway) && gateway != "" && folder == "INBOX"
	stored, pending, err := s.stash(ctx, raw, atRest)
	if err != nil {
		return 0, err
	}
	defer s.release(ctx, pending)
	if s.shared != nil {
		isPGP := sealed || pgpBody(raw)
		if err := s.checkReserve(int64(len(raw)), true); err != nil {
			return 0, err
		}
		return s.appendSharedTx(ctx, appendShared{folder: folder, gateway: gateway, delivery: delivery, envelope: envelope, digest: digest,
			copy: copy, raw: raw, stored: stored, pending: pending, sealed: sealed, atRest: atRest, sorted: sorted, draft: draft,
			isPGP: isPGP, members: members, imported: imported, verdict: verdict})
	}
	tx, err := s.db.BeginTx(pgdialect.Settled(ctx), nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if gateway != "" {
		var oldEnvelope, oldDigest, oldCopyID string
		var id int64
		err = tx.QueryRowContext(ctx, "SELECT r.envelope,r.digest,r.message_id,m.copy_id FROM receipts r JOIN messages m ON m.id=r.message_id WHERE r.gateway=? AND r.delivery=?", gateway, delivery).Scan(&oldEnvelope, &oldDigest, &id, &oldCopyID)
		if err == nil {
			legacyMatch := oldCopyID == "" && copy.id == "" && copy.digest != "" && oldDigest == copy.digest
			if oldEnvelope != envelope || oldDigest != digest && !legacyMatch || oldCopyID != "" && copy.id != "" && oldCopyID != copy.id {
				return 0, ErrConflict
			}
			return id, tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	if imported != nil {
		var id int64
		err = tx.QueryRowContext(ctx, "SELECT id FROM messages WHERE folder=? AND digest=? AND raw IS NOT NULL LIMIT 1", folder, digest).Scan(&id)
		if err == nil {
			return id, ErrDuplicate
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	var count, used int64
	// SQLite triggers maintain counters in the message transaction across writers.
	if err = tx.QueryRowContext(ctx, "SELECT records,payload_bytes FROM usage WHERE id=1").Scan(&count, &used); err != nil {
		return 0, err
	}
	// Tombstones/receipts consume the record budget too; never silently evict identity history.
	if !(Usage{Bytes: used, Records: count}).Fits(s.limits, int64(len(raw))) {
		return 0, ErrCapacity
	}
	// Delivered mail (a gateway receipt) was checked against the reserve when
	// the receiving buffer accepted it and is already on disk there; refusing
	// its move here would only strand it. Same-cell local handoffs (native-local)
	// bypass the receiving buffer, so they still check the drive reserve here.
	if err := s.checkReserve(int64(len(raw)), gateway != "" && gateway != LocalDeliveryGateway); err != nil {
		return 0, err
	}
	if err := s.checkPool(ctx, int64(len(raw)), gateway != ""); err != nil {
		return 0, err
	}
	headers, at, err := rawMetadata(raw)
	if err != nil {
		return 0, err
	}
	subject := headers.Get("Subject")
	if atRest {
		if subject, err = s.sealSubject(ctx, subject); err != nil {
			return 0, err
		}
	}
	seen, starred := folder != "INBOX" && !draft, false
	if imported != nil {
		seen, starred = !imported.Unseen, imported.Starred
		if !imported.Received.IsZero() {
			at = imported.Received.UTC()
		}
	}
	labels, err := json.Marshal(verdict.marks)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO messages(folder,raw,digest,sender,subject,sent_to,cc,bcc,at_utc,seen,starred,draft,labels,copy_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`, folder, stored, digest, headers.Get("From"), subject, headers.Get("To"), headers.Get("Cc"), headers.Get("Bcc"), at.Format(time.RFC3339), seen, starred, draft, string(labels), copy.id).Scan(&id); err != nil {
		return 0, err
	}
	if sealed {
		for _, member := range members {
			if _, err = tx.ExecContext(ctx, "INSERT INTO shared_reads(member,message_id) VALUES(?,?)", member, id); err != nil {
				return 0, err
			}
		}
	}
	if gateway != "" {
		if _, err = tx.ExecContext(ctx, "INSERT INTO receipts VALUES(?,?,?,?,?)", gateway, delivery, envelope, digest, id); err != nil {
			return 0, err
		}
	}
	if imported != nil {
		if _, err = tx.ExecContext(ctx, "INSERT INTO imported VALUES(?)", id); err != nil {
			return 0, err
		}
	}
	if sorted {
		verdict.Plaintext = verdict.Plaintext && !sealed && s.objects == nil
		if gateway == LocalDeliveryGateway {
			// Same-cell local delivery must never fail because writing its optional
			// label or verdict failed: isolate the verdict writes behind a savepoint
			// and fall back to storing the message unlabelled in INBOX for the poller.
			if _, err = tx.ExecContext(ctx, "SAVEPOINT apply_verdict"); err != nil {
				return 0, err
			}
			nextFolder, verr := applyVerdictTx(ctx, tx, id, at, verdict)
			if verr != nil {
				if ctx.Err() != nil {
					return 0, verr
				}
				if _, rerr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT apply_verdict"); rerr != nil {
					return 0, rerr
				}
				if _, rerr := tx.ExecContext(ctx, "RELEASE SAVEPOINT apply_verdict"); rerr != nil {
					return 0, rerr
				}
			} else {
				if _, rerr := tx.ExecContext(ctx, "RELEASE SAVEPOINT apply_verdict"); rerr != nil {
					return 0, rerr
				}
				folder = nextFolder
			}
		} else {
			if folder, err = applyVerdictTx(ctx, tx, id, at, verdict); err != nil {
				return 0, err
			}
		}
	}
	if err = pending.name(ctx, tx, id); err != nil {
		return 0, err
	}
	if err = change(ctx, tx, id, folder, false); err != nil {
		return 0, err
	}
	if err = commitBody(tx, pending); err != nil {
		return 0, err
	}
	s.notifyPoolCommit(ctx)
	return id, nil
}

func change(ctx context.Context, tx *sql.Tx, id int64, folder string, removed bool) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO changes(message_id,folder,removed) VALUES(?,?,?)", id, folder, removed)
	return err
}

// Raw returns a live message's stored bytes.
func (s *Store) Raw(ctx context.Context, folder string, id int64) ([]byte, error) {
	return s.rawWithin(ctx, folder, id, s.limits.MessageBytes)
}

// DeliveredTo lists the frozen envelope recipients of a received message: the
// addresses receiving bound it to, never header text. Mail without a gateway
// receipt (drafts, Sent, file imports) has none.
func (s *Store) DeliveredTo(ctx context.Context, id int64) ([]string, error) {
	all, err := s.deliveredTo(ctx, []int64{id})
	if err != nil {
		return nil, err
	}
	return all[id].recipients()
}

// deliveredTo is DeliveredTo for several messages in one query.
func (s *Store) deliveredTo(ctx context.Context, ids []int64) (map[int64]envelope, error) {
	out := make(map[int64]envelope, len(ids))
	add := func(id int64, stored string) error {
		if _, seen := out[id]; !seen {
			out[id] = envelope(stored)
		}
		return nil
	}
	if len(ids) == 0 {
		return out, nil
	}
	if s.shared != nil {
		return out, s.envelopesShared(ctx, ids, add)
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, "SELECT message_id,envelope FROM receipts WHERE message_id IN (?"+strings.Repeat(",?", len(ids)-1)+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var stored string
		if err := rows.Scan(&id, &stored); err != nil {
			return nil, err
		}
		if err := add(id, stored); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

// envelope is a stored receipt, empty for a message without one. It is decoded when its
// message is reached, so that a damaged one costs only that message.
type envelope string

// recipients returns the addresses the message was delivered to.
func (e envelope) recipients() ([]string, error) {
	if e == "" {
		return nil, nil
	}
	var r Receipt
	if err := json.Unmarshal([]byte(e), &r); err != nil {
		return nil, err
	}
	to := make([]string, 0, len(r.Recipients))
	for _, p := range r.Recipients {
		to = append(to, p.Address)
	}
	return to, nil
}

// List is keyset pagination of live metadata, never the bounded/rebuildable mail cache.
// before=0 starts at newest. Concurrent mutations are reconciled using Changes.
func (s *Store) List(ctx context.Context, folder string, before int64, limit int) ([]Message, error) {
	if !validFolder(folder) || before < 0 || limit < 1 || limit > 1000 {
		return nil, errors.New("invalid mailbox page")
	}
	if s.shared != nil {
		return s.listPageShared(ctx, folder, before, limit)
	}
	// Postgres types a bare ?=0 as int4, too small for a cursor past 2^31.
	rows, err := s.db.QueryContext(ctx, pick(s.postgres, `SELECT id,folder,sender,subject,sent_to,cc,bcc,at_utc,seen,starred,draft,labels,length(raw)+coalesce((SELECT size FROM bodies WHERE message_id=messages.id),0) FROM messages WHERE folder=? AND raw IS NOT NULL AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?`,
		`SELECT id,folder,sender,subject,sent_to,cc,bcc,at_utc,seen,starred,draft,labels,length(raw)+coalesce((SELECT size FROM bodies WHERE message_id=messages.id),0) FROM messages WHERE folder=? AND raw IS NOT NULL AND (?::bigint=0 OR id<?) ORDER BY id DESC LIMIT ?`), folder, before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Message{}
	for rows.Next() {
		var m Message
		var labels string
		if err = rows.Scan(&m.ID, &m.Folder, &m.Sender, &m.Subject, &m.To, &m.CC, &m.BCC, &m.AtUTC, &m.Seen, &m.Starred, &m.Draft, &labels, &m.Size); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(labels), &m.Labels); err != nil {
			return nil, err
		}
		result = append(result, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	s.openSubjects(ctx, result)
	return result, nil
}

// Changes returns bounded events and a high-water mark from one snapshot.
// Advance only to the last returned event; when empty, advance to highWater.
// History is retained in full; future/out-of-range cursors fail explicitly.
func (s *Store) Changes(ctx context.Context, after int64, limit int) ([]Change, int64, error) {
	if after < 0 || limit < 1 || limit > 1000 {
		return nil, 0, ErrCursor
	}
	if s.shared != nil {
		return s.changesShared(ctx, after, limit)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var high int64
	if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(revision),0) FROM changes").Scan(&high); err != nil {
		return nil, 0, err
	}
	if after > high {
		return nil, high, ErrCursor
	}
	rows, err := tx.QueryContext(ctx, "SELECT revision,message_id,folder,removed FROM changes WHERE revision>? ORDER BY revision LIMIT ?", after, limit)
	if err != nil {
		return nil, 0, err
	}
	result := []Change{}
	for rows.Next() {
		var c Change
		if err = rows.Scan(&c.Revision, &c.ID, &c.Folder, &c.Removed); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		result = append(result, c)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return nil, 0, err
	}
	if closeErr != nil {
		return nil, 0, closeErr
	}
	return result, high, tx.Commit()
}

// Update scopes flags/labels to the current folder and ID. Identical retries are no-ops.
func (s *Store) Update(ctx context.Context, folder string, id int64, seen, starred bool, labels []string) error {
	if len(labels) > 100 {
		return errors.New("too many mailbox labels")
	}
	labels = append([]string{}, labels...)
	sort.Strings(labels)
	seenLabels := map[string]bool{}
	for _, label := range labels {
		if !validText(label, 128) || strings.TrimSpace(label) != label || seenLabels[strings.ToLower(label)] {
			return errors.New("invalid mailbox label")
		}
		seenLabels[strings.ToLower(label)] = true
	}
	data, err := json.Marshal(labels)
	if err != nil {
		return err
	}
	if s.shared != nil {
		return s.updateShared(ctx, folder, id, seen, starred, labels, string(data))
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var oldSeen, oldStarred bool
	var oldLabels string
	err = tx.QueryRowContext(ctx, "SELECT seen,starred,labels FROM messages WHERE folder=? AND id=? AND raw IS NOT NULL", folder, id).Scan(&oldSeen, &oldStarred, &oldLabels)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	for _, label := range labels {
		if err = ensureLabelTx(ctx, tx, label); err != nil {
			return err
		}
	}
	if oldSeen == seen && oldStarred == starred && oldLabels == string(data) {
		return tx.Commit()
	}
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET seen=?,starred=?,labels=? WHERE id=?", seen, starred, string(data), id); err != nil {
		return err
	}
	if err = change(ctx, tx, id, folder, false); err != nil {
		return err
	}
	return tx.Commit()
}

// setStarred flags or unflags one message (IMAP \Flagged); unchanged is a no-op.
func (s *Store) setStarred(ctx context.Context, folder string, id int64, starred bool) error {
	if s.shared != nil {
		return s.setStarredShared(ctx, folder, id, starred)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var old bool
	err = tx.QueryRowContext(ctx, "SELECT starred FROM messages WHERE folder=? AND id=? AND raw IS NOT NULL", folder, id).Scan(&old)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || old == starred {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET starred=? WHERE id=?", starred, id); err != nil {
		return err
	}
	if err = change(ctx, tx, id, folder, false); err != nil {
		return err
	}
	return tx.Commit()
}

// Move preserves the numeric ID and emits a removal and arrival atomically.
// Delete permanently clears raw bytes while retaining the ID/receipt/tombstone.
func (s *Store) Move(ctx context.Context, folder string, id int64, target string) error {
	if !validFolder(target) {
		return errors.New("invalid target folder")
	}
	return s.relocate(ctx, folder, id, target, "", 0)
}
func (s *Store) Delete(ctx context.Context, folder string, id int64) error {
	return s.relocate(ctx, folder, id, "", "", 0)
}
func (s *Store) relocate(ctx context.Context, folder string, id int64, target, member string, revision int64) error {
	if s.shared != nil {
		return s.relocateShared(ctx, folder, id, target, member, revision)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var current string
	err = tx.QueryRowContext(ctx, "SELECT folder FROM messages WHERE id=? AND raw IS NOT NULL", id).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if member != "" {
		folder = current
		var granted, linked, moved bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM shared_reads WHERE message_id=? AND member=?),
         EXISTS(SELECT 1 FROM message_junk_links WHERE message_id=? AND canceled=0),
         EXISTS(SELECT 1 FROM changes WHERE revision>? AND message_id=? AND removed=1)`, id, member, id, revision, id).Scan(&granted, &linked, &moved)
		if err != nil {
			return err
		}
		if !granted || moved || target == "INBOX" && (linked || current != "Junk") {
			return ErrNotFound
		}
	} else if current != folder {
		return ErrNotFound
	}
	if target == folder {
		return tx.Commit()
	}
	if target == "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM shared_reads WHERE message_id=?", id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE messages SET raw=NULL,sender='',subject='',sent_to='',cc='',bcc='',labels='[]' WHERE id=?", id)
		if err == nil {
			err = s.tombstone(ctx, tx, id)
		}
	} else {
		var exists string
		err = tx.QueryRowContext(ctx, "SELECT name FROM folders WHERE name=?", target).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err == nil {
			_, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE id=?", target, id)
		}
	}
	if err != nil {
		return err
	}
	if err = change(ctx, tx, id, folder, true); err != nil {
		return err
	}
	if target != "" {
		if err = change(ctx, tx, id, target, false); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Folders(ctx context.Context) ([]string, error) {
	if s.shared != nil {
		return s.foldersShared(ctx)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM folders ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		result = append(result, name)
	}
	return result, rows.Err()
}
func (s *Store) CreateFolder(ctx context.Context, name string) error {
	if !validFolder(name) {
		return errors.New("invalid folder")
	}
	if s.shared != nil {
		return s.createFolderShared(ctx, "", name, true)
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO folders VALUES(?)", name)
	return err
}

// DeleteFolder refuses live mail and children; deleting folders never discards mail.
func (s *Store) DeleteFolder(ctx context.Context, name string) error {
	for _, special := range []string{"INBOX", "Drafts", "Sent", "Trash", "Junk", "Archive"} {
		if name == special {
			return errors.New("cannot delete system folder")
		}
	}
	if s.shared != nil {
		return s.deleteFolderShared(ctx, name)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM messages WHERE folder=? AND raw IS NOT NULL", name).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return errors.New("folder contains mail; move it before deletion")
	}
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE substr(name,1,length(?)+1)=?||'/'", name, name).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return errors.New("folder contains children; remove them first")
	}
	// Retained message identities no longer need the removed folder.
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder='Trash' WHERE folder=? AND raw IS NULL", name); err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, "DELETE FROM folders WHERE name=?", name)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// RenameFolder moves a whole subtree and its messages in one transaction.
// Existing destination names and renaming a system folder are refused.
func (s *Store) RenameFolder(ctx context.Context, folder, target string) error {
	if !validFolder(folder) || !validFolder(target) || folder == target || strings.HasPrefix(target, folder+"/") {
		return errors.New("invalid folder rename")
	}
	for _, special := range []string{"INBOX", "Drafts", "Sent", "Trash", "Junk", "Archive"} {
		if folder == special {
			return errors.New("cannot rename system folder")
		}
	}
	if s.shared != nil {
		return s.renameFolderShared(ctx, folder, target)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, "SELECT name FROM folders WHERE name=? OR substr(name,1,length(?)+1)=?||'/' ORDER BY name", folder, folder, folder)
	if err != nil {
		return err
	}
	names := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		names = append(names, name)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if len(names) == 0 || names[0] != folder {
		return ErrNotFound
	}
	for _, name := range names {
		newName := target + strings.TrimPrefix(name, folder)
		if !validFolder(newName) {
			return errors.New("renamed folder path exceeds limit")
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO folders VALUES(?)", newName); err != nil {
			return err
		}
		rows, err = tx.QueryContext(ctx, "SELECT id FROM messages WHERE folder=? AND raw IS NOT NULL ORDER BY id", name)
		if err != nil {
			return err
		}
		ids := []int64{}
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		closeErr = rows.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE folder=?", newName, name); err != nil {
			return err
		}
		for _, id := range ids {
			if err = change(ctx, tx, id, name, true); err != nil {
				return err
			}
			if err = change(ctx, tx, id, newName, false); err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM folders WHERE name=?", name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func rawMetadata(raw []byte) (mail.Header, time.Time, error) {
	if imapadapter.HeaderBlockExceeds(raw, imapadapter.MaxHeader) {
		// Stored and listed, but it can't be read: the lines within the limit are enough.
		lines := raw[:bytes.LastIndexByte(raw[:imapadapter.MaxHeader], '\n')+1]
		raw = append(lines[:len(lines):len(lines)], "\r\n"...)
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, time.Time{}, errors.New("invalid RFC5322 message; retain holding copy")
	}
	// Bound persisted header metadata; bodies/PGP payloads stay opaque in the raw BLOB.
	for _, field := range []string{"From", "Subject", "To", "Cc", "Bcc", "Date"} {
		if len(m.Header.Get(field)) > 128<<10 {
			return nil, time.Time{}, errors.New("mailbox header exceeds metadata limit")
		}
	}
	at := time.Now().UTC()
	if date, e := m.Header.Date(); e == nil {
		at = date.UTC()
	}
	return m.Header, at, nil
}
