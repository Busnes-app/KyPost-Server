package vol

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

type cachedDataKey struct {
	wrapped []byte
	key     []byte
}

// Table keeps one root's documents in volumes.db's documents table, PostgreSQL only. Every
// write takes a fresh revision from the table's one identity sequence, so no two versions of
// any document share one, before or after a remove: a writer that read before a remove and
// re-create can never match (ABA).
type Table struct {
	db       *sql.DB
	snapshot bool
	root     string
	master   []byte
	ownerFor func(context.Context, string, []byte) (string, error)
	orgFor   func(context.Context, string) (string, error)
	keyMu    sync.RWMutex
	keyCache map[string]cachedDataKey
}

// TableOptions supplies trusted ownership adapters and the provisioned documents.key.
// Owner maps mailbox/pickup paths from the ledger or record. User paths map themselves.
// Org resolves a user from retained local identity, returning empty for a migrated single install.
type TableOptions struct {
	MasterKey []byte
	Owner     func(context.Context, string, []byte) (string, error)
	Org       func(context.Context, string) (string, error)
}

var (
	errRoot    = errors.New("vol: the documents table needs PostgreSQL and a config or state root")
	errNoOwner = errors.New("vol: this path's owner mapping is not built yet (MH2)")
)

const (
	nextRev   = `nextval(pg_get_serial_sequence('documents', 'revision'))`
	nowMillis = `CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000 AS BIGINT)`
)

// NewTable opens root ("config" or "state") over a volumes.db handle. It never
// creates a master key or permits a table backed by SQLite at runtime.
func NewTable(db *sql.DB, root string, options TableOptions) (*Table, error) {
	if db == nil || root != "config" && root != "state" {
		return nil, errRoot
	}
	if _, ok := db.Driver().(pgdialect.Driver); !ok {
		return nil, errRoot
	}
	if len(options.MasterKey) != 32 {
		return nil, errors.New("vol: provisioned documents.key is missing or invalid")
	}
	if options.Org == nil {
		return nil, errors.New("vol: document org resolver is required")
	}
	return &Table{db: db, root: root, master: append([]byte(nil), options.MasterKey...), ownerFor: options.Owner, orgFor: options.Org}, nil
}

// owner is a document's owning user for a D row, "" for a P row. It comes from the path,
// never from a request. Mailbox and pickup documents need the ledger's and the record's
// owner (MH2), so until then they are refused rather than stored without one.
func owner(path string) (string, error) {
	first, rest, _ := strings.Cut(path, "/")
	switch first {
	case "users":
		id, _, _ := strings.Cut(rest, "/")
		if id == "" {
			return "", ErrPath
		}
		return id, nil
	case "mailboxes", "pickup":
		return "", errNoOwner
	}
	return "", nil
}

func (t *Table) Read(ctx context.Context, path string) ([]byte, int64, error) {
	if err := CheckPath(path); err != nil {
		return nil, 0, err
	}
	// A body over the caller's limit (Document.ReadWithin) stays in the database. A restore
	// reads these tables from SQLite too, so the statements are standard SQL.
	limit := readLimit(ctx)
	stored := storedLimit(limit)
	expected, ownerErr := owner(path)
	if ownerErr == nil && expected != "" {
		if org, orgErr := t.orgFor(ctx, expected); orgErr == nil {
			var body, wrapped []byte
			var rev, size int64
			var own sql.NullString
			err := t.db.QueryRowContext(ctx,
				`SELECT CASE WHEN octet_length(d.body) <= CAST(? AS bigint) THEN d.body END, octet_length(d.body), d.revision, d.owner, k.wrapped FROM documents d LEFT JOIN doc_keys k ON k.org_id = ? WHERE d.root = ? AND d.path = ?`,
				stored, org, t.root, path).Scan(&body, &size, &rev, &own, &wrapped)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, 0, fs.ErrNotExist
			}
			if err != nil {
				return nil, 0, err
			}
			if !own.Valid || own.String != expected {
				return nil, 0, errOwner
			}
			if size > stored {
				return nil, rev, ErrTooLarge
			}
			if len(wrapped) == 0 {
				return nil, 0, errSealed
			}
			key, err := t.unwrapDataKey(org, wrapped)
			if err != nil {
				return nil, 0, err
			}
			body, err = openDocument(body, key, t.binding(path, own.String, org))
			if err != nil {
				return nil, 0, err
			}
			if int64(len(body)) > limit {
				return nil, rev, ErrTooLarge
			}
			return body, rev, nil
		}
	}
	var body []byte
	var rev, size int64
	var own sql.NullString
	err := t.db.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(body) <= CAST(? AS bigint) THEN body END, octet_length(body), revision, owner FROM documents WHERE root = ? AND path = ?`, stored, t.root, path).Scan(&body, &size, &rev, &own)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, fs.ErrNotExist
	}
	if err != nil {
		return nil, 0, err
	}
	// A user path cannot be downgraded into an unsealed platform document by changing metadata.
	if ownerErr == nil && expected != own.String || errors.Is(ownerErr, errNoOwner) && !own.Valid {
		return nil, 0, errOwner
	}
	if size > stored {
		return nil, rev, ErrTooLarge
	}
	if own.Valid {
		org, err := t.orgFor(ctx, own.String)
		if err != nil {
			return nil, 0, err
		}
		key, err := t.dataKey(ctx, t.db, org, false)
		if err != nil {
			return nil, 0, err
		}
		body, err = openDocument(body, key, t.binding(path, own.String, org))
		if err != nil {
			return nil, 0, err
		}
	}
	if int64(len(body)) > limit {
		return nil, rev, ErrTooLarge
	}
	return body, rev, nil
}

func (t *Table) openUserBytes(path string, body, wrapped []byte, own, org string) ([]byte, error) {
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	expected, ownerErr := owner(path)
	if ownerErr != nil || expected == "" || own != expected {
		return nil, errOwner
	}
	if len(wrapped) == 0 {
		return nil, errSealed
	}
	key, err := t.unwrapDataKey(org, wrapped)
	if err != nil {
		return nil, err
	}
	return openDocument(body, key, t.binding(path, own, org))
}

var errOwner = errors.New("vol: document ownership mismatch")
var errSealed = errors.New("vol: document authentication failed")

// Write compares the revision before creating a key. The data key and sealed document
// commit together, after locking the retained owner account.
func (t *Table) Write(ctx context.Context, path string, body []byte, rev int64) (int64, error) {
	return t.write(ctx, path, body, rev, 0, nil, nil)
}

// mailboxHolder is the owner of the documents of path's mailbox, "" without one.
func (t *Table) mailboxHolder(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, path string) (string, error) {
	rest, ok := strings.CutPrefix(path, "mailboxes/")
	box, _, inside := strings.Cut(rest, "/")
	if !ok || !inside {
		return "", nil
	}
	var holder sql.NullString
	err := db.QueryRowContext(ctx, `SELECT owner FROM documents WHERE root = ? AND path = ?`, t.root, "mailboxes/"+box+"/native-mailbox.json").Scan(&holder)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return holder.String, err
}

func (t *Table) write(ctx context.Context, path string, body []byte, rev, limit int64, reserve func(string) error, guard *Document, references ...string) (int64, error) {
	if err := checkWrite(path, body, rev); err != nil {
		return 0, err
	}
	var before string
	if rev == 0 {
		var err error
		if before, err = t.mailboxHolder(ctx, t.db, path); err != nil {
			return 0, err
		}
	}
	own, err := owner(path)
	if err != nil && errors.Is(err, errNoOwner) && t.ownerFor != nil {
		own, err = t.ownerFor(ctx, path, body)
	}
	if err != nil {
		return 0, err
	}
	if (strings.HasPrefix(path, "mailboxes/") || strings.HasPrefix(path, "pickup/")) && own == "" {
		return 0, errOwner
	}
	// Scope derived-document writes per owner so unrelated users never block
	// one another on kypost_volumes while same-owner writes, photo directory
	// limits, and reference publication still serialize. Platform documents
	// (own == "") and purge retain the global exclusive schema writer.
	txCtx := ctx
	if !t.snapshot && own != "" {
		txCtx = pgdialect.ScopedWrite(ctx, pgdialect.VolOwner.Key(own))
	}
	// orgFor may read on a connection of its own, so it is asked before the transaction holds
	// one: writes that each wait for a second connection can empty the pool for each other. The
	// account row, locked below, has the last word on it.
	var org string
	if own != "" {
		if org, err = t.orgFor(ctx, own); err != nil {
			return 0, err
		}
	}
	tx, err := t.db.BeginTx(txCtx, nil)
	if err != nil {
		return 0, err
	}
	// Rollback is cleanup on early return; after Commit it reports ErrTxDone.
	defer func() { _ = tx.Rollback() }()
	var current int64
	var heldOwner sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT revision, owner FROM documents WHERE root = ? AND path = ?`, t.root, path).Scan(&current, &heldOwner)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if guard != nil {
		var observed int64
		err = tx.QueryRowContext(ctx, `SELECT CASE WHEN owner=? THEN revision ELSE -1 END FROM documents WHERE root=? AND path=?`, own, t.root, guard.path).Scan(&observed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if observed != guard.revision {
			return 0, ErrStale
		}
	}
	if current != rev {
		return 0, ErrStale
	}
	if current != 0 && own != heldOwner.String {
		return 0, errOwner
	}
	// ownerFor was asked before the wait for this transaction, and the mailbox's documents may
	// have passed on meanwhile. A new one must not get their former owner. If they are still
	// where they were before the question, they are only behind the answer: whoever moves them
	// next moves this one too.
	if rev == 0 {
		holder, err := t.mailboxHolder(ctx, tx, path)
		if err != nil {
			return 0, err
		}
		if holder != own && holder != before {
			return 0, ErrStale
		}
	}
	if limit > 0 && current == 0 {
		used, err := t.directoryBytes(ctx, tx, filepath.ToSlash(filepath.Dir(path)))
		if err != nil {
			return 0, err
		}
		if int64(len(body)) > limit-used {
			return 0, ErrDirectoryFull
		}
	}
	if own != "" {
		if !t.snapshot {
			var record []byte
			if err := tx.QueryRowContext(ctx, `SELECT record FROM accounts WHERE id=? FOR KEY SHARE`, own).Scan(&record); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return 0, errOwner
				}
				return 0, err
			}
			var account struct {
				ID  string `json:"id"`
				Org string `json:"orgId"`
			}
			if json.Unmarshal(record, &account) != nil || account.ID != own || account.Org != org {
				return 0, errOwner
			}
		}
		if len(references) > 0 {
			var present int
			if t.snapshot {
				encoded, encodeErr := json.Marshal(references)
				if encodeErr != nil {
					return 0, encodeErr
				}
				err = tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE root=? AND owner=? AND path IN (SELECT value FROM json_each(?))`, t.root, own, string(encoded)).Scan(&present)
			} else {
				err = tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE root=? AND owner=? AND path=ANY(?)`, t.root, own, references).Scan(&present)
			}
			if err != nil {
				return 0, err
			}
			if present != len(references) {
				return 0, ErrStale
			}
		}
		key, err := t.dataKey(ctx, tx, org, true)
		if err != nil {
			return 0, err
		}
		body, err = sealDocument(body, key, t.binding(path, own, org))
		if err != nil {
			return 0, err
		}
	}
	if body == nil {
		body = []byte{}
	}
	next, now := t.expressions()
	q := `UPDATE documents SET body = ?, revision = ` + next + `, updated_at = ` + now + `
 WHERE root = ? AND path = ? AND revision = ? RETURNING revision`
	args := []any{body, t.root, path, rev}
	if rev == 0 {
		q = `INSERT INTO documents (root, path, owner, body, updated_at) VALUES (?, ?, ?, ?, ` + now + `)
 ON CONFLICT (root, path) DO NOTHING RETURNING revision`
		args = []any{t.root, path, sql.NullString{String: own, Valid: own != ""}, body}
		if t.snapshot {
			q = `INSERT INTO documents (root,path,owner,body,revision,updated_at) VALUES(?,?,?,?,` + next + `,` + now + `) ON CONFLICT(root,path) DO NOTHING RETURNING revision`
		}
	}
	var revision int64
	if err := tx.QueryRowContext(ctx, q, args...).Scan(&revision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrStale
		}
		return 0, err
	}
	// Only the winning INSERT can spend external storage headroom. All
	// revision checks are complete and a refusal rolls back this row.
	if rev == 0 && reserve != nil {
		if err := reserve(org); err != nil {
			return 0, err
		}
	}
	return revision, tx.Commit()
}

// Length-prefixed JSON strings prevent ambiguous root/path/user boundaries. The org is
// included too, binding ciphertext even if a wrongly copied key were identical.
func (t *Table) binding(path, own, org string) []byte {
	b, _ := json.Marshal([]string{"kypost:document:1", t.root, path, own, org})
	return b
}

type keyReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (t *Table) dataKey(ctx context.Context, db keyReader, org string, create bool) ([]byte, error) {
	aad, _ := json.Marshal([]string{"kypost:document-key:1", org})
	var wrapped []byte
	err := db.QueryRowContext(ctx, `SELECT wrapped FROM doc_keys WHERE org_id = ?`, org).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) && create {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		wrapped, err = sealDocument(key, t.master, aad)
		if err != nil {
			return nil, err
		}
		// Only Write, inside its transaction, may create a data key.
		_, now := t.expressions()
		if _, err = db.ExecContext(ctx, `INSERT INTO doc_keys(org_id, wrapped, created_at) VALUES(?, ?, `+now+`) ON CONFLICT DO NOTHING`, org, wrapped); err != nil {
			return nil, err
		}
		err = db.QueryRowContext(ctx, `SELECT wrapped FROM doc_keys WHERE org_id = ?`, org).Scan(&wrapped)
	}
	if err != nil {
		return nil, errSealed
	}
	return t.unwrapDataKey(org, wrapped)
}

// unwrapDataKey caches the AES-GCM unwrap of wrapped keyed by org and exact
// ciphertext bytes so reads/writes avoid repeated unwrap work while any SQL
// update or deletion of doc_keys takes effect immediately.
func (t *Table) unwrapDataKey(org string, wrapped []byte) ([]byte, error) {
	t.keyMu.RLock()
	if cached, ok := t.keyCache[org]; ok && bytes.Equal(cached.wrapped, wrapped) {
		key := cached.key
		t.keyMu.RUnlock()
		return key, nil
	}
	t.keyMu.RUnlock()

	aad, _ := json.Marshal([]string{"kypost:document-key:1", org})
	key, err := openDocument(wrapped, t.master, aad)
	if err != nil || len(key) != 32 {
		return nil, errSealed
	}
	t.keyMu.Lock()
	if t.keyCache == nil {
		t.keyCache = map[string]cachedDataKey{}
	}
	t.keyCache[org] = cachedDataKey{wrapped: bytes.Clone(wrapped), key: key}
	t.keyMu.Unlock()
	return key, nil
}

func sealDocument(body, key, aad []byte) ([]byte, error) {
	env, err := cryptutil.SealAssociated(body, key, aad)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

func openDocument(body, key, aad []byte) ([]byte, error) {
	env, ok := cryptutil.ParseEnvelope(body)
	if !ok {
		return nil, errSealed
	}
	plain, err := cryptutil.OpenAssociated(env, key, aad)
	if err != nil {
		return nil, errSealed
	}
	return plain, nil
}

func (t *Table) Remove(ctx context.Context, path string, rev int64) error {
	if err := CheckPath(path); err != nil {
		return err
	}
	if rev <= 0 {
		return ErrStale
	}
	execCtx := ctx
	if !t.snapshot {
		if own, err := owner(path); err == nil && own != "" {
			execCtx = pgdialect.ScopedWrite(ctx, pgdialect.VolOwner.Key(own))
		}
	}
	res, err := t.db.ExecContext(execCtx, `DELETE FROM documents WHERE root = ? AND path = ? AND revision = ?`, t.root, path, rev)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		err = ErrStale
	}
	return err
}

// changeOwner reseals the documents, as their owner is bound into each ciphertext, and so is
// the org: one of another org doesn't open. The former owner's account may be gone. It keeps
// the exclusive schema writer (no owner scope): both owners' writers wait. check only reads.
func (t *Table) changeOwner(ctx context.Context, prefix, to string, check bool) error {
	if err := CheckPath(prefix); err != nil {
		return err
	}
	org, err := t.orgFor(ctx, to)
	if err != nil {
		return err
	}
	tx, err := t.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: check})
	if err != nil {
		return err
	}
	// Rollback is cleanup on early return; after Commit it reports ErrTxDone.
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT path, owner, body FROM documents WHERE root = ? AND path > ? AND path < ? AND owner <> ? ORDER BY path`,
		t.root, prefix+"/", prefix+"0", to)
	if err != nil {
		return err
	}
	defer rows.Close()
	type document struct {
		path, owner string
		body        []byte
	}
	var held []document
	for rows.Next() {
		var d document
		if err := rows.Scan(&d.path, &d.owner, &d.body); err != nil {
			return err
		}
		held = append(held, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	next, now := t.expressions()
	for _, d := range held {
		key, err := t.dataKey(ctx, tx, org, false)
		if err != nil {
			return err
		}
		body, err := openDocument(d.body, key, t.binding(d.path, d.owner, org))
		if err != nil {
			return err
		}
		if check {
			continue
		}
		if body, err = sealDocument(body, key, t.binding(d.path, to, org)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE documents SET owner = ?, body = ?, revision = `+next+`, updated_at = `+now+` WHERE root = ? AND path = ?`, to, body, t.root, d.path); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// List matches paths strictly under prefix + "/" by range, so no LIKE wildcard in a path
// widens it ('0' is the byte after '/'; the database is C-collated, dbbackend.Check).
func (t *Table) List(ctx context.Context, prefix string) ([]string, error) {
	if err := CheckPath(prefix); err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, `SELECT path FROM documents WHERE root = ? AND path > ? AND path < ? ORDER BY path`,
		t.root, prefix+"/", prefix+"0")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("vol: list: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// NewSnapshotTable is used only while operating on stopped, private SQLite restore
// staging. Runtime opens continue to require PostgreSQL through NewTable.
func NewSnapshotTable(db *sql.DB, root string, options TableOptions) (*Table, error) {
	if db == nil || root != "config" && root != "state" || options.Org == nil {
		return nil, errRoot
	}
	var version string
	if err := db.QueryRow(`SELECT sqlite_version()`).Scan(&version); err != nil {
		return nil, errRoot
	}
	return &Table{db: db, root: root, master: append([]byte(nil), options.MasterKey...), ownerFor: options.Owner, orgFor: options.Org, snapshot: true}, nil
}

func (t *Table) expressions() (revision, now string) {
	if t.snapshot {
		// Restore staging has one offline writer. ImportSQLite starts the live identity
		// sequence above every restored row before any replica can run.
		return `(SELECT coalesce(max(revision),0)+1 FROM documents)`, `CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)`
	}
	return nextRev, nowMillis
}

// errNoTable is a key asked for under a root no table is mounted on.
var errNoTable = errors.New("vol: the documents table is not mounted")

// OrgKey returns org's data key from the table mounted on root, for message bodies (MH11).
// A missing key is created only under the owner guard: issuer and subject's account must
// exist and belong to org, locked in the creating transaction, so a purge, which removes
// accounts first, can never be followed by a new key.
func OrgKey(ctx context.Context, root, issuer, subject, org string) ([]byte, error) {
	m, _ := mounted(filepath.Join(root, "objects"), func(m *mount) bool { _, ok := m.volume.(*Table); return ok })
	if m == nil {
		return nil, errNoTable
	}
	t := m.volume.(*Table)
	if key, err := t.dataKey(ctx, t.db, org, false); err == nil {
		return key, nil
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var record []byte
	if err := tx.QueryRowContext(ctx, `SELECT record FROM accounts WHERE issuer=? AND subject=? FOR KEY SHARE`, issuer, subject).Scan(&record); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errOwner
		}
		return nil, err
	}
	var account struct {
		Org string `json:"orgId"`
	}
	if json.Unmarshal(record, &account) != nil || account.Org == "" || account.Org != org {
		return nil, errOwner
	}
	key, err := t.dataKey(ctx, tx, org, true)
	if err != nil {
		return nil, err
	}
	return key, tx.Commit()
}
