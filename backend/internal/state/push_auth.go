package state

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// WebPush (RFC 8291) auth secrets are sealed at rest with AES-256-GCM under a key
// derived from the existing TOTP master key (SECRET_DIR/totp-secret.key). The AAD
// binds each value to its immutable store scope, table, column and row id, so a
// blob copied to another row, table, or account does not open. A sealed value is
// pushAuthPrefix + the JSON envelope; plaintext secrets are base64url, so the
// prefix never collides with a legacy row.
const (
	pushAuthPrefix           = "kpps1:"
	pushAuthLabel            = "kypost/webpush-auth/v1"
	metaPushAuthScope        = "push_auth_scope"
	metaPushAuthSweptAt      = "push_auth_swept_at"
	metaPushAuthScrubPending = "push_auth_scrub_pending"
)

var pushAuthFileSpecs = []struct{ field, table, idField string }{
	{"notifications", "notifications", "endpoint"},
	{"nativeDevices", "native_devices", "deviceId"},
}

func pushAuthKeyPath() string {
	return config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key")
}

func derivePushAuthKey(master []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, pushAuthLabel, 32)
}

// loadPushAuthKey loads the existing master key without ever creating one.
// Every decrypt path and startup preflight uses this so an empty or unmounted
// SECRET_DIR fails loudly instead of minting a fresh key and mixing keys.
func loadPushAuthKey() ([]byte, error) {
	master, err := cryptutil.LoadKey(pushAuthKeyPath())
	if err != nil {
		return nil, fmt.Errorf("webpush auth key: %w", err)
	}
	return derivePushAuthKey(master)
}

func loadOrCreatePushAuthKey() ([]byte, error) {
	master, err := cryptutil.LoadOrCreateKey(pushAuthKeyPath())
	if err != nil {
		return nil, fmt.Errorf("webpush auth key: %w", err)
	}
	return derivePushAuthKey(master)
}

func pushAuthAAD(scope, table, rowID string) []byte {
	return []byte(pushAuthLabel + "\x00" + scope + "\x00" + table + ".auth\x00" + rowID)
}

func loadPushAuthScope(q queryer) (string, error) {
	return metaString(q, metaPushAuthScope)
}

func ensurePushAuthScope(q interface {
	queryer
	execer
}) (string, error) {
	scope, err := metaString(q, metaPushAuthScope)
	if err != nil {
		return "", err
	}
	if scope != "" {
		return scope, nil
	}
	fresh, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", err
	}
	if _, err := q.Exec(`INSERT OR IGNORE INTO meta(key, value) VALUES(?, ?)`, metaPushAuthScope, fresh); err != nil {
		return "", err
	}
	scope, err = metaString(q, metaPushAuthScope)
	if err != nil {
		return "", err
	}
	if scope == "" {
		return "", errors.New("webpush auth: failed to persist store scope")
	}
	return scope, nil
}

// sealPushAuthWithKey always treats plain as plaintext (never passing through
// caller-supplied kpps1: strings) and binds the ciphertext to scope, table, and
// rowID.
func sealPushAuthWithKey(key []byte, scope, table, rowID, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if scope == "" {
		return "", errors.New("webpush auth: missing store scope")
	}
	env, err := cryptutil.SealAssociated([]byte(plain), key, pushAuthAAD(scope, table, rowID))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return pushAuthPrefix + string(raw), nil
}

func sealPushAuth(scope, table, rowID, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	key, err := loadOrCreatePushAuthKey()
	if err != nil {
		return "", err
	}
	return sealPushAuthWithKey(key, scope, table, rowID, plain)
}

// openPushAuth returns a stored value as plaintext. A value without the prefix is a
// row not yet migrated and is returned as it is.
func openPushAuth(scope, table, rowID, stored string) (string, error) {
	rest, sealed := strings.CutPrefix(stored, pushAuthPrefix)
	if !sealed {
		return stored, nil
	}
	if scope == "" {
		return "", errors.New("webpush auth: missing store scope")
	}
	var env cryptutil.EncryptedPayload
	if err := json.Unmarshal([]byte(rest), &env); err != nil {
		return "", errors.New("webpush auth: malformed sealed value")
	}
	key, err := loadPushAuthKey()
	if err != nil {
		return "", err
	}
	plain, err := cryptutil.OpenAssociated(env, key, pushAuthAAD(scope, table, rowID))
	if err != nil {
		return "", errors.New("webpush auth: cannot open sealed value")
	}
	return string(plain), nil
}

func hasSealedPushAuthDB(db *sql.DB) (bool, error) {
	if shared, err := dbbackend.ServesShared(context.Background()); err != nil || shared {
		if err != nil {
			return false, err
		}
		return sealedPushAuthShared(context.Background()) // every account's at once
	}
	for _, table := range []string{"notifications", "native_devices"} {
		var one int
		err := db.QueryRow(`SELECT 1 FROM ` + table + ` WHERE auth LIKE '` + pushAuthPrefix + `%' LIMIT 1`).Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return false, nil
}

func hasSealedPushAuthExistingDB(dbPath string, pg bool) (bool, error) {
	var (
		db  *sql.DB
		err error
	)
	if pg {
		db, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: Kind, DDL: pgSchema, Create: false})
		if errors.Is(err, dbbackend.ErrNotFound) {
			return false, nil
		}
	} else {
		if _, statErr := os.Stat(dbPath); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("stat %s for push auth preflight: %w", dbPath, statErr)
		}
		db, err = openSQLiteDB(dbPath, "")
	}
	if err != nil {
		return false, fmt.Errorf("open %s for push auth preflight: %w", dbPath, err)
	}
	sealed, queryErr := hasSealedPushAuthDB(db)
	closeErr := db.Close()
	return sealed, errors.Join(queryErr, closeErr)
}

func hasSealedPushAuthFile(path string) (bool, error) {
	_, _, _, hasSealed, err := parsePushAuthStateFile(path)
	return hasSealed, err
}

func preflightPushAuthKeyStore(db *sql.DB, stateJSONPath string) error {
	_, keyErr := loadPushAuthKey()
	if keyErr == nil {
		return nil
	}
	if sealed, err := hasSealedPushAuthDB(db); err != nil {
		return err
	} else if sealed {
		return fmt.Errorf("sealed webpush auth exists in state store: %w", keyErr)
	}
	for _, p := range []string{stateJSONPath, stateJSONPath + ".migrated"} {
		if sealed, err := hasSealedPushAuthFile(p); err != nil {
			return err
		} else if sealed {
			return fmt.Errorf("sealed webpush auth exists in %s: %w", p, keyErr)
		}
	}
	return nil
}

// PreflightPushAuthKey verifies via load-only key access that totp-secret.key
// is present and readable whenever any existing state store or legacy state
// file under baseDir already holds sealed WebPush auth data. Run before any
// key creator so an empty SECRET_DIR refuses startup instead of minting a new
// key and permanently mixing keys.
func PreflightPushAuthKey(ctx context.Context, baseDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, keyErr := loadPushAuthKey()
	if keyErr == nil {
		return nil
	}
	rootDB := filepath.Join(baseDir, "state.db")
	pg, err := dbbackend.Held(rootDB)
	if err != nil {
		return fmt.Errorf("check backend for push auth preflight: %w", err)
	}
	for _, p := range []string{filepath.Join(baseDir, "state.json"), filepath.Join(baseDir, "state.json.migrated")} {
		if sealed, err := hasSealedPushAuthFile(p); err != nil {
			return err
		} else if sealed {
			return fmt.Errorf("sealed webpush auth exists in %s: %w", p, keyErr)
		}
	}
	if sealed, err := hasSealedPushAuthExistingDB(rootDB, pg); err != nil {
		return err
	} else if sealed {
		return fmt.Errorf("sealed webpush auth exists in %s: %w", rootDB, keyErr)
	}
	trees := []string{
		filepath.Join(baseDir, "users"),
		filepath.Join(baseDir, "mailboxes"),
	}
	if pg {
		paths, err := dbbackend.StoresUnder(ctx, Kind, trees...)
		if err != nil {
			return fmt.Errorf("list state stores for push auth preflight: %w", err)
		}
		for _, dbPath := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			if sealed, err := hasSealedPushAuthExistingDB(dbPath, true); err != nil {
				return err
			} else if sealed {
				return fmt.Errorf("sealed webpush auth exists in %s: %w", dbPath, keyErr)
			}
		}
	}
	for _, root := range trees {
		var foundPath string
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if errors.Is(walkErr, os.ErrNotExist) && path == root {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			switch entry.Name() {
			case "state.db":
				if !pg {
					sealed, err := hasSealedPushAuthExistingDB(path, false)
					if err != nil {
						return err
					}
					if sealed {
						foundPath = path
						return fs.SkipAll
					}
				}
			case "state.json", "state.json.migrated":
				sealed, err := hasSealedPushAuthFile(path)
				if err != nil {
					return err
				}
				if sealed {
					foundPath = path
					return fs.SkipAll
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if foundPath != "" {
			return fmt.Errorf("sealed webpush auth exists in %s: %w", foundPath, keyErr)
		}
	}
	return nil
}

// sealStoredPushAuth upgrades every plaintext row. Each row is its own guarded
// UPDATE (it matches only the plaintext it read), so a rerun after a crash seals
// what is left and never double-seals, and a concurrent re-registration wins.
func sealStoredPushAuth(db *sql.DB) error {
	return sealStoredPushAuthDB(context.Background(), db, dbbackend.Postgres())
}

func sealStoredPushAuthDB(ctx context.Context, db *sql.DB, pg bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil || shared {
		return err // subscriptions live in user-state scopes there, which only ever store sealed secrets
	}
	if _, keyErr := loadPushAuthKey(); keyErr != nil {
		if sealed, err := hasSealedPushAuthDB(db); err != nil {
			return err
		} else if sealed {
			return fmt.Errorf("sealed webpush auth exists in state store: %w", keyErr)
		}
	}
	scrubPending, err := metaString(db, metaPushAuthScrubPending)
	if err != nil {
		return err
	}
	var (
		updated int64
		scope   string
	)
	for _, t := range []struct{ table, id string }{{"notifications", "endpoint"}, {"native_devices", "device_id"}} {
		rows, err := db.QueryContext(ctx, `SELECT `+t.id+`, auth FROM `+t.table+` WHERE auth <> '' AND auth NOT LIKE '`+pushAuthPrefix+`%'`)
		if err != nil {
			return err
		}
		type row struct{ id, auth string }
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.auth); err != nil {
				_ = rows.Close()
				return err
			}
			todo = append(todo, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(todo) > 0 && scope == "" {
			scope, err = ensurePushAuthScope(db)
			if err != nil {
				return err
			}
		}
		if len(todo) > 0 && scrubPending == "" {
			// Record scrub intent before rewriting plaintext rows so an
			// interrupted scrub, failed PostgreSQL table rewrite, or blocked
			// SQLite WAL checkpoint is still retried after every row is
			// already sealed (updated == 0).
			if err := setMeta(db, metaPushAuthScrubPending, "1"); err != nil {
				return err
			}
			scrubPending = "1"
		}
		for _, r := range todo {
			sealed, err := sealPushAuth(scope, t.table, r.id, r.auth)
			if err != nil {
				return err
			}
			res, err := db.ExecContext(ctx, `UPDATE `+t.table+` SET auth = ? WHERE `+t.id+` = ? AND auth = ?`, sealed, r.id, r.auth)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				updated += n
			}
		}
	}
	// When an existing store upgraded plaintext rows (or a prior scrub did not
	// complete), rewrite the affected tables/database so overwritten plaintext
	// bytes do not remain in old pages, dead MVCC tuples, or WAL frames.
	if updated > 0 || scrubPending != "" {
		if pg {
			if err := scrubPostgresPushAuthTables(ctx, db); err != nil {
				return err
			}
		} else {
			if err := scrubSQLitePushAuthDB(ctx, db); err != nil {
				return err
			}
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaPushAuthScrubPending); err != nil {
			return fmt.Errorf("clear push auth scrub marker: %w", err)
		}
	}
	return nil
}

func scrubSQLitePushAuthDB(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("vacuum after push auth seal: %w", err)
	}
	var busy, logPages, checkpointed int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logPages, &checkpointed); err != nil {
		return fmt.Errorf("wal checkpoint after push auth seal: %w", err)
	}
	if busy != 0 || logPages > 0 || (logPages >= 0 && checkpointed < logPages) {
		return fmt.Errorf("wal checkpoint blocked during push auth scrub (busy=%d log=%d checkpointed=%d)", busy, logPages, checkpointed)
	}
	return nil
}

func scrubPostgresPushAuthTables(ctx context.Context, db *sql.DB) error {
	atomicCtx := pgdialect.AtomicWrite(ctx)
	for _, table := range []string{"notifications", "native_devices"} {
		if _, err := db.ExecContext(atomicCtx, `VACUUM FULL `+table); err != nil {
			return fmt.Errorf("vacuum full %s after push auth seal: %w", table, err)
		}
	}
	return nil
}

func sealExistingStateDB(ctx context.Context, dbPath string, pg bool) error {
	var (
		db  *sql.DB
		err error
	)
	if pg {
		db, err = dbbackend.Open(dbPath, dbbackend.Options{Kind: Kind, DDL: pgSchema, Create: false})
	} else {
		db, err = openSQLiteDB(dbPath, "")
	}
	if err != nil {
		return fmt.Errorf("open %s for push auth sweep: %w", dbPath, err)
	}
	sealErr := sealStoredPushAuthDB(ctx, db, pg)
	closeErr := db.Close()
	return errors.Join(sealErr, closeErr)
}

func sweepLocalPushAuthFiles(ctx context.Context, baseDir string) error {
	for _, p := range []string{filepath.Join(baseDir, "state.json"), filepath.Join(baseDir, "state.json.migrated")} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sealMigratedStateFile(p); err != nil {
			return err
		}
	}
	trees := []string{
		filepath.Join(baseDir, "users"),
		filepath.Join(baseDir, "mailboxes"),
	}
	for _, root := range trees {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if errors.Is(walkErr, os.ErrNotExist) && path == root {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			switch entry.Name() {
			case "state.json", "state.json.migrated":
				return sealMigratedStateFile(path)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// SealAllPushAuth sweeps every existing account and extra-mailbox state store
// (including inactive or dormant accounts) under the root state directory,
// sealing any plaintext WebPush auth secrets in state.db, state.json, and
// state.json.migrated. Host-local legacy files are always swept before
// honouring the shared database completion marker, and completion is recorded
// in the root state store only after every store and file succeeds so startup
// surfaces failures before reporting readiness and retries on the next boot.
func (s *Store) SealAllPushAuth(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	base, err := s.base()
	if err != nil {
		return err
	}
	if err := PreflightPushAuthKey(ctx, base); err != nil {
		return err
	}
	if err := sweepLocalPushAuthFiles(ctx, base); err != nil {
		return err
	}
	swept, err := metaString(s.db, metaPushAuthSweptAt)
	if err != nil {
		return err
	}
	if swept != "" {
		return nil
	}

	pg, err := dbbackend.Held(filepath.Join(s.baseDir, "state.db"))
	if err != nil {
		return fmt.Errorf("check backend for push auth sweep: %w", err)
	}
	if err := sealStoredPushAuthDB(ctx, s.db, pg); err != nil {
		return err
	}

	trees := []string{
		filepath.Join(s.baseDir, "users"),
		filepath.Join(s.baseDir, "mailboxes"),
	}
	if pg {
		paths, err := dbbackend.StoresUnder(ctx, Kind, trees...)
		if err != nil {
			return fmt.Errorf("list state stores for push auth sweep: %w", err)
		}
		for _, dbPath := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := sealExistingStateDB(ctx, dbPath, true); err != nil {
				return err
			}
		}
	} else {
		for _, root := range trees {
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
				if errors.Is(walkErr, os.ErrNotExist) && path == root {
					return nil
				}
				if walkErr != nil {
					return walkErr
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if entry.IsDir() || entry.Name() != "state.db" {
					return nil
				}
				return sealExistingStateDB(ctx, path, false)
			})
			if err != nil {
				return err
			}
		}
	}
	return setMeta(s.db, metaPushAuthSweptAt, time.Now().UTC().Format(time.RFC3339))
}

type pushAuthFileTarget struct {
	itemIdx int
	authKey string
	table   string
	rowID   string
	plain   string
}

type pushAuthFileGroup struct {
	rootKey string
	items   []map[string]json.RawMessage
	targets []pushAuthFileTarget
}

func parsePushAuthStateFile(path string) (map[string]json.RawMessage, string, []pushAuthFileGroup, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", nil, false, nil
		}
		return nil, "", nil, false, fmt.Errorf("read %s: %w", path, err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, "", nil, false, fmt.Errorf("parse %s: %w", path, err)
	}
	if root == nil {
		return nil, "", nil, false, fmt.Errorf("parse %s: expected JSON object", path)
	}
	var fileScope string
	if sv, ok := root["pushAuthScope"]; ok {
		if err := json.Unmarshal(sv, &fileScope); err != nil {
			return nil, "", nil, false, fmt.Errorf("parse %s: pushAuthScope: %w", path, err)
		}
	} else {
		for k, sv := range root {
			if strings.EqualFold(k, "pushAuthScope") {
				if err := json.Unmarshal(sv, &fileScope); err != nil {
					return nil, "", nil, false, fmt.Errorf("parse %s: %s: %w", path, k, err)
				}
				break
			}
		}
	}
	var (
		groups    []pushAuthFileGroup
		hasSealed bool
	)
	for _, spec := range pushAuthFileSpecs {
		for k, v := range root {
			if !strings.EqualFold(k, spec.field) {
				continue
			}
			var items []map[string]json.RawMessage
			if err := json.Unmarshal(v, &items); err != nil {
				return nil, "", nil, false, fmt.Errorf("parse %s: %s: %w", path, k, err)
			}
			var targets []pushAuthFileTarget
			for idx, item := range items {
				if item == nil {
					return nil, "", nil, false, fmt.Errorf("parse %s: %s[%d]: expected JSON object", path, k, idx)
				}
				var rowID string
				if iv, ok := item[spec.idField]; ok {
					if err := json.Unmarshal(iv, &rowID); err != nil {
						return nil, "", nil, false, fmt.Errorf("parse %s: %s[%d].%s: %w", path, k, idx, spec.idField, err)
					}
				} else {
					for ik, iv := range item {
						if strings.EqualFold(ik, spec.idField) {
							if err := json.Unmarshal(iv, &rowID); err != nil {
								return nil, "", nil, false, fmt.Errorf("parse %s: %s[%d].%s: %w", path, k, idx, ik, err)
							}
							break
						}
					}
				}
				for ak, av := range item {
					if !strings.EqualFold(ak, "auth") {
						continue
					}
					var auth string
					if err := json.Unmarshal(av, &auth); err != nil {
						return nil, "", nil, false, fmt.Errorf("parse %s: %s[%d].%s: %w", path, k, idx, ak, err)
					}
					if auth == "" {
						continue
					}
					if strings.HasPrefix(auth, pushAuthPrefix) {
						hasSealed = true
						continue
					}
					targets = append(targets, pushAuthFileTarget{
						itemIdx: idx,
						authKey: ak,
						table:   spec.table,
						rowID:   rowID,
						plain:   auth,
					})
				}
			}
			if len(targets) > 0 {
				groups = append(groups, pushAuthFileGroup{
					rootKey: k,
					items:   items,
					targets: targets,
				})
			}
		}
	}
	if hasSealed && fileScope == "" {
		return nil, "", nil, false, fmt.Errorf("parse %s: sealed webpush auth missing pushAuthScope", path)
	}
	return root, fileScope, groups, hasSealed, nil
}

// sealMigratedStateFile seals any plaintext WebPush auth secrets left in a
// retained state.json or state.json.migrated file using a file-scoped AAD
// matching the database row AAD format. It preserves all other recovery data,
// returns a contextual error if an existing file cannot be fully parsed, and
// rewrites the file atomically only when at least one plaintext value was sealed.
func sealMigratedStateFile(path string) error {
	root, fileScope, groups, hasSealed, err := parsePushAuthStateFile(path)
	if err != nil || root == nil {
		return err
	}
	var key []byte
	if hasSealed {
		key, err = loadPushAuthKey()
		if err != nil {
			return fmt.Errorf("sealed webpush auth exists in %s: %w", path, err)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	if key == nil {
		key, err = loadOrCreatePushAuthKey()
		if err != nil {
			return err
		}
	}
	if fileScope == "" {
		fileScope, err = fsutil.NewUUIDv4()
		if err != nil {
			return err
		}
		encScope, err := json.Marshal(fileScope)
		if err != nil {
			return err
		}
		root["pushAuthScope"] = encScope
	}
	for _, g := range groups {
		for _, t := range g.targets {
			sealed, err := sealPushAuthWithKey(key, fileScope, t.table, t.rowID, t.plain)
			if err != nil {
				return err
			}
			enc, err := json.Marshal(sealed)
			if err != nil {
				return err
			}
			g.items[t.itemIdx][t.authKey] = enc
		}
		enc, err := json.Marshal(g.items)
		if err != nil {
			return err
		}
		root[g.rootKey] = enc
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.AtomicWriteFile(path, out, 0o600)
}
