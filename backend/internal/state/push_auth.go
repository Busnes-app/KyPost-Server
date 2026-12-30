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
	"log/slog"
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
	// metaPushAuthCheckedAt completes the sweep on PostgreSQL. A release before
	// it recorded swept_at without checking the rewrite, so such an install is
	// swept once more; that release still finds the marker it knows.
	metaPushAuthCheckedAt = "push_auth_checked_at"
	// metaPushAuthRewrittenAt is set in each PostgreSQL store whose checked rewrite
	// is done, so a sweep that another store holds up doesn't repeat it.
	metaPushAuthRewrittenAt = "push_auth_rewritten_at"
)

// pushAuthRewriteTries is how often the sweep rewrites a store's tables before it
// leaves them to a later start: enough for a short transaction to end.
const pushAuthRewriteTries = 3

// pushAuthRewriteBudget is how long one start rewrites stores before it leaves the rest
// for the next one. A variable for tests.
var pushAuthRewriteBudget = 20 * time.Second

// pushAuthHeldStores is how many held stores one start waits for, each up to the
// session's lock timeout, before it leaves all further stores for the next one.
const pushAuthHeldStores = 3

// errPushAuthHeld: a table was held past the session's lock timeout.
var errPushAuthHeld = errors.New("push auth table is held")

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

func hasSealedPushAuthDB(ctx context.Context, db *sql.DB) (bool, error) {
	if shared, err := dbbackend.ServesShared(ctx); err != nil || shared {
		if err != nil {
			return false, err
		}
		return sealedPushAuthShared(ctx) // every account's at once
	}
	for _, table := range []string{"notifications", "native_devices"} {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE auth LIKE '`+pushAuthPrefix+`%' LIMIT 1`).Scan(&one)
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
	sealed, queryErr := hasSealedPushAuthDB(context.Background(), db)
	closeErr := db.Close()
	return sealed, errors.Join(queryErr, closeErr)
}

func hasSealedPushAuthFile(path string) (bool, error) {
	_, _, _, hasSealed, err := parsePushAuthStateFile(path)
	return hasSealed, err
}

func preflightPushAuthKeyStore(ctx context.Context, db *sql.DB, stateJSONPath string) error {
	_, keyErr := loadPushAuthKey()
	if keyErr == nil {
		return nil
	}
	if sealed, err := hasSealedPushAuthDB(ctx, db); err != nil {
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
//
// Nearly always there is nothing to do, and those reads end with ctx. An upgrade only keeps
// ctx's turn: cut off, it would start again at every open.
func sealStoredPushAuth(ctx context.Context, db *sql.DB) error {
	if shared, err := dbbackend.ServesShared(ctx); err != nil || shared {
		return err
	}
	const plain = ` WHERE auth <> '' AND auth NOT LIKE '` + pushAuthPrefix + `%')`
	pending, err := metaString(within{ctx, db}, metaPushAuthScrubPending)
	todo := pending != ""
	if err == nil && !todo {
		err = db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notifications`+plain+` OR EXISTS (SELECT 1 FROM native_devices`+plain).Scan(&todo)
	}
	if dbbackend.IsLockWait(err) || err == nil && !todo {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = sealStoredPushAuthDB(dbbackend.SameTurn(ctx), db, dbbackend.Postgres(), false, 1)
	if errors.Is(err, errPushAuthHeld) {
		return nil // a later open or sweep goes on
	}
	return err
}

// sealStoredPushAuthDB reports whether the store is clean: every row sealed and no
// rewrite outstanding. recheck rewrites a PostgreSQL store's tables once even when
// nothing is known to be outstanding; tries bounds the rewrites, 0 leaves them for later.
// A table somebody holds past the session's lock timeout, such as another replica's
// rewrite, ends in errPushAuthHeld. The caller leaves the store for later: a row not
// sealed yet stays readable.
func sealStoredPushAuthDB(ctx context.Context, db *sql.DB, pg, recheck bool, tries int) (clean bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if shared, err := dbbackend.ServesShared(ctx); err != nil || shared {
		return err == nil, err // subscriptions live in user-state scopes there, which only ever store sealed secrets
	}
	if _, keyErr := loadPushAuthKey(); keyErr != nil {
		if sealed, err := hasSealedPushAuthDB(ctx, db); err != nil {
			return false, err
		} else if sealed {
			return false, fmt.Errorf("sealed webpush auth exists in state store: %w", keyErr)
		}
	}
	defer func() { // after the key check, which must not be passed over
		if dbbackend.IsLockWait(err) {
			clean, err = false, errPushAuthHeld
		}
	}()
	scrubPending, err := metaString(within{ctx, db}, metaPushAuthScrubPending)
	if err != nil {
		return false, err
	}
	var (
		updated int64
		scope   string
	)
	for _, t := range []struct{ table, id string }{{"notifications", "endpoint"}, {"native_devices", "device_id"}} {
		rows, err := db.QueryContext(ctx, `SELECT `+t.id+`, auth FROM `+t.table+` WHERE auth <> '' AND auth NOT LIKE '`+pushAuthPrefix+`%'`)
		if err != nil {
			return false, err
		}
		type row struct{ id, auth string }
		var todo []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.auth); err != nil {
				_ = rows.Close()
				return false, err
			}
			todo = append(todo, r)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return false, err
		}
		if len(todo) > 0 && scope == "" {
			scope, err = ensurePushAuthScope(within{ctx, db})
			if err != nil {
				return false, err
			}
		}
		if len(todo) > 0 && scrubPending == "" {
			// Record scrub intent before rewriting plaintext rows so an
			// interrupted scrub, failed PostgreSQL table rewrite, or blocked
			// SQLite WAL checkpoint is still retried after every row is
			// already sealed (updated == 0).
			if err := setMeta(within{ctx, db}, metaPushAuthScrubPending, "1"); err != nil {
				return false, err
			}
			scrubPending = "1"
		}
		for _, r := range todo {
			sealed, err := sealPushAuth(scope, t.table, r.id, r.auth)
			if err != nil {
				return false, err
			}
			res, err := db.ExecContext(ctx, `UPDATE `+t.table+` SET auth = ? WHERE `+t.id+` = ? AND auth = ?`, sealed, r.id, r.auth)
			if err != nil {
				return false, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				updated += n
			}
		}
	}
	recheck = recheck && pg
	if recheck {
		rewritten, err := metaString(within{ctx, db}, metaPushAuthRewrittenAt)
		if err != nil {
			return false, err
		}
		recheck = rewritten == ""
	}
	// When an existing store upgraded plaintext rows (or a prior scrub did not
	// complete), rewrite the affected tables/database so overwritten plaintext
	// bytes do not remain in old pages, dead MVCC tuples, or WAL frames.
	if updated > 0 || scrubPending != "" || recheck {
		if pg {
			if clean, err := scrubPostgresPushAuthTables(ctx, db, tries); err != nil || !clean {
				return false, err
			}
			if err := setMeta(within{ctx, db}, metaPushAuthRewrittenAt, time.Now().UTC().Format(time.RFC3339)); err != nil {
				return false, err
			}
		} else {
			if err := scrubSQLitePushAuthDB(ctx, db); err != nil {
				return false, err
			}
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaPushAuthScrubPending); err != nil {
			return false, fmt.Errorf("clear push auth scrub marker: %w", err)
		}
	}
	return true, nil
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

// scrubPostgresPushAuthTables rewrites both tables and reports whether no older row
// version was kept. A table another session holds is skipped, but SKIP_LOCKED still waits
// for its indexes and TOAST table: that can end in the session's lock timeout.
//
// This covers the tables' own files. It does not reach the write-ahead log, replicas'
// copies of it or backups made earlier; those end with their own retention.
func scrubPostgresPushAuthTables(ctx context.Context, db *sql.DB, tries int) (bool, error) {
	var next int64
	if err := db.QueryRowContext(ctx, `SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint`).Scan(&next); err != nil {
		return false, fmt.Errorf("read transaction ID after push auth seal: %w", err)
	}
	todo := []string{"notifications", "native_devices"}
	for try := range tries {
		if try > 0 {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		var kept []string
		for _, table := range todo {
			clean, err := rewritePushAuthTable(ctx, db, table, next)
			if err != nil {
				return false, fmt.Errorf("rewrite %s after push auth seal: %w", table, err)
			}
			if !clean {
				kept = append(kept, table)
			}
		}
		if todo = kept; len(todo) == 0 {
			return true, nil
		}
	}
	return false, nil
}

// afterPushAuthRewrite lets a test act between a rewrite and what follows it.
var afterPushAuthRewrite = func(table string) {}

// rewritePushAuthTable reports whether the table was rewritten without any row version
// replaced before transaction ID next. VACUUM FULL copies such a version, its TOAST
// values included, while a transaction, prepared transaction or replication slot in this
// database could still need it. The table's relfrozenxid shows how far that is over: once
// it is not before next, nothing can need one any more. But a plain vacuum moves it too
// and leaves the bytes, so it proves nothing about the rewrite before it, only about one
// that starts afterwards. Hence rewrite, look, and rewrite again. A table somebody holds
// is skipped and keeps its file node.
func rewritePushAuthTable(ctx context.Context, db *sql.DB, table string, next int64) (bool, error) {
	look := func() (node int64, over bool, err error) {
		var cutoff int64
		err = db.QueryRowContext(ctx, `SELECT relfilenode::text::bigint, relfrozenxid::text::bigint FROM pg_class WHERE oid = to_regclass(?)`, table).Scan(&node, &cutoff)
		// relfrozenxid is the low 32 bits, on a circle: compare as PostgreSQL does.
		return node, int32(uint32(cutoff)-uint32(next)) >= 0, err
	}
	node, over, err := look()
	for err == nil {
		if _, err = db.ExecContext(pgdialect.AtomicWrite(ctx), `VACUUM (FULL, SKIP_LOCKED) `+table); err != nil {
			break
		}
		afterPushAuthRewrite(table)
		before, wasOver := node, over
		if node, over, err = look(); err == nil && (wasOver || !over) {
			return wasOver && node != before, nil
		}
	}
	return false, err
}

func sealExistingStateDB(ctx context.Context, dbPath string, pg, recheck bool, tries int) (bool, error) {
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
		return false, fmt.Errorf("open %s for push auth sweep: %w", dbPath, err)
	}
	clean, sealErr := sealStoredPushAuthDB(ctx, db, pg, recheck, tries)
	closeErr := db.Close()
	return clean, errors.Join(sealErr, closeErr)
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
// surfaces failures before reporting readiness and retries on the next boot. On
// PostgreSQL an older transaction can hold a rewrite up, and many stores take time;
// neither fails the start: the sweep stays open and goes on at the next one.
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
	pg, err := dbbackend.Held(filepath.Join(s.baseDir, "state.db"))
	if err != nil {
		return fmt.Errorf("check backend for push auth sweep: %w", err)
	}
	checked, err := metaString(s.db, metaPushAuthCheckedAt)
	if err != nil {
		return err
	}
	if swept != "" && (checked != "" || !pg) {
		return nil
	}

	began := time.Now()
	held := 0
	clean, err := sealStoredPushAuthDB(ctx, s.db, pg, true, pushAuthRewriteTries)
	if errors.Is(err, errPushAuthHeld) {
		held++
	} else if err != nil {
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
			// What held one store's rewrite up most likely holds up the others':
			// seal their rows and leave the rewrites, so the start stays quick. The same
			// once many stores have used the time up; finished ones are not repeated.
			tries := pushAuthRewriteTries
			if !clean || time.Since(began) > pushAuthRewriteBudget {
				tries = 0
			}
			ok, err := sealExistingStateDB(ctx, dbPath, true, true, tries)
			clean = clean && ok
			if errors.Is(err, errPushAuthHeld) {
				if held++; held == pushAuthHeldStores {
					break
				}
			} else if err != nil {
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
				_, err := sealExistingStateDB(ctx, path, false, false, 1)
				return err
			})
			if err != nil {
				return err
			}
		}
	}
	if !clean {
		slog.Warn("push key clean-up is not finished; it goes on at the next start")
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if pg {
		if err := setMeta(s.db, metaPushAuthCheckedAt, now); err != nil {
			return err
		}
	}
	return setMeta(s.db, metaPushAuthSweptAt, now)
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
