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
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// WebPush (RFC 8291) auth secrets are sealed at rest with AES-256-GCM under a key
// derived from the existing TOTP master key (SECRET_DIR/totp-secret.key). The AAD
// binds each value to its table, column and row id, so a blob copied to another row
// does not open. A sealed value is pushAuthPrefix + the JSON envelope; plaintext
// secrets are base64url, so the prefix never collides with a legacy row.
const (
	pushAuthPrefix      = "kpps1:"
	pushAuthLabel       = "kypost/webpush-auth/v1"
	metaPushAuthSweptAt = "push_auth_swept_at"
)

func pushAuthKey() ([]byte, error) {
	master, err := cryptutil.LoadOrCreateKey(config.SecretFile("TOTP_SECRET_KEY_FILE", "totp-secret.key"))
	if err != nil {
		return nil, fmt.Errorf("webpush auth key: %w", err)
	}
	return hkdf.Key(sha256.New, master, nil, pushAuthLabel, 32)
}

func pushAuthAAD(table, rowID string) []byte {
	return []byte(pushAuthLabel + "\x00" + table + ".auth\x00" + rowID)
}

func sealPushAuth(table, rowID, plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, pushAuthPrefix) {
		return plain, nil
	}
	key, err := pushAuthKey()
	if err != nil {
		return "", err
	}
	env, err := cryptutil.SealAssociated([]byte(plain), key, pushAuthAAD(table, rowID))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return pushAuthPrefix + string(raw), nil
}

// openPushAuth returns a stored value as plaintext. A value without the prefix is a
// row not yet migrated and is returned as it is.
func openPushAuth(table, rowID, stored string) (string, error) {
	rest, sealed := strings.CutPrefix(stored, pushAuthPrefix)
	if !sealed {
		return stored, nil
	}
	var env cryptutil.EncryptedPayload
	if err := json.Unmarshal([]byte(rest), &env); err != nil {
		return "", errors.New("webpush auth: malformed sealed value")
	}
	key, err := pushAuthKey()
	if err != nil {
		return "", err
	}
	plain, err := cryptutil.OpenAssociated(env, key, pushAuthAAD(table, rowID))
	if err != nil {
		return "", errors.New("webpush auth: cannot open sealed value")
	}
	return string(plain), nil
}

// sealStoredPushAuth upgrades every plaintext row. Each row is its own guarded
// UPDATE (it matches only the plaintext it read), so a rerun after a crash seals
// what is left and never double-seals, and a concurrent re-registration wins.
func sealStoredPushAuth(db *sql.DB) error {
	return sealStoredPushAuthDB(db, !dbbackend.Postgres())
}

func sealStoredPushAuthDB(db *sql.DB, scrubSQLite bool) error {
	var updated int64
	for _, t := range []struct{ table, id string }{{"notifications", "endpoint"}, {"native_devices", "device_id"}} {
		rows, err := db.Query(`SELECT ` + t.id + `, auth FROM ` + t.table + ` WHERE auth <> '' AND auth NOT LIKE '` + pushAuthPrefix + `%'`)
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
		for _, r := range todo {
			sealed, err := sealPushAuth(t.table, r.id, r.auth)
			if err != nil {
				return err
			}
			res, err := db.Exec(`UPDATE `+t.table+` SET auth = ? WHERE `+t.id+` = ? AND auth = ?`, sealed, r.id, r.auth)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				updated += n
			}
		}
	}
	// When an existing SQLite DB actually upgraded plaintext rows, VACUUM and
	// truncate the WAL so the overwritten plaintext bytes do not remain in old
	// pages or WAL frames.
	if updated > 0 && scrubSQLite {
		if _, err := db.Exec(`VACUUM`); err != nil {
			return err
		}
		if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return err
		}
	}
	return nil
}

func sealExistingStateDB(dbPath string, pg bool) error {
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
	sealErr := sealStoredPushAuthDB(db, !pg)
	closeErr := db.Close()
	return errors.Join(sealErr, closeErr)
}

// SealAllPushAuth sweeps every existing account and extra-mailbox state store
// (including inactive or dormant accounts) under the root state directory,
// sealing any plaintext WebPush auth secrets in state.db, state.json, and
// state.json.migrated. Completion is recorded in the root state store only
// after every store and file succeeds, so startup surfaces failures before
// reporting readiness and retries on the next boot.
func (s *Store) SealAllPushAuth(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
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
	if err := sealStoredPushAuthDB(s.db, !pg); err != nil {
		return err
	}
	if err := sealMigratedStateFile(s.path() + ".migrated"); err != nil {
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
			if err := sealExistingStateDB(dbPath, true); err != nil {
				return err
			}
		}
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
			case "state.db":
				if !pg {
					return sealExistingStateDB(path, false)
				}
			case "state.json", "state.json.migrated":
				return sealMigratedStateFile(path)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return setMeta(s.db, metaPushAuthSweptAt, time.Now().UTC().Format(time.RFC3339))
}

// sealMigratedStateFile seals any plaintext WebPush auth secrets left in a
// retained state.json.migrated file (from either a fresh JSON->SQLite upgrade
// or an earlier one) using the same table/row AAD as the database rows. It
// preserves all other recovery data and rewrites the file atomically only when
// at least one plaintext value was sealed.
func sealMigratedStateFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		// Non-JSON artifact (not written by migrateJSONIfPresent); nothing structured to seal.
		return nil
	}
	changed := false
	for _, spec := range []struct{ field, table, idField string }{
		{"notifications", "notifications", "endpoint"},
		{"nativeDevices", "native_devices", "deviceId"},
	} {
		for k, v := range root {
			if !strings.EqualFold(k, spec.field) {
				continue
			}
			var items []map[string]json.RawMessage
			if err := json.Unmarshal(v, &items); err != nil || len(items) == 0 {
				continue
			}
			listChanged := false
			for _, item := range items {
				var rowID string
				if iv, ok := item[spec.idField]; ok {
					_ = json.Unmarshal(iv, &rowID)
				} else {
					for ik, iv := range item {
						if strings.EqualFold(ik, spec.idField) {
							_ = json.Unmarshal(iv, &rowID)
							break
						}
					}
				}
				for ak, av := range item {
					if !strings.EqualFold(ak, "auth") {
						continue
					}
					var auth string
					if err := json.Unmarshal(av, &auth); err != nil || auth == "" || strings.HasPrefix(auth, pushAuthPrefix) {
						continue
					}
					sealed, err := sealPushAuth(spec.table, rowID, auth)
					if err != nil {
						return err
					}
					enc, err := json.Marshal(sealed)
					if err != nil {
						return err
					}
					item[ak] = enc
					listChanged = true
				}
			}
			if listChanged {
				enc, err := json.Marshal(items)
				if err != nil {
					return err
				}
				root[k] = enc
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.AtomicWriteFile(path, out, 0o600)
}
