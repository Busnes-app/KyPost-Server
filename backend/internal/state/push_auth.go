package state

import (
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/cryptutil"
)

// WebPush (RFC 8291) auth secrets are sealed at rest with AES-256-GCM under a key
// derived from the existing TOTP master key (SECRET_DIR/totp-secret.key). The AAD
// binds each value to its table, column and row id, so a blob copied to another row
// does not open. A sealed value is pushAuthPrefix + the JSON envelope; plaintext
// secrets are base64url, so the prefix never collides with a legacy row.
const (
	pushAuthPrefix = "kpps1:"
	pushAuthLabel  = "kypost/webpush-auth/v1"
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
			if _, err := db.Exec(`UPDATE `+t.table+` SET auth = ? WHERE `+t.id+` = ? AND auth = ?`, sealed, r.id, r.auth); err != nil {
				return err
			}
		}
	}
	return nil
}
