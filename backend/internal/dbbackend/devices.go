package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"
)

// Which account holds a paired phone, for every server on one database. The account's own
// native_devices row stays the only thing that lets a phone in: this list just finds the
// account. A trigger on each account's native_devices keeps it in the same transaction, so
// no path that pairs or ends a phone can forget it, and its key gives a device ID to one
// account only.
//
// users is the catalog directory of the accounts ("state/users/"; a test's own directory in
// a shared test database). paired is the row's registered_at: where two accounts held one ID
// before the list existed, the later pairing keeps it.
const devicesDDL = `
ALTER TABLE kypost_catalog.stores ADD COLUMN IF NOT EXISTS devices_tracked BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE kypost_catalog.stores ADD COLUMN IF NOT EXISTS devices_failing TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS stores_devices_untracked ON kypost_catalog.stores(path) WHERE ` + untrackedStores + `;
CREATE TABLE IF NOT EXISTS kypost_catalog.devices (
 users TEXT NOT NULL, device_id TEXT NOT NULL,
 schema TEXT NOT NULL REFERENCES kypost_catalog.stores(schema) ON UPDATE CASCADE ON DELETE CASCADE,
 paired TEXT NOT NULL, PRIMARY KEY (users, device_id));
CREATE INDEX IF NOT EXISTS devices_schema ON kypost_catalog.devices(schema);
CREATE OR REPLACE FUNCTION kypost_catalog.note_device() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' THEN
  DELETE FROM kypost_catalog.devices WHERE schema = TG_TABLE_SCHEMA AND device_id = OLD.device_id;
  RETURN NULL;
 END IF;
 INSERT INTO kypost_catalog.devices AS d (users, device_id, schema, paired)
  SELECT regexp_replace(path, '[^/]+/state[.]db$', ''), NEW.device_id, schema, NEW.registered_at
  FROM kypost_catalog.stores WHERE schema = TG_TABLE_SCHEMA
  ON CONFLICT (users, device_id) DO UPDATE SET paired = excluded.paired WHERE d.schema = excluded.schema;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'the device belongs to another account' USING ERRCODE = 'unique_violation', CONSTRAINT = 'devices_pkey';
 END IF;
 RETURN NULL; END $$`

// untrackedStores are the accounts whose phones are not in the list yet: those from before
// it, and those an earlier version made since.
const untrackedStores = `kind = 'state' AND NOT devices_tracked AND path ~ '/users/[^/]+/state[.]db$'`

// deviceFillPatience is how long one account that cannot be listed keeps an unknown device
// ID at "try again". After it, once every other account is listed, an unknown ID is unknown
// again; the account is still tried and still logged.
const deviceFillPatience = `interval '1 hour'`

// accountOfStore splits the catalog path of an account's own state database.
func accountOfStore(rel string) (users, id string, ok bool) {
	dir, ok := strings.CutSuffix(rel, "/state.db")
	i := strings.LastIndexByte(dir, '/')
	if !ok || i < 0 || !strings.HasSuffix(dir[:i], "/users") {
		return "", "", false
	}
	return dir[:i+1], dir[i+1:], dir[i+1:] != ""
}

// trackDevicesTx lists the phones of the account whose state database is at rel, and keeps
// the list from then on. It does nothing for any other store. tx's search_path is on schema.
func trackDevicesTx(ctx context.Context, tx *sql.Tx, schema, rel string) error {
	users, id, ok := accountOfStore(rel)
	if !ok {
		return nil
	}
	// The trigger first: its lock keeps a pairing out until this commits.
	if _, err := tx.ExecContext(ctx, `CREATE OR REPLACE TRIGGER native_devices_owner AFTER INSERT OR DELETE ON native_devices FOR EACH ROW EXECUTE FUNCTION kypost_catalog.note_device();
DELETE FROM kypost_catalog.devices WHERE schema = '`+schema+`'`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.device_id, s.path, d.paired >= n.registered_at FROM native_devices n
 JOIN kypost_catalog.devices d ON d.users = ? AND d.device_id = n.device_id JOIN kypost_catalog.stores s ON s.schema = d.schema`, users)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var device, path string
		var stays bool
		if err := rows.Scan(&device, &path, &stays); err != nil {
			return err
		}
		_, keeps, _ := accountOfStore(path)
		loses := id
		if !stays {
			keeps, loses = id, keeps
		}
		slog.Warn("two accounts had one device ID; the later pairing keeps it, the other phone must sign in again", "device_id", device, "user_id", keeps, "target", loses)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kypost_catalog.devices AS d (users, device_id, schema, paired)
 SELECT ?, device_id, ?, registered_at FROM native_devices
 ON CONFLICT (users, device_id) DO UPDATE SET schema = excluded.schema, paired = excluded.paired WHERE d.paired < excluded.paired`, users, schema); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE kypost_catalog.stores SET devices_tracked = true, devices_failing = NULL WHERE schema = ?`, schema)
	return err
}

// TrackDevices lists the phones of every account under usersDir that is not listed yet, one
// short transaction each, and returns how many could not be. again also tries those that
// failed before.
func TrackDevices(ctx context.Context, usersDir string, again bool) (left int, err error) {
	cat, err := root(ctx)
	if err != nil {
		return 0, err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return 0, err
	}
	rows, err := cat.QueryContext(ctx, `SELECT path, schema, devices_failing IS NOT NULL FROM kypost_catalog.stores
 WHERE `+untrackedStores+` AND left(path, length(?)) = ? ORDER BY path`, users, users)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type account struct{ path, schema string }
	var todo []account
	for rows.Next() {
		var a account
		var failed bool
		if err := rows.Scan(&a.path, &a.schema, &failed); err != nil {
			return 0, err
		}
		if failed && !again {
			left++
			continue
		}
		todo = append(todo, a)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	for _, a := range todo {
		failure := trackAccount(ctx, a.schema, a.path)
		if failure == nil {
			continue
		}
		if ctx.Err() != nil {
			return left, ctx.Err()
		}
		var since time.Time
		err := cat.QueryRowContext(ctx, `UPDATE kypost_catalog.stores SET devices_failing = COALESCE(devices_failing, now())
 WHERE schema = ? AND NOT devices_tracked RETURNING devices_failing`, a.schema).Scan(&since)
		if errors.Is(err, sql.ErrNoRows) {
			continue // removed meanwhile, or listed by another server
		}
		if err != nil {
			return left, err
		}
		left++
		_, id, _ := accountOfStore(a.path)
		slog.Error("the phones of an account are not listed for the other servers", "user_id", id, "since", since.UTC().Format(time.RFC3339), "error", scrub(failure, current().url).Error())
	}
	return left, nil
}

// trackAccount takes the account's own writer lock, as any write to it does, and not the
// catalog's. The lock on its native_devices is not waited for longer than half a second,
// because every later write of that account's phones waits behind it.
func trackAccount(ctx context.Context, schema, rel string) error {
	db, err := pool(schema, false, false)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		return err
	}
	var listed bool
	if err := tx.QueryRowContext(ctx, `SELECT devices_tracked FROM kypost_catalog.stores WHERE schema = ?`, schema).Scan(&listed); err != nil || listed {
		return err
	}
	if err := trackDevicesTx(ctx, tx, schema, rel); err != nil {
		return err
	}
	return tx.Commit()
}

// DeviceAccount returns the account under usersDir that holds deviceID, "" for none. When
// there is none, unfinished says that some account is not listed yet, so that the answer is
// not final. It is one statement on two indexes: anybody can ask for an ID that never was.
func DeviceAccount(ctx context.Context, usersDir, deviceID string) (user string, unfinished bool, err error) {
	cat, err := root(ctx)
	if err != nil {
		return "", false, err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return "", false, err
	}
	var path sql.NullString
	if err := cat.QueryRowContext(ctx, `SELECT (SELECT s.path FROM kypost_catalog.devices d JOIN kypost_catalog.stores s ON s.schema = d.schema WHERE d.users = ? AND d.device_id = ?),
 EXISTS (SELECT 1 FROM kypost_catalog.stores WHERE `+untrackedStores+` AND left(path, length(?)) = ? AND COALESCE(devices_failing > now() - `+deviceFillPatience+`, true))`,
		users, deviceID, users, users).Scan(&path, &unfinished); err != nil {
		return "", false, scrub(err, current().url)
	}
	if !path.Valid {
		return "", unfinished, nil
	}
	_, user, _ = accountOfStore(path.String)
	return user, false, nil
}

// ForgetDevices empties the list and has the next server start fill it again, for a
// database that was restored.
func ForgetDevices(ctx context.Context) error {
	cat, err := root(ctx)
	if err != nil {
		return err
	}
	_, err = cat.ExecContext(ctx, `DELETE FROM kypost_catalog.devices; UPDATE kypost_catalog.stores SET devices_tracked = false, devices_failing = NULL WHERE devices_tracked OR devices_failing IS NOT NULL`)
	return err
}
