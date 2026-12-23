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
// a shared test database). paired is the row's registered_at as an instant, the earliest one
// if it is empty or no RFC 3339 time: where two accounts held one ID before the list
// existed, the later pairing keeps it, and at the same instant the one that is listed.
//
// devices_failing is since when an account could not be listed. It is a table of its own so
// that nothing that holds the account's row in stores can keep it from being written.
const devicesDDL = `
ALTER TABLE kypost_catalog.stores ADD COLUMN IF NOT EXISTS devices_tracked BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE kypost_catalog.stores ADD COLUMN IF NOT EXISTS devices_given_up BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS stores_devices_untracked ON kypost_catalog.stores(path) WHERE ` + untrackedStores + `;
CREATE INDEX IF NOT EXISTS stores_devices_waiting ON kypost_catalog.stores(path) WHERE ` + untrackedStores + ` AND NOT devices_given_up;
CREATE TABLE IF NOT EXISTS kypost_catalog.devices_failing (schema TEXT PRIMARY KEY, since TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS kypost_catalog.devices (
 users TEXT NOT NULL, device_id TEXT NOT NULL,
 schema TEXT NOT NULL REFERENCES kypost_catalog.stores(schema) ON UPDATE CASCADE ON DELETE CASCADE,
 paired TIMESTAMPTZ NOT NULL, PRIMARY KEY (users, device_id));
CREATE INDEX IF NOT EXISTS devices_schema ON kypost_catalog.devices(schema);
CREATE OR REPLACE FUNCTION kypost_catalog.device_paired(registered_at TEXT) RETURNS timestamptz LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN registered_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
  AND pg_input_is_valid(registered_at, 'timestamptz') THEN registered_at::timestamptz ELSE '-infinity' END $$;
CREATE OR REPLACE FUNCTION kypost_catalog.note_device() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' AND OLD.device_id <> NEW.device_id THEN
  DELETE FROM kypost_catalog.devices WHERE schema = TG_TABLE_SCHEMA AND device_id = OLD.device_id;
 END IF;
 IF TG_OP = 'DELETE' THEN
  RETURN NULL;
 END IF;
 INSERT INTO kypost_catalog.devices AS d (users, device_id, schema, paired)
  SELECT regexp_replace(path, '[^/]+/state[.]db$', ''), NEW.device_id, schema, kypost_catalog.device_paired(NEW.registered_at)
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

// How long the fill works on one account at most, on the note that it failed, and in one
// pass on the accounts that failed before.
const (
	deviceFillAccount = 5 * time.Second
	deviceFillNote    = 2 * time.Second
	deviceFillRetries = 30 * time.Second
)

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
	if _, err := tx.ExecContext(ctx, `CREATE OR REPLACE TRIGGER native_devices_owner AFTER INSERT OR DELETE OR UPDATE OF device_id, registered_at ON native_devices FOR EACH ROW EXECUTE FUNCTION kypost_catalog.note_device();
DELETE FROM kypost_catalog.devices WHERE schema = '`+schema+`'`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.device_id, s.path, d.paired >= kypost_catalog.device_paired(n.registered_at) FROM native_devices n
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
 SELECT ?, device_id, ?, kypost_catalog.device_paired(registered_at) FROM native_devices
 ON CONFLICT (users, device_id) DO UPDATE SET schema = excluded.schema, paired = excluded.paired WHERE d.paired < excluded.paired`, users, schema); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM kypost_catalog.devices_failing WHERE schema = '`+schema+`'; UPDATE kypost_catalog.stores SET devices_tracked = true, devices_given_up = false WHERE schema = '`+schema+`'`)
	return err
}

// TrackDevices lists the phones of every account under usersDir that is not listed yet, one
// short transaction each, and returns how many could not be. Every account that has not
// failed yet gets its turn, whatever happens to the others; again also tries those that
// failed before, in any order and for deviceFillRetries.
func TrackDevices(ctx context.Context, usersDir string, again bool) (left int, err error) {
	cat, err := root(ctx)
	if err != nil {
		return 0, err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return 0, err
	}
	rows, err := cat.QueryContext(ctx, `SELECT s.path, s.schema, f.since IS NOT NULL FROM kypost_catalog.stores s
 LEFT JOIN kypost_catalog.devices_failing f ON f.schema = s.schema
 WHERE `+untrackedStores+` AND s.path >= ? AND s.path < ? ORDER BY 3, CASE WHEN f.since IS NULL THEN s.path END, random()`, users, afterDirectory(users))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type account struct {
		path, schema string
		failed       bool
	}
	var todo []account
	for rows.Next() {
		var a account
		if err := rows.Scan(&a.path, &a.schema, &a.failed); err != nil {
			return 0, err
		}
		if a.failed && !again {
			left++
			continue
		}
		todo = append(todo, a)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	// Not cat: whoever holds an account's row may hold the catalog's writer lock with it, and
	// a row writer takes no such lock.
	notes, err := pool("", false, true)
	if err != nil {
		return 0, err
	}
	defer notes.Close()
	var retries time.Time
	for _, a := range todo {
		if a.failed {
			if retries.IsZero() {
				retries = time.Now()
			}
			if time.Since(retries) > deviceFillRetries {
				left++
				continue
			}
		}
		failure := trackAccount(ctx, a.schema, a.path)
		if failure == nil {
			continue
		}
		if ctx.Err() != nil {
			return left, ctx.Err()
		}
		left++
		since, err := noteFailing(ctx, notes, a.schema)
		_, id, _ := accountOfStore(a.path)
		slog.Error("the phones of an account are not listed for the other servers", "user_id", id, "since", since, "error", scrub(errors.Join(failure, err), current().url).Error())
	}
	if left > 0 {
		return left, giveUp(ctx, notes)
	}
	return 0, nil
}

// noteFailing keeps since when the account could not be listed.
func noteFailing(ctx context.Context, notes *sql.DB, schema string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, deviceFillNote)
	defer cancel()
	var since time.Time
	err := notes.QueryRowContext(ctx, `INSERT INTO kypost_catalog.devices_failing AS f (schema) VALUES (?)
 ON CONFLICT (schema) DO UPDATE SET since = f.since RETURNING since`, schema).Scan(&since)
	if err != nil {
		return "", err
	}
	return since.UTC().Format(time.RFC3339), nil
}

// giveUp takes the accounts that failed for longer than deviceFillPatience off the index an
// unknown device ID asks, and forgets the notes of those that are gone or listed. It waits
// for no account's row: one that somebody holds is still found by its note.
func giveUp(ctx context.Context, notes *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, deviceFillRetries)
	defer cancel()
	_, err := notes.ExecContext(ctx, `UPDATE kypost_catalog.stores SET devices_given_up = true WHERE schema IN (
 SELECT s.schema FROM kypost_catalog.stores s JOIN kypost_catalog.devices_failing f ON f.schema = s.schema
 WHERE NOT s.devices_tracked AND NOT s.devices_given_up AND f.since <= now() - `+deviceFillPatience+` FOR UPDATE OF s SKIP LOCKED);
DELETE FROM kypost_catalog.devices_failing f WHERE NOT EXISTS (SELECT 1 FROM kypost_catalog.stores s WHERE s.schema = f.schema AND NOT s.devices_tracked)`)
	return err
}

// afterDirectory is the first path behind every path under prefix, which ends in a slash.
// The database compares bytes (the C locale), so a range on the path's index finds them.
func afterDirectory(prefix string) string { return strings.TrimSuffix(prefix, "/") + "0" }

// trackAccount takes the account's own writer lock, as any write to it does, and not the
// catalog's. The lock on its native_devices is not waited for longer than half a second,
// because every later write of that account's phones waits behind it.
func trackAccount(ctx context.Context, schema, rel string) error {
	ctx, cancel := context.WithTimeout(ctx, deviceFillAccount)
	defer cancel()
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

// deviceAccountSQL finds a phone's account, and whether an account is still waited for. Both
// end at the first row of an index: neither the phones nor the accounts, however many were
// given up, make it slower (TestUnknownPhoneReadsNoAccounts). Its third part looks up the
// note of an account that is due to be given up.
const deviceAccountSQL = `SELECT (SELECT s.path FROM kypost_catalog.devices d JOIN kypost_catalog.stores s ON s.schema = d.schema WHERE d.users = ? AND d.device_id = ?),
 EXISTS (SELECT 1 FROM kypost_catalog.stores s WHERE ` + untrackedStores + ` AND NOT devices_given_up AND s.path >= ? AND s.path < ?
  AND COALESCE((SELECT f.since FROM kypost_catalog.devices_failing f WHERE f.schema = s.schema) > now() - ` + deviceFillPatience + `, true))`

// DeviceAccount returns the account under usersDir that holds deviceID, "" for none. When
// there is none, unfinished says that some account is not listed yet, so that the answer is
// not final. It is one statement: anybody can ask for an ID that never was.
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
	if err := cat.QueryRowContext(ctx, deviceAccountSQL, users, deviceID, users, afterDirectory(users)).Scan(&path, &unfinished); err != nil {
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
	_, err = cat.ExecContext(ctx, `DELETE FROM kypost_catalog.devices; DELETE FROM kypost_catalog.devices_failing;
 UPDATE kypost_catalog.stores SET devices_tracked = false, devices_given_up = false WHERE devices_tracked OR devices_given_up`)
	return err
}
