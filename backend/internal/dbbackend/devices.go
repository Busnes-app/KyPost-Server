package dbbackend

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/logging"
)

// Which account holds a paired phone, for every server on one database. The account's own
// native_devices row stays the only thing that lets a phone in: this list just finds the
// account. A trigger on each account's native_devices keeps it in the same transaction, so
// no path that pairs or ends a phone can forget it, and its key gives a device ID to one
// account only.
//
// Serving shared_v2 there is no list: the phones of all accounts are one table, whose key does
// both (state.RoutingOwnerShared), and the functions that keep the list do nothing.
//
// users is the catalog directory of the accounts ("state/users/"; a test's own directory in
// a shared test database). paired is the row's registered_at as an instant, the earliest one
// if it is empty or no RFC 3339 time: where two accounts held one ID before the list
// existed, the later pairing keeps it, and at the same instant the one that is listed.
//
// devices_unlisted has the accounts whose phones are not in the list: those from before it,
// and those an earlier version makes, which the trigger on stores enters. An unknown device
// ID waits for one of them until "until", which the row has from the start, so that it ends
// also where nothing more can be written to the row. failed marks one that could not be
// listed. It is a table of its own so that nothing that holds the account's row in stores
// matters, and so that the question for the last "until" is one step in one index, whatever
// the planner knows (TestUnknownPhoneReadsNoAccounts).
//
// Each object is made only where it is missing: even CREATE INDEX IF NOT EXISTS takes a lock,
// and root holds stores, which a pairing on another server reads after devices. If a table or
// the trigger was missing, every account is listed anew. Two servers that start together do
// this one after the other: catalog runs a write in a transaction that takes the catalog's
// writer lock first (pgdialect's autoWrap), and to_regclass looks only after that
// (TestServersStartTogether).
const devicesDDL = `
CREATE OR REPLACE FUNCTION kypost_catalog.note_account() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 INSERT INTO kypost_catalog.devices_unlisted (schema, users) SELECT schema, regexp_replace(path, '[^/]+/state[.]db$', '')
  FROM kypost_catalog.stores WHERE schema = NEW.schema AND ` + accountStores + ` ON CONFLICT (schema) DO UPDATE SET users = excluded.users;
 RETURN NULL; END $$;
DO $do$ DECLARE anew BOOLEAN := false; BEGIN
 IF to_regclass('kypost_catalog.devices') IS NULL THEN
  CREATE TABLE kypost_catalog.devices (
   users TEXT NOT NULL, device_id TEXT NOT NULL,
   schema TEXT NOT NULL REFERENCES kypost_catalog.stores(schema) ON UPDATE CASCADE ON DELETE CASCADE,
   paired TIMESTAMPTZ NOT NULL, PRIMARY KEY (users, device_id));
  anew := true;
 END IF;
 IF to_regclass('kypost_catalog.devices_schema') IS NULL THEN
  CREATE INDEX devices_schema ON kypost_catalog.devices(schema);
 END IF;
 IF to_regclass('kypost_catalog.devices_unlisted') IS NULL THEN
  CREATE TABLE kypost_catalog.devices_unlisted (
   schema TEXT PRIMARY KEY REFERENCES kypost_catalog.stores(schema) ON UPDATE CASCADE ON DELETE CASCADE,
   users TEXT NOT NULL, until TIMESTAMPTZ NOT NULL DEFAULT now() + ` + deviceFillPatience + `, failed BOOLEAN NOT NULL DEFAULT false);
  anew := true;
 END IF;
 IF to_regclass('kypost_catalog.devices_unlisted_until') IS NULL THEN
  CREATE INDEX devices_unlisted_until ON kypost_catalog.devices_unlisted(users, until);
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'kypost_catalog.stores'::regclass AND tgname = 'stores_unlisted') THEN
  CREATE TRIGGER stores_unlisted AFTER INSERT OR UPDATE OF path ON kypost_catalog.stores FOR EACH ROW EXECUTE FUNCTION kypost_catalog.note_account();
  anew := true;
 END IF;
 IF anew THEN
  ` + unlistAccounts + `;
 END IF;
END $do$;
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

// accountStores are the rows of stores that are an account's state, also while it is prepared.
const accountStores = `kind IN ('state', '` + pendingPrefix + `state') AND path ~ '/users/[^/]+/state[.]db$'`

// unlistAccounts has every account listed anew.
const unlistAccounts = `INSERT INTO kypost_catalog.devices_unlisted (schema, users) SELECT schema, regexp_replace(path, '[^/]+/state[.]db$', '')
  FROM kypost_catalog.stores WHERE ` + accountStores + ` ON CONFLICT (schema) DO UPDATE SET until = excluded.until, failed = false`

// deviceFillPatience is how long one account that is not listed keeps an unknown device ID at
// "try again". After it, once every other account is listed, an unknown ID is unknown again;
// the account is still tried and still logged.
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
		slog.Warn("two accounts had one device ID; the later pairing keeps it, the other phone must sign in again", "device_id", device, "user_id", logging.Escape(keeps), "target", logging.Escape(loses))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kypost_catalog.devices AS d (users, device_id, schema, paired)
 SELECT ?, device_id, ?, kypost_catalog.device_paired(registered_at) FROM native_devices
 ON CONFLICT (users, device_id) DO UPDATE SET schema = excluded.schema, paired = excluded.paired WHERE d.paired < excluded.paired`, users, schema); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM kypost_catalog.devices_unlisted WHERE schema = '`+schema+`'`)
	return err
}

// TrackDevices lists the phones of every account under usersDir that is not listed yet, one
// short transaction each, and returns how many could not be. Every account that has not
// failed yet gets its turn, whatever happens to the others; again also tries those that
// failed before, in any order and for deviceFillRetries.
func TrackDevices(ctx context.Context, usersDir string, again bool) (left int, err error) {
	cat, err := root(ctx)
	if err != nil || servesShared() {
		return 0, err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return 0, err
	}
	rows, err := cat.QueryContext(ctx, `SELECT s.path, u.schema, u.failed FROM kypost_catalog.devices_unlisted u
 JOIN kypost_catalog.stores s ON s.schema = u.schema
 WHERE u.users = ? ORDER BY 3, CASE WHEN NOT u.failed THEN s.path END, random()`, users)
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
		since, err := noteFailing(ctx, notes, a.schema)
		if errors.Is(err, sql.ErrNoRows) { // another server listed it, or it was removed
			continue
		}
		left++
		_, id, _ := accountOfStore(a.path)
		slog.Error("the phones of an account are not listed for the other servers", "user_id", id, "since", since, "error", scrub(errors.Join(failure, err), current().url).Error())
	}
	return left, nil
}

// noteFailing marks an account that could not be listed and returns since when it is not. It
// never makes the wait for it longer.
func noteFailing(ctx context.Context, notes *sql.DB, schema string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, deviceFillNote)
	defer cancel()
	var since time.Time
	if err := notes.QueryRowContext(ctx, `UPDATE kypost_catalog.devices_unlisted SET failed = true, until = LEAST(until, now() + `+deviceFillPatience+`)
 WHERE schema = ? RETURNING until - `+deviceFillPatience, schema).Scan(&since); err != nil {
		return "", err
	}
	return since.UTC().Format(time.RFC3339), nil
}

// RenewDeviceWait starts the wait anew for the accounts under usersDir that nobody has tried
// to list and whose wait is over: those an earlier version made while no server of this one
// ran. A server calls it once when it starts. A row that somebody holds keeps its end.
func RenewDeviceWait(ctx context.Context, usersDir string) error {
	if _, err := root(ctx); err != nil || servesShared() {
		return err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return err
	}
	db, err := pool("", false, true)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, deviceFillAccount)
	defer cancel()
	_, err = db.ExecContext(ctx, `UPDATE kypost_catalog.devices_unlisted SET until = now() + `+deviceFillPatience+` WHERE schema IN (
 SELECT schema FROM kypost_catalog.devices_unlisted WHERE users = ? AND until <= now() AND NOT failed FOR UPDATE SKIP LOCKED)`, users)
	return err
}

// RelistDevices lists the phones of one account under usersDir anew, for one that was found
// missing. Until that has worked the account counts as not listed. One that waits already keeps
// the end of its wait: a phone can ask again and again while its account can't be listed.
func RelistDevices(ctx context.Context, usersDir, userID string) error {
	if _, err := root(ctx); err != nil || servesShared() {
		return err
	}
	users, err := directoryPrefix(usersDir)
	if err != nil {
		return err
	}
	db, err := pool("", false, true)
	if err != nil {
		return err
	}
	defer db.Close()
	notes, cancel := context.WithTimeout(ctx, deviceFillNote)
	defer cancel()
	var schema string
	path := users + userID + "/state.db"
	err = db.QueryRowContext(notes, `WITH account AS (SELECT schema FROM kypost_catalog.stores WHERE path = ?),
 entered AS (INSERT INTO kypost_catalog.devices_unlisted (schema, users) SELECT schema, ? FROM account ON CONFLICT (schema) DO NOTHING)
 SELECT schema FROM account`, path, users).Scan(&schema)
	if err == nil {
		err = trackAccount(ctx, schema, path)
	}
	if err != nil {
		return scrub(err, current().url)
	}
	return nil
}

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
	var unlisted bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_catalog.devices_unlisted WHERE schema = ?)`, schema).Scan(&unlisted); err != nil || !unlisted {
		return err
	}
	if err := trackDevicesTx(ctx, tx, schema, rel); err != nil {
		return err
	}
	return tx.Commit()
}

// deviceAccountSQL finds a phone's account, and whether an unknown ID still waits for an
// account: NULL when all are listed. Both read one end of an index.
const deviceAccountSQL = `SELECT (SELECT s.path FROM kypost_catalog.devices d JOIN kypost_catalog.stores s ON s.schema = d.schema WHERE d.users = ? AND d.device_id = ?),
 (SELECT until > now() FROM kypost_catalog.devices_unlisted WHERE users = ? ORDER BY until DESC LIMIT 1)`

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
	var waits sql.NullBool
	if err := cat.QueryRowContext(ctx, deviceAccountSQL, users, deviceID, users).Scan(&path, &waits); err != nil {
		return "", false, scrub(err, current().url)
	}
	if !path.Valid {
		return "", waits.Bool, nil
	}
	_, user, _ = accountOfStore(path.String)
	return user, false, nil
}

// ForgetDevices empties the list and has the next server start fill it again, for a
// database that was restored.
func ForgetDevices(ctx context.Context) error {
	cat, err := root(ctx)
	if err != nil || servesShared() {
		return err
	}
	_, err = cat.ExecContext(ctx, `DELETE FROM kypost_catalog.devices; `+unlistAccounts)
	return err
}
