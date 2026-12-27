package state

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
)

// The restore mark is a number that a hosted database (PostgreSQL only) and the bucket both
// hold: the database's clock in seconds, which only goes up. It reaches the bucket after its
// commit here, so a database below the bucket's mark has lost commits: it was restored. The
// bucket keeps it under the database's own random name, which comes with the first mark and
// never changes: a restored database still has it, and no setting of a process is needed to
// find the mark.
const (
	MetaRestoreMark = "restore_mark"
	MetaRestoreID   = "restore_id"
	restoreMarkNow  = "CAST(EXTRACT(EPOCH FROM statement_timestamp()) AS BIGINT)"
	newRestoreID    = "('" + MetaRestoreID + "', gen_random_uuid()::text)"
)

// RestoreMark is the database's name in the bucket and its mark, "" and 0 without one.
func (s *Store) RestoreMark(ctx context.Context) (id string, mark int64, err error) {
	id, mark, _, err = s.RestoreMarkDue(ctx, 0)
	return id, mark, err
}

// OnlyProvisioned is the store of a shared_v2 database that no server has started on, for its
// RestoreMark alone: OpenReadOnly wants what the first start writes, and New would write it.
func OnlyProvisioned(db *sql.DB) *Store { return &Store{db: db} }

// RestoreMarkDue is RestoreMark, and whether RaiseRestoreMark would raise it.
func (s *Store) RestoreMarkDue(ctx context.Context, age time.Duration) (id string, mark int64, due bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT id, mark, mark NOT BETWEEN `+restoreMarkNow+`-?::bigint AND `+restoreMarkNow+` FROM (
 SELECT COALESCE((SELECT value FROM meta WHERE key=?),'') AS id, COALESCE((SELECT value::bigint FROM meta WHERE key=?),0) AS mark) AS m`,
		int64(age/time.Second), MetaRestoreID, MetaRestoreMark).Scan(&id, &mark, &due)
	return id, mark, due, err
}

// RaiseRestoreMark raises a mark that is older than age, or creates the first one, and
// returns the mark that now stands. bucket is the bucket's mark, read before. A database
// below it is never raised, in the same statement: a restore between two statements would
// otherwise pass for a current database.
func (s *Store) RaiseRestoreMark(ctx context.Context, bucket int64, age time.Duration) (int64, error) {
	// A mark ahead of the clock (a clock that was set back) still goes up, by one.
	const raise = `WITH up AS (UPDATE meta SET value=GREATEST(` + restoreMarkNow + `, value::bigint+1)::text
 WHERE key=? AND value::bigint>=? AND value::bigint NOT BETWEEN ` + restoreMarkNow + `-?::bigint AND ` + restoreMarkNow + ` RETURNING value)
 SELECT value::bigint FROM up UNION ALL SELECT value::bigint FROM meta WHERE key=? AND NOT EXISTS(SELECT 1 FROM up)`
	for {
		var mark int64
		err := s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), raise, MetaRestoreMark, bucket, int64(age/time.Second), MetaRestoreMark).Scan(&mark)
		if !errors.Is(err, sql.ErrNoRows) {
			return mark, err
		}
		if bucket > 0 {
			return 0, nil
		}
		if _, err := s.db.ExecContext(pgdialect.AtomicWrite(ctx), `INSERT INTO meta(key,value) VALUES(?,`+restoreMarkNow+`::text),`+newRestoreID+` ON CONFLICT(key) DO NOTHING`, MetaRestoreMark); err != nil {
			return 0, err
		}
	}
}

// AcceptRestoreMark puts the mark above the bucket's, whatever it was: this database is the
// current one from now on. Only for a fenced database and one that was empty.
func (s *Store) AcceptRestoreMark(ctx context.Context, bucket int64) (mark int64, err error) {
	err = s.db.QueryRowContext(pgdialect.AtomicWrite(ctx), `WITH named AS (INSERT INTO meta(key,value) VALUES `+newRestoreID+` ON CONFLICT(key) DO NOTHING)
 INSERT INTO meta(key,value) VALUES(?,GREATEST(`+restoreMarkNow+`,?::bigint+1)::text)
 ON CONFLICT(key) DO UPDATE SET value=GREATEST(EXCLUDED.value::bigint, meta.value::bigint+1)::text RETURNING value::bigint`, MetaRestoreMark, bucket).Scan(&mark)
	return mark, err
}
