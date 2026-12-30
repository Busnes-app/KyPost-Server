package state

// The shared_v2 store (KyPost database redesign PR 3, spec §2.3): the same
// Store on the shared kypost_user_state tables, every statement inside a
// dbbackend.ScopedTx whose capability admits exactly this scope. Explicit
// (org_id, scope_id) predicates stay on every query; capability RLS is the
// backstop. Hot meta keys are columns of the scope row, the rest live in
// scope_meta; decision IDs come from the row's counter. The 31 root-only
// tables have no shared twin, so their methods reach s.db and fail closed.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
)

// errSharedPending is what a shared store's legacy handle answers
// (dbbackend.FailingDB): every root-only method on a scope store.
var errSharedPending = errors.New("state: operation not available on a shared_v2 user-state scope")

// ErrScopeNotActive is OpenShared on a scope that is missing, pending or purged.
var ErrScopeNotActive = errors.New("state: user-state scope is not active")

// sharedChunk bounds each retention DELETE, so no transaction holds many row
// locks or runs near the runtime role's statement timeout.
const sharedChunk = 1000

// OpenShared opens org's user-state scope scopeID (a user's ID, or an extra
// mailbox's), whose row mailbox.PrepareShared inserts. The row must be active.
func OpenShared(ctx context.Context, org, scopeID string) (*Store, error) {
	if !fsutil.SafePathComponent(scopeID) {
		return nil, errors.New("invalid user-state scope")
	}
	scope := dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: scopeID}
	s := &Store{db: dbbackend.FailingDB(errSharedPending), shared: &scope}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2`,
			org, scopeID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && status != "active" {
			return ErrScopeNotActive
		}
		return err
	})
	if err != nil {
		_ = s.db.Close()
		return nil, err
	}
	return s, nil
}

// SharedScopeExists reports whether org has the user-state scope scopeID, whatever its status.
// Without its row there is nothing of it: every other row of a scope refers to it.
func SharedScopeExists(ctx context.Context, org, scopeID string) (exists bool, err error) {
	scope := dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: scopeID}
	err = dbbackend.ScopedRead(ctx, scope, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2)`,
			org, scopeID).Scan(&exists)
	})
	return exists, err
}

// openTenant opens the scope baseDir names when the process serves shared_v2;
// shared is false on today's layout and for the install-wide store. create
// adds the scope of an account that has none yet, on the "imap" source, as
// New does on a new database: only an account without a mailbox can be
// without one (mailbox.PrepareShared inserts the others').
func openTenant(ctx context.Context, baseDir string, create bool) (s *Store, shared bool, err error) {
	org, id, shared, err := dbbackend.Tenant(ctx, filepath.Join(baseDir, "state.db"))
	if err != nil || !shared {
		return nil, shared, err
	}
	s, err = OpenShared(ctx, org, id)
	if create && errors.Is(err, ErrScopeNotActive) {
		scope := dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: id}
		if err := dbbackend.ScopedTx(ctx, scope, dbbackend.TxOptions{}, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, mail_source, created_at)
 VALUES ($1, $2, 'user', 'active', 'imap', $3) ON CONFLICT DO NOTHING`, org, id, time.Now().Unix())
			return err
		}); err != nil {
			return nil, true, err
		}
		s, err = OpenShared(ctx, org, id) // still refused when the row is there but not active
	}
	return s, true, err
}

// stx runs fn in a scoped transaction on this scope. lock takes the scope's
// advisory write lock: read-modify-write sequences (counters, limits, the
// device merge) take it; single-row upserts and reads do not.
func (s *Store) stx(ctx context.Context, readOnly, lock bool, fn func(context.Context, pgx.Tx) error) error {
	return dbbackend.ScopedTx(ctx, *s.shared, dbbackend.TxOptions{ReadOnly: readOnly, Lock: lock}, fn)
}

// readOne runs fn, which makes one query, in a read-only scoped transaction (dbbackend.ScopedRead).
func (s *Store) readOne(ctx context.Context, fn func(context.Context, dbbackend.Reader) error) error {
	return dbbackend.ScopedRead(ctx, *s.shared, fn)
}

func (s *Store) org() string { return s.shared.OrgID }
func (s *Store) sid() string { return s.shared.EntityID }

// exec runs one statement whose $1 and $2 are this scope's org and ID.
func (s *Store) exec(q string, args ...any) (int64, error) {
	var n int64
	err := s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, q, append([]any{s.org(), s.sid()}, args...)...)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// row reads one row of a statement whose $1 and $2 are this scope's org and ID.
func (s *Store) row(q string, args []any, dest ...any) error {
	return s.readOne(context.Background(), func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, q, append([]any{s.org(), s.sid()}, args...)...).Scan(dest...)
	})
}

// metaRW is this store's meta inside one transaction, on either layout.
type metaRW interface {
	get(key string) (string, error)
	set(key, value string) error
	now() (ms int64, err error) // the database's clock
}

type sqlMeta struct {
	q interface {
		queryer
		execer
	}
}

func (m sqlMeta) get(key string) (string, error) { return metaString(m.q, key) }
func (m sqlMeta) set(key, value string) error    { return setMeta(m.q, key, value) }
func (m sqlMeta) now() (ms int64, err error) {
	err = m.q.QueryRow(`SELECT ` + nowMillis()).Scan(&ms)
	return ms, err
}

// scopeColumns are the meta keys spec §2.3 makes columns of the scope row
// (pull_seq, a counter, is used directly); every other key is a scope_meta row.
var scopeColumns = map[string]string{
	metaCheckpoint:    "checkpoint",
	metaSubscriberID:  "subscriber_id",
	metaDeliveryMode:  "native_delivery_mode",
	metaPushAuthScope: "push_auth_scope",
	metaMailSource:    "mail_source",
}

type pgMeta struct {
	ctx context.Context
	tx  pgx.Tx
	s   *Store
}

func (m pgMeta) get(key string) (string, error) { return m.s.sharedMeta(m.ctx, m.tx, key) }

// sharedMeta reads one meta key with r's one query.
func (s *Store) sharedMeta(ctx context.Context, r dbbackend.Reader, key string) (string, error) {
	var v string
	if col, ok := scopeColumns[key]; ok {
		err := r.QueryRow(ctx, `SELECT COALESCE(`+col+`, '') FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2`,
			s.org(), s.sid()).Scan(&v)
		return v, err
	}
	err := r.QueryRow(ctx, `SELECT value FROM kypost_user_state.scope_meta WHERE org_id = $1 AND scope_id = $2 AND key = $3`,
		s.org(), s.sid(), key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (m pgMeta) set(key, value string) error {
	if col, ok := scopeColumns[key]; ok {
		tag, err := m.tx.Exec(m.ctx, `UPDATE kypost_user_state.scopes SET `+col+` = $3 WHERE org_id = $1 AND scope_id = $2`,
			m.s.org(), m.s.sid(), value)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrScopeNotActive
		}
		return err
	}
	_, err := m.tx.Exec(m.ctx, `INSERT INTO kypost_user_state.scope_meta (org_id, scope_id, key, value) VALUES ($1, $2, $3, $4)
 ON CONFLICT (org_id, scope_id, key) DO UPDATE SET value = excluded.value`, m.s.org(), m.s.sid(), key, value)
	return err
}

func (m pgMeta) now() (ms int64, err error) {
	err = m.tx.QueryRow(m.ctx, `SELECT `+nowMillis()).Scan(&ms)
	return ms, err
}

// metaTx runs fn over this store's meta: reads as single statements, writes
// in one transaction (under the scope lock on the shared layout).
func (s *Store) metaTx(write bool, fn func(metaRW) error) error {
	if s.shared != nil {
		return s.stx(context.Background(), !write, write, func(ctx context.Context, tx pgx.Tx) error { return fn(pgMeta{ctx, tx, s}) })
	}
	if !write {
		return fn(sqlMeta{s.db})
	}
	return s.tx(func(tx *sql.Tx) error { return fn(sqlMeta{tx}) })
}

// metaGet reads one meta key on either layout.
func (s *Store) metaGet(key string) (string, error) {
	return s.metaGetContext(context.Background(), key)
}

// metaGetContext reads within ctx on shared_v2; on today's layout ctx is not used.
func (s *Store) metaGetContext(ctx context.Context, key string) (v string, err error) {
	if s.shared != nil {
		err = s.readOne(ctx, func(ctx context.Context, r dbbackend.Reader) error {
			v, err = s.sharedMeta(ctx, r, key)
			return err
		})
		return v, err
	}
	err = s.metaTx(false, func(m metaRW) error { v, err = m.get(key); return err })
	return v, err
}

// metaSet writes one meta key on either layout.
func (s *Store) metaSet(key, value string) error {
	return s.metaTx(true, func(m metaRW) error { return m.set(key, value) })
}

func (s *Store) resetUIDNamespaceShared(checkpoint string) error {
	return s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		for _, q := range []string{
			`DELETE FROM kypost_user_state.processed WHERE org_id = $1 AND scope_id = $2`,
			`DELETE FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2`,
			`UPDATE kypost_user_state.snoozes SET inbox_id = '' WHERE org_id = $1 AND scope_id = $2 AND woken_at > 0`,
		} {
			if _, err := tx.Exec(ctx, q, s.org(), s.sid()); err != nil {
				return err
			}
		}
		return pgMeta{ctx, tx, s}.set(metaCheckpoint, checkpoint)
	})
}

func (s *Store) markProcessedShared(ctx context.Context, tx pgx.Tx, ids ...string) error {
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.processed (org_id, scope_id, message_id, seen_at) VALUES ($1, $2, $3, $4)
 ON CONFLICT (org_id, scope_id, message_id) DO UPDATE SET seen_at = excluded.seen_at`, s.org(), s.sid(), id, time.Now().UTC().Unix()); err != nil {
			return err
		}
	}
	return nil
}

// insertDecisionShared appends d with the next ID from the scope row. An
// unparsable time is at_unix 0, which no weekly partition holds: the row
// lands in decisions_default and expires by inserted_at (spec §2.3).
func (s *Store) insertDecisionShared(ctx context.Context, tx pgx.Tx, d Decision) error {
	if d.AtUTC == "" {
		d.AtUTC = time.Now().UTC().Format(time.RFC3339)
	}
	var at int64
	if t, err := time.Parse(time.RFC3339, d.AtUTC); err == nil {
		at = t.Unix()
	}
	tag, err := tx.Exec(ctx, `WITH n AS (UPDATE kypost_user_state.scopes SET next_decision_id = next_decision_id + 1
 WHERE org_id = $1 AND scope_id = $2 RETURNING next_decision_id - 1 AS id)
 INSERT INTO kypost_user_state.decisions (org_id, scope_id, at_unix, id, message_id, sender, sent_to, subject, label, status, detail, at_utc)
 SELECT $1, $2, $3, n.id, $4, $5, $6, $7, $8, $9, $10, $11 FROM n`,
		s.org(), s.sid(), at, d.MessageID, d.Sender, d.SentTo, d.Subject, d.Label, d.Status, d.Detail, d.AtUTC)
	if err == nil && tag.RowsAffected() != 1 {
		err = ErrScopeNotActive
	}
	return err
}

// base is the store's directory. A shared_v2 scope has none, so a method
// that derives a schema, fence pool or file from it fails closed, naming the
// scope, instead of resolving a relative path (PR 3c).
func (s *Store) base() (string, error) {
	if s.shared != nil {
		return "", fmt.Errorf("%w (scope %s/%s has no directory)", errSharedPending, s.org(), s.sid())
	}
	return s.baseDir, nil
}

// Shared reports whether s is a shared_v2 user-state scope (OpenShared).
func (s *Store) Shared() bool { return s != nil && s.shared != nil }

// TakeLeaseShared is the root store's TakeLease on the shared_v2 layout (KyPost
// database redesign PR 3c): a scope store holds no coordination tables, so a
// message claim is a lease in kypost_state.replay_ids, which the scope's
// RecordProcessedDecisionUnder renews (renewLeaseShared). It carries no
// capability: replay_ids is a platform table the runtime role writes.
func TakeLeaseShared(ctx context.Context, key, holder string, window time.Duration) (bool, error) {
	if key == "" || len(key) > 400 || holder == "" {
		return false, errInvalidKey
	}
	var won bool
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var got string
		err := tx.QueryRow(ctx, `INSERT INTO kypost_state.replay_ids AS r (id, attempt, expires_at)
 VALUES ($1, $2, CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000 AS BIGINT) + $3)
 ON CONFLICT (id) DO UPDATE SET expires_at = excluded.expires_at, attempt = excluded.attempt
 WHERE r.expires_at <= CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000 AS BIGINT) OR r.attempt = excluded.attempt
 RETURNING id`, key, holder, window.Milliseconds()).Scan(&got)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		won = err == nil
		return err
	})
	return won, err
}

// UndoReplayShared is the root store's UndoReplay on the shared_v2 layout:
// it gives back key only if holder still holds it.
func UndoReplayShared(ctx context.Context, key, holder string) error {
	return dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM kypost_state.replay_ids WHERE id = $1 AND attempt = $2`, key, holder)
		return err
	})
}

// renewLeaseShared is renewLease on the root store's replay_ids (a
// platform table the runtime role writes), inside the scope's transaction:
// on the shared layout message claims are leases of the root store.
func renewLeaseShared(ctx context.Context, tx pgx.Tx, l *Lease) error {
	if l == nil {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE kypost_state.replay_ids SET expires_at = CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000 AS BIGINT) + $1
 WHERE id = $2 AND attempt = $3`, l.Window.Milliseconds(), l.Key, l.Holder)
	if err == nil && tag.RowsAffected() != 1 {
		err = ErrLeaseLost
	}
	return err
}

// recordShared writes d (if any) under l, retires ids and clears their
// deferrals in one transaction: RecordProcessedDecisionUnder,
// AddDecisionUnder and RecordReplacementDecision.
func (s *Store) recordShared(l *Lease, d *Decision, ids ...string) error {
	return s.recordNotifyingShared(l, d, nil, ids...)
}

// recordNotifyingShared is recordShared that also leaves n pending in the
// same transaction (shared_notifications.go).
func (s *Store) recordNotifyingShared(l *Lease, d *Decision, n *PendingNotification, ids ...string) error {
	return s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		if err := renewLeaseShared(ctx, tx, l); err != nil {
			return err
		}
		if d != nil {
			if err := s.insertDecisionShared(ctx, tx, *d); err != nil {
				return err
			}
		}
		if n != nil {
			if err := s.insertPendingNotificationShared(ctx, tx, n); err != nil {
				return err
			}
		}
		if len(ids) == 0 {
			if d != nil && d.Status == "failed" {
				// The message will be tried again, perhaps after this decision has expired.
				_, err := tx.Exec(ctx, `UPDATE kypost_user_state.deferrals SET reported = TRUE WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`,
					s.org(), s.sid(), d.MessageID)
				return err
			}
			return nil
		}
		if err := s.markProcessedShared(ctx, tx, ids...); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2 AND message_id = ANY ($3)`,
			s.org(), s.sid(), ids)
		return err
	})
}

// cleanupShared is Cleanup in chunks. Decisions are not here: their 24-hour
// retention is the tenant-wide ExpireSharedDecisions.
func (s *Store) cleanupShared(cutoff time.Time) error {
	now := time.Now()
	for _, q := range []struct {
		table, key, where string
		arg               int64
	}{
		{"processed", "message_id", "seen_at < $3", cutoff.Unix()},
		{"deferrals", "message_id", "first_at < $3", cutoff.Unix()},
		{"sorter_predictions", "message_id", "at_unix < $3", cutoff.Unix()},
		{"snoozes", "message_id", "woken_at > 0 AND woken_at < $3", now.Add(-WokenPinDays * 24 * time.Hour).Unix()},
	} {
		for {
			n, err := s.exec(`DELETE FROM kypost_user_state.`+q.table+` WHERE org_id = $1 AND scope_id = $2 AND `+q.key+` IN (
 SELECT `+q.key+` FROM kypost_user_state.`+q.table+` WHERE org_id = $1 AND scope_id = $2 AND `+q.where+` LIMIT `+fmt.Sprint(sharedChunk)+`)`, q.arg)
			if err != nil {
				return err
			}
			if n < sharedChunk {
				break
			}
		}
	}
	return s.metaSet(metaLastCleanup, now.UTC().Format(time.RFC3339))
}

func (s *Store) recordDeferralShared(messageID string) (attempts int, err error) {
	now := time.Now().UTC().Unix()
	err = s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO kypost_user_state.deferrals (org_id, scope_id, message_id, attempts, first_at, last_at)
 VALUES ($1, $2, $3, 1, $4, $4)
 ON CONFLICT (org_id, scope_id, message_id) DO UPDATE SET attempts = deferrals.attempts + 1, last_at = excluded.last_at
 RETURNING attempts`, s.org(), s.sid(), messageID, now).Scan(&attempts)
	})
	return attempts, err
}

func (s *Store) decisionsShared(limit int) ([]Decision, error) {
	if limit <= 0 {
		limit = -1
	}
	var out []Decision
	err := s.readOne(context.Background(), func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT message_id, sender, sent_to, subject, label, status, detail, at_utc
 FROM kypost_user_state.decisions WHERE org_id = $1 AND scope_id = $2 ORDER BY id DESC LIMIT NULLIF($3, -1)`, s.org(), s.sid(), limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (d Decision, err error) {
			return d, r.Scan(&d.MessageID, &d.Sender, &d.SentTo, &d.Subject, &d.Label, &d.Status, &d.Detail, &d.AtUTC)
		})
		return err
	})
	if out == nil {
		out = []Decision{}
	}
	return out, err
}

func (s *Store) redactPullNotificationsShared(messageRef, title, body string, pattern []byte) error {
	return s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT seq, data FROM kypost_user_state.pull_notifications
 WHERE org_id = $1 AND scope_id = $2 AND strpos(data, $3) > 0`, s.org(), s.sid(), string(pattern))
		if err != nil {
			return err
		}
		type hit struct {
			Seq  int64
			Data string
		}
		hits, err := pgx.CollectRows(rows, pgx.RowToStructByPos[hit])
		if err != nil {
			return err
		}
		for _, h := range hits {
			raw, ok, err := redactedPullData(h.Data, messageRef)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE kypost_user_state.pull_notifications SET title = $4, body = $5, data = $6
 WHERE org_id = $1 AND scope_id = $2 AND seq = $3`, s.org(), s.sid(), h.Seq, title, body, raw); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) enqueuePullShared(n PullNotification, data string) error {
	return s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		if !n.Since.IsZero() {
			left, err := s.unqueuedShared(ctx, tx, n)
			if err != nil || len(left) == 0 {
				return err
			}
			n.DeviceIDs = left
		}
		deviceIDs, err := pullDeviceIDs(n.DeviceIDs)
		if err != nil {
			return err
		}
		var seq int64
		if err := tx.QueryRow(ctx, `UPDATE kypost_user_state.scopes SET pull_seq = pull_seq + 1
 WHERE org_id = $1 AND scope_id = $2 RETURNING pull_seq`, s.org(), s.sid()).Scan(&seq); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.pull_notifications (org_id, scope_id, seq, title, body, data, created_at, device_ids, message_ref)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, s.org(), s.sid(), seq, n.Title, n.Body, data, n.CreatedAt, deviceIDs, n.Data["messageId"]); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM kypost_user_state.pull_notifications WHERE org_id = $1 AND scope_id = $2 AND seq <= $3`,
			s.org(), s.sid(), seq-maxPullNotifications)
		return err
	})
}

// unqueuedShared is which of n.DeviceIDs a repeat of n still has to be queued
// for: those without an entry for its message made since n.Since (an older one
// is an earlier notification: a woken snooze notifies again). None when the
// queue is full of entries made since then, because n's own entry would
// already have been trimmed, and adding it again would push out one of theirs.
func (s *Store) unqueuedShared(ctx context.Context, tx pgx.Tx, n PullNotification) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT data, device_ids, message_ref FROM kypost_user_state.pull_notifications
 WHERE org_id = $1 AND scope_id = $2 AND created_at >= $3`, s.org(), s.sid(), n.Since.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	type entry struct{ Data, DeviceIDs, Ref string }
	since, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
	if err != nil || len(since) >= maxPullNotifications {
		return nil, err
	}
	left := slices.Clone(n.DeviceIDs)
	for _, e := range since {
		var data map[string]string
		if e.Data == "" { // its message was deleted since
			if e.Ref != n.Data["messageId"] {
				continue
			}
		} else if json.Unmarshal([]byte(e.Data), &data) != nil || data["messageId"] != n.Data["messageId"] || data["mailbox"] != n.Data["mailbox"] {
			continue
		}
		var ids []string
		if e.DeviceIDs == "" {
			return nil, nil // queued for every device
		}
		if err := json.Unmarshal([]byte(e.DeviceIDs), &ids); err != nil {
			return nil, err
		}
		left = slices.DeleteFunc(left, func(id string) bool { return slices.Contains(ids, id) })
	}
	return left, nil
}

// pullRow is one stored pull notification before decoding.
type pullRow struct {
	Seq                                     int64
	Title, Body, Data, CreatedAt, DeviceIDs string
}

// pullAfterShared leaves out the entries of deleted messages, whose data is blank (a phone
// would announce "New email" for one). cursor counts them.
func (s *Store) pullAfterShared(after int64) (cursor int64, out []pullRow, err error) {
	err = s.stx(context.Background(), true, false, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT pull_seq FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2`,
			s.org(), s.sid()).Scan(&cursor); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq, title, body, data, created_at, device_ids FROM kypost_user_state.pull_notifications
 WHERE org_id = $1 AND scope_id = $2 AND seq > $3 AND data <> '' ORDER BY seq`, s.org(), s.sid(), after)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[pullRow])
		return err
	})
	return cursor, out, err
}

// pushAuthScopeShared returns the scope row's WebPush sealing scope,
// creating it first when create is set (spec §2.3 push_auth_scope).
func (s *Store) pushAuthScopeShared(ctx context.Context, tx pgx.Tx, create bool) (string, error) {
	var scope string
	if !create {
		return pgMeta{ctx, tx, s}.get(metaPushAuthScope)
	}
	fresh, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", err
	}
	err = tx.QueryRow(ctx, `UPDATE kypost_user_state.scopes SET push_auth_scope = CASE WHEN push_auth_scope = '' THEN $3 ELSE push_auth_scope END
 WHERE org_id = $1 AND scope_id = $2 RETURNING push_auth_scope`, s.org(), s.sid(), fresh).Scan(&scope)
	return scope, err
}

func (s *Store) listSubscriptionsShared() ([]NotificationSubscription, error) {
	var out []NotificationSubscription
	err := s.stx(context.Background(), true, false, func(ctx context.Context, tx pgx.Tx) error {
		// The columns follow NotificationSubscription's field order; pgx refuses a different number.
		rows, err := tx.Query(ctx, `SELECT endpoint, auth, p256dh, user_agent, updated_at,
 sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, session_mark FROM kypost_user_state.notifications
 WHERE org_id = $1 AND scope_id = $2 ORDER BY seq`, s.org(), s.sid())
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[NotificationSubscription]); err != nil {
			return err
		}
		scope, err := s.pushAuthScopeShared(ctx, tx, false)
		for i := range out {
			if err == nil {
				out[i].Auth, err = openPushAuth(scope, "notifications", out[i].Endpoint, out[i].Auth)
			}
		}
		return err
	})
	if out == nil {
		out = []NotificationSubscription{}
	}
	return out, err
}

func (s *Store) upsertSubscriptionShared(sub NotificationSubscription) error {
	return s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		var n, seq int
		if err := tx.QueryRow(ctx, `SELECT bool_or(endpoint = $3) IS TRUE, count(*), COALESCE(max(seq), -1) + 1
 FROM kypost_user_state.notifications WHERE org_id = $1 AND scope_id = $2`, s.org(), s.sid(), sub.Endpoint).Scan(&exists, &n, &seq); err != nil {
			return err
		}
		if !exists && n >= MaxNotificationSubscriptions {
			return ErrRegistrationLimit
		}
		var sealed string
		if sub.Auth != "" {
			scope, err := s.pushAuthScopeShared(ctx, tx, true)
			if err != nil {
				return err
			}
			if sealed, err = sealPushAuth(scope, "notifications", sub.Endpoint, sub.Auth); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.notifications (org_id, scope_id, endpoint, auth, p256dh, user_agent, updated_at, seq,
 sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, session_mark)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
 ON CONFLICT (org_id, scope_id, endpoint) DO UPDATE SET auth = excluded.auth, p256dh = excluded.p256dh,
 user_agent = excluded.user_agent, updated_at = excluded.updated_at, sso_issuer = excluded.sso_issuer,
 sso_client_id = excluded.sso_client_id, sso_subject = excluded.sso_subject, sso_sid = excluded.sso_sid,
 sso_issued_at = excluded.sso_issued_at, session_mark = excluded.session_mark`,
			s.org(), s.sid(), sub.Endpoint, sealed, sub.P256DH, "", sub.UpdatedAt, seq,
			sub.SSOIssuer, sub.SSOClientID, sub.SSOSubject, sub.SSOSID, sub.SSOIssuedAt, sub.SessionMark)
		return err
	})
}

// ExpireSharedDecisions is the cell's two-stage 24-hour decisions retention
// (spec §2.3): one call rotates the weekly partitions (dropping every week
// wholly past the cutoff, creating the next four), then deletes what remains
// past the cutoff, as dbbackend.Sweep. now may only be earlier than the
// database clock (tests pin it); the functions never take a later one. It
// returns the rows deleted and whether some may be left. A rotation refused by
// its lock timeout does not keep the rows: they are deleted one by one then.
func ExpireSharedDecisions(ctx context.Context, now time.Time) (int64, bool, error) {
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT * FROM kypost_user_state.sys_rotate_decision_partitions()`)
		return err
	})
	total, more, e := dbbackend.Sweep(ctx, `SELECT kypost_user_state.sys_expire_decisions($2, $1)`, now.Unix())
	return total, more, errors.Join(err, e)
}

// ExpireSharedBackupAudit deletes the administrators' audit rows of the shared
// layout that are over 24 hours old (kypost_state.sys_expire_backup_audit), as
// dbbackend.Sweep; the runtime role itself may only add rows. The same actions
// are in the security log.
func ExpireSharedBackupAudit(ctx context.Context) (int64, bool, error) {
	return dbbackend.Sweep(ctx, `SELECT kypost_state.sys_expire_backup_audit($1)`)
}

// redactedPullData is a pull notification's data reduced to its message
// reference, URL and mailbox, when it names messageRef.
func redactedPullData(data, messageRef string) (string, bool, error) {
	var m map[string]string
	if json.Unmarshal([]byte(data), &m) != nil || m["messageId"] != messageRef {
		return "", false, nil
	}
	kept := map[string]string{}
	for _, k := range []string{"messageId", "url", "mailbox"} {
		if v, ok := m[k]; ok {
			kept[k] = v
		}
	}
	raw, err := json.Marshal(kept)
	return string(raw), err == nil, err
}

func (s *Store) recordSorterCorrectionShared(messageID, check, label string) (changed bool, err error) {
	err = s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		var gotCheck, model, predicted string
		var vec []byte
		err := tx.QueryRow(ctx, `SELECT check_hash, model, vec, predicted FROM kypost_user_state.sorter_predictions
 WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`, s.org(), s.sid(), messageID).Scan(&gotCheck, &model, &vec, &predicted)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && gotCheck != check {
			return nil
		}
		if err != nil {
			return err
		}
		var tag pgconn.CommandTag
		if label == predicted {
			tag, err = tx.Exec(ctx, `DELETE FROM kypost_user_state.sorter_corrections WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`,
				s.org(), s.sid(), messageID)
		} else {
			tag, err = tx.Exec(ctx, `WITH n AS (UPDATE kypost_user_state.scopes SET next_correction_rowid = next_correction_rowid + 1
 WHERE org_id = $1 AND scope_id = $2 RETURNING next_correction_rowid - 1 AS rowid)
 INSERT INTO kypost_user_state.sorter_corrections (org_id, scope_id, message_id, label, model, vec, at_unix, rowid)
 SELECT $1, $2, $3, $4, $5, $6, $7, n.rowid FROM n
 ON CONFLICT (org_id, scope_id, message_id) DO UPDATE SET label = excluded.label, model = excluded.model,
 vec = excluded.vec, at_unix = excluded.at_unix WHERE sorter_corrections.label <> excluded.label`,
				s.org(), s.sid(), messageID, label, model, vec, time.Now().Unix())
		}
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM kypost_user_state.sorter_corrections WHERE org_id = $1 AND scope_id = $2 AND label = $3
 AND message_id NOT IN (SELECT message_id FROM kypost_user_state.sorter_corrections WHERE org_id = $1 AND scope_id = $2 AND label = $3
 ORDER BY at_unix DESC, rowid DESC LIMIT $4)`, s.org(), s.sid(), label, MaxSorterCorrectionsPerLabel); err != nil {
			return err
		}
		changed = true
		m := pgMeta{ctx, tx, s}
		gen, err := m.get(metaSorterGeneration)
		if err != nil {
			return err
		}
		return m.set(metaSorterGeneration, nextGeneration(gen))
	})
	return changed, err
}

func (s *Store) sorterCorrectionsShared(model string) (out []SorterExample, err error) {
	err = s.readOne(context.Background(), func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT label, vec FROM kypost_user_state.sorter_corrections WHERE org_id = $1 AND scope_id = $2 AND model = $3
 ORDER BY at_unix, rowid`, s.org(), s.sid(), model)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SorterExample, error) {
			var e SorterExample
			var raw []byte
			if err := r.Scan(&e.Label, &raw); err != nil {
				return e, err
			}
			e.Vec, err = decodeVec(raw)
			return e, err
		})
		return err
	})
	if len(out) == 0 {
		out = nil
	}
	return out, err
}

func (s *Store) snoozeShared(messageID string, wakeAt int64) error {
	return s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM kypost_user_state.snoozes WHERE org_id = $1 AND scope_id = $2 AND message_id <> $3`,
			s.org(), s.sid(), messageID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxSnoozes {
			return ErrTooManySnoozes
		}
		_, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.snoozes (org_id, scope_id, message_id, wake_at) VALUES ($1, $2, $3, $4)
 ON CONFLICT (org_id, scope_id, message_id) DO UPDATE SET wake_at = excluded.wake_at, inbox_id = '', woken_at = 0`,
			s.org(), s.sid(), messageID, wakeAt)
		return err
	})
}

func (s *Store) snoozesShared(where string, args ...any) (out []Snooze, err error) {
	err = s.readOne(context.Background(), func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT message_id, wake_at, inbox_id, woken_at FROM kypost_user_state.snoozes
 WHERE org_id = $1 AND scope_id = $2 AND `+where, append([]any{s.org(), s.sid()}, args...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Snooze])
		return err
	})
	if len(out) == 0 {
		out = nil
	}
	return out, err
}

func (s *Store) claimOOOShared(ctx context.Context, messageKey, sender, period string, now int64) (claimed bool, err error) {
	err = s.stx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			at  int64
		}{
			{`DELETE FROM kypost_user_state.ooo_messages WHERE org_id = $1 AND scope_id = $2 AND at <= $3`, now - oooMessageKeep},
			{`DELETE FROM kypost_user_state.ooo_senders WHERE org_id = $1 AND scope_id = $2 AND at <= $3`, now - OOOSenderWindow},
		} {
			if _, err := tx.Exec(ctx, q.sql, s.org(), s.sid(), q.at); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.ooo_messages (org_id, scope_id, message_key, at) VALUES ($1, $2, $3, $4)
 ON CONFLICT DO NOTHING`, s.org(), s.sid(), messageKey, now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		var known bool
		var total int
		if err := tx.QueryRow(ctx, `SELECT bool_or(sender = $3) IS TRUE, count(*) FROM kypost_user_state.ooo_senders
 WHERE org_id = $1 AND scope_id = $2`, s.org(), s.sid(), sender).Scan(&known, &total); err != nil {
			return err
		}
		if !known && total >= MaxOOOSenders {
			return nil
		}
		tag, err = tx.Exec(ctx, `INSERT INTO kypost_user_state.ooo_senders (org_id, scope_id, sender, period, at) VALUES ($1, $2, $3, $4, $5)
 ON CONFLICT (org_id, scope_id, sender) DO UPDATE SET period = excluded.period, at = excluded.at
 WHERE ooo_senders.period <> excluded.period`, s.org(), s.sid(), sender, period, now)
		claimed = tag.RowsAffected() == 1
		return err
	})
	return claimed, err
}

// Single statements the legacy methods run on the shared layout: $1 and $2
// are the scope, the method's own arguments follow.
const (
	sharedMarkWoken        = `UPDATE kypost_user_state.snoozes SET inbox_id = $3, woken_at = $4 WHERE org_id = $1 AND scope_id = $2 AND message_id = $5`
	sharedDropSnooze       = `DELETE FROM kypost_user_state.snoozes WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`
	sharedRecordPrediction = `INSERT INTO kypost_user_state.sorter_predictions (org_id, scope_id, message_id, check_hash, model, vec, predicted, at_unix)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
 ON CONFLICT (org_id, scope_id, message_id) DO UPDATE SET check_hash = excluded.check_hash, model = excluded.model,
 vec = excluded.vec, predicted = excluded.predicted, at_unix = excluded.at_unix`
	sharedPredictions      = `SELECT message_id, predicted FROM kypost_user_state.sorter_predictions WHERE org_id = $1 AND scope_id = $2 AND message_id = ANY($3)`
	sharedForgetPrediction = `DELETE FROM kypost_user_state.sorter_predictions WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`
	sharedFailedDecisions  = `SELECT count(*) FROM kypost_user_state.decisions WHERE org_id = $1 AND scope_id = $2
 AND status = 'failed' AND at_unix >= $3`
	sharedSeen             = `SELECT count(*) FROM kypost_user_state.processed WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`
	sharedProcessedSince   = `SELECT count(*) FROM kypost_user_state.processed WHERE org_id = $1 AND scope_id = $2 AND seen_at >= $3`
	sharedClearDeferral    = `DELETE FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`
	sharedDeferralAttempts = `SELECT attempts FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2 AND message_id = $3`
	sharedDeferralStats    = `SELECT count(*), min(first_at) FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2`
	sharedHasDecision      = `SELECT count(*) FROM kypost_user_state.decisions WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND status = $4`
	sharedFailureReported  = `SELECT EXISTS (SELECT 1 FROM kypost_user_state.deferrals WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND reported)
 OR EXISTS (SELECT 1 FROM kypost_user_state.decisions WHERE org_id = $1 AND scope_id = $2 AND message_id = $3 AND status = 'failed')`
	sharedRedactDecisions = `UPDATE kypost_user_state.decisions SET subject = '' WHERE org_id = $1 AND scope_id = $2
 AND message_id = $3 AND subject <> ''`
	sharedRemoveSubscription = `DELETE FROM kypost_user_state.notifications WHERE org_id = $1 AND scope_id = $2 AND endpoint = $3`
	sharedHoldsSubscription  = `SELECT EXISTS(SELECT 1 FROM kypost_user_state.notifications WHERE org_id = $1 AND scope_id = $2 AND endpoint = $3)`
	sharedHoldsDevice        = `SELECT EXISTS(SELECT 1 FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND device_id = $3 AND secret_hash = $4)`
	sharedEndSubscription    = `DELETE FROM kypost_user_state.notifications WHERE org_id = $1 AND scope_id = $2 AND endpoint = $3
 AND sso_issuer = $4 AND sso_client_id = $5 AND sso_subject = $6 AND sso_sid = $7 AND sso_issued_at = $8 AND updated_at = $9`
	sharedRenewDevice = `UPDATE kypost_user_state.native_devices SET expires_at = $3, hard_expires_at = $4
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $5 AND secret_hash = $6 AND expires_at = $7
   AND (hard_expires_at = 0 OR hard_expires_at >= $4)`
	sharedRemoveDevice     = `DELETE FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND device_id = $3`
	sharedSetEnrollmentKey = `UPDATE kypost_user_state.native_devices
 SET enrollment_public_key = $3, enrollment_key_at = $4, enrollment_envelope_versions = $5, openpgp = $6, updated_at = $7
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $8`
	sharedRecordDelivery = `UPDATE kypost_user_state.native_devices
 SET encryption_enrolled = 0, enrolled_version = $3, enrolled_generation = $4, enrolled_fingerprint = $5, native_signin = 0, updated_at = $6
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $7`
	sharedConfirmEnrollment = `UPDATE kypost_user_state.native_devices SET encryption_enrolled = 1, openpgp = COALESCE($3, openpgp), updated_at = $4
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $5 AND enrolled_version = $6 AND enrolled_generation = $7 AND enrolled_fingerprint = $8`
	sharedConfirmSignInKeys = `UPDATE kypost_user_state.native_devices SET encryption_enrolled = 1, native_signin = 2, openpgp = $3, updated_at = $4,
     enrolled_version = $5, enrolled_generation = $6, enrolled_fingerprint = $7
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $8 AND native_signin <> 0 AND enrolled_generation <= $9`
	sharedMayHoldSignInKeys = `UPDATE kypost_user_state.native_devices SET native_signin = 3, updated_at = $3
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $4 AND (native_signin = 1 OR native_signin < 0)`
	sharedKeyWriteStarts = `UPDATE kypost_user_state.native_devices SET ` + keyWriteStarts + `, updated_at = $3
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $4 AND (native_signin = 1 OR native_signin < 0)`
	sharedKeyWriteFailed = `UPDATE kypost_user_state.native_devices SET ` + keyWriteFailed + `, updated_at = $3
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $4 AND native_signin < 0`
	sharedForgetEnrollment = `UPDATE kypost_user_state.native_devices
 SET encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '',
     ` + removeCopy + `, updated_at = $3
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $4`
	sharedSetEnrolled = `UPDATE kypost_user_state.native_devices SET encryption_enrolled = 1, openpgp = COALESCE($3, openpgp), updated_at = $4
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $5`
	sharedClearEnrolled = `UPDATE kypost_user_state.native_devices
 SET encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '', ` + forgetDelivery + `, openpgp = COALESCE($3, openpgp), updated_at = $4
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $5`
	sharedClearEnrollments = `UPDATE kypost_user_state.native_devices
 SET enrollment_public_key = '', enrollment_key_at = '', enrollment_envelope_versions = '[]',
     encryption_enrolled = 0, enrolled_version = 0, enrolled_generation = 0, enrolled_fingerprint = '', ` + forgetDelivery + `, updated_at = $3
 WHERE org_id = $1 AND scope_id = $2 AND (enrollment_public_key <> '' OR enrollment_key_at <> ''
    OR encryption_enrolled <> 0 OR enrollment_envelope_versions NOT IN ('[]', '[2]')
    OR enrolled_version <> 0 OR enrolled_generation <> 0 OR enrolled_fingerprint <> '')`
	sharedSetMFAApprover = `UPDATE kypost_user_state.native_devices SET mfa_approver = $3, updated_at = $4 WHERE org_id = $1 AND scope_id = $2 AND device_id = $5`
)
