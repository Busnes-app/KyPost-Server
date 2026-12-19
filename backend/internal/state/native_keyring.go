package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxNativeFlows caps unexpired rows in sso_native_flows; past it new starts are
	// refused, never a pending flow evicted.
	DefaultMaxNativeFlows = 10000
	// NativeFlowTTL covers KyIdentity's 5 min login + 10 min handoff + 60 s code + 60 s binding + 60 s margin.
	NativeFlowTTL = 18 * time.Minute

	// RevocationTombstoneTTL outlives HostedNativeDeviceHardTTL so a revoked native SSO device
	// continues to receive 401 device_revoked after secret verification for 100 days.
	RevocationTombstoneTTL = 100 * 24 * time.Hour

	// Retained tombstones are bounded per user and in total; the oldest go first.
	// Eviction skips tombstones flagged RowLive (the device row delete may have failed), so
	// the caps are soft there. A tombstone with no live row has nothing left to refuse, so
	// an evicted device only ever gets a generic 401.
	maxRevokedNativeDevicesPerUser = 100
	maxRevokedNativeDevices        = 50000
)

// ErrNativeFlowsFull means sso_native_flows holds DefaultMaxNativeFlows unexpired rows.
var ErrNativeFlowsFull = errors.New("too many pending native sign-in flows")

// RevokedNativeDeviceCapsForTest overrides the per-user and total tombstone caps when > 0.
var RevokedNativeDeviceCapsForTest struct{ PerUser, Total atomic.Int64 }

func revokedNativeCaps() (perUser, total int) {
	perUser, total = maxRevokedNativeDevicesPerUser, maxRevokedNativeDevices
	if v := RevokedNativeDeviceCapsForTest.PerUser.Load(); v > 0 {
		perUser = int(v)
	}
	if v := RevokedNativeDeviceCapsForTest.Total.Load(); v > 0 {
		total = int(v)
	}
	return perUser, total
}

// NativeFlowMaxRowsForTest overrides DefaultMaxNativeFlows in tests when > 0.
var NativeFlowMaxRowsForTest atomic.Int64

func maxNativeFlows() int {
	if v := NativeFlowMaxRowsForTest.Load(); v > 0 {
		return int(v)
	}
	return DefaultMaxNativeFlows
}

// NativeFlowQuotas derive from the table cap. One IPv4 /24 or IPv6 /48 holds at most
// aggregate in-flight flows across every replica. The last fifth of the table is a reserve
// that only a light aggregate (one holding fewer than light flows) may enter, so callers
// outside saturated aggregates can still start while a flood holds the rest.
func NativeFlowQuotas() (aggregate, light int) {
	n := maxNativeFlows()
	return max(n/10, 1), max(n/100, 1)
}

func nativeFlowReserve(n int) int { return n / 5 }

// NativeFlow is one pending Android OIDC + keyring_pk authorization. Only SHA-256(keyring_pk) is
// kept, and nothing about the client's address: the API counts in-flight flows per address in
// memory (nativeFlowLedger).
type NativeFlow struct {
	State, Nonce, CodeChallenge, KeyringPKHash, RedirectURI string
	CreatedAt, ExpiresAt                                    int64
}

// CreateNativeFlow stores flow in root state.db, refusing with ErrNativeFlowsFull at the global
// cap, or in the reserve unless the caller's aggregate is light (NativeFlowQuotas). It never
// evicts a stored flow. The prefix_* columns stay for older replicas to read during a rolling
// deploy; the schema refuses any write that is not empty there.
func (s *Store) CreateNativeFlow(ctx context.Context, f NativeFlow, now time.Time, light bool) error {
	return s.txContext(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sso_native_flows WHERE expires_at <= ?`, now.UTC().Unix()); err != nil {
			return err
		}
		var total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_native_flows`).Scan(&total); err != nil {
			return err
		}
		if n := maxNativeFlows(); total >= n || (!light && total >= n-nativeFlowReserve(n)) {
			return ErrNativeFlowsFull
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sso_native_flows(state, nonce, code_challenge, keyring_pk_hash, redirect_uri, prefix_leaf, prefix_mid, prefix_agg, created_at, expires_at)
			 VALUES(?, ?, ?, ?, ?, '', '', '', ?, ?)`,
			f.State, f.Nonce, f.CodeChallenge, f.KeyringPKHash, f.RedirectURI, f.CreatedAt, f.ExpiresAt)
		return err
	})
}

// PruneExpiredNativeFlows deletes expired flows, so nothing about a lapsed sign-in waits for
// the next start to be removed.
func (s *Store) PruneExpiredNativeFlows(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sso_native_flows WHERE expires_at <= ?`, now.UTC().Unix())
	return err
}

// ConsumeNativeFlow atomically deletes and returns the live flow for state.
// Returns sql.ErrNoRows when unknown, replayed, or expired.
func (s *Store) ConsumeNativeFlow(ctx context.Context, stateToken string, now time.Time) (NativeFlow, error) {
	var f NativeFlow
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM sso_native_flows WHERE state = ? AND expires_at > ?
		 RETURNING state, nonce, code_challenge, keyring_pk_hash, redirect_uri, created_at, expires_at`,
		stateToken, now.UTC().Unix()).
		Scan(&f.State, &f.Nonce, &f.CodeChallenge, &f.KeyringPKHash, &f.RedirectURI, &f.CreatedAt, &f.ExpiresAt)
	return f, err
}

// RevokedNativeDevice is a 100-day tombstone for a revoked native SSO device.
type RevokedNativeDevice struct {
	DeviceID   string
	UserID     string
	SecretHash string
	RevokedAt  int64
	ExpiresAt  int64
	// RowLive marks a tombstone written before its device row is deleted. It stays set
	// until ReleaseRevokedNativeDevice, and the quota never evicts it.
	RowLive bool
}

// RecordRevokedNativeDevice persists a 100-day tombstone in root state.db. In the same
// transaction it prunes lapsed tombstones and evicts the oldest ones (by revoked_at) that
// the per-user and total caps would otherwise exceed, never one flagged RowLive.
func (s *Store) RecordRevokedNativeDevice(ctx context.Context, rec RevokedNativeDevice, now time.Time) error {
	nowUnix := now.UTC().Unix()
	if rec.RevokedAt == 0 {
		rec.RevokedAt = nowUnix
	}
	if rec.ExpiresAt == 0 {
		rec.ExpiresAt = time.Unix(rec.RevokedAt, 0).UTC().Add(RevocationTombstoneTTL).Unix()
	}
	perUser, total := revokedNativeCaps()
	return s.txContext(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM revoked_native_devices WHERE expires_at <= ?`, nowUnix); err != nil {
			return err
		}
		// Rewriting this device's own row does not grow the table, so it is never counted.
		if err := evictOldestRevoked(ctx, tx, perUser, `user_id = ? AND device_id != ?`, rec.UserID, rec.DeviceID); err != nil {
			return err
		}
		if err := evictOldestRevoked(ctx, tx, total, `device_id != ?`, rec.DeviceID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at, row_live)
			 VALUES(?, ?, ?, ?, ?, ?)
			 ON CONFLICT(device_id) DO UPDATE SET
			   user_id = excluded.user_id,
			   secret_hash = excluded.secret_hash,
			   revoked_at = excluded.revoked_at,
			   expires_at = excluded.expires_at,
			   row_live = excluded.row_live`,
			rec.DeviceID, rec.UserID, rec.SecretHash, rec.RevokedAt, rec.ExpiresAt, boolInt(rec.RowLive))
		return err
	})
}

// evictOldestRevoked deletes the oldest evictable tombstones matching where until fewer than
// limit remain, leaving room for one insert. Tombstones flagged row_live are skipped, so when
// only those remain the limit is exceeded rather than a protective tombstone evicted.
func evictOldestRevoked(ctx context.Context, tx *sql.Tx, limit int, where string, args ...any) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_native_devices WHERE `+where, args...).Scan(&n); err != nil {
		return err
	}
	if n < limit {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`DELETE FROM revoked_native_devices WHERE device_id IN (
		   SELECT device_id FROM revoked_native_devices WHERE row_live = 0 AND (`+where+`) ORDER BY revoked_at ASC, device_id ASC LIMIT ?)`,
		append(args, n-limit+1)...)
	return err
}

// ReleaseRevokedNativeDevice clears RowLive once the device row is confirmed deleted,
// making the tombstone subject to the quota.
func (s *Store) ReleaseRevokedNativeDevice(ctx context.Context, deviceID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE revoked_native_devices SET row_live = 0 WHERE device_id = ?`, deviceID)
	return err
}

// PruneExpiredRevokedNativeDevices deletes tombstones past their retention window, so the
// table shrinks without waiting for another revocation.
func (s *Store) PruneExpiredRevokedNativeDevices(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM revoked_native_devices WHERE expires_at <= ?`, now.UTC().Unix())
	return err
}

// GetRevokedNativeDevice returns a live (unexpired) revocation tombstone for deviceID.
// Returns (zero, false, nil) when no live tombstone exists; returns a non-nil error on DB fault.
func (s *Store) GetRevokedNativeDevice(ctx context.Context, deviceID string, now time.Time) (RevokedNativeDevice, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return RevokedNativeDevice{}, false, nil
	}
	var rec RevokedNativeDevice
	err := s.db.QueryRowContext(ctx,
		`SELECT device_id, user_id, secret_hash, revoked_at, expires_at
		 FROM revoked_native_devices WHERE device_id = ? AND expires_at > ?`,
		deviceID, now.UTC().Unix()).
		Scan(&rec.DeviceID, &rec.UserID, &rec.SecretHash, &rec.RevokedAt, &rec.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RevokedNativeDevice{}, false, nil
	}
	if err != nil {
		return RevokedNativeDevice{}, false, err
	}
	return rec, true, nil
}

// PruneExpiredNativeSSODevicesForSlot removes just enough oldest-expired native SSO
// devices (sso_issuer != ”) to free one slot beneath MaxNativeDevices, preserving newer
// expired devices so they can still answer session_expired. Legacy paired devices are
// never pruned.
func (s *Store) PruneExpiredNativeSSODevicesForSlot(now time.Time) ([]string, error) {
	var pruned []string
	err := s.tx(func(tx *sql.Tx) error {
		n, err := countRows(tx, "native_devices")
		if err != nil {
			return err
		}
		if n < MaxNativeDevices {
			return nil
		}
		pruned, err = pruneExpiredNativeSSODevicesTx(tx, now.UTC().Unix(), n-MaxNativeDevices+1)
		return err
	})
	return pruned, err
}

func pruneExpiredNativeSSODevicesTx(tx *sql.Tx, nowUnix int64, need int) ([]string, error) {
	if need <= 0 {
		return nil, nil
	}
	rows, err := tx.Query(
		`SELECT device_id FROM native_devices
		 WHERE sso_issuer != ''
		   AND ((expires_at > 0 AND expires_at <= ?) OR (hard_expires_at > 0 AND hard_expires_at <= ?))
		 ORDER BY
		   CASE
		     WHEN expires_at > 0 AND (hard_expires_at = 0 OR expires_at <= hard_expires_at) THEN expires_at
		     ELSE hard_expires_at
		   END ASC,
		   seq ASC
		 LIMIT ?`,
		nowUnix, nowUnix, need)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM native_devices WHERE device_id = ?`, id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}
