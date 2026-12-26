package state

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// NativeFlowTTL covers KyIdentity's 5 min login + 10 min handoff + 60 s code + 60 s binding + 60 s margin.
	NativeFlowTTL = 18 * time.Minute

	// RevocationTombstoneTTL outlives HostedNativeDeviceHardTTL so a revoked native SSO device
	// continues to receive 401 device_revoked after secret verification for 100 days.
	RevocationTombstoneTTL = 100 * 24 * time.Hour

	// Retained tombstones are bounded per user and in total; the writer's own go first, then the oldest.
	// Eviction skips tombstones flagged RowLive (the device row delete may have failed), so
	// the caps are soft there. A tombstone with no live row has nothing left to refuse, so
	// an evicted device only ever gets a generic 401.
	maxRevokedNativeDevicesPerUser = 100
	maxRevokedNativeDevices        = 50000
)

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

// PruneExpiredNativeFlows deletes the expired sign-in flows of a replica older than the sealed
// native start, which stored them. Nothing else reads the table: such a flow doesn't say when it
// began, so the app starts again. Its prefix_* columns stay for those replicas during a rolling
// deploy, and the schema refuses any write that is not empty there.
func (s *Store) PruneExpiredNativeFlows(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sso_native_flows WHERE expires_at <= ?`, now.UTC().Unix())
	return err
}

// RevokedNativeDevice is a 100-day tombstone for a removed native device, signed in or paired with a QR code.
type RevokedNativeDevice struct {
	DeviceID   string
	UserID     string
	SecretHash string
	RevokedAt  int64
	ExpiresAt  int64
	// RowLive marks a tombstone written before its device row is deleted. It stays set
	// until ReleaseRevokedNativeDevice; until then it neither lapses nor is evicted, since
	// it is all that refuses a row whose delete failed.
	RowLive bool
	// SignInAgain marks a device whose sign-in ended while its person kept their access
	// (the sign-in settings changed, their two-step sign-in was reset, a restore removed it:
	// RestoredPhones): the app may keep its data. A device once revoked for good never becomes
	// one. Paired again it has another secret, and then its earlier removal says nothing about it.
	SignInAgain bool
	// SSOSID is the KyIdentity sign-in the device belonged to and SSOIssuedAt when that was,
	// by KyIdentity's clock, so that a later logout of it still finds the device
	// (RevokeEndedNativeDevices).
	SSOSID      string
	SSOIssuedAt int64
}

// RecordRevokedNativeDevice persists a 100-day tombstone in root state.db. In the same
// transaction it prunes lapsed tombstones and evicts the oldest ones (by expires_at) that
// the per-user and total caps would otherwise exceed, never one flagged RowLive.
func (s *Store) RecordRevokedNativeDevice(ctx context.Context, rec RevokedNativeDevice, now time.Time) error {
	return s.RecordRevokedNativeDevices(ctx, []RevokedNativeDevice{rec}, now)
}

// RecordRevokedNativeDevices is RecordRevokedNativeDevice for several devices: all are
// recorded or none.
func (s *Store) RecordRevokedNativeDevices(ctx context.Context, recs []RevokedNativeDevice, now time.Time) error {
	nowUnix := now.UTC().Unix()
	perUser, total := revokedNativeCaps()
	return s.txContext(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM revoked_native_devices WHERE expires_at <= ? AND row_live = 0`, nowUnix); err != nil {
			return err
		}
		for _, rec := range recs {
			if rec.RevokedAt == 0 {
				rec.RevokedAt = nowUnix
			}
			if rec.ExpiresAt == 0 {
				rec.ExpiresAt = time.Unix(rec.RevokedAt, 0).UTC().Add(RevocationTombstoneTTL).Unix()
			}
			// Rewriting this device's own row does not grow the table, so it is never counted.
			if err := evictOldestRevoked(ctx, tx, rec.UserID, perUser, `user_id = ? AND device_id != ?`, rec.UserID, rec.DeviceID); err != nil {
				return err
			}
			if err := evictOldestRevoked(ctx, tx, rec.UserID, total, `device_id != ?`, rec.DeviceID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at, row_live, sign_in_again, sso_sid, sso_issued_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(device_id) DO UPDATE SET
				   user_id = excluded.user_id,
				   secret_hash = excluded.secret_hash,
				   revoked_at = excluded.revoked_at,
				   expires_at = excluded.expires_at,
				   row_live = excluded.row_live,
				   sign_in_again = CASE WHEN revoked_native_devices.sign_in_again = 0 AND revoked_native_devices.secret_hash = excluded.secret_hash THEN 0 ELSE excluded.sign_in_again END,
				   sso_sid = excluded.sso_sid,
				   sso_issued_at = excluded.sso_issued_at`,
				rec.DeviceID, rec.UserID, rec.SecretHash, rec.RevokedAt, rec.ExpiresAt, boolInt(rec.RowLive), boolInt(rec.SignInAgain), rec.SSOSID, rec.SSOIssuedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// RevokeEndedNativeDevices revokes for good the devices of a person whose sign-in sid had only
// ended (SignInAgain): a phone is lost, the password is changed first, and the sign-in is
// revoked afterwards. Without a sid it is every such device whose sign-in was issued up to
// issuedAt; both times are KyIdentity's. The 100 days start again, since the phone has
// something new to hear.
func (s *Store) RevokeEndedNativeDevices(ctx context.Context, userID, sid string, issuedAt int64, now time.Time) error {
	which, arg := `sso_sid = ?`, any(sid)
	if sid == "" {
		// A tombstone from before the sign-in's time was kept has only this server's own.
		which, arg = `CASE WHEN sso_issued_at > 0 THEN sso_issued_at ELSE revoked_at END <= ?`, issuedAt
	}
	_, err := s.db.ExecContext(ctx, `UPDATE revoked_native_devices SET sign_in_again = 0, revoked_at = ?, expires_at = ?
		 WHERE user_id = ? AND sign_in_again = 1 AND `+which,
		now.UTC().Unix(), now.UTC().Add(RevocationTombstoneTTL).Unix(), userID, arg)
	return err
}

// EndedNativeDeviceIDs names the devices of a person whose sign-in had only ended and that are
// still on record: the ones RevokeEndedNativeDevices can revoke.
func (s *Store) EndedNativeDeviceIDs(ctx context.Context, userID string, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id FROM revoked_native_devices WHERE user_id = ? AND sign_in_again = 1 AND expires_at > ?`, userID, now.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RestartEndedNativeDevices gives the devices of a person whose sign-in had only ended another
// 100 days, because the person lost their access now: the phone has to hear that. They stay
// SignInAgain, so that a phone that asks once the person has their access back keeps its data.
func (s *Store) RestartEndedNativeDevices(ctx context.Context, userID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE revoked_native_devices SET expires_at = ? WHERE user_id = ? AND sign_in_again = 1`,
		now.UTC().Add(RevocationTombstoneTTL).Unix(), userID)
	return err
}

// erasedDevicePrefix starts the key of a tombstone whose account was erased: the rest is the
// hash of the device's secret, so only its holder can ask for it. No device ID may contain a slash.
const erasedDevicePrefix = "erased/"

// keepErasedDevices replaces user's tombstones by rows that name no device and no account,
// only the hash of the device's random secret and the day of the erasure, for the usual 100
// days from the end of that day, so never less: a phone that connects only now still learns
// that its account is gone. The caller deletes the tombstones in the same transaction.
func keepErasedDevices(ctx context.Context, tx *sql.Tx, userID string, now time.Time) error {
	if userID == "" {
		return nil // those rows are what this writes
	}
	day := now.UTC().Truncate(24 * time.Hour)
	_, err := tx.ExecContext(ctx,
		`INSERT INTO revoked_native_devices(device_id, user_id, secret_hash, revoked_at, expires_at, row_live, sign_in_again)
		 SELECT DISTINCT ? || secret_hash, '', secret_hash, CAST(? AS BIGINT), CAST(? AS BIGINT), 0, 0
		 FROM revoked_native_devices WHERE user_id = ? AND secret_hash LIKE 'sha256:%'
		 ON CONFLICT(device_id) DO UPDATE SET revoked_at = excluded.revoked_at, expires_at = excluded.expires_at`,
		erasedDevicePrefix, day.Unix(), day.Add(24*time.Hour+RevocationTombstoneTTL).Unix(), userID)
	return err
}

// NativeDeviceErased reports whether the device holding the secret with this hash went with
// its erased account.
func (s *Store) NativeDeviceErased(ctx context.Context, secretHash string, now time.Time) (bool, error) {
	var erased bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM revoked_native_devices WHERE device_id = ? AND user_id = '' AND expires_at > ?)`,
		erasedDevicePrefix+secretHash, now.UTC().Unix()).Scan(&erased)
	return erased, err
}

// evictOldestRevoked deletes the oldest evictable tombstones matching where until fewer than
// limit remain, leaving room for one insert. The oldest are those that lapse first: one whose
// 100 days started again (RestartEndedNativeDevices) counts from then. userID's own go before anybody else's, so one
// person's many removals never push out another's while they still have any, and those of
// erased accounts last, since nothing else can tell their phones. Among those that lapse on the
// same day, a device whose sign-in only ended (SignInAgain) goes before one revoked for good: a
// restore's note runs to midnight (RestoredPhones), so that second still belongs to the day
// before. Tombstones flagged row_live are skipped, so when
// only those remain the limit is exceeded rather than a protective tombstone evicted.
func evictOldestRevoked(ctx context.Context, tx *sql.Tx, userID string, limit int, where string, args ...any) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_native_devices WHERE `+where, args...).Scan(&n); err != nil {
		return err
	}
	if n < limit {
		return nil
	}
	rows, err := tx.QueryContext(ctx,
		`DELETE FROM revoked_native_devices WHERE device_id IN (
		   SELECT device_id FROM revoked_native_devices WHERE row_live = 0 AND (`+where+`)
		   ORDER BY CASE user_id WHEN ? THEN 0 WHEN '' THEN 2 ELSE 1 END, (expires_at - 1) / 86400 ASC, sign_in_again DESC, expires_at ASC, device_id ASC LIMIT ?) RETURNING user_id`,
		append(args, userID, n-limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	erased := 0
	for rows.Next() {
		var owner string
		if err := rows.Scan(&owner); err != nil {
			return err
		}
		if owner == "" {
			erased++
		}
	}
	if err = rows.Err(); err == nil && erased > 0 {
		slog.Warn("records of erased accounts' phones dropped before their time: the table is full", "count", erased)
	}
	return err
}

// ReleaseRevokedNativeDevice clears RowLive once the device row is confirmed deleted,
// making the tombstone subject to the quota. Only the one of that row: a tombstone written
// since, for the same ID paired and removed again, has another secret and stays.
func (s *Store) ReleaseRevokedNativeDevice(ctx context.Context, deviceID, secretHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE revoked_native_devices SET row_live = 0 WHERE device_id = ? AND secret_hash = ?`, deviceID, secretHash)
	return err
}

// RowLiveRevokedNativeDevices lists the tombstones whose device row may still be there.
func (s *Store) RowLiveRevokedNativeDevices(ctx context.Context) ([]RevokedNativeDevice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, user_id, secret_hash FROM revoked_native_devices WHERE row_live = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RevokedNativeDevice
	for rows.Next() {
		var rec RevokedNativeDevice
		if err := rows.Scan(&rec.DeviceID, &rec.UserID, &rec.SecretHash); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// PruneExpiredRevokedNativeDevices deletes tombstones past their retention window, so the
// table shrinks without waiting for another revocation.
func (s *Store) PruneExpiredRevokedNativeDevices(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM revoked_native_devices WHERE expires_at <= ? AND row_live = 0`, now.UTC().Unix())
	return err
}

// GetRevokedNativeDevice returns deviceID's revocation tombstone while it is unexpired or
// flagged RowLive.
// Returns (zero, false, nil) when no live tombstone exists; returns a non-nil error on DB fault.
func (s *Store) GetRevokedNativeDevice(ctx context.Context, deviceID string, now time.Time) (RevokedNativeDevice, bool, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return RevokedNativeDevice{}, false, nil
	}
	var rec RevokedNativeDevice
	var signInAgain int64
	err := s.db.QueryRowContext(ctx,
		`SELECT device_id, user_id, secret_hash, revoked_at, expires_at, sign_in_again
		 FROM revoked_native_devices WHERE device_id = ? AND (expires_at > ? OR row_live = 1)`,
		deviceID, now.UTC().Unix()).
		Scan(&rec.DeviceID, &rec.UserID, &rec.SecretHash, &rec.RevokedAt, &rec.ExpiresAt, &signInAgain)
	rec.SignInAgain = signInAgain != 0
	if errors.Is(err, sql.ErrNoRows) {
		return RevokedNativeDevice{}, false, nil
	}
	if err != nil {
		return RevokedNativeDevice{}, false, err
	}
	return rec, true, nil
}

// ExpiredNativeSignInsForSlot picks the devices that make room for one more: those whose
// sign-in (hosted) expired longest ago, as few as needed. None when there is room, or when they
// would not make enough. The caller records each before it removes it.
func ExpiredNativeSignInsForSlot(devices []NativeDevice, now time.Time) []NativeDevice {
	need, at := len(devices)-MaxNativeDevices+1, now.UTC().Unix()
	if need <= 0 {
		return nil
	}
	end := func(dev NativeDevice) int64 {
		if dev.ExpiresAt > 0 && (dev.HardExpiresAt == 0 || dev.ExpiresAt <= dev.HardExpiresAt) {
			return dev.ExpiresAt
		}
		return dev.HardExpiresAt
	}
	expired := slices.DeleteFunc(slices.Clone(devices), func(dev NativeDevice) bool {
		return dev.SSOIssuer == "" || end(dev) <= 0 || end(dev) > at
	})
	if len(expired) < need {
		return nil
	}
	slices.SortStableFunc(expired, func(a, b NativeDevice) int { return cmp.Compare(end(a), end(b)) })
	return expired[:need]
}
