package state

// Native devices on the shared_v2 layout (shared.go). device_id is unique
// across the cell, so a device ID another scope holds fails the insert.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// run executes one statement on either layout and returns the rows it
// affected: legacy as given, shared with $1 and $2 the scope and args from $3.
func (s *Store) run(legacy, shared string, args ...any) (int64, error) {
	if s.shared != nil {
		return s.exec(shared, args...)
	}
	res, err := s.db.Exec(legacy, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// deviceArgs is d's values in deviceColumns order, its auth sealed under scope.
func deviceArgs(scope string, d NativeDevice) ([]any, error) {
	versions, err := encodeEnrollmentVersions(d.EnrollmentEnvelopeVersions)
	if err != nil {
		return nil, err
	}
	openpgp, err := encodeOpenPGP(d.OpenPGP)
	if err != nil {
		return nil, err
	}
	sealed, err := sealPushAuth(scope, "native_devices", d.DeviceID, d.Auth)
	if err != nil {
		return nil, err
	}
	return []any{d.DeviceID, d.Platform, d.PushToken, d.DeviceName, d.AppVersion, "",
		d.RegisteredAt, d.UpdatedAt, d.UserID, boolToInt(d.MFAApprover), d.Transport, d.SecretHash,
		d.EnrollmentPublicKey, d.EnrollmentKeyAt, boolToInt(d.EncryptionEnrolled),
		d.P256DH, sealed, versions, d.EnrolledVersion, d.EnrolledGeneration, d.EnrolledFingerprint, openpgp,
		d.SSOIssuer, d.SSOClientID, d.SSOSubject, d.SSOSID, d.SSOIssuedAt, d.ExpiresAt, d.HardExpiresAt, d.BookOrg, d.NativeSignIn}, nil
}

// sharedDeviceUpsert is insertDevice's statement on the shared layout: every
// column but device_id (and seq, kept from the first insert) is replaced.
var sharedDeviceUpsert = func() string {
	cols := strings.Split(deviceColumns, ",")
	var set, vals []string
	for i, c := range cols {
		c = strings.TrimSpace(c)
		if i > 0 {
			set = append(set, c+" = excluded."+c)
		}
	}
	for i := 1; i <= len(cols)+3; i++ {
		vals = append(vals, fmt.Sprintf("$%d", i))
	}
	return `INSERT INTO kypost_user_state.native_devices (org_id, scope_id, ` + deviceColumns + `, seq) VALUES (` +
		strings.Join(vals, ", ") + `) ON CONFLICT (org_id, scope_id, device_id) DO UPDATE SET ` + strings.Join(set, ", ")
}()

func (s *Store) insertDeviceShared(ctx context.Context, tx pgx.Tx, scope string, d NativeDevice, seq int64) error {
	args, err := deviceArgs(scope, d)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, sharedDeviceUpsert, append(append([]any{s.org(), s.sid()}, args...), seq)...)
	return err
}

// openDevicesShared reads devices and opens their sealed WebPush auth.
func (s *Store) openDevicesShared(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]NativeDevice, error) {
	rows, err := tx.Query(ctx, `SELECT `+deviceColumns+` FROM kypost_user_state.native_devices
 WHERE org_id = $1 AND scope_id = $2 `+where, append([]any{s.org(), s.sid()}, args...)...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (NativeDevice, error) { return scanDeviceRaw(r) })
	if err != nil {
		return nil, err
	}
	scope, err := s.pushAuthScopeShared(ctx, tx, false)
	for i := range out {
		if err == nil {
			out[i].Auth, err = openPushAuth(scope, "native_devices", out[i].DeviceID, out[i].Auth)
		}
	}
	return out, err
}

func (s *Store) devicesShared(where string, args ...any) (out []NativeDevice, err error) {
	err = s.stx(context.Background(), true, false, func(ctx context.Context, tx pgx.Tx) error {
		out, err = s.openDevicesShared(ctx, tx, where, args...)
		return err
	})
	return out, err
}

const storedDeviceColumns = `enrollment_public_key, enrollment_key_at, encryption_enrolled, enrollment_envelope_versions,
 enrolled_version, enrolled_generation, enrolled_fingerprint, openpgp,
 sso_issuer, sso_client_id, sso_subject, sso_sid, sso_issued_at, expires_at, hard_expires_at`

func storedDeviceTargets(e *enrollmentState, sso *deviceSSOState) []any {
	return []any{&e.publicKey, &e.keyAt, &e.enrolled, &e.versions, &e.version, &e.generation, &e.fingerprint, &e.openpgp,
		&sso.issuer, &sso.clientID, &sso.subject, &sso.sid, &sso.issuedAt, &sso.expiresAt, &sso.hardExpiresAt}
}

// upsertDeviceShared is upsertNativeDeviceTx under the scope lock.
func (s *Store) upsertDeviceShared(device NativeDevice, mergeToken bool) error {
	device, err := prepareDevice(device)
	if err != nil {
		return err
	}
	return s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		var scope string
		if device.Auth != "" {
			var err error
			if scope, err = s.pushAuthScopeShared(ctx, tx, true); err != nil {
				return err
			}
		}
		var seq int64
		var registered, secret, bookOrg string
		var nativeSignIn NativeSignInKeys
		var approver int
		var e enrollmentState
		var sso deviceSSOState
		err := tx.QueryRow(ctx, `SELECT seq, registered_at, mfa_approver, secret_hash, book_org, native_signin, `+storedDeviceColumns+`
 FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND device_id = $3`, s.org(), s.sid(), device.DeviceID).
			Scan(append([]any{&seq, &registered, &approver, &secret, &bookOrg, &nativeSignIn}, storedDeviceTargets(&e, &sso)...)...)
		if err == nil {
			if registered != "" {
				device.RegisteredAt = registered
			}
			device.MFAApprover = approver == 1
			if err := e.applyTo(&device); err != nil {
				return err
			}
			if device.SSOIssuer == "" && secret != "" && secret == device.SecretHash {
				device.BookOrg, device.NativeSignIn = bookOrg, nativeSignIn
			}
			sso.preserveInto(&device)
			return s.insertDeviceShared(ctx, tx, scope, device, seq)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if mergeToken && device.PushToken != "" {
			var matchID, userID string
			err := tx.QueryRow(ctx, `SELECT device_id, registered_at, seq, user_id, `+storedDeviceColumns+`
 FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND push_token = $3 AND platform = $4
 ORDER BY seq LIMIT 1`, s.org(), s.sid(), device.PushToken, device.Platform).
				Scan(append([]any{&matchID, &registered, &seq, &userID}, storedDeviceTargets(&e, &sso)...)...)
			if err == nil {
				if _, err := tx.Exec(ctx, `DELETE FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND device_id = $3`,
					s.org(), s.sid(), matchID); err != nil {
					return err
				}
				device.DeviceID, device.RegisteredAt, device.MFAApprover = matchID, registered, false
				if strings.TrimSpace(device.UserID) == "" {
					device.UserID = userID
				}
				if err := e.applyTo(&device); err != nil {
					return err
				}
				sso.preserveInto(&device)
				return s.insertDeviceShared(ctx, tx, scope, device, seq)
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(max(seq), -1) + 1 FROM kypost_user_state.native_devices
 WHERE org_id = $1 AND scope_id = $2`, s.org(), s.sid()).Scan(&n, &seq); err != nil {
			return err
		}
		if n >= MaxNativeDevices {
			pruned, err := s.pruneSSODevicesShared(ctx, tx, time.Now().UTC().Unix(), n-MaxNativeDevices+1)
			if err != nil {
				return err
			}
			n -= len(pruned)
		}
		if n >= MaxNativeDevices {
			return ErrRegistrationLimit
		}
		return s.insertDeviceShared(ctx, tx, scope, device, seq)
	})
}

// pruneSSODevicesShared is pruneExpiredNativeSSODevicesTx in one statement.
func (s *Store) pruneSSODevicesShared(ctx context.Context, tx pgx.Tx, nowUnix int64, need int) ([]string, error) {
	if need <= 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `DELETE FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2 AND device_id IN (
 SELECT device_id FROM kypost_user_state.native_devices
 WHERE org_id = $1 AND scope_id = $2 AND sso_issuer <> ''
   AND ((expires_at > 0 AND expires_at <= $3) OR (hard_expires_at > 0 AND hard_expires_at <= $3))
 ORDER BY CASE WHEN expires_at > 0 AND (hard_expires_at = 0 OR expires_at <= hard_expires_at) THEN expires_at ELSE hard_expires_at END, seq
 LIMIT $4) RETURNING device_id`, s.org(), s.sid(), nowUnix, need)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *Store) pruneSSODevicesForSlotShared(now time.Time) (pruned []string, err error) {
	err = s.stx(context.Background(), false, true, func(ctx context.Context, tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM kypost_user_state.native_devices WHERE org_id = $1 AND scope_id = $2`,
			s.org(), s.sid()).Scan(&n); err != nil {
			return err
		}
		pruned, err = s.pruneSSODevicesShared(ctx, tx, now.UTC().Unix(), n-MaxNativeDevices+1)
		return err
	})
	return pruned, err
}

func (s *Store) setDevicePushShared(deviceID, secretHash, transport, pushToken, p256dh, auth string) (n int64, err error) {
	err = s.stx(context.Background(), false, false, func(ctx context.Context, tx pgx.Tx) error {
		var sealed string
		if auth != "" {
			scope, err := s.pushAuthScopeShared(ctx, tx, true)
			if err != nil {
				return err
			}
			if sealed, err = sealPushAuth(scope, "native_devices", deviceID, auth); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE kypost_user_state.native_devices SET transport = $3, push_token = $4, p256dh = $5, auth = $6, user_agent = '', updated_at = $7
 WHERE org_id = $1 AND scope_id = $2 AND device_id = $8 AND secret_hash = $9`, s.org(), s.sid(),
			transport, strings.TrimSpace(pushToken), p256dh, sealed, time.Now().UTC().Format(time.RFC3339), deviceID, secretHash)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// withSendDeviceShared fences only the sending device: its row is held FOR
// SHARE while action runs, so every change to that device (update, merge,
// re-registration, prune, removal) waits for the action, and the action's
// commit is ordered against it. The scope lock is not taken, so a slow action
// delays nothing else in the scope; other sends from the same device share
// the row. Callers keep network I/O outside action (see WithNativeSendDevice);
// the runtime role's idle-in-transaction and transaction timeouts end any
// fence held past them.
func (s *Store) withSendDeviceShared(ctx context.Context, deviceID string, action func(NativeDevice) error) error {
	return s.stx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		d, err := s.openDevicesShared(ctx, tx, `AND device_id = $3 FOR SHARE`, deviceID)
		if err != nil {
			return err
		}
		if len(d) == 0 {
			return ErrNativeSendDevice
		}
		return action(d[0])
	})
}
