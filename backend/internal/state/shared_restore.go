package state

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// FenceRestoredShared is RevokeRestoredDevices for every account and mailbox on the shared_v2
// layout, in one transaction, as the superuser of fence-restored-database
// (dbbackend.RunAsOperator). A new-mail notification still open or queued for a phone is of
// mail from before, under a reference that no longer opens it (nor lets sys_forget_messages find it).
func FenceRestoredShared(ctx context.Context) error {
	return dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for _, q := range []string{
			`DELETE FROM kypost_user_state.native_devices`, `DELETE FROM kypost_user_state.notifications`,
			`DELETE FROM kypost_user_state.pending_notifications`, `DELETE FROM kypost_user_state.pull_notifications`,
			`UPDATE kypost_user_state.scopes SET subscriber_id = gen_random_uuid()::text WHERE subscriber_id <> ''`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

// RestoredPhonesShared is RestoredPhones for every account in users on the shared_v2 layout.
func RestoredPhonesShared(ctx context.Context, users map[string]bool, now time.Time) (out []RevokedNativeDevice, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT scope_id, device_id, secret_hash, sso_sid, sso_issued_at FROM kypost_user_state.native_devices WHERE secret_hash <> ''`)
		if err != nil {
			return err
		}
		out = nil
		var rec RevokedNativeDevice
		_, err = pgx.ForEachRow(rows, []any{&rec.UserID, &rec.DeviceID, &rec.SecretHash, &rec.SSOSID, &rec.SSOIssuedAt}, func() error {
			if users[rec.UserID] {
				note := restoredPhone(rec.UserID, now)
				note.DeviceID, note.SecretHash, note.SSOSID, note.SSOIssuedAt = rec.DeviceID, rec.SecretHash, rec.SSOSID, rec.SSOIssuedAt
				out = append(out, note)
			}
			return nil
		})
		return err
	})
	return out, err
}

// RestoredLeftShared counts the paired devices and browser notification targets of every
// account that are older than createdAt.
func RestoredLeftShared(ctx context.Context, createdAt time.Time) (devices, targets int, err error) {
	err = dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT devices, targets FROM kypost_user_state.sys_restored_left($1)`, createdAt.UTC().Format(time.RFC3339)).Scan(&devices, &targets)
	})
	return devices, targets, err
}
