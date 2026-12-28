package mailbox

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// The shared_v2 side of stored_copies.go.

func (s *Store) storedCopiesAfterShared(ctx context.Context, after int64, limit int) (out []StoredCopy, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		out = nil
		rows, err := tx.Query(ctx, `SELECT m.folder, m.id, COALESCE((SELECT c.folder FROM kypost_mail.changes AS c
   WHERE c.org_id = $1 AND c.mailbox_id = $2 AND c.message_id = m.id ORDER BY c.revision LIMIT 1), ''),
  EXISTS (SELECT 1 FROM kypost_mail.imported AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.message_id = m.id)
 FROM kypost_mail.messages AS m
 WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.body_state > 0 AND m.id > $3
   AND NOT EXISTS (SELECT 1 FROM kypost_mail.receipts AS r WHERE r.org_id = $1 AND r.mailbox_id = $2 AND r.message_id = m.id)
 ORDER BY m.id LIMIT $4`, s.org(), s.mbx(), after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r StoredCopy
			if err := rows.Scan(&r.Folder, &r.ID, &r.Origin, &r.Imported); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) copyGrantedShared(ctx context.Context, id int64) (granted bool, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3)`, s.org(), s.mbx(), id).Scan(&granted)
	})
	return granted, err
}

func (s *Store) tombstonedObjectsShared(ctx context.Context, id int64) (digest string, objects []string, err error) {
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT digest FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0`, s.org(), s.mbx(), id).Scan(&digest)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT object FROM kypost_mail.body_tombstones WHERE org_id = $1 AND mailbox_id = $2 ORDER BY at DESC`, s.org(), s.mbx())
		if err != nil {
			return err
		}
		objects, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return digest, objects, err
}
