package mailbox

import (
	"context"
	"database/sql"
	"errors"
)

const junkSchema = `
CREATE TABLE IF NOT EXISTS message_junk_links (
 message_id BIGINT NOT NULL, intent_id TEXT NOT NULL, generation BIGINT NOT NULL,
 canceled BIGINT NOT NULL, PRIMARY KEY(message_id,intent_id,generation));
CREATE TABLE IF NOT EXISTS message_junk_fences (
 message_id BIGINT NOT NULL, actor TEXT NOT NULL, nonce TEXT NOT NULL,
 cancel_fence_generation BIGINT NOT NULL, PRIMARY KEY(message_id,actor,nonce));
`

func (s *Store) ReportCopy(ctx context.Context, id int64) (string, error) {
	if s.shared != nil {
		return s.reportCopyShared(ctx, id)
	}
	var cid string
	err := s.db.QueryRowContext(ctx, "SELECT copy_id FROM messages WHERE id=? AND raw IS NOT NULL", id).Scan(&cid)
	return cid, err
}

// JunkChange is applied after the intent transaction closes. A canceled
// link is a permanent tombstone for just that active generation.
type JunkChange struct {
	Message                int64
	Actor, Nonce, Intent   string
	Generation, LastActive int64
	Undo, MoveFolder       bool
}

func (s *Store) ApplyJunk(ctx context.Context, j JunkChange) (string, error) {
	if s.shared != nil {
		return s.applyJunkShared(ctx, j)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var folder string
	err = tx.QueryRowContext(ctx, "SELECT folder FROM messages WHERE id=? AND raw IS NOT NULL", j.Message).Scan(&folder)
	if errors.Is(err, sql.ErrNoRows) {
		return "done", nil
	}
	if err != nil {
		return "", err
	}
	var fence int64
	err = tx.QueryRowContext(ctx, "SELECT cancel_fence_generation FROM message_junk_fences WHERE message_id=? AND actor=? AND nonce=?", j.Message, j.Actor, j.Nonce).Scan(&fence)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	target := "Junk"
	if j.Undo {
		if fence >= j.Generation {
			return "done", nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO message_junk_fences VALUES(?,?,?,?) ON CONFLICT(message_id,actor,nonce) DO UPDATE SET cancel_fence_generation=excluded.cancel_fence_generation`, j.Message, j.Actor, j.Nonce, j.Generation)
		if err != nil {
			return "", err
		}
		if j.Intent != "" {
			_, err = tx.ExecContext(ctx, `INSERT INTO message_junk_links VALUES(?,?,?,1) ON CONFLICT(message_id,intent_id,generation) DO UPDATE SET canceled=1`, j.Message, j.Intent, j.LastActive)
			if err != nil {
				return "", err
			}
		}
		var active bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM message_junk_links WHERE message_id=? AND canceled=0)", j.Message).Scan(&active); err != nil {
			return "", err
		}
		if !j.MoveFolder || active || folder != "Junk" {
			return "done", tx.Commit()
		}
		target = "INBOX"
	} else if fence > j.Generation {
		return "canceled", nil
	} else if j.Intent != "" {
		res, err := tx.ExecContext(ctx, `INSERT INTO message_junk_links VALUES(?,?,?,0) ON CONFLICT DO NOTHING`, j.Message, j.Intent, j.Generation)
		if err != nil {
			return "", err
		}
		if n, err := res.RowsAffected(); err != nil {
			return "", err
		} else if n == 0 {
			var canceled int
			if err = tx.QueryRowContext(ctx, "SELECT canceled FROM message_junk_links WHERE message_id=? AND intent_id=? AND generation=?", j.Message, j.Intent, j.Generation).Scan(&canceled); err != nil {
				return "", err
			}
			if canceled != 0 {
				return "canceled", nil
			}
			return "done", nil
		}
	}
	if target != folder {
		if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE id=?", target, j.Message); err != nil {
			return "", err
		}
		if err = change(ctx, tx, j.Message, folder, true); err != nil {
			return "", err
		}
		if err = change(ctx, tx, j.Message, target, false); err != nil {
			return "", err
		}
	}
	return "done", tx.Commit()
}

// SharedJunkRevision binds a selected source folder to a change watermark.
// No user-provided folder name needs to be retained in the work queue.
func (s *Store) SharedJunkRevision(ctx context.Context, member, folder string, id int64) (int64, error) {
	if s.shared != nil {
		return s.sharedJunkRevisionShared(ctx, member, folder, id)
	}
	var rev int64
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT coalesce(max(revision),0) FROM changes)
 FROM messages m JOIN shared_reads r ON r.message_id=m.id
 WHERE m.id=? AND m.folder=? AND m.raw IS NOT NULL AND r.member=?`, id, folder, member).Scan(&rev)
	return rev, err
}

// MoveSharedJunk consumes a committed authorization. A removal after the
// snapshot includes this move's own commit, even if the mail moved back.
func (s *Store) MoveSharedJunk(ctx context.Context, member, reference string, id, revision int64, undo bool) error {
	if member == "" || reference != s.referenceGeneration {
		return ErrNotFound
	}
	target := "Junk"
	if undo {
		target = "INBOX"
	}
	return s.relocate(ctx, "", id, target, member, revision)
}
