package mailbox

import (
	"context"
	"database/sql"
	"errors"
)

// ListShared lists only live messages with a grant from the incoming seal.
func (s *Store) ListShared(ctx context.Context, member, folder string, before int64, limit int) ([]Message, error) {
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	if s.shared != nil {
		return s.listSharedShared(ctx, member, folder, before, limit)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT m.id,m.sender,m.at_utc,m.seen FROM shared_reads r
		JOIN messages m ON m.id=r.message_id WHERE r.member=? AND m.folder=? AND m.raw IS NOT NULL
		AND (CAST(? AS BIGINT)=0 OR r.message_id<?) ORDER BY r.message_id DESC LIMIT ?`, member, folder, before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Message{}
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.Sender, &m.AtUTC, &m.Seen); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SharedFolders reveals no folder that has only other recipients' mail.
func (s *Store) SharedFolders(ctx context.Context, member string) ([]string, error) {
	if s.shared != nil {
		return s.sharedFoldersShared(ctx, member)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT m.folder FROM shared_reads r JOIN messages m
		ON m.id=r.message_id WHERE r.member=? AND m.raw IS NOT NULL ORDER BY m.folder LIMIT 1000`, member)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var folder string
		if err := rows.Scan(&folder); err != nil {
			return nil, err
		}
		out = append(out, folder)
	}
	return out, rows.Err()
}

// RawShared reads the grant, row and object reference in one snapshot. A concurrent
// replacement must not lend the old ciphertext's grant to the newly stored bytes.
func (s *Store) RawShared(ctx context.Context, member, folder string, id int64) ([]byte, error) {
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	if s.shared != nil {
		return s.rawSharedShared(ctx, member, folder, id)
	}
	opts := sql.TxOptions{ReadOnly: true}
	if s.postgres {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, &opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var raw []byte
	var copyID string
	err = tx.QueryRowContext(ctx, `SELECT m.raw,m.copy_id FROM shared_reads r JOIN messages m ON m.id=r.message_id
		WHERE r.member=? AND r.message_id=? AND m.folder=? AND m.raw IS NOT NULL`, member, id, folder).Scan(&raw, &copyID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	b := storedBody{id: id, raw: raw}
	if s.objects != nil && len(raw) == 0 {
		// Which object in the same snapshot as the grant; its bytes after the transaction.
		if b, err = bodyObject(ctx, tx, id); err != nil {
			return nil, err
		}
	}
	_ = tx.Rollback()
	return s.resolve(ctx, b, copyReadLimit(s.limits.MessageBytes, copyID))
}
