package mailbox

import (
	"context"
	"database/sql"
	"errors"
)

// GrantReads lets member, until now the mailbox's owner, go on reading the encrypted mail in
// it, which has the outer subject sealed: the seal grants only the members besides the owner,
// and members read nothing in plaintext. Drafts and Sent copies stay the owner's.
func (s *Store) GrantReads(ctx context.Context, member, sealed string) error {
	if s.shared != nil {
		return s.grantReadsShared(ctx, member, sealed)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO shared_reads(member,message_id) SELECT ?,id FROM messages
		WHERE raw IS NOT NULL AND subject=? AND folder NOT IN ('Drafts','Sent') ON CONFLICT DO NOTHING`, member, sealed)
	return err
}

// DropReads takes member's grants away; their share in the mailbox has ended for good.
func (s *Store) DropReads(ctx context.Context, member string) error {
	if s.shared != nil {
		return s.dropReadsShared(ctx, member)
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM shared_reads WHERE member=?", member)
	return err
}

// ReadGrants counts member's grants (a purge's final check).
func (s *Store) ReadGrants(ctx context.Context, member string) (n int, err error) {
	if s.shared != nil {
		return s.readGrantsShared(ctx, member)
	}
	err = s.db.QueryRowContext(ctx, "SELECT count(*) FROM shared_reads WHERE member=?", member).Scan(&n)
	return n, err
}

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
// replacement must not lend the old ciphertext's grant to the newly stored bytes, and a large
// message, which may have waited for its turn, needs the grant again after that.
func (s *Store) RawShared(ctx context.Context, member, folder string, id int64) ([]byte, error) {
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	if s.shared != nil {
		return s.rawSharedShared(ctx, member, folder, id)
	}
	room := openRoom(ctx)
	row := func() (storedBody, error) { return s.sharedRow(ctx, member, folder, id, room) }
	b, err := row()
	for err == nil && b.object == "" && b.size > room { // read again, with its grant
		if err := s.admitOpening(ctx, b.size); err != nil {
			return nil, err
		}
		room = b.size
		b, err = row()
	}
	if err != nil {
		return nil, err
	}
	raw, err := s.resolve(ctx, b, copyReadLimit(s.limits.MessageBytes, b.copyID))
	return stillGranted(raw, err, b, row)
}

// stillGranted returns a large object only while row still names it: with the same grant.
func stillGranted(raw []byte, err error, b storedBody, row func() (storedBody, error)) ([]byte, error) {
	if err != nil || b.object == "" || b.size <= largeOpen {
		return raw, err
	}
	now, err := row()
	if err != nil {
		return nil, err
	}
	if now.object != b.object {
		return nil, ErrNotFound
	}
	return raw, nil
}

// sharedRow is one read of RawShared's row, with an inline body of at most room bytes.
func (s *Store) sharedRow(ctx context.Context, member, folder string, id, room int64) (storedBody, error) {
	opts := sql.TxOptions{ReadOnly: true}
	if s.postgres {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, &opts)
	if err != nil {
		return storedBody{}, err
	}
	defer func() { _ = tx.Rollback() }()
	b := storedBody{id: id}
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN length(m.raw)<=CAST(? AS BIGINT) THEN m.raw END,length(m.raw),m.copy_id
		FROM shared_reads r JOIN messages m ON m.id=r.message_id
		WHERE r.member=? AND r.message_id=? AND m.folder=? AND m.raw IS NOT NULL`, room, member, id, folder).Scan(&b.raw, &b.size, &b.copyID)
	if errors.Is(err, sql.ErrNoRows) {
		return storedBody{}, ErrNotFound
	}
	if err != nil || s.objects == nil || b.size > 0 {
		return b, err
	}
	// Which object in the same snapshot as the grant; its bytes after the transaction.
	copyID := b.copyID
	b, err = bodyObject(ctx, tx, id)
	b.copyID = copyID
	return b, err
}
