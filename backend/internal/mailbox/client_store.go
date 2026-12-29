package mailbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"math"
	"sort"
	"strings"
	"time"
)

const metadataColumns = "id,folder,sender,subject,sent_to,cc,bcc,at_utc,seen,starred,draft,labels"

func scanMessage(row interface{ Scan(...any) error }) (Message, error) {
	var m Message
	var labels string
	err := row.Scan(&m.ID, &m.Folder, &m.Sender, &m.Subject, &m.To, &m.CC, &m.BCC, &m.AtUTC, &m.Seen, &m.Starred, &m.Draft, &labels)
	if err != nil {
		return m, err
	}
	err = json.Unmarshal([]byte(labels), &m.Labels)
	return m, err
}
func (s *Store) metadata(ctx context.Context, folder string, id int64) (Message, error) {
	if s.shared != nil {
		return s.metadataShared(ctx, folder, id)
	}
	m, err := scanMessage(s.db.QueryRowContext(ctx, "SELECT "+metadataColumns+" FROM messages WHERE folder=? AND id=? AND raw IS NOT NULL", folder, id))
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	m.Subject = s.openSubject(ctx, m.Subject)
	return m, err
}
func (s *Store) unreadAfter(ctx context.Context, after int64, limit int) ([]Message, error) {
	if s.shared != nil {
		return s.unreadAfterShared(ctx, after, limit)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+metadataColumns+" FROM messages WHERE folder='INBOX' AND seen=0 AND raw IS NOT NULL AND id>? AND id NOT IN (SELECT message_id FROM imported) ORDER BY id LIMIT ?", after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	s.openSubjects(ctx, out)
	return out, nil
}

// errLabelLimit refuses a label past the mailbox's 1000.
var errLabelLimit = errors.New("mailbox label limit reached")

func ensureLabelTx(ctx context.Context, tx *sql.Tx, label string) error {
	var exists int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM labels WHERE name=?", label).Scan(&exists)
	if err != nil {
		return err
	}
	if exists != 0 {
		return nil
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM labels").Scan(&count); err != nil {
		return err
	}
	if count >= 1000 {
		return errLabelLimit
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO labels VALUES(?)", label)
	return err
}
func (s *Store) ensureLabel(ctx context.Context, label string) error {
	if s.shared != nil {
		return s.ensureLabelTxShared(ctx, label)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = ensureLabelTx(ctx, tx, label); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) labels(ctx context.Context) ([]string, error) {
	if s.shared != nil {
		return s.labelsShared(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, pick(s.postgres, "SELECT name COLLATE NOCASE FROM labels UNION SELECT value COLLATE NOCASE FROM messages,json_each(messages.labels) WHERE messages.raw IS NOT NULL ORDER BY 1 LIMIT 1001",
		"SELECT name FROM labels UNION SELECT value::citext FROM messages,jsonb_array_elements_text(messages.labels::jsonb) WHERE messages.raw IS NOT NULL ORDER BY 1 LIMIT 1001"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	seen := map[string]bool{}
	count := 0
	for rows.Next() {
		count++
		if count > 1000 {
			return nil, errors.New("mailbox label catalog exceeds limit; reconcile stored labels")
		}
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		key := strings.ToLower(name)
		if !seen[key] {
			out = append(out, name)
			seen[key] = true
		}
	}
	return out, rows.Err()
}

// editFlags reads and edits within one immediate transaction across processes.
// The legacy label interface has no folder argument; native IDs are owner-wide.
func (s *Store) editFlags(ctx context.Context, folder string, id int64, seen *bool, label string, add bool) error {
	if s.shared != nil {
		return s.editFlagsShared(ctx, folder, id, seen, label, add)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = editFlagsTx(ctx, tx, folder, id, seen, label, add); err != nil {
		return err
	}
	return tx.Commit()
}
func editFlagsTx(ctx context.Context, tx *sql.Tx, folder string, id int64, seen *bool, label string, add bool) error {
	var currentFolder, encoded string
	var oldSeen bool
	err := tx.QueryRowContext(ctx, "SELECT folder,seen,labels FROM messages WHERE id=? AND (?='' OR folder=?) AND raw IS NOT NULL", id, folder, folder).Scan(&currentFolder, &oldSeen, &encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	nextSeen, data, err := editedFlags(oldSeen, encoded, seen, label, add)
	if err != nil {
		return err
	}
	if add && label != "" {
		if err = ensureLabelTx(ctx, tx, label); err != nil {
			return err
		}
	}
	if oldSeen == nextSeen && encoded == data {
		return nil
	}
	if encoded == data {
		if _, err = tx.ExecContext(ctx, "UPDATE messages SET seen=? WHERE id=?", nextSeen, id); err != nil {
			return err
		}
	} else {
		if _, err = tx.ExecContext(ctx, "UPDATE messages SET seen=?,labels=? WHERE id=?", nextSeen, data, id); err != nil {
			return err
		}
	}
	if err = change(ctx, tx, id, currentFolder, false); err != nil {
		return err
	}
	return nil
}
func (s *Store) createFolder(ctx context.Context, parent, target string) error {
	if !validFolder(target) {
		return errors.New("invalid folder")
	}
	if s.shared != nil {
		return s.createFolderShared(ctx, parent, target, false)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if parent != "" {
		var exists int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE name=?", parent).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO folders VALUES(?)", target); err != nil {
		return err
	}
	return tx.Commit()
}

// Folder deletion matches the shipped API: move live children to the parent,
// then delete the empty leaf. The moves and delete share one transaction.
func (s *Store) deleteFolderToParent(ctx context.Context, folder string) error {
	i := strings.LastIndex(folder, "/")
	if i < 0 {
		return errors.New("folder must have a parent mailbox")
	}
	parent := folder[:i]
	if s.shared != nil {
		return s.deleteFolderToParentShared(ctx, folder, parent)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var children int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE substr(name,1,length(?)+1)=?||'/'", folder, folder).Scan(&children); err != nil {
		return err
	}
	if children != 0 {
		return errors.New("folder has subfolders; remove them first")
	}
	var exists int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE name=?", parent).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrNotFound
	}
	var after int64
	for {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM messages WHERE folder=? AND raw IS NOT NULL AND id>? ORDER BY id LIMIT 200", folder, after)
		if err != nil {
			return err
		}
		ids := []int64{}
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		closeErr := rows.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE id=?", parent, id); err != nil {
				return err
			}
			if err = change(ctx, tx, id, folder, true); err != nil {
				return err
			}
			if err = change(ctx, tx, id, parent, false); err != nil {
				return err
			}
			after = id
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE folder=? AND raw IS NULL", parent, folder); err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, "DELETE FROM folders WHERE name=?", folder)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// Size predicate is evaluated by SQLite before the BLOB crosses into Go.
func (s *Store) rawWithin(ctx context.Context, folder string, id, limit int64) ([]byte, error) {
	if s.shared != nil {
		return s.rawShared(ctx, folder, id, limit)
	}
	return s.rawCounted(ctx, folder, id, limit, math.MaxInt64)
}

// rawCounted is rawWithin on today's layout for a body counted as counted bytes: errGrown, and
// none of its bytes, when it is larger by now.
func (s *Store) rawCounted(ctx context.Context, folder string, id, limit, counted int64) ([]byte, error) {
	var raw []byte
	var size int64
	var copyID string
	for room := openRoom(ctx); ; room = size {
		err := s.db.QueryRowContext(ctx, `SELECT CASE WHEN length(raw)<=CASE WHEN copy_id='' THEN CAST(? AS BIGINT) ELSE CAST(? AS BIGINT) END AND length(raw)<=CAST(? AS BIGINT) THEN raw ELSE NULL END,
	    length(raw),copy_id FROM messages WHERE folder=? AND id=? AND raw IS NOT NULL`, limit, StampedCopyLimit(limit), min(counted, room), folder, id).Scan(&raw, &size, &copyID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if size > copyReadLimit(limit, copyID) {
			return nil, mailmsg.ErrMessageTooLarge
		}
		if size > counted {
			return nil, errGrown
		}
		if size <= room {
			break
		}
		if err := s.admitOpening(ctx, size); err != nil {
			return nil, err
		}
	}
	limit = copyReadLimit(limit, copyID)
	if s.objects == nil || size > 0 {
		return raw, nil
	}
	b, err := bodyObject(ctx, s.db, id)
	if err != nil {
		return nil, err
	}
	if b.size > counted {
		return nil, errGrown
	}
	return s.resolve(ctx, b, limit)
}

// editedFlags applies a seen edit and one label addition or removal to a
// message's current seen flag and encoded labels.
func editedFlags(oldSeen bool, encoded string, seen *bool, label string, add bool) (bool, string, error) {
	nextSeen := oldSeen
	if seen != nil {
		nextSeen = *seen
	}
	labels := []string{}
	if err := json.Unmarshal([]byte(encoded), &labels); err != nil {
		return false, "", err
	}
	if label != "" {
		next := []string{}
		found := false
		for _, old := range labels {
			if strings.EqualFold(old, label) {
				found = true
				if add {
					next = append(next, old)
				}
			} else {
				next = append(next, old)
			}
		}
		if add && !found {
			if len(next) >= 100 {
				return false, "", errors.New("too many mailbox labels")
			}
			next = append(next, label)
		}
		labels = next
	}
	sort.Strings(labels)
	data, err := json.Marshal(labels)
	if err != nil {
		return false, "", err
	}
	return nextSeen, string(data), nil
}
