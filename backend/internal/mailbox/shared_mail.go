package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/jackc/pgx/v5"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// The rest of the Store on the shared layout: junk links, shared reads,
// import verdicts, export, incoming encryption and re-encryption. Each is
// its legacy twin's transaction, under the mailbox's capability; multi-table
// writes also take the mailbox's advisory lock.

func noRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return sql.ErrNoRows
	}
	return err
}

func (s *Store) reportCopyShared(ctx context.Context, id int64) (cid string, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return noRows(tx.QueryRow(ctx, `SELECT copy_id FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0`, s.org(), s.mbx(), id).Scan(&cid))
	})
	return cid, err
}

func (s *Store) applyJunkShared(ctx context.Context, j JunkChange) (result string, err error) {
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		result = "done"
		var folder string
		err := tx.QueryRow(ctx, `SELECT folder FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0`,
			s.org(), s.mbx(), j.Message).Scan(&folder)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var fence int64
		err = tx.QueryRow(ctx, `SELECT cancel_fence_generation FROM kypost_mail.message_junk_fences
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND actor = $4 AND nonce = $5`, s.org(), s.mbx(), j.Message, j.Actor, j.Nonce).Scan(&fence)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		target := "Junk"
		if j.Undo {
			if fence >= j.Generation {
				return nil
			}
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.message_junk_fences (org_id, mailbox_id, message_id, actor, nonce, cancel_fence_generation)
 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (org_id, mailbox_id, message_id, actor, nonce)
 DO UPDATE SET cancel_fence_generation = excluded.cancel_fence_generation`, s.org(), s.mbx(), j.Message, j.Actor, j.Nonce, j.Generation); err != nil {
				return err
			}
			if j.Intent != "" {
				if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.message_junk_links (org_id, mailbox_id, message_id, intent_id, generation, canceled)
 VALUES ($1, $2, $3, $4, $5, 1) ON CONFLICT (org_id, mailbox_id, message_id, intent_id, generation) DO UPDATE SET canceled = 1`,
					s.org(), s.mbx(), j.Message, j.Intent, j.LastActive); err != nil {
					return err
				}
			}
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.message_junk_links
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND canceled = 0)`, s.org(), s.mbx(), j.Message).Scan(&active); err != nil {
				return err
			}
			if !j.MoveFolder || active || folder != "Junk" {
				return nil
			}
			target = "INBOX"
		} else if fence > j.Generation {
			result = "canceled"
			return nil
		} else if j.Intent != "" {
			tag, err := tx.Exec(ctx, `INSERT INTO kypost_mail.message_junk_links (org_id, mailbox_id, message_id, intent_id, generation, canceled)
 VALUES ($1, $2, $3, $4, $5, 0) ON CONFLICT DO NOTHING`, s.org(), s.mbx(), j.Message, j.Intent, j.Generation)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				var canceled int64
				if err := tx.QueryRow(ctx, `SELECT canceled FROM kypost_mail.message_junk_links
 WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND intent_id = $4 AND generation = $5`,
					s.org(), s.mbx(), j.Message, j.Intent, j.Generation).Scan(&canceled); err != nil {
					return err
				}
				if canceled != 0 {
					result = "canceled"
				}
				return nil
			}
		}
		if target == folder {
			return nil
		}
		return s.moveShared(ctx, tx, j.Message, folder, target)
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

// moveShared files message id from folder into target with a removal and
// an arrival change.
func (s *Store) moveShared(ctx context.Context, tx pgx.Tx, id int64, folder, target string) error {
	if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET folder = $4 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
		s.org(), s.mbx(), id, target); err != nil {
		return err
	}
	if err := s.changeShared(ctx, tx, id, folder, true); err != nil {
		return err
	}
	return s.changeShared(ctx, tx, id, target, false)
}

func (s *Store) sharedJunkRevisionShared(ctx context.Context, member, folder string, id int64) (rev int64, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return noRows(tx.QueryRow(ctx, `SELECT (SELECT COALESCE(max(revision), 0) FROM kypost_mail.changes WHERE org_id = $1 AND mailbox_id = $2)
 FROM kypost_mail.messages AS m
 JOIN kypost_mail.shared_reads AS r ON r.org_id = m.org_id AND r.mailbox_id = m.mailbox_id AND r.message_id = m.id
 WHERE m.org_id = $1 AND m.mailbox_id = $2 AND r.mailbox_id = $2 AND m.id = $3 AND m.folder = $4 AND m.body_state > 0 AND r.member = $5`,
			s.org(), s.mbx(), id, folder, member).Scan(&rev))
	})
	return rev, err
}

const sharedGrantJoin = ` FROM kypost_mail.shared_reads AS r
 JOIN kypost_mail.messages AS m ON m.org_id = r.org_id AND m.mailbox_id = r.mailbox_id AND m.id = r.message_id
 WHERE r.org_id = $1 AND r.mailbox_id = $2 AND m.mailbox_id = $2 AND r.member = $3 AND m.body_state > 0`

func (s *Store) listSharedShared(ctx context.Context, member, folder string, before int64, limit int) ([]Message, error) {
	out := []Message{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT m.id, m.sender, m.at_utc, m.seen`+sharedGrantJoin+`
 AND m.folder = $4 AND ($5::bigint = 0 OR r.message_id < $5) ORDER BY r.message_id DESC LIMIT $6`,
			s.org(), s.mbx(), member, folder, before, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Message
			if err := rows.Scan(&m.ID, &m.Sender, &m.AtUTC, &m.Seen); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) sharedFoldersShared(ctx context.Context, member string) (out []string, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT m.folder`+sharedGrantJoin+` ORDER BY m.folder LIMIT 1000`, s.org(), s.mbx(), member)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

func (s *Store) grantReadsShared(ctx context.Context, member, sealed string) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id)
 SELECT org_id, mailbox_id, $3, id FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND body_state > 0 AND subject = $4 AND folder NOT IN ('Drafts', 'Sent') ON CONFLICT DO NOTHING`,
			s.org(), s.mbx(), member, sealed)
		return err
	})
}

func (s *Store) dropReadsShared(ctx context.Context, member string) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND member = $3`, s.org(), s.mbx(), member)
		return err
	})
}

func (s *Store) readGrantsShared(ctx context.Context, member string) (n int, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND member = $3`, s.org(), s.mbx(), member).Scan(&n)
	})
	return n, err
}

// rawSharedShared reads the grant, row and body reference in one statement,
// so a concurrent replacement never lends the old bytes' grant to new ones.
func (s *Store) rawSharedShared(ctx context.Context, member, folder string, id int64) ([]byte, error) {
	limit := s.limits.MessageBytes
	row := func() (storedBody, error) {
		return s.bodyRowAdmitted(ctx, `SELECT m.id, m.copy_id, m.size_bytes,
 CASE WHEN m.size_bytes <= CASE WHEN m.copy_id = '' THEN $6::bigint ELSE $7::bigint END AND m.size_bytes <= $8::bigint THEN b.raw END, o.object, o.size, o.sha256
 FROM kypost_mail.shared_reads AS r
 JOIN kypost_mail.messages AS m ON m.org_id = r.org_id AND m.mailbox_id = r.mailbox_id AND m.id = r.message_id
 LEFT JOIN kypost_mail.message_bodies AS b ON b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id AND b.mailbox_id = $2
 LEFT JOIN kypost_mail.bodies AS o ON o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.message_id = m.id
 WHERE r.org_id = $1 AND r.mailbox_id = $2 AND m.mailbox_id = $2 AND r.member = $3 AND m.body_state > 0 AND r.message_id = $4 AND m.folder = $5`,
			limit, s.org(), s.mbx(), member, id, folder, limit, StampedCopyLimit(limit))
	}
	b, err := row()
	if err != nil {
		return nil, err
	}
	raw, err := s.resolve(ctx, b, copyReadLimit(limit, b.copyID))
	return stillGranted(raw, err, b, row)
}

// importVerdictsShared is importVerdicts on the shared layout: one message's
// verdict (id > 0) or the filed ones the poller's unread INBOX fetch misses.
func (s *Store) importVerdictsShared(ctx context.Context, id int64) ([]ImportVerdict, error) {
	var out []ImportVerdict
	where := ` AND (m.folder <> 'INBOX' OR m.seen) ORDER BY v.message_id LIMIT 100`
	if id > 0 {
		where = ` AND v.message_id = $3`
	}
	includePlainMeta := s.objects == nil && id == 0
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		args := []any{s.org(), s.mbx()}
		if id > 0 {
			args = append(args, id)
		}
		query := `SELECT v.message_id, m.folder, m.sender, v.label, v.detail, m.labels FROM kypost_mail.import_verdicts AS v
 JOIN kypost_mail.messages AS m ON m.org_id = v.org_id AND m.mailbox_id = v.mailbox_id AND m.id = v.message_id
 WHERE v.org_id = $1 AND v.mailbox_id = $2 AND m.mailbox_id = $2` + where
		if includePlainMeta {
			query = `SELECT v.message_id, m.folder, m.sender, m.sent_to, m.subject, m.is_pgp, v.label, v.detail, m.labels FROM kypost_mail.import_verdicts AS v
 JOIN kypost_mail.messages AS m ON m.org_id = v.org_id AND m.mailbox_id = v.mailbox_id AND m.id = v.message_id
 WHERE v.org_id = $1 AND v.mailbox_id = $2 AND m.mailbox_id = $2` + where
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v ImportVerdict
			var labels string
			if includePlainMeta {
				var rawSentTo, rawSubject string
				if err := rows.Scan(&v.ID, &v.Folder, &v.Sender, &rawSentTo, &rawSubject, &v.PGPEncrypted, &v.Label, &v.Detail, &labels); err != nil {
					return err
				}
				if !v.PGPEncrypted {
					o := imapadapter.OverviewFromHeaders(int(v.ID), mail.Header{"Subject": {rawSubject}, "To": {rawSentTo}})
					v.Subject = o.Subject
					v.SentTo = o.SentTo
				}
			} else {
				if err := rows.Scan(&v.ID, &v.Folder, &v.Sender, &v.Label, &v.Detail, &labels); err != nil {
					return err
				}
				v.PGPEncrypted = true
			}
			_ = json.Unmarshal([]byte(labels), &v.Labels)
			v.Labels = imapadapter.ShownKeywords(v.Labels)
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

// clearImportVerdictShared fires mailbox_dirty, so it takes the write lock
// (see tx).
func (s *Store) clearImportVerdictShared(ctx context.Context, id int64) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM kypost_mail.import_verdicts WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`, s.org(), s.mbx(), id)
		return err
	})
}

func (s *Store) exportCountShared(ctx context.Context, folders []string) (n int, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = ANY ($3) AND body_state > 0`, s.org(), s.mbx(), folders).Scan(&n)
	})
	return n, err
}

func (s *Store) exportLeftShared(ctx context.Context, folder string, after int64) (map[string]int, error) {
	left := map[string]int{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		clear(left)
		rows, err := tx.Query(ctx, `SELECT folder, count(*) FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND id > $3 AND body_state > 0 AND ($4 = '' OR folder = $4) GROUP BY folder`, s.org(), s.mbx(), after, folder)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			left[name] = n
		}
		return rows.Err()
	})
	return left, err
}

func (s *Store) exportPageShared(ctx context.Context, folder string, after int64) ([]exportRow, error) {
	var out []exportRow
	where, args := "", []any{s.org(), s.mbx(), after, exportPage}
	if folder != "" {
		where, args = "m.folder = $5 AND ", append(args, folder)
	}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT m.id, m.folder, m.at_utc, COALESCE((SELECT r.envelope FROM kypost_mail.receipts AS r
   WHERE r.org_id = $1 AND r.mailbox_id = $2 AND r.message_id = m.id LIMIT 1), ''),
  COALESCE((SELECT i.source_hash FROM kypost_mail.incoming_replacements AS i
   WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.replacement_id = m.id), m.digest)
 FROM kypost_mail.messages AS m WHERE m.org_id = $1 AND m.mailbox_id = $2 AND `+where+`m.body_state > 0 AND m.id > $3
 ORDER BY m.id LIMIT $4`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r exportRow
			if err := rows.Scan(&r.id, &r.folder, &r.at, &r.envelope, &r.digest); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// incomingShared is one INBOX message as incoming encryption reads it.
type incomingShared struct {
	body                 storedBody
	size                 int64
	seen, starred, draft bool
	labels, at           string
}

func (s *Store) replaceableObjectsShared(ctx context.Context, id int64) (out []storedBody, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT object, size, sha256 FROM kypost_mail.bodies
 WHERE org_id = $1 AND mailbox_id = $2 AND (message_id = $3 OR message_id = (SELECT replacement_id FROM kypost_mail.incoming_replacements
  WHERE org_id = $1 AND mailbox_id = $2 AND source_id = $3))`, s.org(), s.mbx(), id)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (b storedBody, err error) {
			return b, row.Scan(&b.object, &b.size, &b.sum)
		})
		return err
	})
	return out, err
}

// readIncomingShared reads INBOX message id's body (refusing one over its
// limit before its bytes leave the database) and flags in one statement,
// locking the row when lock is set.
func (s *Store) readIncomingShared(ctx context.Context, tx pgx.Tx, id int64, lock bool) ([]byte, incomingShared, error) {
	var in incomingShared
	limit := s.limits.MessageBytes
	var object *string
	var osize *int64
	q := `SELECT m.id, m.copy_id, m.size_bytes,
 CASE WHEN m.size_bytes <= CASE WHEN m.copy_id = '' THEN $4::bigint ELSE $5::bigint END THEN b.raw END, o.object, o.size, o.sha256,
 m.seen, m.starred, m.draft, m.labels, m.at_utc
 FROM kypost_mail.messages AS m
 LEFT JOIN kypost_mail.message_bodies AS b ON b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id AND b.mailbox_id = $2
 LEFT JOIN kypost_mail.bodies AS o ON o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.message_id = m.id
 WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.id = $3 AND m.folder = 'INBOX' AND m.body_state > 0`
	if lock {
		q += ` FOR UPDATE OF m`
	}
	err := tx.QueryRow(ctx, q, s.org(), s.mbx(), id, limit, StampedCopyLimit(limit)).Scan(&in.body.id, &in.body.copyID, &in.size,
		&in.body.raw, &object, &osize, &in.body.sum, &in.seen, &in.starred, &in.draft, &in.labels, &in.at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, in, ErrNotFound
	}
	if err != nil {
		return nil, in, err
	}
	if object != nil {
		in.body.object = *object
	}
	if osize != nil {
		in.body.size = *osize
	}
	limit = copyReadLimit(limit, in.body.copyID)
	if in.size > limit {
		return nil, in, mailmsg.ErrMessageTooLarge
	}
	raw, err := s.resolve(ctx, in.body, limit)
	return raw, in, err
}

func (c *Client) prepareIncomingShared(ctx context.Context, uid int) (source imapadapter.IncomingSource, err error) {
	err = c.store.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		raw, in, err := c.store.readIncomingShared(ctx, tx, int64(uid), false)
		if err != nil {
			return err
		}
		source, err = c.incomingSource(uid, raw, in.seen, in.starred, in.draft, in.labels, in.at)
		return err
	})
	return source, err
}

func (c *Client) replaceIncomingShared(ctx context.Context, source imapadapter.IncomingSource, marker string, encrypted []byte, headers mail.Header, stored []byte, pending *pendingBody) (int, error) {
	s := c.store
	var id int
	err := s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var oldMarker, oldHash, cipherHash string
		err := tx.QueryRow(ctx, `SELECT marker, source_hash, ciphertext_hash, replacement_id FROM kypost_mail.incoming_replacements
 WHERE org_id = $1 AND mailbox_id = $2 AND source_id = $3`, s.org(), s.mbx(), source.UID).Scan(&oldMarker, &oldHash, &cipherHash, &id)
		if err == nil {
			if oldMarker != marker || oldHash != source.Hash || cipherHash != hashIncoming(encrypted) {
				return ErrConflict
			}
			_, err = c.verifyIncomingShared(ctx, tx, source, id, marker, encrypted)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		raw, in, err := s.readIncomingShared(ctx, tx, int64(source.UID), true)
		if err != nil {
			return err
		}
		if hashIncoming(raw) != source.Hash {
			return errors.New("native original changed; encryption paused without deleting mail")
		}
		used, err := s.usageShared(ctx, tx)
		if err != nil {
			return err
		}
		if used.Records >= int64(s.limits.Records) || int64(len(encrypted)-len(raw)) > s.limits.PayloadBytes-used.Bytes {
			return ErrCapacity
		}
		// Current flags and date, read under the row lock, not the prepare snapshot.
		replacement, err := s.insertMessageShared(ctx, tx, newMessage{folder: "INBOX", raw: encrypted, stored: stored, pending: pending,
			isPGP: true, digest: hashIncoming(encrypted), headers: headers, subject: headers.Get("Subject"), at: in.at,
			seen: in.seen, starred: in.starred, draft: in.draft, labels: in.labels, copyID: in.body.copyID})
		if err != nil {
			return err
		}
		if id = int(replacement); id <= 0 || int64(id) != replacement {
			return errors.New("native replacement ID exceeds client range; original preserved")
		}
		if err := s.expungeShared(ctx, tx, int64(source.UID)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.incoming_replacements
 (org_id, mailbox_id, source_id, marker, source_hash, ciphertext_hash, replacement_id) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			s.org(), s.mbx(), source.UID, marker, source.Hash, hashIncoming(encrypted), replacement); err != nil {
			return err
		}
		if err := s.changeShared(ctx, tx, int64(source.UID), "INBOX", true); err != nil {
			return err
		}
		if err := s.changeShared(ctx, tx, replacement, "INBOX", false); err != nil {
			return err
		}
		return committing(pending)
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// verifyIncomingShared is verifyIncomingTx on the shared layout.
func (c *Client) verifyIncomingShared(ctx context.Context, tx pgx.Tx, source imapadapter.IncomingSource, uid int, marker string, encrypted []byte) (string, error) {
	s := c.store
	limit := s.limits.MessageBytes
	var folder string
	var object *string
	var osize *int64
	var b storedBody
	var size int64
	err := tx.QueryRow(ctx, `SELECT m.folder, m.size_bytes, CASE WHEN m.size_bytes <= $9 THEN b.raw END, o.object, o.size, o.sha256
 FROM kypost_mail.incoming_replacements AS r
 JOIN kypost_mail.messages AS m ON m.org_id = r.org_id AND m.mailbox_id = r.mailbox_id AND m.id = r.replacement_id
 LEFT JOIN kypost_mail.message_bodies AS b ON b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id AND b.mailbox_id = $2
 LEFT JOIN kypost_mail.bodies AS o ON o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.message_id = m.id
 WHERE r.org_id = $1 AND r.mailbox_id = $2 AND m.mailbox_id = $2 AND r.source_id = $3 AND r.marker = $4 AND r.source_hash = $5
   AND r.ciphertext_hash = $6 AND r.replacement_id = $7 AND m.body_state > 0 AND $8`,
		s.org(), s.mbx(), source.UID, marker, source.Hash, hashIncoming(encrypted), uid, true, limit).Scan(&folder, &size, &b.raw, &object, &osize, &b.sum)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("verified native encrypted copy absent; preserve journal for reconciliation")
	}
	if err != nil {
		return "", err
	}
	if object != nil {
		b.object = *object
	}
	if osize != nil {
		b.size = *osize
	}
	var raw []byte
	if size <= limit {
		if raw, err = s.resolve(ctx, b, limit); err != nil {
			return "", err
		}
	}
	if size > limit || !bytes.Equal(raw, encrypted) {
		return "", errors.New("native encrypted copy differs; action paused without modifying mail")
	}
	return folder, nil
}

func (c *Client) applyIncomingActionShared(ctx context.Context, source imapadapter.IncomingSource, uid int, marker string, encrypted []byte, action, target, value string) error {
	s := c.store
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		folder, err := c.verifyIncomingShared(ctx, tx, source, uid, marker, encrypted)
		if err != nil {
			return err
		}
		if action == "stop" || target != "" && folder == target {
			return nil
		}
		if folder != "INBOX" {
			return errors.New("native encrypted copy moved outside expected folder; reconcile pending action")
		}
		switch action {
		case "keyword", "unkeyword":
			return s.editFlagsSharedTx(ctx, tx, "INBOX", int64(uid), nil, value, action == "keyword")
		case "read":
			seen := true
			return s.editFlagsSharedTx(ctx, tx, "INBOX", int64(uid), &seen, "", false)
		}
		if !validFolder(target) {
			return errors.New("invalid encrypted-mail destination")
		}
		// Existing encrypted rule actions create a missing destination.
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			s.org(), s.mbx(), target); err != nil {
			return err
		}
		if target == "INBOX" {
			return nil
		}
		return s.moveShared(ctx, tx, int64(uid), "INBOX", target)
	})
}

func (s *Store) listFolderIDsShared(ctx context.Context, folder string, after int64, limit int) (out []int, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT id FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state > 0 AND id > $4 ORDER BY id LIMIT $5`, s.org(), s.mbx(), folder, after, limit)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		for _, id := range ids {
			if id > 0 && int64(int(id)) == id {
				out = append(out, int(id))
			}
		}
		return err
	})
	return out, err
}

func (c *Client) replaceRawCASShared(ctx context.Context, folder string, uid int, expectedSHA256 string, newRaw []byte, keep bool) (int, error) {
	s := c.store
	limit := s.limits.MessageBytes
	var delta int64
	ctx, stored, pending, kept, err := c.beforeReplacement(ctx, folder, int64(uid), expectedSHA256, newRaw, keep)
	defer s.release(ctx, kept)
	defer s.release(ctx, pending)
	if err != nil {
		return 0, err
	}
	room := openRoom(ctx) // for what the request has read already; a transaction doesn't wait for more
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var b storedBody
		var size int64
		var object *string
		var osize *int64
		err := tx.QueryRow(ctx, sharedBodySelect+`
 WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.folder = $3 AND m.id = $4 AND m.body_state > 0 FOR UPDATE OF m`,
			s.org(), s.mbx(), folder, int64(uid), room).Scan(&b.id, &b.copyID, &size, &b.raw, &object, &osize, &b.sum)
		if errors.Is(err, pgx.ErrNoRows) {
			return imapadapter.ErrMessageNotFound
		}
		if err != nil {
			return err
		}
		if object != nil {
			b.object = *object
		}
		if osize != nil {
			b.size = *osize
		}
		if size > limit {
			return mailmsg.ErrMessageTooLarge
		}
		if b.object == "" && size > room {
			return imapadapter.ErrOpenBusy
		}
		oldRaw, err := s.resolve(ctx, b, limit)
		if err != nil {
			return err
		}
		oldSum := sha256.Sum256(oldRaw)
		if !strings.EqualFold(hex.EncodeToString(oldSum[:]), strings.TrimSpace(expectedSHA256)) {
			return imapadapter.ErrCASMismatch
		}
		if delta = int64(len(newRaw)) - int64(len(oldRaw)); delta > 0 {
			used, err := s.usageShared(ctx, tx)
			if err != nil {
				return err
			}
			if delta > s.limits.PayloadBytes-used.Bytes {
				return ErrCapacity
			}
			if err := s.checkPool(ctx, delta, false); err != nil {
				return err
			}
		}
		// The subject follows the new bytes; digest stays the received bytes' hash.
		headers, _, err := rawMetadata(newRaw)
		if err != nil {
			return err
		}
		// The tokens follow the new bytes too, at the version read under the
		// row lock a rotation waits for (insertMessageShared); the body's usage trigger and changeShared below take the
		// same lock, so it is never upgraded.
		var ver int
		if err := tx.QueryRow(ctx, `SELECT active_thread_key_ver FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2 FOR NO KEY UPDATE`,
			s.org(), s.mbx()).Scan(&ver); err != nil {
			return err
		}
		if threadVersionHook != nil {
			threadVersionHook()
		}
		k, err := s.threadKey(ctx, ver)
		if err != nil {
			return err
		}
		ver, own, parents := k.columns(headers)
		if err := s.dropBodyShared(ctx, tx, int64(uid)); err != nil {
			return err
		}
		if keep {
			var digest string
			if err := tx.QueryRow(ctx, `SELECT digest FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), int64(uid)).Scan(&digest); err != nil {
				return err
			}
			if err := checkKept(kept, digest, expectedSHA256, object == nil); err != nil {
				return err
			}
			if kept != nil {
				if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at) VALUES ($1, $2, $3, `+sharedNow+`)`,
					s.org(), s.mbx(), kept.object); err != nil {
					return err
				}
			}
		}
		state := 1
		if pending != nil {
			state = 2
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET body_state = $4, size_bytes = $5, is_pgp = $6, subject = $7,
 thread_key_ver = $8, thread_own = $9, thread_refs = $10
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), int64(uid), state, int64(len(newRaw)), pgpBody(newRaw), headers.Get("Subject"),
			ver, own, parents); err != nil {
			return err
		}
		if pending == nil {
			_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw) VALUES ($1, $2, $3, $4)`,
				s.org(), s.mbx(), int64(uid), stored)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.bodies (org_id, mailbox_id, message_id, object, size, sha256) VALUES ($1, $2, $3, $4, $5, $6)`,
				s.org(), s.mbx(), int64(uid), pending.object, pending.size, pending.sum[:])
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
			s.org(), s.mbx(), int64(uid)); err != nil {
			return err
		}
		if err := s.changeShared(ctx, tx, int64(uid), folder, false); err != nil {
			return err
		}
		return committing(pending, kept)
	})
	if err != nil {
		return 0, err
	}
	if delta > 0 {
		s.notifyPoolCommit(ctx)
	}
	return uid, nil
}

func (s *Store) messagesAfterShared(ctx context.Context, after int64, limit int) (out []Ref, err error) {
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT m.folder, m.id FROM kypost_mail.messages AS m
 WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.body_state > 0 AND m.id > $3
   AND (EXISTS (SELECT 1 FROM kypost_mail.receipts AS r WHERE r.org_id = $1 AND r.mailbox_id = $2 AND r.message_id = m.id)
     OR EXISTS (SELECT 1 FROM kypost_mail.imported AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.message_id = m.id))
 ORDER BY m.id LIMIT $4`, s.org(), s.mbx(), after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Ref
			if err := rows.Scan(&r.Folder, &r.ID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ReadUsageShared is ReadUsage for org's shared_v2 mailbox: the
// trigger-kept counters on its parent row.
func ReadUsageShared(ctx context.Context, org, mailbox string) (u Usage, err error) {
	s := &Store{shared: new(mailboxScope(org, mailbox))}
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		u, err = s.usageShared(ctx, tx)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPreparation
		}
		return err
	})
	return u, err
}

// ConvergeLimitsShared is ConvergeLimits for org's shared_v2 mailbox: it
// sets the active parent row's limits when owner still holds it, reporting
// whether it wrote.
func ConvergeLimitsShared(ctx context.Context, org string, owner Owner, limits Limits) (wrote bool, err error) {
	if !limits.valid() || !validText(org, 256) || !fsutil.SafePathComponent(owner.Mailbox) {
		return false, ErrPreparation
	}
	s := &Store{shared: new(mailboxScope(org, owner.Mailbox))}
	err = s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var got Owner
		var old Limits
		var status string
		err := tx.QueryRow(ctx, `SELECT issuer, subject, mailbox_id, status, message_bytes_limit, payload_bytes_limit, records_limit
 FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2 FOR UPDATE`, s.org(), s.mbx()).Scan(
			&got.Issuer, &got.Subject, &got.Mailbox, &status, &old.MessageBytes, &old.PayloadBytes, &old.Records)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %w", ErrPreparation, err)
		}
		if err != nil {
			return err
		}
		if got != owner || status != "active" {
			return ErrPreparation
		}
		if old == limits {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.mailboxes SET message_bytes_limit = $3, payload_bytes_limit = $4, records_limit = $5
 WHERE org_id = $1 AND mailbox_id = $2`, s.org(), s.mbx(), limits.MessageBytes, limits.PayloadBytes, limits.Records)
		wrote = err == nil
		return err
	})
	return wrote, err
}
