package mailbox

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"runtime"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
)

// Threading tokens on the shared_v2 layout (spec §4.3). Each live row keeps
// its own Message-Id and its parents (In-Reply-To, then References) as
// keyed tokens, so a conversation listing groups without reading bodies:
// token = HMAC-SHA256(thread key, canonical id) cut to 16 bytes, where the
// thread key is derived from the org data key (vol.Object.ThreadKey) at the
// mailbox's active_thread_key_ver. Row states: thread_key_ver 0 has no
// tokens (no org data key, or written before tokens); the active version
// with thread_refs NULL is unknown (the backfill could not read the body);
// any other version is stale, and a listing reads that row's headers.

// ThreadIDs is a message's threading ids: its own and its parents', each
// comparable only with ids from the same ThreadIDs call.
type ThreadIDs struct {
	Own     string
	Parents []string
}

// threadKey is a mailbox's token key at ver; key is nil at version 0.
type threadKey struct {
	ver int
	key []byte
}

// threadKey returns the mailbox's token key at ver, or version 0 for a store
// with no org data key (no object storage).
func (s *Store) threadKey(ctx context.Context, ver int) (threadKey, error) {
	if s.objects == nil {
		return threadKey{}, nil
	}
	key, err := s.objects.ThreadKey(ctx, s.bodyPrefix+"thread", ver)
	if err != nil {
		return threadKey{}, err
	}
	return threadKey{ver: ver, key: key}, nil
}

// tokens returns h's threading tokens. With no key they are the canonical
// ids themselves, which only a listing uses, never a row.
func (k threadKey) tokens(h mail.Header) (own []byte, parents [][]byte) {
	o, ps := mailmsg.ThreadIDs(strings.Join(h["Message-Id"], " "), strings.Join(h["In-Reply-To"], " "), strings.Join(h["References"], " "))
	token := func(id string) []byte {
		if k.key == nil {
			return []byte(id)
		}
		m := hmac.New(sha256.New, k.key)
		m.Write([]byte(id))
		return m.Sum(nil)[:16]
	}
	if o != "" {
		own = token(o)
	}
	parents = make([][]byte, len(ps)) // never nil: '{}' is "no parents", NULL "unknown"
	for i, p := range ps {
		parents[i] = token(p)
	}
	return own, parents
}

// columns is what a row written at k keeps: version 0 and no tokens without a key.
func (k threadKey) columns(h mail.Header) (int, []byte, [][]byte) {
	if k.key == nil {
		return 0, nil, nil
	}
	own, parents := k.tokens(h)
	return k.ver, own, parents
}

func threadIDsOf(own []byte, parents [][]byte) ThreadIDs {
	ids := ThreadIDs{Parents: make([]string, len(parents))}
	if own != nil {
		ids.Own = hex.EncodeToString(own)
	}
	for i, p := range parents {
		ids.Parents[i] = hex.EncodeToString(p)
	}
	return ids
}

// threadVersionHook runs right after a writer reads the active token version
// (tests: an append racing a rotation).
var threadVersionHook func()

// ThreadIDs returns the threading ids of the live messages among uids in
// folder. A row with current tokens is answered from them without reading its
// body; any other row's headers are read as FetchHeaderFields reads them, and
// keyed with the same version. A message whose ids are unknown, or that is
// gone or too large, is left out. Today's layout keeps no tokens:
// errors.ErrUnsupported. ponytail: each call reads the active version once, so
// a rotation between a caller's calls (its INBOX and Sent folders) splits
// their groups for that one request.
func (c *Client) ThreadIDs(ctx context.Context, folder string, uids []int) (map[int]ThreadIDs, error) {
	defer runtime.KeepAlive(c)
	s := c.store
	if s.shared == nil {
		return nil, errors.ErrUnsupported
	}
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	if len(uids) > batchCount {
		return nil, errors.New("mailbox header batch exceeds limit")
	}
	folder, err := normalizeFolder(folder)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(uids))
	for _, uid := range uids {
		if uid > 0 {
			ids = append(ids, int64(uid))
		}
	}
	type row struct {
		id      int64
		ver     int
		own     []byte
		parents [][]byte
	}
	var rows []row
	var active int
	err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT active_thread_key_ver FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
			s.org(), s.mbx()).Scan(&active); err != nil {
			return err
		}
		q, err := tx.Query(ctx, `SELECT id, thread_key_ver, thread_own, thread_refs FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND id = ANY ($4) AND body_state > 0 ORDER BY id DESC`,
			s.org(), s.mbx(), folder, ids)
		if err != nil {
			return err
		}
		var r row
		_, err = pgx.ForEachRow(q, []any{&r.id, &r.ver, &r.own, &r.parents}, func() error {
			rows = append(rows, r)
			return nil
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	k, err := s.threadKey(ctx, active)
	if err != nil {
		return nil, err
	}
	out := make(map[int]ThreadIDs, len(rows))
	var used int64
	for _, r := range rows {
		if k.key != nil && r.ver == active {
			if r.parents != nil {
				out[int(r.id)] = threadIDsOf(r.own, r.parents)
			}
			continue
		}
		raw, err := s.rawShared(ctx, folder, r.id, mailmsg.MaxInboundMessageBytes)
		if errors.Is(err, ErrNotFound) || errors.Is(err, mailmsg.ErrMessageTooLarge) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if used += int64(len(raw)); used > batchBytes {
			break
		}
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		out[int(r.id)] = threadIDsOf(k.tokens(m.Header))
	}
	return out, nil
}

// RotateThreadKeyShared moves the mailbox to the next token version and
// returns it; BackfillThreadsShared rewrites the older rows. Every writer
// reads the version under a lock this UPDATE waits for, so no row is written
// at the old version once it commits. ponytail: nothing calls it yet; an
// operator entry comes with the cutover.
func (s *Store) RotateThreadKeyShared(ctx context.Context) (int, error) {
	var ver int
	err := s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE kypost_mail.mailboxes SET active_thread_key_ver = active_thread_key_ver + 1
 WHERE org_id = $1 AND mailbox_id = $2 RETURNING active_thread_key_ver`, s.org(), s.mbx()).Scan(&ver)
	})
	return ver, err
}

// threadBackfillBatch bounds the rows one backfill read lists; tests shrink it.
var threadBackfillBatch = 200

// BackfillThreadsShared brings the mailbox's live rows to the active token
// version, reading each body outside any write, and then marks the mailbox
// done (thread_ver_done) once no live row is older, so
// sys_thread_backfill_mailboxes stops listing it. A body it cannot read
// (too large, or not mail) leaves the row unknown. It returns the rows
// rewritten. Neither write wakes mailbox_dirty. ponytail: a mailbox without
// an org data key is marked done with its rows at version 0; listings read
// their headers.
func (s *Store) BackfillThreadsShared(ctx context.Context) (int, error) {
	var ver int
	if err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT active_thread_key_ver FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
			s.org(), s.mbx()).Scan(&ver)
	}); err != nil {
		return 0, err
	}
	k, err := s.threadKey(ctx, ver)
	if err != nil {
		return 0, err
	}
	n := 0
	for after := int64(0); k.key != nil; {
		type due struct {
			id     int64
			folder string
		}
		var batch []due
		if err := s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
			q, err := tx.Query(ctx, `SELECT id, folder FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND id > $3 AND body_state > 0 AND thread_key_ver < $4 ORDER BY id LIMIT $5`,
				s.org(), s.mbx(), after, ver, threadBackfillBatch)
			if err != nil {
				return err
			}
			var d due
			_, err = pgx.ForEachRow(q, []any{&d.id, &d.folder}, func() error {
				batch = append(batch, d)
				return nil
			})
			return err
		}); err != nil {
			return n, err
		}
		if len(batch) == 0 {
			break
		}
		for _, d := range batch {
			after = d.id
			raw, err := s.rawShared(ctx, d.folder, d.id, mailmsg.MaxInboundMessageBytes)
			if errors.Is(err, ErrNotFound) {
				continue // expunged or moved since listed: the done check sees it
			}
			var own []byte
			var parents [][]byte
			if err == nil {
				if m, perr := mail.ReadMessage(bytes.NewReader(raw)); perr == nil {
					own, parents = k.tokens(m.Header)
				}
			} else if !errors.Is(err, mailmsg.ErrMessageTooLarge) {
				return n, err
			}
			// A writer that changed the body since it was read wrote tokens at
			// ver or later, so this compare-and-set skips the row.
			if err := s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET thread_key_ver = $4, thread_own = $5, thread_refs = $6
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0 AND thread_key_ver < $4`,
					s.org(), s.mbx(), d.id, ver, own, parents)
				n += int(tag.RowsAffected())
				return err
			}); err != nil {
				return n, err
			}
		}
	}
	err = s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.mailboxes SET thread_ver_done = $3
 WHERE org_id = $1 AND mailbox_id = $2 AND active_thread_key_ver = $3 AND thread_ver_done < $3
   AND ($4 OR NOT EXISTS (SELECT 1 FROM kypost_mail.messages AS m
     WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.body_state > 0 AND m.thread_key_ver < $3))`,
			s.org(), s.mbx(), ver, k.key == nil)
		return err
	})
	return n, err
}

// ThreadBackfillDueShared lists up to limit active mailboxes whose rows may
// sit below their active token version, after the keyset after, ordered by
// org and mailbox (sys_thread_backfill_mailboxes). The zero MailboxRef
// starts at the first; the last one returned is the next page's after.
func ThreadBackfillDueShared(ctx context.Context, after MailboxRef, limit int) ([]MailboxRef, error) {
	var out []MailboxRef
	err := dbbackend.SystemTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT org_id, mailbox_id FROM kypost_mail.sys_thread_backfill_mailboxes($1, $2, $3)`, after.Org, after.Mailbox, limit)
		if err != nil {
			return err
		}
		var m MailboxRef
		_, err = pgx.ForEachRow(rows, []any{&m.Org, &m.Mailbox}, func() error {
			out = append(out, m)
			return nil
		})
		return err
	})
	return out, err
}
