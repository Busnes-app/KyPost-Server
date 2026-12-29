package mailbox

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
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
// with thread_refs NULL is unknown (the backfill found the body too large,
// not mail, or confirmed lost), a message without ids to a listing; any other
// version is stale, and a listing reads that row's headers.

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
// with no org data key (no object storage) or a version below 1.
func (s *Store) threadKey(ctx context.Context, ver int) (threadKey, error) {
	if s.objects == nil || ver < 1 {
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
// (tests: an append racing a rotation); threadBackfillHook right after the
// backfill reads a row's body (tests: a rotation, a cancel or a replacement
// in between).
var (
	threadVersionHook  func()
	threadBackfillHook func(id int64)
)

// activeThreadVersion is the mailbox's active token version.
func (s *Store) activeThreadVersion(ctx context.Context) (int, error) {
	var ver int
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT active_thread_key_ver FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
			s.org(), s.mbx()).Scan(&ver)
	})
	return ver, err
}

// threadBody is what a row's body tells threading. header is nil when the
// ids are unknown: the body is too large, not mail, or lost. lost says why a
// body is confirmed gone ("missing": no body row, or the object store
// answered not-found for its key; "corrupt": the object failed its size or
// digest check); object is the key the row named ("" inline).
type threadBody struct {
	header       mail.Header
	size         int
	object, lost string
}

// threadHeader reads a live row's threading headers. ErrNotFound: the row is
// gone or left folder. Any other error is storage trouble (an unreachable or
// refusing object store, a key that will not open) and is retried, never
// taken for a loss.
func (s *Store) threadHeader(ctx context.Context, folder string, id int64) (threadBody, error) {
	b, err := s.bodyRowShared(ctx, folder, id, mailmsg.MaxInboundMessageBytes)
	if errors.Is(err, mailmsg.ErrMessageTooLarge) {
		return threadBody{}, nil
	}
	if err != nil {
		return threadBody{}, err
	}
	out := threadBody{object: b.object}
	if b.object == "" && b.raw == nil { // a live row with no body, in one snapshot
		out.lost = "missing"
		return out, nil
	}
	raw, err := s.resolve(ctx, b, copyReadLimit(mailmsg.MaxInboundMessageBytes, b.copyID))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		out.lost = "missing"
	case errors.Is(err, errBody):
		out.lost = "corrupt"
	case errors.Is(err, mailmsg.ErrMessageTooLarge):
	case err != nil:
		return threadBody{}, err
	default:
		out.size = len(raw)
		if m, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
			out.header = m.Header
		}
	}
	return out, nil
}

// ThreadVersion is the mailbox's active token version. A caller listing
// several folders (INBOX and Sent) reads it once and passes it to each
// ThreadIDs call, so a rotation in between cannot split one request's groups.
// Today's layout keeps no tokens: errors.ErrUnsupported.
func (c *Client) ThreadVersion(ctx context.Context) (int, error) {
	defer runtime.KeepAlive(c)
	if c.store.shared == nil {
		return 0, errors.ErrUnsupported
	}
	if err := c.checkAccess(ctx); err != nil {
		return 0, err
	}
	return c.store.activeThreadVersion(ctx)
}

// ThreadIDs returns the threading ids of the live messages among uids in
// folder, all keyed at version ver (from ThreadVersion). A row with tokens at
// ver is answered from them without reading its body; any other row's
// headers are read as FetchHeaderFields reads them and keyed at ver. A
// message whose ids are unknown (marked so, too large, not mail, or its body
// lost), or that is gone, is left out: the listing treats it as a message
// without ids. Today's layout: errors.ErrUnsupported.
func (c *Client) ThreadIDs(ctx context.Context, ver int, folder string, uids []int) (map[int]ThreadIDs, error) {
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
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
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
	k, err := s.threadKey(ctx, ver)
	if err != nil {
		return nil, err
	}
	out := make(map[int]ThreadIDs, len(rows))
	var used int64
	for _, r := range rows {
		if k.key != nil && r.ver == ver {
			if r.parents != nil {
				out[int(r.id)] = threadIDsOf(r.own, r.parents)
			}
			continue
		}
		b, err := s.threadHeader(ctx, folder, r.id)
		if denied := c.accessAfterWait(ctx); denied != nil {
			return nil, denied
		}
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if used += int64(b.size); used > batchBytes {
			break
		}
		if b.header != nil {
			out[int(r.id)] = threadIDsOf(k.tokens(b.header))
		}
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

// ThreadBackfill is what one BackfillThreadsShared pass did.
type ThreadBackfill struct {
	Rewritten int        // rows brought to the active version
	Lost      []LostBody // rows whose body is confirmed lost, now unknown
}

// LostBody is a live row whose body is confirmed missing or corrupt; Reason
// is "missing" or "corrupt". Its caller logs it: only ids, never mail.
type LostBody struct {
	ID     int64
	Reason string
}

// BackfillThreadsShared brings the mailbox's live rows to the active token
// version, reading each body outside any write, and then marks the mailbox
// done (thread_ver_done) once no live row is older, so
// sys_thread_backfill_mailboxes stops listing it. A body too large or not
// mail leaves its row unknown (active version, thread_refs NULL), and so does
// a body confirmed lost, but only while the row still names the body that
// was read (so a move or replacement is never taken for a loss); those come
// back in Lost, once per version. Any other read error is storage trouble:
// that row keeps its version, the rest of the mailbox goes on, the mailbox is
// not marked and the first such error is returned, for the next pass to
// retry. Neither write wakes mailbox_dirty. ponytail: a mailbox without an
// org data key is marked done with its rows at version 0; listings read their
// headers.
func (s *Store) BackfillThreadsShared(ctx context.Context) (ThreadBackfill, error) {
	var done ThreadBackfill
	ver, err := s.activeThreadVersion(ctx)
	if err != nil {
		return done, err
	}
	k, err := s.threadKey(ctx, ver)
	if err != nil {
		return done, err
	}
	var retry error
	for after := int64(0); k.key != nil; {
		type due struct {
			id     int64
			folder string
		}
		var batch []due
		if err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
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
			return done, err
		}
		if len(batch) == 0 {
			break
		}
		for _, d := range batch {
			if err := ctx.Err(); err != nil {
				return done, err
			}
			after = d.id
			b, err := s.threadHeader(ctx, d.folder, d.id)
			if threadBackfillHook != nil {
				threadBackfillHook(d.id)
			}
			if errors.Is(err, ErrNotFound) {
				continue // expunged or moved since listed: the done check sees it
			}
			if err != nil {
				if retry == nil {
					retry = fmt.Errorf("message %d: %w", d.id, err)
				}
				continue
			}
			var own []byte
			var parents [][]byte
			if b.header != nil {
				own, parents = k.tokens(b.header)
			}
			// A writer that changed the body since it was read wrote tokens at
			// ver or later, so this compare-and-set skips the row. A loss also
			// needs the row to still name the body read: every body writer
			// locks the message row, so the pointer is re-read after taking
			// that lock, in a statement of its own (a fresh snapshot).
			var wrote int64
			if err := s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
				guard, args := "", []any{s.org(), s.mbx(), d.id, ver, own, parents}
				if b.lost != "" {
					if _, err := tx.Exec(ctx, `SELECT 1 FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 FOR NO KEY UPDATE`,
						s.org(), s.mbx(), d.id); err != nil {
						return err
					}
					guard = `
   AND COALESCE((SELECT o.object FROM kypost_mail.bodies AS o WHERE o.org_id = $1 AND o.mailbox_id = $2 AND o.message_id = $3), '') = $7
   AND ($7 <> '' OR NOT EXISTS (SELECT 1 FROM kypost_mail.message_bodies AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.message_id = $3))`
					args = append(args, b.object)
				}
				tag, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET thread_key_ver = $4, thread_own = $5, thread_refs = $6
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0 AND thread_key_ver < $4`+guard, args...)
				wrote = tag.RowsAffected()
				return err
			}); err != nil {
				return done, err
			}
			// Counted once committed: a failed commit rolled the row back, and
			// the retry reports it.
			done.Rewritten += int(wrote)
			if b.lost != "" && wrote == 1 {
				done.Lost = append(done.Lost, LostBody{ID: d.id, Reason: b.lost})
			}
		}
	}
	if retry != nil {
		return done, retry
	}
	err = s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE kypost_mail.mailboxes SET thread_ver_done = $3
 WHERE org_id = $1 AND mailbox_id = $2 AND active_thread_key_ver = $3 AND thread_ver_done < $3
   AND ($4 OR NOT EXISTS (SELECT 1 FROM kypost_mail.messages AS m
     WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.body_state > 0 AND m.thread_key_ver < $3))`,
			s.org(), s.mbx(), ver, k.key == nil)
		return err
	})
	return done, err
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
