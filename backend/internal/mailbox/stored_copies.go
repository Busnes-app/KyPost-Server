package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Sealing the own copies stored before own copies were sealed (processor.sealStoredCopies;
// E2E_PGP.md, "Copies stored before").

// StoredCopy is a stored message that was not received: what the account wrote itself.
type StoredCopy struct {
	Ref
	// Origin is the folder it was first stored in, wherever it is now; empty when the change
	// log doesn't say. Only Sent and Drafts make it an own copy: notices KyPost puts into the
	// Inbox have no receipt either.
	Origin   string
	Imported bool
}

// Own reports whether the copy is certainly the account's own.
func (c StoredCopy) Own() bool { return ownCopyFolder(c.Origin) }

// StoredCopiesAfter lists up to limit live messages without a receipt and with an ID above
// after, in ID order, across every folder. A move keeps the ID.
func (c *Client) StoredCopiesAfter(ctx context.Context, after int64, limit int) (out []StoredCopy, err error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	s := c.store
	if s.shared != nil {
		err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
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
	rows, err := s.db.QueryContext(ctx, `SELECT folder,id,coalesce((SELECT folder FROM changes WHERE message_id=m.id ORDER BY revision LIMIT 1),''),
 EXISTS(SELECT 1 FROM imported WHERE message_id=m.id) FROM messages m
 WHERE raw IS NOT NULL AND id>? AND NOT EXISTS(SELECT 1 FROM receipts WHERE message_id=m.id) ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r StoredCopy
		if err := rows.Scan(&r.Folder, &r.ID, &r.Origin, &r.Imported); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// KeepsDeletedBodies reports whether a replaced body stays for BodyRetention: only object
// storage does that.
func (c *Client) KeepsDeletedBodies() bool { return c.store.objects != nil }

// ErrOriginalNotKept refuses a replacement whose original could not be found again
// afterwards: there is no object storage, or the row's digest names other bytes.
var ErrOriginalNotKept = errors.New("the original could not be found again after a replacement")

// SealStoredCopy seals raw as sealOwnCopy would a new own copy, but never leaves anything
// out. release ends the key hold; call it only after the commit. It is never nil.
func (c *Client) SealStoredCopy(ctx context.Context, raw []byte) (sealed bool, out []byte, release func(), err error) {
	sealed, out, _, release, err = SealFor(OwnCopy(ctx), c.store.owner, raw)
	if err == nil && sealed && int64(len(out)) > sealGrowth(len(raw)) {
		release()
		return false, nil, func() {}, errors.New("the sealed copy has no plausible size")
	}
	return sealed, out, release, err
}

// ReplaceStoredCopy is ReplaceRawMessageCAS for an own copy, with the original kept as a
// deleted body for BodyRetention (DeletedOriginal reads it).
func (c *Client) ReplaceStoredCopy(ctx context.Context, folder string, id int64, expectedSHA256 string, sealed []byte) error {
	_, err := c.replaceRawCAS(ctx, folder, int(id), expectedSHA256, sealed, true)
	return err
}

// keepOriginal writes message id's body, if it lived in its row, to object storage and names
// it for a tombstone; one that is an object already keeps it and needs none (""). The row's
// digest is how the original is found again, so one that doesn't name these bytes refuses.
//
// The name comes from the message and its content: a pass that stopped between this write and
// its commit finds the object and writes no second one. It is never removed here, since
// another replica may have committed it; without a tombstone the orphan sweep ends it.
func (s *Store) keepOriginal(ctx context.Context, id int64, raw []byte, digest string, inRow bool) (string, error) {
	sum := sha256.Sum256(raw)
	if s.objects == nil || !strings.EqualFold(digest, hex.EncodeToString(sum[:])) {
		return "", ErrOriginalNotKept
	}
	if !inRow {
		return "", nil
	}
	name := sha256.Sum256(fmt.Appendf(nil, "original\x00%s\x00%d\x00%x", s.bodyPrefix, id, sum))
	object := hex.EncodeToString(name[:16])
	if got, _, err := s.objects.Read(ctx, s.bodyPrefix+object); err == nil && bytes.Equal(got, raw) {
		return object, nil
	}
	if _, err := s.objects.Write(ctx, s.bodyPrefix+object, raw, 0); err != nil {
		return "", fmt.Errorf("the original was not kept: %w", err)
	}
	return object, nil
}

// DropCopyGrants takes away what members of a shared mailbox could read of the account's own
// copy id. It reports whether there was anything.
func (c *Client) DropCopyGrants(ctx context.Context, id int64) (bool, error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return false, err
	}
	s := c.store
	if s.shared != nil {
		var n int64
		err := s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`, s.org(), s.mbx(), id)
			n = tag.RowsAffected()
			return err
		})
		return n > 0, err
	}
	res, err := s.db.ExecContext(ctx, "DELETE FROM shared_reads WHERE message_id=?", id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CopyGranted reports whether a member can read message id.
func (c *Client) CopyGranted(ctx context.Context, id int64) (granted bool, err error) {
	defer runtime.KeepAlive(c)
	if err := c.checkAccess(ctx); err != nil {
		return false, err
	}
	s := c.store
	if s.shared != nil {
		err = s.tx(ctx, true, false, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3)`, s.org(), s.mbx(), id).Scan(&granted)
		})
		return granted, err
	}
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM shared_reads WHERE message_id=?)", id).Scan(&granted)
	return granted, err
}

// DeletedOriginal returns the bytes message id was first stored with, from the deleted bodies
// kept for BodyRetention; ErrNotFound once they are gone. An operator's undo.
func (s *Store) DeletedOriginal(ctx context.Context, id int64) ([]byte, error) {
	if s.objects == nil {
		return nil, ErrNotFound
	}
	var digest string
	var objects []string
	var err error
	if s.shared != nil {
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
	} else {
		digest, objects, err = s.tombstonedObjects(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	// ponytail: reads the mailbox's deleted bodies one by one; an index if anybody needs this
	// for more than a message at a time.
	for _, object := range objects {
		raw, _, err := s.objects.Read(ctx, s.bodyPrefix+object)
		if err != nil {
			continue // swept meanwhile, or damaged: not the one, or not to be had
		}
		if sum := sha256.Sum256(raw); strings.EqualFold(hex.EncodeToString(sum[:]), digest) {
			return raw, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) tombstonedObjects(ctx context.Context, id int64) (digest string, objects []string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT m.digest,t.object FROM messages m JOIN body_tombstones t ON 1=1 WHERE m.id=? AND m.raw IS NOT NULL ORDER BY t.at DESC`, id)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var object string
		if err := rows.Scan(&digest, &object); err != nil {
			return "", nil, err
		}
		objects = append(objects, object)
	}
	return digest, objects, rows.Err()
}
