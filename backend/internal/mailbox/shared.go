package mailbox

// The shared_v2 store (KyPost database redesign PR 2, spec §2.2/§3): the same
// Store on the shared kypost_mail tables, every statement inside a
// dbbackend.ScopedTx whose capability admits exactly this mailbox. Explicit
// (org_id, mailbox_id) predicates stay on every query; capability RLS is the
// backstop. Message IDs and change revisions come from the parent row's
// counters, bodies live in message_bodies (inline) or bodies (object), and
// the shared triggers keep usage and mailbox_dirty current.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
)

// errSharedPending is what a shared store's legacy handle answers
// (dbbackend.FailingDB).
var errSharedPending = errors.New("mailbox: operation not available on the shared_v2 layout")

var defaultFolders = []string{"INBOX", "Drafts", "Sent", "Trash", "Junk", "Archive"}

// mailboxScope is mailbox's capability scope in org.
func mailboxScope(org, mailbox string) dbbackend.Scope {
	return dbbackend.Scope{Kind: dbbackend.ScopeMailbox, OrgID: org, EntityID: mailbox}
}

// PrepareShared publishes an empty shared_v2 mailbox in one transaction of
// three INSERTs: the parent row, its default folders and its user-state scope
// (scope_kind "user" for a user's primary mailbox, whose ID is the user's,
// "mailbox" for an extra one), bound to the mail source it returns. A retry
// with the same owner and limits changes nothing and returns the same source;
// any other existing row, a scope that began without a mailbox included, is
// ErrPreparation.
func PrepareShared(ctx context.Context, org string, owner Owner, limits Limits, primary bool) (source string, err error) {
	if !validText(org, 256) || !validText(owner.Issuer, 2048) || !validText(owner.Subject, 512) ||
		!fsutil.SafePathComponent(owner.Mailbox) || !limits.valid() {
		return "", errors.New("invalid mailbox identity or limits")
	}
	namespace, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", err
	}
	generation, err := fsutil.NewUUIDv4()
	if err != nil {
		return "", err
	}
	kind := "mailbox"
	if primary {
		kind = "user"
	}
	scope := mailboxScope(org, owner.Mailbox)
	err = dbbackend.ScopedTx(ctx, scope, dbbackend.TxOptions{Lock: true, LockWait: PrepareFenceWait}, func(ctx context.Context, tx pgx.Tx) error {
		now := time.Now().Unix()
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.mailboxes (org_id, mailbox_id, issuer, subject, status,
 message_bytes_limit, payload_bytes_limit, records_limit, namespace_token, ref_gen_token, created_at)
 VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING`,
			org, owner.Mailbox, owner.Issuer, owner.Subject, limits.MessageBytes, limits.PayloadBytes, int64(limits.Records),
			namespace, generation, now); err != nil {
			return err
		}
		namespace, _, err := mailboxRowShared(ctx, tx, org, owner, limits)
		if err != nil {
			return err
		}
		source = MailSource(owner, namespace)
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name)
 SELECT $1, $2, f FROM pg_catalog.unnest($3::text[]) AS f ON CONFLICT DO NOTHING`, org, owner.Mailbox, defaultFolders); err != nil {
			return err
		}
		if err := dbbackend.Rescope(ctx, tx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: owner.Mailbox}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_user_state.scopes (org_id, scope_id, scope_kind, status, mail_source, created_at)
 VALUES ($1, $2, $3, 'active', $4, $5) ON CONFLICT DO NOTHING`, org, owner.Mailbox, kind, source, now); err != nil {
			return err
		}
		return checkScopeShared(ctx, tx, org, owner.Mailbox, source)
	})
	if dbbackend.IsLockWait(err) {
		// A directory-sync burst waits at most this long for one mailbox; the
		// request answers 503 with Retry-After (MarkBusy) and the sync
		// retries, rather than parking the account as uncertain.
		dbbackend.MarkBusy(ctx)
		return "", fmt.Errorf("%w: mailbox preparation", state.ErrFenceWait)
	}
	if err != nil {
		return "", err
	}
	return source, nil
}

// mailboxRowShared reads the active parent row bound to owner and limits, and
// its tokens; anything else is ErrPreparation.
func mailboxRowShared(ctx context.Context, tx dbbackend.Reader, org string, owner Owner, limits Limits) (namespace, generation string, err error) {
	var got Owner
	var gotLimits Limits
	var status string
	err = tx.QueryRow(ctx, `SELECT issuer, subject, mailbox_id, status, message_bytes_limit, payload_bytes_limit, records_limit,
 namespace_token, ref_gen_token FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`, org, owner.Mailbox).Scan(
		&got.Issuer, &got.Subject, &got.Mailbox, &status, &gotLimits.MessageBytes, &gotLimits.PayloadBytes, &gotLimits.Records,
		&namespace, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrPreparation
	}
	if err != nil {
		return "", "", err
	}
	if got != owner || gotLimits != limits || status != "active" || namespace == "" || !validReferenceGeneration(generation) {
		return "", "", ErrPreparation
	}
	return namespace, generation, nil
}

// checkScopeShared requires the mailbox's user-state scope to be active and
// bound to source, under the scope's capability.
func checkScopeShared(ctx context.Context, tx dbbackend.Reader, org, id, source string) error {
	var status, bound string
	err := tx.QueryRow(ctx, `SELECT status, mail_source FROM kypost_user_state.scopes WHERE org_id = $1 AND scope_id = $2`, org, id).Scan(&status, &bound)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (status != "active" || bound != source) {
		return ErrPreparation
	}
	return err
}

// preparedShared is a prepared mailbox's mail source: what the per-user
// databases' checks read, from the owner's rows. Each row has its own scope, so
// these are two reads of one round trip each; nothing is written after them.
func preparedShared(ctx context.Context, org string, owner Owner, limits Limits) (source string, err error) {
	err = dbbackend.ScopedRead(ctx, mailboxScope(org, owner.Mailbox), func(ctx context.Context, r dbbackend.Reader) error {
		namespace, _, err := mailboxRowShared(ctx, r, org, owner, limits)
		source = MailSource(owner, namespace)
		return err
	})
	if err != nil {
		return "", err
	}
	err = dbbackend.ScopedRead(ctx, dbbackend.Scope{Kind: dbbackend.ScopeState, OrgID: org, EntityID: owner.Mailbox}, func(ctx context.Context, r dbbackend.Reader) error {
		return checkScopeShared(ctx, r, org, owner.Mailbox, source)
	})
	if err != nil {
		return "", err
	}
	return source, nil
}

// ownerTenant is dbbackend.OwnerTenant; an owner no organization is bound to
// has no prepared mailbox.
func ownerTenant(ctx context.Context, owner Owner) (org string, shared bool, err error) {
	org, shared, err = dbbackend.OwnerTenant(ctx, owner.Issuer, owner.Subject)
	if errors.Is(err, dbbackend.ErrNotFound) {
		err = ErrPreparation
	}
	return org, shared, err
}

// openOwnerShared is OpenExisting serving shared_v2; shared is false on
// today's layout.
func openOwnerShared(owner Owner, limits Limits, source string) (s *Store, shared bool, err error) {
	ctx := context.Background()
	org, shared, err := ownerTenant(ctx, owner)
	if err != nil || !shared {
		return nil, shared, err
	}
	if s, err = OpenShared(ctx, org, owner, limits); err != nil {
		return nil, true, err
	}
	if MailSource(s.owner, s.namespace) != source {
		_ = s.Close()
		return nil, true, ErrPreparation
	}
	return s, true, nil
}

// MailSource is the source an account's state is bound to: its mailbox's
// owner and namespace.
func MailSource(owner Owner, namespace string) string {
	return (&Client{store: &Store{owner: owner, namespace: namespace}}).MailSourceIdentity()
}

// PrepareFenceWait bounds PrepareShared's wait for its mailbox's lock (spec
// §3.1 row 8).
const PrepareFenceWait = 3 * time.Second

// OpenShared opens org's prepared shared_v2 mailbox owner.Mailbox. The parent
// row must be active and bound to owner and limits, as OpenExisting requires
// of a per-user database.
func OpenShared(ctx context.Context, org string, owner Owner, limits Limits) (*Store, error) {
	if !validText(org, 256) || !validText(owner.Issuer, 2048) || !validText(owner.Subject, 512) ||
		!fsutil.SafePathComponent(owner.Mailbox) || !limits.valid() {
		return nil, errors.New("invalid mailbox identity or limits")
	}
	scope := mailboxScope(org, owner.Mailbox)
	s := &Store{db: dbbackend.FailingDB(errSharedPending), owner: owner, limits: limits, postgres: true, table: true, shared: &scope}
	err := dbbackend.ScopedRead(ctx, scope, func(ctx context.Context, r dbbackend.Reader) error {
		var err error
		s.namespace, s.referenceGeneration, err = mailboxRowShared(ctx, r, org, owner, limits)
		return err
	})
	if err != nil {
		_ = s.db.Close()
		return nil, err
	}
	return placed(s, nil)
}

// tx runs fn in a scoped transaction on this mailbox. lock takes the
// mailbox's advisory write lock: multi-table mutations and every write that
// fires mailbox_dirty (labels, folder, body_state, draft, import_verdicts)
// take it; seen and starred flips and reads do not (spec §3.3). Those writers lock the dirty
// row and the parent mailboxes row in different orders (append bumps
// next_message_id before its INSERT fires the trigger; an edit fires it
// before changeShared), so only the lock keeps them from deadlocking.
func (s *Store) tx(ctx context.Context, readOnly, lock bool, fn func(context.Context, pgx.Tx) error) error {
	return dbbackend.ScopedTx(ctx, *s.shared, dbbackend.TxOptions{ReadOnly: readOnly, Lock: lock}, fn)
}

// readOne runs fn, which makes one query, in a read-only scoped transaction (dbbackend.ScopedRead).
func (s *Store) readOne(ctx context.Context, fn func(context.Context, dbbackend.Reader) error) error {
	return dbbackend.ScopedRead(ctx, *s.shared, fn)
}

// txSettled is tx for a write under the mailbox lock which the caller would repeat if its commit
// were taken for failed (pgdialect.Settled).
func (s *Store) txSettled(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	return dbbackend.ScopedTx(ctx, *s.shared, dbbackend.TxOptions{Lock: true, Settle: true}, fn)
}

func (s *Store) org() string { return s.shared.OrgID }
func (s *Store) mbx() string { return s.shared.EntityID }

// changeShared appends one change event, its revision from the parent row.
func (s *Store) changeShared(ctx context.Context, tx pgx.Tx, id int64, folder string, removed bool) error {
	_, err := tx.Exec(ctx, `WITH r AS (UPDATE kypost_mail.mailboxes SET next_change_rev = next_change_rev + 1
 WHERE org_id = $1 AND mailbox_id = $2 RETURNING next_change_rev - 1 AS rev)
 INSERT INTO kypost_mail.changes (org_id, mailbox_id, revision, message_id, folder, removed)
 SELECT $1, $2, r.rev, $3, $4, $5 FROM r`, s.org(), s.mbx(), id, folder, removed)
	return err
}

func (s *Store) changeVersionShared(ctx context.Context) (string, error) {
	var next int64
	var generation string
	err := s.readOne(ctx, func(ctx context.Context, r dbbackend.Reader) error {
		return r.QueryRow(ctx, `SELECT next_change_rev, ref_gen_token FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
			s.org(), s.mbx()).Scan(&next, &generation)
	})
	return fmt.Sprintf("%s:%d", generation, next), err
}

// appendShared is append's transaction on the shared layout. a carries what
// append prepared before it: the stored bytes, the object (if any) and the
// receipt, import and verdict inputs.
type appendShared struct {
	folder, gateway, delivery, envelope, digest string
	copy                                        deliveryCopy
	raw, stored                                 []byte
	pending                                     *pendingBody
	sealed, atRest, sorted, draft, isPGP        bool
	members                                     []string
	imported                                    *ImportMeta
	verdict                                     Verdict
}

func (s *Store) appendSharedTx(ctx context.Context, a appendShared) (int64, error) {
	var id int64
	var dup bool
	err := s.txSettled(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if a.gateway != "" {
			var oldEnvelope, oldDigest, oldCopyID string
			// A retired message (sys_retire_mailbox_rows) leaves its receipt
			// as the bare delivery key (envelope and digest empty, message 0):
			// a replay of that delivery is answered as delivered, ID 0, and
			// nothing is stored. Callers ignore Import's ID. A deleted one kept
			// its digest but not the envelope (expungeShared).
			var deleted bool
			err := tx.QueryRow(ctx, `SELECT r.envelope, r.digest, r.message_id, COALESCE(m.copy_id, ''), COALESCE(m.body_state = 0, FALSE) FROM kypost_mail.receipts AS r
 LEFT JOIN kypost_mail.messages AS m ON m.org_id = r.org_id AND m.mailbox_id = r.mailbox_id AND m.id = r.message_id AND m.mailbox_id = $2
 WHERE r.org_id = $1 AND r.mailbox_id = $2 AND r.gateway = $3 AND r.delivery = $4`,
				s.org(), s.mbx(), a.gateway, a.delivery).Scan(&oldEnvelope, &oldDigest, &id, &oldCopyID, &deleted)
			if err == nil && oldDigest == "" {
				return nil
			}
			if err == nil {
				legacyMatch := oldCopyID == "" && a.copy.id == "" && a.copy.digest != "" && oldDigest == a.copy.digest
				if !deleted && oldEnvelope != a.envelope || oldDigest != a.digest && !legacyMatch || oldCopyID != "" && a.copy.id != "" && oldCopyID != a.copy.id {
					return ErrConflict
				}
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if a.imported != nil {
			err := tx.QueryRow(ctx, `SELECT id FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND digest = $4 AND body_state > 0 LIMIT 1`,
				s.org(), s.mbx(), a.folder, a.digest).Scan(&id)
			if err == nil {
				dup = true
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		used, err := s.usageShared(ctx, tx)
		if err != nil {
			return err
		}
		if !used.Fits(s.limits, int64(len(a.raw))) {
			return ErrCapacity
		}
		if err := s.checkPool(ctx, int64(len(a.raw)), a.gateway != ""); err != nil {
			return err
		}
		headers, at, err := rawMetadata(a.raw)
		if err != nil {
			return err
		}
		subject := headers.Get("Subject")
		if a.atRest {
			if subject, err = s.sealSubject(ctx, subject); err != nil {
				return err
			}
		}
		seen, starred := a.folder != "INBOX" && !a.draft, false
		if a.imported != nil {
			seen, starred = !a.imported.Unseen, a.imported.Starred
			if !a.imported.Received.IsZero() {
				at = a.imported.Received.UTC()
			}
		}
		labels, err := json.Marshal(a.verdict.marks)
		if err != nil {
			return err
		}
		if id, err = s.insertMessageShared(ctx, tx, newMessage{folder: a.folder, labels: string(labels), raw: a.raw, stored: a.stored, pending: a.pending,
			isPGP: a.isPGP, digest: a.digest, headers: headers, subject: subject, at: at.Format(time.RFC3339), seen: seen, starred: starred, draft: a.draft,
			copyID: a.copy.id}); err != nil {
			return err
		}
		if a.sealed {
			for _, member := range a.members {
				if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.shared_reads (org_id, mailbox_id, member, message_id) VALUES ($1, $2, $3, $4)`,
					s.org(), s.mbx(), member, id); err != nil {
					return err
				}
			}
		}
		if a.gateway != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.receipts (org_id, mailbox_id, gateway, delivery, envelope, digest, message_id)
 VALUES ($1, $2, $3, $4, $5, $6, $7)`, s.org(), s.mbx(), a.gateway, a.delivery, a.envelope, a.digest, id); err != nil {
				return err
			}
		}
		if a.imported != nil {
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.imported (org_id, mailbox_id, message_id) VALUES ($1, $2, $3)`,
				s.org(), s.mbx(), id); err != nil {
				return err
			}
		}
		folder := a.folder
		if a.sorted {
			if a.gateway == LocalDeliveryGateway {
				// Isolate optional local-delivery verdict/label writes behind a savepoint so
				// any failure rolls back only the verdict and stores the message unlabelled.
				if _, err := tx.Exec(ctx, "SAVEPOINT apply_verdict"); err != nil {
					return err
				}
				nextFolder, verr := s.applyVerdictShared(ctx, tx, id, at, a.verdict)
				if verr != nil {
					if ctx.Err() != nil {
						return verr
					}
					if _, rerr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT apply_verdict"); rerr != nil {
						return rerr
					}
					if _, rerr := tx.Exec(ctx, "RELEASE SAVEPOINT apply_verdict"); rerr != nil {
						return rerr
					}
				} else {
					if _, rerr := tx.Exec(ctx, "RELEASE SAVEPOINT apply_verdict"); rerr != nil {
						return rerr
					}
					folder = nextFolder
				}
			} else {
				if folder, err = s.applyVerdictShared(ctx, tx, id, at, a.verdict); err != nil {
					return err
				}
			}
		}
		if err := s.changeShared(ctx, tx, id, folder, false); err != nil {
			return err
		}
		return committing(a.pending)
	})
	if err != nil {
		return 0, err
	}
	if dup {
		return id, ErrDuplicate
	}
	s.notifyPoolCommit(ctx)
	return id, nil
}

// usageShared reads the trigger-kept counters on the parent row.
func (s *Store) usageShared(ctx context.Context, tx dbbackend.Reader) (Usage, error) {
	var used Usage
	err := tx.QueryRow(ctx, `SELECT records, payload_bytes FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
		s.org(), s.mbx()).Scan(&used.Records, &used.Bytes)
	return used, err
}

// newMessage is one message row and its body as insertMessageShared writes it.
type newMessage struct {
	folder, digest, subject, copyID, labels, at string
	raw, stored                                 []byte
	pending                                     *pendingBody
	isPGP, seen, starred, draft                 bool
	headers                                     mail.Header
}

// insertMessageShared takes the next message ID from the parent row and
// writes m's row with its inline body or its object's bodies row.
func (s *Store) insertMessageShared(ctx context.Context, tx pgx.Tx, m newMessage) (int64, error) {
	state := 1
	if m.pending != nil {
		state = 2
	}
	if m.labels == "" {
		m.labels = "[]"
	}
	// The token version is read under this row lock, which a rotation's
	// UPDATE waits for, so no row lands at a version the backfill has passed.
	var id int64
	var ver int
	if err := tx.QueryRow(ctx, `UPDATE kypost_mail.mailboxes SET next_message_id = next_message_id + 1
 WHERE org_id = $1 AND mailbox_id = $2 RETURNING next_message_id - 1, active_thread_key_ver`, s.org(), s.mbx()).Scan(&id, &ver); err != nil {
		return 0, err
	}
	if threadVersionHook != nil {
		threadVersionHook()
	}
	k, err := s.threadKey(ctx, ver)
	if err != nil {
		return 0, err
	}
	ver, own, parents := k.columns(m.headers)
	if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.messages (org_id, mailbox_id, id, folder, body_state, size_bytes, is_pgp,
 digest, sender, subject, sent_to, cc, bcc, at_utc, seen, starred, draft, copy_id, labels, thread_key_ver, thread_own, thread_refs)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)`,
		s.org(), s.mbx(), id, m.folder, state, int64(len(m.raw)), m.isPGP, m.digest, m.headers.Get("From"), m.subject,
		m.headers.Get("To"), m.headers.Get("Cc"), m.headers.Get("Bcc"), m.at, m.seen, m.starred, m.draft,
		m.copyID, m.labels, ver, own, parents); err != nil {
		return 0, err
	}
	if m.pending == nil {
		_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.message_bodies (org_id, mailbox_id, message_id, raw) VALUES ($1, $2, $3, $4)`,
			s.org(), s.mbx(), id, m.stored)
		return id, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.bodies (org_id, mailbox_id, message_id, object, size, sha256)
 VALUES ($1, $2, $3, $4, $5, $6)`, s.org(), s.mbx(), id, m.pending.object, m.pending.size, m.pending.sum[:])
	return id, err
}

// committing marks p's object as the orphan sweep's to judge from here on:
// the commit's outcome may be unknown even on error (commitBody).
func committing(bodies ...*pendingBody) error {
	named := false
	for _, p := range bodies {
		if p != nil {
			p.committing, named = true, true
		}
	}
	if named && bodyCommitHook != nil {
		return bodyCommitHook()
	}
	return nil
}

// pgpBody reports whether raw is OpenPGP-encrypted mail (spec §3.1 #5).
func pgpBody(raw []byte) bool { return imapadapter.PGPEncrypted(raw) }

// applyVerdictShared is applyVerdictTx on the shared layout.
func (s *Store) applyVerdictShared(ctx context.Context, tx pgx.Tx, id int64, at time.Time, v Verdict) (string, error) {
	folder := v.Folder
	if folder == "Archive" {
		folder = "Archive/" + at.Format("2006")
		if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			s.org(), s.mbx(), folder); err != nil {
			return "", err
		}
	}
	if folder != "" && folder != "INBOX" {
		ok, err := s.folderExists(ctx, tx, folder)
		if err != nil {
			return "", err
		}
		if !ok {
			folder = ""
		}
	}
	labels := []string{}
	seen := map[string]bool{}
	for _, l := range v.Labels {
		l = strings.TrimSpace(l)
		if l == "" || seen[strings.ToLower(l)] || len(labels) >= 100 {
			continue
		}
		if err := s.ensureLabelShared(ctx, tx, l); errors.Is(err, errLabelLimit) {
			continue
		} else if err != nil {
			return "", err
		}
		seen[strings.ToLower(l)] = true
		labels = append(labels, l)
	}
	labels = append(labels, v.marks...)
	sort.Strings(labels)
	encoded, err := json.Marshal(labels)
	if err != nil {
		return "", err
	}
	if folder == "" {
		folder = "INBOX"
	}
	if _, err = tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = $4, labels = $5, folder = $6
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`, s.org(), s.mbx(), id, v.Seen, string(encoded), folder); err != nil {
		return "", err
	}
	if applyVerdictTestHook != nil {
		if err = applyVerdictTestHook(ctx, func(q string) error {
			_, qerr := tx.Exec(ctx, q)
			return qerr
		}); err != nil {
			return "", err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO kypost_mail.import_verdicts (org_id, mailbox_id, message_id, label, detail) VALUES ($1, $2, $3, $4, $5)`,
		s.org(), s.mbx(), id, v.Label, v.Detail)
	return folder, err
}

func (s *Store) folderExists(ctx context.Context, tx pgx.Tx, name string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.folders WHERE org_id = $1 AND mailbox_id = $2 AND name = $3)`,
		s.org(), s.mbx(), name).Scan(&ok)
	return ok, err
}

// ensureLabelShared adds label to the catalog, at most 1,000 per mailbox.
// Names compare case-insensitively (citext).
func (s *Store) ensureLabelShared(ctx context.Context, tx pgx.Tx, label string) error {
	var exists bool
	var count int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.bool_or(name = $3::public.citext) IS TRUE, pg_catalog.count(*)
 FROM kypost_mail.labels WHERE org_id = $1 AND mailbox_id = $2`, s.org(), s.mbx(), label).Scan(&exists, &count); err != nil {
		return err
	}
	if exists {
		return nil
	}
	if count >= 1000 {
		return errLabelLimit
	}
	_, err := tx.Exec(ctx, `INSERT INTO kypost_mail.labels (org_id, mailbox_id, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		s.org(), s.mbx(), label)
	return err
}

// storedBody is one message's body as its row describes it: inline raw, or
// the object a bodies row names (state 2). Objects are read after the
// transaction, so no connection waits on object storage.
type storedBody struct {
	id     int64
	raw    []byte
	object string
	size   int64
	sum    []byte
	copyID string
}

const sharedBodySelect = `SELECT m.id, m.copy_id, m.size_bytes, CASE WHEN m.size_bytes <= $5::bigint THEN b.raw END, o.object, o.size, o.sha256
 FROM kypost_mail.messages AS m
 LEFT JOIN kypost_mail.message_bodies AS b ON b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id AND b.mailbox_id = $2
 LEFT JOIN kypost_mail.bodies AS o ON o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.message_id = m.id`

// resolve returns b's bytes, reading and checking its object when it has one.
func (s *Store) resolve(ctx context.Context, b storedBody, limit int64) ([]byte, error) {
	if b.object == "" {
		if b.raw == nil {
			return nil, ErrNotFound // expunged or replaced since the row was read
		}
		return b.raw, nil
	}
	if s.objects == nil {
		return nil, errors.New("mailbox object storage is not configured")
	}
	if b.size > limit {
		return nil, mailmsg.ErrMessageTooLarge
	}
	if ctx.Value(readBefore{}) == nil { // else in memory already, and maybe in a transaction, which waits for nothing
		if err := s.admitOpening(ctx, b.size); err != nil {
			return nil, err
		}
	}
	return s.readObject(ctx, b.object, b.size, b.sum)
}

func scanBody(row pgx.Row) (storedBody, int64, error) {
	var b storedBody
	var size int64
	var object *string
	var osize *int64
	err := row.Scan(&b.id, &b.copyID, &size, &b.raw, &object, &osize, &b.sum)
	if object != nil {
		b.object = *object
	}
	if osize != nil {
		b.size = *osize
	}
	return b, size, err
}

// rawShared reads one live message, refusing one over limit (its stamped
// copy's limit for a received copy) before its bytes leave the database.
func (s *Store) rawShared(ctx context.Context, folder string, id, limit int64) ([]byte, error) {
	b, err := s.bodyRowShared(ctx, folder, id, limit)
	if err != nil {
		return nil, err
	}
	return s.resolve(ctx, b, copyReadLimit(limit, b.copyID))
}

// bodyWithin selects a body whose bytes leave the database only within the limits $1, $2 and
// $7; bodiesCounted selects several, each only up to its own size in $7.
const (
	bodyWithin    = bodyUpTo + ` AND m.size_bytes <= $7::bigint` + bodyFrom + ` AND m.id = $6`
	bodiesCounted = bodyUpTo + ` AND m.size_bytes <= ($7::bigint[])[array_position($6::bigint[], m.id)]` + bodyFrom + ` AND m.id = ANY ($6)`

	bodyUpTo = `SELECT m.id, m.copy_id, m.size_bytes,
 CASE WHEN m.size_bytes <= CASE WHEN m.copy_id = '' THEN $1::bigint ELSE $2::bigint END`
	bodyFrom = ` THEN b.raw END, o.object, o.size, o.sha256
 FROM kypost_mail.messages AS m
 LEFT JOIN kypost_mail.message_bodies AS b ON b.org_id = m.org_id AND b.mailbox_id = m.mailbox_id AND b.message_id = m.id AND b.mailbox_id = $4
 LEFT JOIN kypost_mail.bodies AS o ON o.org_id = m.org_id AND o.mailbox_id = m.mailbox_id AND o.message_id = m.id
 WHERE m.org_id = $3 AND m.mailbox_id = $4 AND m.folder = $5 AND m.body_state > 0`
)

// bodyRowsShared reads the rows of the live messages among ids in one query: the bodies the
// rows hold, and where the others are. refused has those over limit (mailmsg.ErrMessageTooLarge)
// and those that are larger by now than counted says (errGrown).
func (s *Store) bodyRowsShared(ctx context.Context, folder string, ids []int64, limit int64, counted map[int64]int64) (rows map[int64]storedBody, refused map[int64]error, err error) {
	rows, refused = make(map[int64]storedBody, len(ids)), map[int64]error{}
	sizes := make([]int64, len(ids))
	for i, id := range ids {
		sizes[i] = counted[id]
	}
	err = s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		found, err := tx.Query(ctx, bodiesCounted, limit, StampedCopyLimit(limit), s.org(), s.mbx(), folder, ids, sizes)
		if err != nil {
			return err
		}
		defer found.Close()
		for found.Next() {
			b, size, err := scanBody(found)
			if err != nil {
				return err
			}
			switch {
			case size > copyReadLimit(limit, b.copyID):
				refused[b.id] = mailmsg.ErrMessageTooLarge
			case max(size, b.size) > counted[b.id]:
				refused[b.id] = errGrown
			default:
				rows[b.id] = b
			}
		}
		return found.Err()
	})
	return rows, refused, err
}

// bodyRowShared is rawShared's row read: where the body is, and its bytes when the row has them.
func (s *Store) bodyRowShared(ctx context.Context, folder string, id, limit int64) (storedBody, error) {
	return s.bodyRowAdmitted(ctx, bodyWithin, limit, limit, StampedCopyLimit(limit), s.org(), s.mbx(), folder, id)
}

// bodyRowAdmitted reads one body row with query, whose parameter after args is the most bytes
// it may return: a large body in the row is read again once there is memory for it, so what
// query asks for beside the body holds after the wait.
func (s *Store) bodyRowAdmitted(ctx context.Context, query string, limit int64, args ...any) (storedBody, error) {
	for room := openRoom(ctx); ; {
		var b storedBody
		var size int64
		err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) (err error) {
			b, size, err = scanBody(tx.QueryRow(ctx, query, append(slices.Clone(args), room)...))
			return err
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return storedBody{}, ErrNotFound
		case err != nil:
			return storedBody{}, err
		case size > copyReadLimit(limit, b.copyID):
			return b, mailmsg.ErrMessageTooLarge
		case b.object != "" || size <= room:
			return b, nil
		}
		if err := s.admitOpening(ctx, size); err != nil {
			return storedBody{}, err
		}
		room = size
	}
}

// rawManyShared reads the live messages among ids in folder in one query,
// then their objects with at most four reads in flight. Search never asks
// it for OpenPGP mail in a body search (spec §3.1 #5).
func (s *Store) rawManyShared(ctx context.Context, folder string, ids []int64, limit int64, sizes map[int64]int64) (map[int64]bodyResult, error) {
	rows, refused, err := s.bodyRowsShared(ctx, folder, ids, limit, sizes)
	if err != nil {
		return nil, err
	}
	out := s.resolveMany(ctx, slices.Collect(maps.Values(rows)), limit)
	for id, err := range refused {
		if errors.Is(err, errGrown) {
			out[id] = bodyResult{err: err}
		}
	}
	return out, nil
}

// readShared runs fn in a read-only scoped transaction.
func (s *Store) readShared(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	return s.tx(ctx, true, false, fn)
}

func (s *Store) hasReceiptShared(ctx context.Context, gateway, delivery string) (bool, error) {
	var ok bool
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.receipts
 WHERE org_id = $1 AND mailbox_id = $2 AND gateway = $3 AND delivery = $4)`, s.org(), s.mbx(), gateway, delivery).Scan(&ok)
	})
	return ok, err
}

// envelopesShared hands add the frozen envelopes of the received messages among ids.
func (s *Store) envelopesShared(ctx context.Context, ids []int64, add func(id int64, envelope string) error) error {
	return s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT message_id, envelope FROM kypost_mail.receipts WHERE org_id = $1 AND mailbox_id = $2 AND message_id = ANY ($3)`,
			s.org(), s.mbx(), ids)
		if err != nil {
			return err
		}
		var id int64
		var envelope string
		_, err = pgx.ForEachRow(rows, []any{&id, &envelope}, func() error { return add(id, envelope) })
		return err
	})
}

const sharedMetadata = `SELECT id, folder, sender, subject, sent_to, cc, bcc, at_utc, seen, starred, draft, labels, size_bytes, is_pgp
 FROM kypost_mail.messages`

func scanShared(row pgx.Row) (Message, error) {
	var m Message
	var labels string
	if err := row.Scan(&m.ID, &m.Folder, &m.Sender, &m.Subject, &m.To, &m.CC, &m.BCC, &m.AtUTC, &m.Seen, &m.Starred, &m.Draft,
		&labels, &m.Size, &m.PGP); err != nil {
		return m, err
	}
	return m, json.Unmarshal([]byte(labels), &m.Labels)
}

// listShared reads messages from one index range scan of messages_folder_live
// in a single hash partition: no body is read and no subquery runs (spec
// §3.1 #3).
func (s *Store) listShared(ctx context.Context, query string, args ...any) ([]Message, error) {
	out := []Message{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, query, append([]any{s.org(), s.mbx()}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanShared(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	s.openSubjects(ctx, out)
	return out, nil
}

const sharedListLive = sharedMetadata + ` WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state > 0`

func (s *Store) listPageShared(ctx context.Context, folder string, before int64, limit int) ([]Message, error) {
	if before == 0 {
		return s.listShared(ctx, sharedListLive+` ORDER BY id DESC LIMIT $4`, folder, limit)
	}
	return s.listShared(ctx, sharedListLive+` AND id < $4 ORDER BY id DESC LIMIT $5`, folder, before, limit)
}

func (s *Store) metadataShared(ctx context.Context, folder string, id int64) (Message, error) {
	out, err := s.listShared(ctx, sharedMetadata+` WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND id = $4 AND body_state > 0`, folder, id)
	if err == nil && len(out) == 0 {
		return Message{}, ErrNotFound
	}
	if err != nil {
		return Message{}, err
	}
	return out[0], nil
}

func (s *Store) unreadAfterShared(ctx context.Context, after int64, limit int) ([]Message, error) {
	return s.listShared(ctx, sharedMetadata+` AS m WHERE m.org_id = $1 AND m.mailbox_id = $2 AND m.folder = 'INBOX' AND NOT m.seen
 AND m.body_state > 0 AND m.id > $3
 AND NOT EXISTS (SELECT 1 FROM kypost_mail.imported AS i WHERE i.org_id = $1 AND i.mailbox_id = $2 AND i.message_id = m.id)
 ORDER BY m.id LIMIT $4`, after, limit)
}

// changesShared bounds the page by the parent row's revision counter, read
// first: revisions are allocated under that row's lock, so every revision at
// or below it has committed.
func (s *Store) changesShared(ctx context.Context, after int64, limit int) ([]Change, int64, error) {
	var high int64
	result := []Change{}
	err := s.readShared(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT next_change_rev - 1 FROM kypost_mail.mailboxes WHERE org_id = $1 AND mailbox_id = $2`,
			s.org(), s.mbx()).Scan(&high); err != nil {
			return err
		}
		if after > high {
			return ErrCursor
		}
		rows, err := tx.Query(ctx, `SELECT revision, message_id, folder, removed FROM kypost_mail.changes
 WHERE org_id = $1 AND mailbox_id = $2 AND revision > $3 AND revision <= $4 ORDER BY revision LIMIT $5`,
			s.org(), s.mbx(), after, high, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Change
			if err := rows.Scan(&c.Revision, &c.ID, &c.Folder, &c.Removed); err != nil {
				return err
			}
			result = append(result, c)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrCursor) {
		return nil, high, err
	}
	if err != nil {
		return nil, 0, err
	}
	return result, high, nil
}

// updateShared is Update: seen/starred/labels of one live message, locked
// FOR UPDATE; a seen/starred-only change stays a HOT update. It takes the
// write lock because it may change labels (see tx).
// ponytail: even a seen/starred-only Update waits for the lock; split on a
// pre-read if Update ever becomes a hot flag path (flags use editFlags).
func (s *Store) updateShared(ctx context.Context, folder string, id int64, seen, starred bool, labels []string, data string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var oldSeen, oldStarred bool
		var oldLabels string
		err := tx.QueryRow(ctx, `SELECT seen, starred, labels FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND id = $4 AND body_state > 0 FOR UPDATE`,
			s.org(), s.mbx(), folder, id).Scan(&oldSeen, &oldStarred, &oldLabels)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, label := range labels {
			if err := s.ensureLabelShared(ctx, tx, label); err != nil {
				return err
			}
		}
		if oldSeen == seen && oldStarred == starred && oldLabels == data {
			return nil
		}
		if oldLabels == data {
			_, err = tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = $4, starred = $5 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
				s.org(), s.mbx(), id, seen, starred)
		} else {
			_, err = tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = $4, starred = $5, labels = $6 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
				s.org(), s.mbx(), id, seen, starred, data)
		}
		if err != nil {
			return err
		}
		return s.changeShared(ctx, tx, id, folder, false)
	})
}

func (s *Store) setStarredShared(ctx context.Context, folder string, id int64, starred bool) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		var old bool
		err := tx.QueryRow(ctx, `SELECT starred FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND id = $4 AND body_state > 0 FOR UPDATE`,
			s.org(), s.mbx(), folder, id).Scan(&old)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || old == starred {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET starred = $4 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
			s.org(), s.mbx(), id, starred); err != nil {
			return err
		}
		return s.changeShared(ctx, tx, id, folder, false)
	})
}

// editFlagsShared is editFlagsTx: seen and one label edit, folder "" for any.
// A label edit takes the write lock (see tx); a seen-only flip does not.
func (s *Store) editFlagsShared(ctx context.Context, folder string, id int64, seen *bool, label string, add bool) error {
	return s.tx(ctx, false, label != "", func(ctx context.Context, tx pgx.Tx) error {
		return s.editFlagsSharedTx(ctx, tx, folder, id, seen, label, add)
	})
}

// editFlagsSharedTx is editFlagsTx on the shared layout.
func (s *Store) editFlagsSharedTx(ctx context.Context, tx pgx.Tx, folder string, id int64, seen *bool, label string, add bool) error {
	var currentFolder, encoded string
	var oldSeen bool
	err := tx.QueryRow(ctx, `SELECT folder, seen, labels FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND ($4 = '' OR folder = $4) AND body_state > 0 FOR UPDATE`,
		s.org(), s.mbx(), id, folder).Scan(&currentFolder, &oldSeen, &encoded)
	if errors.Is(err, pgx.ErrNoRows) {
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
		if err := s.ensureLabelShared(ctx, tx, label); err != nil {
			return err
		}
	}
	if oldSeen == nextSeen && encoded == data {
		return nil
	}
	if encoded == data {
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = $4 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
			s.org(), s.mbx(), id, nextSeen)
	} else {
		_, err = tx.Exec(ctx, `UPDATE kypost_mail.messages SET seen = $4, labels = $5 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
			s.org(), s.mbx(), id, nextSeen, data)
	}
	if err != nil {
		return err
	}
	return s.changeShared(ctx, tx, id, currentFolder, false)
}

// relocateShared is relocate: a move keeps the ID and emits removal and
// arrival; a delete expunges in place. An expunge never deletes the message
// row (runtime DELETE on messages is revoked): body_state 0 keeps the ID,
// receipt and change history while the inline body row goes and an object
// body becomes a tombstone for the body sweep.
func (s *Store) relocateShared(ctx context.Context, folder string, id int64, target, member string, revision int64) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var current string
		err := tx.QueryRow(ctx, `SELECT folder FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3 AND body_state > 0 FOR UPDATE`, s.org(), s.mbx(), id).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if member != "" {
			folder = current
			var granted, linked, moved bool
			if err := tx.QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND member = $4),
 EXISTS (SELECT 1 FROM kypost_mail.message_junk_links WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3 AND canceled = 0),
 EXISTS (SELECT 1 FROM kypost_mail.changes WHERE org_id = $1 AND mailbox_id = $2 AND revision > $5 AND message_id = $3 AND removed)`,
				s.org(), s.mbx(), id, member, revision).Scan(&granted, &linked, &moved); err != nil {
				return err
			}
			if !granted || moved || target == "INBOX" && (linked || current != "Junk") {
				return ErrNotFound
			}
		} else if current != folder {
			return ErrNotFound
		}
		if target == folder {
			return nil
		}
		if target == "" {
			if err := s.expungeShared(ctx, tx, id); err != nil {
				return err
			}
		} else {
			ok, err := s.folderExists(ctx, tx, target)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
			if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET folder = $4 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`,
				s.org(), s.mbx(), id, target); err != nil {
				return err
			}
		}
		if err := s.changeShared(ctx, tx, id, folder, true); err != nil {
			return err
		}
		if target != "" {
			return s.changeShared(ctx, tx, id, target, false)
		}
		// Its sorting history and the notifications waiting for phones name it too.
		_, err = tx.Exec(ctx, `SELECT kypost_mail.sys_forget_messages($1)`, []int64{id})
		return err
	})
}

// sharedExpungeRow tombstones a message row: only its digest stays (an
// outbox receipt checks its filed Sent copy against it, a repeated delivery
// its bytes), and expunged_at
// starts BodyRetention before sys_retire_mailbox_rows removes the row.
const sharedExpungeRow = `UPDATE kypost_mail.messages SET body_state = 0, size_bytes = 0, is_pgp = FALSE, sender = '',
 subject = '', sent_to = '', cc = '', bcc = '', at_utc = '', labels = '[]', thread_own = NULL, thread_refs = NULL,
 expunged_at = ` + sharedNow + `
 WHERE org_id = $1 AND mailbox_id = $2 AND id = $3`

func (s *Store) expungeShared(ctx context.Context, tx pgx.Tx, id int64) error {
	for _, q := range []string{
		`DELETE FROM kypost_mail.shared_reads WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
		`UPDATE kypost_mail.receipts SET envelope = '' WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
		sharedExpungeRow,
	} {
		if _, err := tx.Exec(ctx, q, s.org(), s.mbx(), id); err != nil {
			return err
		}
	}
	return s.dropBodyShared(ctx, tx, id)
}

// dropBodyShared removes message id's body: an inline row goes, an object
// becomes a tombstone for the body sweep (never deleted here, so a capsule
// taken before still restores it).
func (s *Store) dropBodyShared(ctx context.Context, tx pgx.Tx, id int64) error {
	for _, q := range []string{
		`DELETE FROM kypost_mail.message_bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
		`INSERT INTO kypost_mail.body_tombstones (org_id, mailbox_id, object, at)
 SELECT org_id, mailbox_id, object, ` + sharedNow + `
 FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
		`DELETE FROM kypost_mail.bodies WHERE org_id = $1 AND mailbox_id = $2 AND message_id = $3`,
	} {
		if _, err := tx.Exec(ctx, q, s.org(), s.mbx(), id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) foldersShared(ctx context.Context) ([]string, error) {
	out := []string{}
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT name FROM kypost_mail.folders WHERE org_id = $1 AND mailbox_id = $2 ORDER BY name`, s.org(), s.mbx())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			out = append(out, name)
		}
		return rows.Err()
	})
	return out, err
}

// createFolderShared adds target, refusing a missing parent ("" for none).
// exclusive refuses an existing target (CreateFolder); otherwise it is a no-op.
func (s *Store) createFolderShared(ctx context.Context, parent, target string, exclusive bool) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error {
		if parent != "" {
			ok, err := s.folderExists(ctx, tx, parent)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
		}
		q := `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ($1, $2, $3)`
		if !exclusive {
			q += ` ON CONFLICT DO NOTHING`
		}
		_, err := tx.Exec(ctx, q, s.org(), s.mbx(), target)
		return err
	})
}

// liveIDs lists folder's live message IDs above after, in order, at most limit (0: all).
func (s *Store) liveIDs(ctx context.Context, tx pgx.Tx, folder string, after int64, limit int) ([]int64, error) {
	q := `SELECT id FROM kypost_mail.messages WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state > 0 AND id > $4 ORDER BY id`
	args := []any{s.org(), s.mbx(), folder, after}
	if limit > 0 {
		q += ` LIMIT $5`
		args = append(args, limit)
	}
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	return ids, err
}

func (s *Store) childCount(ctx context.Context, tx pgx.Tx, folder string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM kypost_mail.folders
 WHERE org_id = $1 AND mailbox_id = $2 AND pg_catalog.starts_with(name, $3 || '/')`, s.org(), s.mbx(), folder).Scan(&n)
	return n, err
}

func (s *Store) dropFolder(ctx context.Context, tx pgx.Tx, name, tombstones string) error {
	if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET folder = $4 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state = 0`,
		s.org(), s.mbx(), name, tombstones); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM kypost_mail.folders WHERE org_id = $1 AND mailbox_id = $2 AND name = $3`, s.org(), s.mbx(), name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// deleteFolderShared is DeleteFolder: refuses live mail and children.
func (s *Store) deleteFolderShared(ctx context.Context, name string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		var live bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state > 0)`, s.org(), s.mbx(), name).Scan(&live); err != nil {
			return err
		}
		if live {
			return errors.New("folder contains mail; move it before deletion")
		}
		n, err := s.childCount(ctx, tx, name)
		if err != nil {
			return err
		}
		if n != 0 {
			return errors.New("folder contains children; remove them first")
		}
		return s.dropFolder(ctx, tx, name, "Trash")
	})
}

// moveAll moves folder's live messages to target with removal/arrival events.
func (s *Store) moveAll(ctx context.Context, tx pgx.Tx, folder, target string) error {
	ids, err := s.liveIDs(ctx, tx, folder, 0, 0)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE kypost_mail.messages SET folder = $4 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND body_state > 0`,
		s.org(), s.mbx(), folder, target); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.changeShared(ctx, tx, id, folder, true); err != nil {
			return err
		}
		if err := s.changeShared(ctx, tx, id, target, false); err != nil {
			return err
		}
	}
	return nil
}

// deleteFolderToParentShared is deleteFolderToParent: live mail moves to the
// parent, then the empty leaf goes, in one transaction.
func (s *Store) deleteFolderToParentShared(ctx context.Context, folder, parent string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		n, err := s.childCount(ctx, tx, folder)
		if err != nil {
			return err
		}
		if n != 0 {
			return errors.New("folder has subfolders; remove them first")
		}
		ok, err := s.folderExists(ctx, tx, parent)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		if err := s.moveAll(ctx, tx, folder, parent); err != nil {
			return err
		}
		return s.dropFolder(ctx, tx, folder, parent)
	})
}

// renameFolderShared is RenameFolder: the subtree and its mail move in one
// transaction.
func (s *Store) renameFolderShared(ctx context.Context, folder, target string) error {
	return s.tx(ctx, false, true, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name FROM kypost_mail.folders WHERE org_id = $1 AND mailbox_id = $2
 AND (name = $3 OR pg_catalog.starts_with(name, $3 || '/')) ORDER BY name`, s.org(), s.mbx(), folder)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(names) == 0 || names[0] != folder {
			return ErrNotFound
		}
		for _, name := range names {
			newName := target + strings.TrimPrefix(name, folder)
			if !validFolder(newName) {
				return errors.New("renamed folder path exceeds limit")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO kypost_mail.folders (org_id, mailbox_id, name) VALUES ($1, $2, $3)`,
				s.org(), s.mbx(), newName); err != nil {
				return err
			}
			if err := s.moveAll(ctx, tx, name, newName); err != nil {
				return err
			}
			if err := s.dropFolder(ctx, tx, name, newName); err != nil {
				return err
			}
		}
		return nil
	})
}

// labelsShared reads the label catalog directly (spec §3.1 #6): every label a
// message carries was added to it by the same write.
func (s *Store) labelsShared(ctx context.Context) ([]string, error) {
	var out []string
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT name::text FROM kypost_mail.labels WHERE org_id = $1 AND mailbox_id = $2 ORDER BY name LIMIT 1001`,
			s.org(), s.mbx())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(out) > 1000 {
		return nil, errors.New("mailbox label catalog exceeds limit; reconcile stored labels")
	}
	return out, nil
}

func (s *Store) ensureLabelTxShared(ctx context.Context, label string) error {
	return s.tx(ctx, false, false, func(ctx context.Context, tx pgx.Tx) error { return s.ensureLabelShared(ctx, tx, label) })
}

// bodySizesShared is bodySizes on the shared layout.
func (s *Store) bodySizesShared(ctx context.Context, folder string, ids []int64) (map[int64]int64, error) {
	sizes := make(map[int64]int64, len(ids))
	err := s.readOne(ctx, func(ctx context.Context, tx dbbackend.Reader) error {
		rows, err := tx.Query(ctx, `SELECT id, size_bytes FROM kypost_mail.messages
 WHERE org_id = $1 AND mailbox_id = $2 AND folder = $3 AND id = ANY ($4) AND body_state > 0`, s.org(), s.mbx(), folder, ids)
		if err != nil {
			return err
		}
		var id, size int64
		_, err = pgx.ForEachRow(rows, []any{&id, &size}, func() error {
			sizes[id] = size
			return nil
		})
		return err
	})
	return sizes, err
}
