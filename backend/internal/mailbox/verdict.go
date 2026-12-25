package mailbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
)

// Verdict is what the owner's rules and classifier decided about one received message,
// in memory and before storage (E2E_PGP.md, "Rules and sorting at import"). Results
// only: no text of the message. Applied in the same transaction that stores sealed,
// hosted, or same-cell local deliveries; other plaintext mail stays the poller's.
type Verdict struct {
	// Folder is where the message lands: "" for INBOX, "Junk", "Trash", "Archive" (the
	// Archive/<year> subfolder) or a folder the mailbox already has.
	Folder string
	Seen   bool
	Labels []string
	// Label and Detail are the decision the poller records for the message.
	Label, Detail string
	// Hosted distinguishes a verdict already made on a hosted copy from live polling.
	Hosted bool `json:",omitempty"`
	// Plaintext marks a verdict computed on confirmed non-PGP plaintext mail for a
	// self-hosted mailbox. Zero value (false) fails closed as encrypted.
	Plaintext bool `json:"-"`
	// AutoReplyPeriod is a hosted grant valid only in the original out-of-office period.
	AutoReplyPeriod string `json:",omitempty"`
	// ForwardClean is only the per-mailbox sorting result. It says nothing about
	// the ingress scanner, the delivery state, consent or transport.
	ForwardClean    bool
	ForwardRedirect string `json:"-"`
	// marks are the store's own labels for the message (deliveryCopy.marks).
	marks []string
}

// Sorter computes the verdict for owner's copy of raw, or ok false to leave the
// message to the poller. It runs outside every directory and users fence.
type Sorter func(ctx context.Context, owner Owner, raw []byte) (v Verdict, ok bool)

// LocalSortTimeout bounds total in-process pre-sorting time across a whole
// same-cell local send (not per recipient) so slow rules or a large recipient
// list never delay delivery. Once spent, remaining recipients are stored
// unlabelled for the poller. A var so tests can shrink it.
var LocalSortTimeout = 1500 * time.Millisecond

var (
	sorter      atomic.Pointer[Sorter]
	localSorter atomic.Pointer[Sorter]
)

// applyVerdictTestHook, when set by tests, runs inside applyVerdictTx and
// applyVerdictShared right before inserting into import_verdicts.
var applyVerdictTestHook func(ctx context.Context, exec func(string) error) error

type localSortDeadlineKey struct{}

// WithLocalSortBudget attaches a single shared pre-sort deadline for an entire
// multi-recipient send (preserving any deadline already set on ctx). Once the
// deadline passes, subsequent SortLocal calls return ok=false immediately.
func WithLocalSortBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(localSortDeadlineKey{}).(time.Time); ok {
		return ctx
	}
	return context.WithValue(ctx, localSortDeadlineKey{}, time.Now().Add(LocalSortTimeout))
}

func localSortDeadline(ctx context.Context) time.Time {
	if d, ok := ctx.Value(localSortDeadlineKey{}).(time.Time); ok {
		return d
	}
	return time.Now().Add(LocalSortTimeout)
}

// InstallSorter installs the process's import sorter, like InstallSeal. Only a process
// that also polls installs one: it holds the owner's rules and the classifier.
func InstallSorter(f Sorter) (remove func()) {
	p := &f
	if !sorter.CompareAndSwap(nil, p) {
		return func() {}
	}
	return func() { sorter.CompareAndSwap(p, nil) }
}

// InstallLocalSorter installs the process's same-cell local delivery sorter, used by
// both API server processes and daemon processes so local mail lands labelled without
// waiting for a poll tick.
func InstallLocalSorter(f Sorter) (remove func()) {
	p := &f
	if !localSorter.CompareAndSwap(nil, p) {
		return func() {}
	}
	return func() { localSorter.CompareAndSwap(p, nil) }
}

// Sort runs the installed sorter, if any.
func Sort(ctx context.Context, owner Owner, raw []byte) (Verdict, bool) {
	f := sorter.Load()
	if f == nil {
		return Verdict{}, false
	}
	return (*f)(ctx, owner, raw)
}

// SortLocal runs the installed local sorter (falling back to the general import sorter
// when only that is installed) synchronously on the caller's goroutine under the
// whole-send budget and a panic barrier. Running synchronously guarantees no abandoned
// goroutine can outlive cancellation holding a connection, lock, or tenant scope.
// Any spent budget, panic, timeout, or fault returns ok=false so delivery stores the
// message unlabelled for the poller rather than failing, stalling, or duplicating.
func SortLocal(ctx context.Context, owner Owner, raw []byte) (v Verdict, ok bool) {
	f := localSorter.Load()
	if f == nil {
		f = sorter.Load()
	}
	if f == nil {
		return Verdict{}, false
	}
	deadline := localSortDeadline(ctx)
	if !time.Now().Before(deadline) || ctx.Err() != nil {
		return Verdict{}, false
	}
	sortCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	defer func() {
		if recover() != nil {
			v, ok = Verdict{}, false
		}
	}()
	v, ok = (*f)(sortCtx, owner, raw)
	if sortCtx.Err() != nil {
		return Verdict{}, false
	}
	return v, ok
}

type verdictsKey struct{}

// WithVerdicts carries verdicts, by owner, to the Import calls made with ctx.
func WithVerdicts(ctx context.Context, v map[Owner]Verdict) context.Context {
	return context.WithValue(ctx, verdictsKey{}, v)
}

func verdictFor(ctx context.Context, owner Owner) (Verdict, bool) {
	all, _ := ctx.Value(verdictsKey{}).(map[Owner]Verdict)
	v, ok := all[owner]
	return v, ok
}

// plainVerdictTag prefixes import_verdicts.detail on legacy SQLite/PostgreSQL
// mailboxes when the message was confirmed plaintext at import (not PGP, not
// sealed, not hosted/object-backed). Reading this flag avoids re-reading and
// re-parsing m.raw in FiledImportVerdicts without requiring a schema migration;
// any row without the prefix (encrypted, sealed, hosted, or legacy) fails closed
// as PGPEncrypted=true.
const plainVerdictTag = "\x1fplain:"

// applyVerdictTx files message id (just inserted into INBOX, dated at) as v says,
// records v for the poller and returns the folder it landed in. A folder the mailbox
// lacks leaves it in INBOX.
func applyVerdictTx(ctx context.Context, tx *sql.Tx, id int64, at time.Time, v Verdict) (string, error) {
	folder := v.Folder
	if folder == "Archive" {
		folder = fmt.Sprintf("Archive/%d", at.Year())
		if _, err := tx.ExecContext(ctx, "INSERT INTO folders VALUES(?) ON CONFLICT DO NOTHING", folder); err != nil {
			return "", err
		}
	}
	if folder != "" && folder != "INBOX" {
		var name string
		err := tx.QueryRowContext(ctx, "SELECT name FROM folders WHERE name=?", folder).Scan(&name)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			folder = ""
		case err != nil:
			return "", err
		}
	}
	// A label the mailbox cannot take is dropped: it must never hold up delivery.
	labels := []string{}
	seen := map[string]bool{}
	for _, l := range v.Labels {
		l = strings.TrimSpace(l)
		if l == "" || seen[strings.ToLower(l)] || len(labels) >= 100 {
			continue
		}
		if err := ensureLabelTx(ctx, tx, l); errors.Is(err, errLabelLimit) {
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
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET seen=?,labels=? WHERE id=?", v.Seen, string(encoded), id); err != nil {
		return "", err
	}
	if folder == "" {
		folder = "INBOX"
	}
	if _, err = tx.ExecContext(ctx, "UPDATE messages SET folder=? WHERE id=?", folder, id); err != nil {
		return "", err
	}
	if applyVerdictTestHook != nil {
		if err = applyVerdictTestHook(ctx, func(q string) error {
			_, qerr := tx.ExecContext(ctx, q)
			return qerr
		}); err != nil {
			return "", err
		}
	}
	detail := v.Detail
	for strings.HasPrefix(detail, plainVerdictTag) {
		detail = strings.TrimPrefix(detail, plainVerdictTag)
	}
	if v.Plaintext {
		detail = plainVerdictTag + detail
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO import_verdicts(message_id,label,detail) VALUES(?,?,?)", id, v.Label, detail)
	return folder, err
}

// ImportVerdict is a verdict the poller has not yet recorded.
type ImportVerdict struct {
	ID            int64
	Folder        string
	Sender        string
	SentTo        string
	Subject       string
	PGPEncrypted  bool
	Label, Detail string
	Labels        []string
}

// ImportVerdict reports message id's unrecorded import verdict.
func (c *Client) ImportVerdict(ctx context.Context, id int64) (ImportVerdict, bool, error) {
	if id <= 0 {
		return ImportVerdict{}, false, nil
	}
	all, err := c.importVerdicts(ctx, id)
	if err != nil || len(all) == 0 {
		return ImportVerdict{}, false, err
	}
	return all[0], true, nil
}

// FiledImportVerdicts lists unrecorded verdicts the poller's unread INBOX fetch never
// reaches: messages outside INBOX, and read ones in it (a rule that only marks read).
func (c *Client) FiledImportVerdicts(ctx context.Context) ([]ImportVerdict, error) {
	return c.importVerdicts(ctx, 0)
}

// importVerdicts lists message id's verdict, or the filed ones for id 0.
func (c *Client) importVerdicts(ctx context.Context, id int64) ([]ImportVerdict, error) {
	if err := c.checkAccess(ctx); err != nil {
		return nil, err
	}
	if c.store.shared != nil {
		return c.store.importVerdictsShared(ctx, id)
	}
	where, args := "WHERE (m.folder<>'INBOX' OR m.seen<>0) ORDER BY v.message_id LIMIT 100", []any(nil)
	if id > 0 {
		where, args = "WHERE v.message_id=?", []any{id}
	}
	includePlainMeta := c.store.objects == nil && id == 0
	query := "SELECT v.message_id,m.folder,m.sender,v.label,v.detail,m.labels FROM import_verdicts v JOIN messages m ON m.id=v.message_id " + where
	if includePlainMeta {
		query = "SELECT v.message_id,m.folder,m.sender,m.sent_to,m.subject,v.label,v.detail,m.labels FROM import_verdicts v JOIN messages m ON m.id=v.message_id " + where
	}
	rows, err := c.store.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImportVerdict
	for rows.Next() {
		var v ImportVerdict
		var storedDetail, labels string
		if includePlainMeta {
			var rawSentTo, rawSubject string
			if err := rows.Scan(&v.ID, &v.Folder, &v.Sender, &rawSentTo, &rawSubject, &v.Label, &storedDetail, &labels); err != nil {
				return nil, err
			}
			var isPlain bool
			v.Detail, isPlain = strings.CutPrefix(storedDetail, plainVerdictTag)
			v.PGPEncrypted = !isPlain
			if !v.PGPEncrypted {
				o := imapadapter.OverviewFromHeaders(int(v.ID), mail.Header{"Subject": {rawSubject}, "To": {rawSentTo}})
				v.Subject = o.Subject
				v.SentTo = o.SentTo
			}
		} else {
			if err := rows.Scan(&v.ID, &v.Folder, &v.Sender, &v.Label, &storedDetail, &labels); err != nil {
				return nil, err
			}
			v.Detail = strings.TrimPrefix(storedDetail, plainVerdictTag)
			v.PGPEncrypted = true
		}
		_ = json.Unmarshal([]byte(labels), &v.Labels)
		v.Labels = imapadapter.ShownKeywords(v.Labels)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ClearImportVerdict drops message id's verdict once the poller has recorded it.
func (c *Client) ClearImportVerdict(ctx context.Context, id int64) error {
	if err := c.checkAccess(ctx); err != nil {
		return err
	}
	if c.store.shared != nil {
		return c.store.clearImportVerdictShared(ctx, id)
	}
	_, err := c.store.db.ExecContext(ctx, "DELETE FROM import_verdicts WHERE message_id=?", id)
	return err
}
