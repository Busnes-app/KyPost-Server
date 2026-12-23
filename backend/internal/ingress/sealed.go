package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// Edge sealing (docs/superpowers/specs/2026-11-29-edge-seal-design.md): a multi-mode
// edge commits one sealed copy per bound mailbox and never the received bytes, so
// PostgreSQL, its WAL and its backups hold ciphertext only.

// Copy is one bound mailbox's sealed copy of an edge-sealed delivery.
type Copy struct {
	Raw     []byte
	Kind    string // CopyOwner or CopyOrg
	Members []string
	Verdict *mailbox.Verdict
}

const (
	// CopyOwner is OpenPGP to the owner's incoming key: imported byte for byte.
	CopyOwner = "owner"
	// CopyOrg is the received bytes under the owner's org data key (the owner had no
	// usable key): opened in memory at import and sealed there if a key exists by then.
	CopyOrg = "org"
)

const sealedSchema = `CREATE TABLE IF NOT EXISTS sealed (gateway TEXT NOT NULL, id TEXT NOT NULL, mailbox TEXT NOT NULL, raw BLOB NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('owner','org')), members TEXT NOT NULL DEFAULT 'null', PRIMARY KEY(gateway,id,mailbox), FOREIGN KEY(gateway,id) REFERENCES deliveries(gateway,id) ON DELETE CASCADE);`

// CopyAAD binds a CopyOrg ciphertext to its delivery and mailbox.
func CopyAAD(gateway, id, mailbox string) []byte {
	return []byte("kypost:ingress:1\x00" + gateway + "\x00" + id + "\x00" + mailbox)
}

// OrgOpener opens a CopyOrg copy for owner.
type OrgOpener func(ctx context.Context, owner mailbox.Owner, aad, raw []byte) ([]byte, error)

var orgOpener atomic.Pointer[OrgOpener]

// InstallOrgOpener installs the process's CopyOrg opener, like mailbox.InstallSeal.
func InstallOrgOpener(f OrgOpener) (remove func()) {
	p := &f
	if !orgOpener.CompareAndSwap(nil, p) {
		return func() {}
	}
	return func() { orgOpener.CompareAndSwap(p, nil) }
}

var errNoOpener = errors.New("no org key opener installed; the sealed copy stays in the buffer")

// AcceptSettling commits only the allowed copies. A nil copies map selects the
// single-mode raw spool. The frozen snapshot must still match before dropping.
func (s *Store) AcceptSettling(ctx context.Context, gateway, id, sender string, raw []byte, copies map[string]Copy, expected []Binding, drops map[string]MailBlockScope, verdict ScanVerdict, forwards ...ForwardJob) error {
	return s.AcceptStamped(ctx, gateway, id, sender, raw, raw, copies, expected, drops, verdict, nil, nil, forwards...)
}

// AcceptStamped commits delivery bytes and immutable per-copy receipt bindings together.
func (s *Store) AcceptStamped(ctx context.Context, gateway, id, sender string, raw, clean []byte, copies map[string]Copy, expected []Binding, drops map[string]MailBlockScope, verdict ScanVerdict, headers map[string]string, junk map[string]bool, forwards ...ForwardJob) error {
	localSeal := copies != nil && verdict == ScanClean && gateway == LocalSMTPGateway && s.orgOf == nil && len(forwards) != 0 && len(copies) == 1
	if verdict > ScanSuspect || copies != nil && verdict != ScanUnknown && !localSeal {
		return ErrConflict
	}
	if !identifier(gateway) || !identifier(id) || !address(sender, true) {
		return ErrConflict
	}
	if len(raw) == 0 || int64(len(raw)) > s.limits.MessageBytes {
		return ErrCapacity
	}
	hash := sha256.Sum256(raw)
	digest := hex.EncodeToString(hash[:])
	tx, err := s.admissionTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var oldSender, oldDigest, state string
	err = tx.QueryRowContext(ctx, "SELECT sender,digest,state FROM deliveries WHERE gateway=? AND id=?", gateway, id).Scan(&oldSender, &oldDigest, &state)
	if errors.Is(err, sql.ErrNoRows) {
		t, err := archivedDelivery(ctx, tx, gateway, id)
		if err != nil || !t.matchesSender(sender) || t.digest != digest {
			return ErrConflict
		}
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	if oldSender != sender {
		return ErrConflict
	}
	if state != "staged" {
		if oldDigest != digest {
			return ErrConflict
		}
		return tx.Commit()
	}
	bindings, err := readBindings(ctx, tx, gateway, id)
	if err != nil {
		return err
	}
	bound := map[string]bool{}
	for _, b := range bindings {
		bound[b.Mailbox] = true
	}
	if len(bound) == 0 || expected != nil && !slices.Equal(bindings, expected) {
		return ErrConflict
	}
	for m := range drops {
		if !bound[m] {
			return ErrConflict
		}
		delete(bound, m)
	}
	if copies != nil && len(bound) != len(copies) {
		return ErrConflict
	}
	if len(drops) > 0 {
		if err := settleMailBlocks(ctx, tx, gateway, id, digest, bindings, drops); err != nil {
			return err
		}
	}
	w := acceptance{gateway: gateway, id: id, sender: sender, digest: digest, verdict: verdict, copies: copies}
	for _, b := range bindings {
		if _, dropped := drops[b.Mailbox]; dropped {
			b.Address = blockReplayToken(digest, b.Address)
		}
		w.recipients = append(w.recipients, b.Address)
	}
	slices.Sort(w.recipients)
	var xact string
	if len(bound) == 0 {
		if err := tx.QueryRowContext(ctx, `UPDATE deliveries SET sender=?,digest=? WHERE gateway=? AND id=? RETURNING `+dbbackend.Xact(), blockReplayToken(digest, sender), digest, gateway, id).Scan(&xact); err != nil {
			return err
		}
		if err := archive(ctx, tx, s.postgres, "INSERT", "imported", "gateway=? AND id=? AND state='staged'", gateway, id); err != nil {
			return err
		}
		return s.settleAccept(ctx, tx.Commit(), xact, w)
	}
	err = saveCopyReceipts(ctx, tx, gateway, id, headers, bound, copies != nil, junk)
	if err != nil {
		return err
	}
	if copies == nil {
		size := int64(len(clean))
		if err := s.admitPayload(ctx, tx, size); err != nil {
			return err
		}
		if err := s.admitOrgPayload(ctx, tx, gateway, id, size, nil); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "UPDATE deliveries SET raw=?,digest=?,state='pending',scan_verdict=? WHERE gateway=? AND id=? RETURNING "+dbbackend.Xact(), clean, digest, verdict, gateway, id).Scan(&xact); err != nil {
			return err
		}
		if sender != "" && gateway == LocalSMTPGateway && s.orgOf == nil {
			if err := s.saveOptionalForwards(ctx, tx, gateway, id, bound, verdict, forwards); err != nil {
				return err
			}
		}
		return s.settleAccept(ctx, tx.Commit(), xact, w)
	}
	var size int64
	for m, c := range copies {
		// One copy per bound mailbox, and never the received bytes.
		if !bound[m] || len(c.Raw) == 0 || bytes.Equal(c.Raw, raw) || c.Kind != CopyOwner && c.Kind != CopyOrg {
			return ErrConflict
		}
		if localSeal && (c.Kind != CopyOwner || len(c.Members) != 0 || c.Verdict == nil || !c.Verdict.ForwardClean || c.Verdict.Hosted || c.Verdict.AutoReplyPeriod != "") {
			return ErrConflict
		}
		if !localSeal && c.Verdict != nil && (s.orgOf == nil || !c.Verdict.Hosted || c.Verdict.ForwardClean || c.Verdict.ForwardRedirect != "" || c.Verdict.AutoReplyPeriod != "" && c.Kind != CopyOwner) {
			return ErrConflict
		}
		if c.Kind == CopyOrg && len(c.Members) != 0 {
			return ErrConflict
		}
		if int64(len(c.Raw)) > 2*s.limits.MessageBytes {
			return ErrCapacity
		}
		size += int64(len(c.Raw))
	}
	if err := s.admitPayload(ctx, tx, size); err != nil {
		return err
	}
	if err := s.admitOrgPayload(ctx, tx, gateway, id, 0, copies); err != nil {
		return err
	}
	for m, c := range copies {
		members, err := json.Marshal(c.Members)
		if err != nil {
			return err
		}
		verdictJSON, err := json.Marshal(c.Verdict)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO sealed(gateway,id,mailbox,raw,kind,members,forward_verdict) VALUES(?,?,?,?,?,?,?)", gateway, id, m, c.Raw, c.Kind, string(members), string(verdictJSON)); err != nil {
			return err
		}
	}
	if err := tx.QueryRowContext(ctx, "UPDATE deliveries SET raw=NULL,digest=?,state='pending',scan_verdict=? WHERE gateway=? AND id=? RETURNING "+dbbackend.Xact(), digest, verdict, gateway, id).Scan(&xact); err != nil {
		return err
	}
	if localSeal {
		if err := s.saveOptionalForwards(ctx, tx, gateway, id, bound, verdict, forwards); err != nil {
			return err
		}
	}
	return s.settleAccept(ctx, tx.Commit(), xact, w)
}

// acceptance is what makes a stored delivery this very acceptance. The transaction's number and
// the gateway's ID alone don't: after a failover the new primary can give out the number again,
// to another acceptance under the same ID.
type acceptance struct {
	gateway, id, sender, digest string
	recipients                  []string // a blocked one as its token (settleMailBlocks)
	verdict                     ScanVerdict
	copies                      map[string]Copy
}

// settleAccept is dbbackend.SettleCommit for an acceptance: answered as failed, a stored
// message is sent again, under a new ID, and arrives twice.
func (s *Store) settleAccept(ctx context.Context, err error, xact string, w acceptance) error {
	return dbbackend.SettleCommit(ctx, err, xact, func(ctx context.Context) (bool, error) {
		tx, err := s.db.BeginTx(ctx, nil) // takes the store's lock, as the acceptance did
		if err != nil {
			return false, err
		}
		defer func() { _ = tx.Rollback() }()
		if is, err := dbbackend.Committed(ctx, tx, xact); err != nil || !is {
			return false, err
		}
		return w.stored(ctx, tx)
	})
}

// stored looks for w. While the delivery is held, its copies must be w's too: each is sealed
// anew, so equal bytes are w's own. Once every mailbox has it, sender, bytes and recipients are
// left; equal, the same message reached the same people, and nobody misses it.
func (w acceptance) stored(ctx context.Context, tx *sql.Tx) (bool, error) {
	var state, sender, digest string
	var verdict ScanVerdict
	err := tx.QueryRowContext(ctx, "SELECT state,sender,digest,scan_verdict FROM deliveries WHERE gateway=? AND id=?", w.gateway, w.id).Scan(&state, &sender, &digest, &verdict)
	if errors.Is(err, sql.ErrNoRows) {
		t, err := archivedDelivery(ctx, tx, w.gateway, w.id)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		slices.Sort(t.recipients)
		return err == nil && t.matchesSender(w.sender) && t.digest == w.digest && slices.Equal(t.recipients, w.recipients), err
	}
	if err != nil || state == "staged" || sender != w.sender || digest != w.digest || verdict != w.verdict {
		return false, err
	}
	var recipients string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(string_agg(address,chr(10)),'') FROM (SELECT address FROM bindings WHERE gateway=? AND id=?
	 UNION ALL SELECT recipient FROM mail_block_rcpts WHERE gateway=? AND id=?) AS rcpts`, w.gateway, w.id, w.gateway, w.id).Scan(&recipients); err != nil {
		return false, err
	}
	found := strings.Split(recipients, "\n")
	slices.Sort(found)
	if !slices.Equal(found, w.recipients) {
		return false, nil
	}
	copies, err := readCopies(ctx, tx, w.gateway, w.id)
	return err == nil && maps.EqualFunc(copies, w.copies, func(a, b Copy) bool { return a.Kind == b.Kind && bytes.Equal(a.Raw, b.Raw) }), err
}

func readCopies(ctx context.Context, tx *sql.Tx, gateway, id string) (map[string]Copy, error) {
	rows, err := tx.QueryContext(ctx, "SELECT mailbox,raw,kind,members,forward_verdict FROM sealed WHERE gateway=? AND id=?", gateway, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var copies map[string]Copy
	for rows.Next() {
		var m, members, verdict string
		var c Copy
		if err := rows.Scan(&m, &c.Raw, &c.Kind, &members, &verdict); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(members), &c.Members); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(verdict), &c.Verdict); err != nil {
			return nil, err
		}
		if copies == nil {
			copies = map[string]Copy{}
		}
		copies[m] = c
	}
	return copies, rows.Err()
}

// Size is what mailbox m will store for d (before an import-time seal).
func (d Delivery) Size(m string) int64 {
	if d.Copies != nil {
		return CopySize(d.Copies[m])
	}
	n := len(d.Raw)
	if stamp := d.stamps[m]; stamp.header != "" {
		n += 2 + len(stamp.header)
	}
	return int64(n)
}

// FitsMessage checks the on-disk representation against the appropriate
// bound for an accepted gateway delivery, including receipt and seal overhead.
func (d Delivery) FitsMessage(m string, limit int64) bool {
	if d.stamps[m].id != "" {
		limit = mailbox.StampedCopyLimit(limit)
	}
	return d.Size(m) <= limit
}

// CopySize is what a mailbox stores for c: an owner copy as it is, an org copy as the
// received bytes it opens to.
func CopySize(c Copy) int64 {
	if c.Kind == CopyOrg {
		return int64(len(c.Raw)) - vol.OrgSealOverhead
	}
	return int64(len(c.Raw))
}

// payload is what owner's mailbox imports for d: the received bytes (checked against the
// digest), or an owner copy, presealed, imported byte for byte.
func (d Delivery) payload(ctx context.Context, owner mailbox.Owner) (raw []byte, presealed bool, err error) {
	if d.Copies == nil {
		raw = d.Raw
	} else {
		c, ok := d.Copies[owner.Mailbox]
		switch {
		case !ok:
			return nil, false, ErrConflict
		case c.Kind == CopyOwner:
			return c.Raw, true, nil
		}
		open := orgOpener.Load()
		if open == nil {
			return nil, false, errNoOpener
		}
		if raw, err = (*open)(ctx, owner, CopyAAD(d.Gateway, d.ID, owner.Mailbox), c.Raw); err != nil {
			return nil, false, err
		}
	}
	stamp := d.stamps[owner.Mailbox]
	if stamp.id == "" {
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != d.Digest {
			return nil, false, ErrConflict
		}
		return receipt.Strip(raw), false, nil
	}
	header, clean := stamp.header, raw
	if d.Copies != nil {
		line, rest, ok := bytes.Cut(raw, []byte("\r\n"))
		if !ok {
			return nil, false, ErrConflict
		}
		header, clean = string(line), rest
	}
	if !receipt.ContentMatches(header, stamp.id, clean) {
		return nil, false, ErrConflict
	}
	if stamp.header != "" {
		raw = receipt.Prepend(raw, stamp.header)
	}
	return raw, false, nil
}

// importInto stores owner's copy of d in store under receipt.
func (d Delivery) importInto(ctx context.Context, store *mailbox.Store, r mailbox.Receipt) error {
	r.CopyID = d.stamps[store.Owner().Mailbox].id
	// payload checks the raw legacy copy against this digest before
	// stripping any inbound receipt header. A mailbox committed before that
	// stripping was introduced may still hold the original digest.
	r.CopyDigest = d.Digest
	raw, presealed, err := d.payload(ctx, store.Owner())
	if err != nil {
		return err
	}
	if presealed {
		_, err = store.ImportSealed(ctx, r, raw, d.Digest, d.Copies[store.Owner().Mailbox].Members)
	} else {
		_, err = store.Import(ctx, r, bytes.NewReader(raw))
	}
	return err
}

// migrateSealed adds the sealed table to a SQLite spool from before edge sealing (single
// mode never writes it; the Postgres copy of a spool needs the same tables). A plain read
// skips the writer lock when it exists.
func migrateSealed(db *sql.DB) error {
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('sealed') WHERE name='members'").Scan(&n); err != nil || n == 1 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(sealedSchema); err != nil {
		return err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM pragma_table_info('sealed') WHERE name='members'").Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := tx.Exec("ALTER TABLE sealed ADD COLUMN members TEXT NOT NULL DEFAULT 'null'"); err != nil {
			return err
		}
	}
	return tx.Commit()
}
