package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"sync/atomic"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend/pgdialect"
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
	spilled io.ReaderAt // holds the bytes instead of Raw, from at on
	at      int64
	size    int64  // of the stored or spilled raw, read with it or not
	Kind    string // CopyOwner or CopyOrg
	Members []string
	Verdict *mailbox.Verdict
	// Calendar is what the copy brings for its owner's calendar, stored with it or not at all.
	Calendar *CalendarPart
	// CalendarLooked is what the stored copy says about CalendarPart.Looked.
	CalendarLooked bool
}

// Spill moves c's bytes to the end of file, from where AcceptStamped reads them when it stores c.
// After an error c still has its bytes.
func (c *Copy) Spill(file *os.File) error {
	at, err := spill(file, c.Raw)
	if err != nil {
		return err
	}
	c.spilled, c.at, c.size, c.Raw = file, at, int64(len(c.Raw)), nil
	return nil
}

func spill(file *os.File, b []byte) (at int64, err error) {
	if at, err = file.Seek(0, io.SeekEnd); err != nil {
		return 0, err
	}
	if _, err := file.Write(b); err != nil {
		_ = file.Truncate(at)
		return 0, err
	}
	return at, nil
}

func (c Copy) length() int64 {
	if c.spilled != nil {
		return c.size
	}
	return int64(len(c.Raw))
}

func (c Copy) bytes() ([]byte, error) {
	if c.spilled == nil {
		return c.Raw, nil
	}
	raw := make([]byte, c.size)
	_, err := io.ReadFull(io.NewSectionReader(c.spilled, c.at, c.size), raw)
	return raw, err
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
	tx, err := s.admissionTx(pgdialect.Settled(ctx)) // told "later", the sender sends it again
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
	if len(bound) == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET sender=?,digest=? WHERE gateway=? AND id=?`, blockReplayToken(digest, sender), digest, gateway, id); err != nil {
			return err
		}
		if err := archive(ctx, tx, s.postgres, "INSERT", "imported", "gateway=? AND id=? AND state='staged'", gateway, id); err != nil {
			return err
		}
		return tx.Commit()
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
		if _, err := tx.ExecContext(ctx, "UPDATE deliveries SET raw=?,digest=?,state='pending',scan_verdict=? WHERE gateway=? AND id=?", clean, digest, verdict, gateway, id); err != nil {
			return err
		}
		if sender != "" && gateway == LocalSMTPGateway && s.orgOf == nil {
			if err := s.saveOptionalForwards(ctx, tx, gateway, id, bound, verdict, forwards); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	var size int64
	for m, c := range copies {
		// One copy per bound mailbox, and never the received bytes.
		if !bound[m] || c.length() == 0 || c.Kind != CopyOwner && c.Kind != CopyOrg {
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
		if c.length() > 2*s.limits.MessageBytes {
			return ErrCapacity
		}
		size += c.length()
	}
	if err := s.admitPayload(ctx, tx, size); err != nil {
		return err
	}
	if err := s.admitOrgPayload(ctx, tx, gateway, id, 0, copies); err != nil {
		return err
	}
	for m, c := range copies {
		stored, err := c.bytes() // one at a time
		if err != nil {
			return err
		}
		if bytes.Equal(stored, raw) {
			return ErrConflict
		}
		members, err := json.Marshal(c.Members)
		if err != nil {
			return err
		}
		verdictJSON, err := json.Marshal(c.Verdict)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO sealed(gateway,id,mailbox,raw,kind,members,forward_verdict) VALUES(?,?,?,?,?,?,?)", gateway, id, m, stored, c.Kind, string(members), string(verdictJSON)); err != nil {
			return err
		}
		if c.Calendar != nil {
			if s.orgOf == nil || c.Calendar.Owner != m {
				return ErrConflict
			}
			if err := s.saveCalendarPart(ctx, tx, gateway, id, c.Calendar); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE deliveries SET raw=NULL,digest=?,state='pending',scan_verdict=? WHERE gateway=? AND id=?", digest, verdict, gateway, id); err != nil {
		return err
	}
	if localSeal {
		if err := s.saveOptionalForwards(ctx, tx, gateway, id, bound, verdict, forwards); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// readCopies reads every sealed copy, or the bytes of only the mailbox named: the others are
// there without theirs.
func readCopies(ctx context.Context, tx *sql.Tx, gateway, id string, only ...string) (map[string]Copy, error) {
	raw, args := "raw", []any{gateway, id}
	if len(only) == 1 {
		raw, args = "CASE WHEN mailbox=? THEN raw ELSE NULL END", []any{only[0], gateway, id}
	}
	rows, err := tx.QueryContext(ctx, "SELECT mailbox,"+raw+",COALESCE(length(raw),0),kind,members,forward_verdict,calendar_looked FROM sealed WHERE gateway=? AND id=?", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var copies map[string]Copy
	for rows.Next() {
		var m, members, verdict string
		var c Copy
		var looked int
		if err := rows.Scan(&m, &c.Raw, &c.size, &c.Kind, &members, &verdict, &looked); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(members), &c.Members); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(verdict), &c.Verdict); err != nil {
			return nil, err
		}
		c.CalendarLooked = looked != 0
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
		return c.length() - vol.OrgSealOverhead
	}
	return c.length()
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
	r.CalendarLooked = d.Copies[store.Owner().Mailbox].CalendarLooked
	raw, presealed, err := d.payload(ctx, store.Owner())
	if err != nil {
		return err
	}
	if presealed {
		_, err = store.ImportSealed(ctx, r, raw, d.Digest, d.Copies[store.Owner().Mailbox].Members)
	} else {
		if n := mailbox.ManyLines(raw); n > 0 {
			done, err := mailbox.ImportingNow(ctx, store.Owner(), n)
			if err != nil {
				return err // it stays here for the next pass
			}
			defer done()
		}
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
