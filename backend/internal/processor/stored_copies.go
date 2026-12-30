package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/outboundscan"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// storedCopyBatch bounds one mailbox's pass per tick.
var storedCopyBatch = 25

// storedCopyTries is how many ticks one copy may hold up the ones behind it.
const storedCopyTries = 3

// giveUp counts one more failure of copy id and reports whether it was the last allowed.
func (c *storedCopyCursor) giveUp(id int64) bool {
	if c.Failed != id {
		c.Failed, c.Tries = id, 0
	}
	c.Tries++
	return c.Tries >= storedCopyTries
}

// storedCopySealer is the native mailbox surface the pass needs.
type storedCopySealer interface {
	StoredCopiesAfter(context.Context, int64, int) ([]mailbox.StoredCopy, error)
	GetRawMessage(context.Context, string, int) ([]byte, error)
	KeepsDeletedBodies() bool
	SealStoredCopy(context.Context, []byte) (bool, []byte, func(), error)
	ReplaceStoredCopy(context.Context, string, int64, string, []byte) error
	CopyGranted(context.Context, int64) (bool, error)
	MailSourceIdentity() string
	Scrub(context.Context)
}

// storedCopyCounts is all the log says of a mailbox's own copies: numbers.
type storedCopyCounts struct {
	Readable int `json:"readable,omitempty"` // found readable; those sealed since included
	Sealed   int `json:"sealed,omitempty"`   // sealed by this pass
	Unclear  int `json:"unclear,omitempty"`  // nothing says whose copy it is, or what is encrypted in it
	NoRoom   int `json:"noRoom,omitempty"`   // too large, now or once sealed, or over the quota
	Kept     int `json:"kept,omitempty"`     // left readable: no undo, not to be sealed, or the sealed copy failed its check
	Lost     int `json:"lost,omitempty"`     // its body cannot be read
	Shared   int `json:"shared,omitempty"`   // readable, imported, and members can read it: left alone
}

type storedCopyCursor struct {
	Source string `json:"source"`
	Mode   string `json:"mode"`
	After  int64  `json:"after"`
	// Pending is a copy whose replacement may have committed but whose plaintext residue is
	// not yet confirmed gone.
	Pending int64 `json:"pending,omitempty"`
	// Failed is the copy that failed last for a reason that may be its own, and Tries how often
	// in a row: at storedCopyTries it is counted and passed.
	Failed int64            `json:"failed,omitempty"`
	Tries  int              `json:"tries,omitempty"`
	Counts storedCopyCounts `json:"counts"`
	Logged storedCopyCounts `json:"logged"`
}

// SetStoredCopies sets what the poller does with own copies stored before own copies were
// sealed (config.StoredCopies). Before Start.
func (p *Poller) SetStoredCopies(mode string) { p.storedCopies = mode }

// tickLate reports whether the running tick has used half its interval: work that can wait
// leaves the rest to mail that cannot.
func (p *Poller) tickLate() bool {
	interval := time.Duration(p.currentConfig().Scan.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 90 * time.Second
	}
	began := p.tickBegan.Load()
	return began != 0 && time.Since(time.Unix(0, began)) > interval/2
}

// sealStoredCopies seals the Sent and Drafts copies this mailbox stored readable before own
// copies were sealed, or only counts them: up to storedCopyBatch messages a tick, in ID order,
// from a cursor. Each replacement is compare-and-swap and keeps the original as a deleted
// body. Only an account whose own copies are sealed today is touched. more is true while the
// mailbox has copies this tick did not reach.
func (p *Poller) sealStoredCopies(ctx context.Context, uc userCtx, cache backlogCache) (more bool, err error) {
	mode := p.storedCopies
	mail, ok := uc.mail.(storedCopySealer)
	if !ok || uc.mailbox == "" || mode != config.StoredCopiesCount && mode != config.StoredCopiesOn {
		return false, nil
	}
	if !mail.KeepsDeletedBodies() {
		mode = config.StoredCopiesCount // no undo window, so nothing is replaced
	}
	doc := vol.OpenDocument(filepath.Join(p.userStateDir(uc.id), "stored-copies-"+uc.mailbox+".json"))
	var cur storedCopyCursor
	body, err := doc.Read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err // what it owes must not be forgotten
	}
	if err == nil && json.Unmarshal(body, &cur) != nil {
		cur = storedCopyCursor{}
	}
	if cur.Source != mail.MailSourceIdentity() {
		// Another mailbox's numbers. What it owed (Pending) was in a cache and a state store
		// bound to it, which refuse this one; dropped here it would hit other messages.
		cur = storedCopyCursor{Source: mail.MailSourceIdentity(), Mode: mode}
	}
	save := func() error {
		data, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		return doc.Write(data)
	}
	if cur.Pending != 0 { // as sealBacklog: owed by a pass that stopped, whatever has changed since
		done, err := storedCopySealed(ctx, mail, cur.Pending)
		if err != nil {
			return false, err
		}
		if done {
			if err := p.dropPlaintextResidue(uc, cache, cur.Pending); err != nil {
				return false, err
			}
		}
		cur.Pending = 0
		if err := save(); err != nil {
			return false, err
		}
	}
	u, err := p.users.Get(uc.id)
	if err != nil {
		return false, err
	}
	if OwnCopyKey(u) != nil {
		return false, nil // no end-to-end encryption, or no usable key now
	}
	if cur.Mode != mode { // only now: what a pass in the other mode owed is done
		cur = storedCopyCursor{Source: cur.Source, Mode: mode}
	}
	refs, err := mail.StoredCopiesAfter(ctx, cur.After, storedCopyBatch)
	if err != nil {
		return false, err
	}
	// None left still ends the pass below: the batch before may have been the last, and full.
	before, cleared := cur, false
	more = len(refs) == storedCopyBatch
	finish := func() error {
		if cleared {
			mail.Scrub(ctx)
		}
		if !more && cur.Counts != cur.Logged {
			c := cur.Counts
			cur.Logged = c
			p.log.Info("own copies stored readable", "user_id", uc.id, "mode", mode, "undo", strconv.FormatBool(mail.KeepsDeletedBodies()),
				"readable", strconv.Itoa(c.Readable), "sealed", strconv.Itoa(c.Sealed), "unclear", strconv.Itoa(c.Unclear), "no_room", strconv.Itoa(c.NoRoom),
				"kept", strconv.Itoa(c.Kept), "lost", strconv.Itoa(c.Lost), "shared", strconv.Itoa(c.Shared))
		}
		if cur == before {
			return nil
		}
		return save()
	}
	// Only an error that can go away by itself may end the pass before the cursor moves on:
	// anything about the one message is counted, or it would hold up every later copy.
	for _, ref := range refs {
		if ctx.Err() != nil || p.tickLate() {
			more = true
			break
		}
		if ref.Origin != "" && !ref.Own() {
			cur.After = ref.ID // a notice KyPost wrote, or mail imported into another folder
			continue
		}
		ref, raw, err := readStoredCopy(ctx, mail, ref)
		if errors.Is(err, errCopyGone) {
			cur.After = ref.ID
			continue
		}
		if errors.Is(err, imapadapter.ErrMessageNotFound) { // live, and not there
			if !cur.giveUp(ref.ID) {
				more = true
				break
			}
			err = imapadapter.ErrBodyLost
		}
		if errors.Is(err, mailmsg.ErrMessageTooLarge) { // the limit was lowered since
			cur.Counts.NoRoom++
			cur.After = ref.ID
			continue
		}
		if errors.Is(err, imapadapter.ErrBodyLost) {
			cur.Counts.Lost++
			cur.After = ref.ID
			continue
		}
		if err != nil {
			return more, errors.Join(err, finish())
		}
		if outboundscan.EndToEndEncrypted(raw) {
			cur.After = ref.ID
			continue
		}
		unclear := ref.Origin == ""
		if !unclear {
			if unclear, err = claimsEncrypted(ctx, raw); err != nil {
				return more, errors.Join(err, finish())
			}
		}
		if unclear {
			cur.Counts.Unclear++
			cur.After = ref.ID
			continue
		}
		if ref.Imported { // only an import could be granted to a shared mailbox's members
			shared, err := mail.CopyGranted(ctx, ref.ID)
			if err != nil {
				return more, errors.Join(err, finish())
			}
			if shared {
				cur.Counts.Shared++
				cur.After = ref.ID
				continue
			}
		}
		if mode == config.StoredCopiesCount {
			cur.Counts.Readable++
			cur.After = ref.ID
			continue
		}
		if !cleared {
			if err := cache.OmitBodies(); err != nil {
				return more, errors.Join(err, finish())
			}
			cleared = true
		}
		// Owed before the replacement can commit, so a crash after it still cleans up.
		cur.Pending = ref.ID
		if err := save(); err != nil {
			return more, err
		}
		outcome, err := p.sealStoredCopy(ctx, uc, mail, ref, raw, u.PGPFingerprint)
		if kind := sealFailure(err); kind != "" {
			if !cur.giveUp(ref.ID) {
				return true, finish()
			}
			// The kind of failure only: the error can quote the message.
			p.log.Error("a stored copy stays readable: it could not be sealed", "user_id", uc.id, "reason", kind, "attempts", strconv.Itoa(cur.Tries))
			outcome, err = copyKept, nil
		}
		switch outcome {
		case copyRetry:
			if errors.Is(err, errKeyChanged) {
				err = nil // the next tick goes on, with the new key
			}
			more = err == nil // or moved, deleted or edited under us: next tick
			return more, errors.Join(err, finish())
		case copySealed:
			if err := p.dropPlaintextResidue(uc, cache, ref.ID); err != nil {
				return more, err
			}
			cur.Counts.Sealed++
		case copyNoRoom:
			cur.Counts.NoRoom++
		case copyKept:
			cur.Counts.Kept++
		}
		cur.Counts.Readable++
		cur.Pending, cur.After = 0, ref.ID
	}
	return more, finish()
}

type copyOutcome int

const (
	copyRetry copyOutcome = iota
	copySealed
	copyNoRoom
	copyKept
)

var errKeyChanged = errors.New("the account's key changed since sealing began")

// sealFailure names a failure to encrypt one copy, "" for every other error. Encrypting is
// computation over the message, the key and the clock: it waits for nothing, so an outage never
// looks like this. But the cause need not be the message: a key can run out between the check
// and its use. So it is tried again before the copy is passed.
func sealFailure(err error) string {
	switch {
	case errors.Is(err, mailbox.ErrSealedSize):
		return "size"
	case errors.Is(err, errSealFailed) && errors.Is(err, pgpmail.ErrWeakRSAKey):
		return "weak_key"
	case errors.Is(err, errSealFailed):
		return "encrypt"
	}
	return ""
}

// errCopyGone is a copy deleted since it was listed.
var errCopyGone = errors.New("the stored copy is gone")

// readStoredCopy reads ref's message where it is now: it may have been moved since it was
// listed, also more than once. ErrMessageNotFound means live and still not found.
func readStoredCopy(ctx context.Context, mail storedCopySealer, ref mailbox.StoredCopy) (mailbox.StoredCopy, []byte, error) {
	for try := 0; ; try++ {
		raw, err := mail.GetRawMessage(ctx, ref.Folder, int(ref.ID))
		if !errors.Is(err, imapadapter.ErrMessageNotFound) || try == 2 {
			return ref, raw, err
		}
		now, err := mail.StoredCopiesAfter(ctx, ref.ID-1, 1)
		if err != nil {
			return ref, nil, err
		}
		if len(now) == 0 || now[0].ID != ref.ID {
			return ref, nil, errCopyGone
		}
		ref = now[0]
	}
}

// sealStoredCopy seals and replaces one own copy, under one hold of the owner's key that ends
// after the commit. The sealed copy is checked as far as the server can before anything is
// replaced: it parses as encrypted mail, is addressed to the owner's key and has a plausible size.
func (p *Poller) sealStoredCopy(ctx context.Context, uc userCtx, mail storedCopySealer, ref mailbox.StoredCopy, raw []byte, key string) (copyOutcome, error) {
	sealed, out, release, err := mail.SealStoredCopy(ctx, raw)
	if err != nil {
		return copyRetry, err
	}
	defer release()
	if !sealed {
		return copyRetry, nil // no longer an account whose copies are sealed
	}
	u, err := p.users.Get(uc.id) // held, so this is the key it was sealed to
	if err != nil {
		return copyRetry, err
	}
	if u.PGPFingerprint != key {
		return copyRetry, errKeyChanged
	}
	if !p.sealedToOwner(uc, u, out) {
		p.log.Error("a stored copy stays readable: its sealed copy failed the check", "user_id", uc.id)
		return copyKept, nil
	}
	sum := sha256.Sum256(raw)
	switch err := mail.ReplaceStoredCopy(ctx, ref.Folder, ref.ID, hex.EncodeToString(sum[:]), out); {
	case err == nil:
		return copySealed, nil
	case errors.Is(err, mailbox.ErrOriginalNotKept):
		return copyKept, nil
	case errors.Is(err, mailmsg.ErrMessageTooLarge), errors.Is(err, mailbox.ErrCapacity):
		return copyNoRoom, nil
	case errors.Is(err, imapadapter.ErrCASMismatch), errors.Is(err, imapadapter.ErrMessageNotFound):
		return copyRetry, nil
	default:
		return copyRetry, err
	}
}

func (p *Poller) sealedToOwner(uc userCtx, u users.User, out []byte) bool {
	if !imapadapter.PGPEncrypted(out) {
		return false
	}
	if pgpmail.AddressedTo(out, u.PGPPublicKey) {
		return true
	}
	preferred, err := IncomingPublicKey(context.Background(), u, func(context.Context) (*state.Store, error) { return uc.primary, nil })
	return err == nil && pgpmail.AddressedTo(out, preferred)
}

// claimsEncrypted reports whether raw, which is not plainly end-to-end encrypted mail, says it
// is encrypted, has an armoured message in its text, or can't be read as mail at all. Such a
// copy may hold readable text beside a broken encrypted part, and sealing it again could make
// it unreadable to every app. The only error is that ctx ended.
func claimsEncrypted(ctx context.Context, raw []byte) (bool, error) {
	turn, err := mailbox.ParseTurn(ctx, len(raw))
	if err != nil {
		return false, err
	}
	defer turn()
	parsed, err := imapadapter.ParseRawContent(raw)
	if err != nil || parsed.Content.PGPEncrypted {
		return true, nil
	}
	if armor := "-----BEGIN PGP MESSAGE-----"; strings.Contains(parsed.Text, armor) || strings.Contains(parsed.HTML, armor) {
		return true, nil
	}
	mediaType, _, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	return err != nil && parsed.Header.Get("Content-Type") != "" || mediaType == "multipart/encrypted", nil
}

// storedCopySealed reports whether id is stored encrypted, or gone, or can no longer tell:
// clearing up after a replacement that never was does no harm.
func storedCopySealed(ctx context.Context, mail storedCopySealer, id int64) (bool, error) {
	refs, err := mail.StoredCopiesAfter(ctx, id-1, 1)
	if err != nil {
		return false, err
	}
	if len(refs) == 0 || refs[0].ID != id {
		return true, nil
	}
	raw, err := mail.GetRawMessage(ctx, refs[0].Folder, int(id))
	if errors.Is(err, imapadapter.ErrMessageNotFound) || errors.Is(err, imapadapter.ErrBodyLost) || errors.Is(err, mailmsg.ErrMessageTooLarge) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return imapadapter.PGPEncrypted(raw), nil
}
