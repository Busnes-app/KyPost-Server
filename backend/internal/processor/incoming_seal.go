package processor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// IncomingPublicKey is the key new incoming mail for u is encrypted to: the v6 key only
// once every enrolled device can read v6 (PQC v6 design), the v4 key until then.
func IncomingPublicKey(ctx context.Context, u users.User, devices func(context.Context) (*state.Store, error)) (string, error) {
	if u.PGPPublicKeyV6 != "" && u.PGPKeyring != nil && u.PGPKeyring.Version == 2 && pgpmail.EncryptsNow(u.PGPPublicKeyV6) {
		st, err := devices(ctx)
		if err != nil {
			return "", err
		}
		ready, err := st.PGPV6ReadyContext(ctx, u.PGPKeyring.MaterialGeneration, u.PGPFingerprint, u.OrgID != "")
		if err != nil {
			return "", err
		}
		if ready {
			return u.PGPPublicKeyV6, nil
		}
	}
	return u.PGPPublicKey, nil
}

// errNoIncomingKey: u has no key mail can be encrypted to (none, expired, revoked, weak
// RSA). Its mail is kept as received until the backlog sweep seals it.
var errNoIncomingKey = errors.New("no usable key to encrypt incoming mail to")

// errSealFailed: a usable key was there, and this message could not be encrypted to it.
var errSealFailed = errors.New("incoming encryption failed; mail not stored, check the PGP key")

// sealError is errSealFailed with its cause, which its text leaves out: it can quote the
// message.
type sealError struct{ cause error }

func (e sealError) Error() string   { return errSealFailed.Error() }
func (e sealError) Unwrap() []error { return []error{errSealFailed, e.cause} }

// sealTo returns raw encrypted to u's incoming key and every member's, or nil when raw is
// already PGP-encrypted and stays as it is. With no usable key among them it is
// errNoIncomingKey. One OpenPGP message cannot mix key versions: when the preferred keys
// differ, each recipient uses whichever of its keys has the version of the first
// recipient's stored key (the owner's, when the owner can read), and a member with neither
// is left out, so no member's key can block the others' mail.
func sealTo(ctx context.Context, u users.User, raw []byte, devices func(id string) func(context.Context) (*state.Store, error), members []users.User) ([]byte, []string, error) {
	if mailbox.IsOwnCopy(ctx) {
		// What the account wrote is for the account: without its own key nobody
		// else's stands in, or it would hold a copy it can never read. Members are
		// added to its key, never instead of it. An encrypted copy needs no key.
		if imapadapter.PGPEncrypted(raw) {
			return nil, nil, nil
		}
		if OwnCopyKey(u) != nil {
			return nil, nil, errNoIncomingKey
		}
	}
	// A shared mailbox gets mail for its members while its owner is disabled. It is sealed to
	// the owner too: they find it when they are back, and it never rests unencrypted because
	// no member has a key yet.
	recipients := members
	if incomingKeyUsable(u) == nil && (len(members) == 0 || pgpmail.EncryptsStrongly(u.PGPPublicKey)) {
		recipients = append([]users.User{u}, members...)
	}
	if len(recipients) == 0 {
		return nil, nil, errNoIncomingKey
	}
	if imapadapter.PGPEncrypted(raw) {
		return nil, nil, nil
	}
	keys := make([]string, 0, len(recipients))
	var granted []string
	add := func(r users.User, key string) {
		keys = append(keys, key)
		if r.ID != u.ID {
			granted = append(granted, r.ID)
		}
	}
	versions := map[int]bool{}
	for _, r := range recipients {
		// Mail that arrives is sealed under a fence the cell's sends share.
		read, end := sso.HeldRead(ctx)
		key, err := IncomingPublicKey(read, r, devices(r.ID))
		end()
		if err != nil {
			return nil, nil, err
		}
		if len(recipients) > 1 && !pgpmail.EncryptsStrongly(key) {
			key = r.PGPPublicKey // every recipient's stored key encrypts (checked above)
		}
		add(r, key)
		versions[pgpmail.KeyVersion(key)] = true
	}
	if len(versions) > 1 {
		want := pgpmail.KeyVersion(recipients[0].PGPPublicKey)
		preferred := keys
		keys, granted = nil, nil
		for i, r := range recipients {
			switch {
			case pgpmail.KeyVersion(preferred[i]) == want:
				add(r, preferred[i])
			case pgpmail.KeyVersion(r.PGPPublicKey) == want:
				add(r, r.PGPPublicKey)
			}
		}
	}
	encrypt := pgpmail.EncryptStoredMIME
	switch {
	case mailbox.IsArrivalSeal(ctx):
		encrypt = pgpmail.EncryptArrivalMIME
	case mailbox.IsOwnCopy(ctx):
		encrypt = pgpmail.EncryptOwnCopyMIME
	}
	sealed, err := encrypt(raw, keys[0], keys[1:]...)
	if errors.Is(err, pgpmail.ErrWeakRSAKey) && len(keys) == 1 {
		return nil, nil, errNoIncomingKey
	}
	if err != nil {
		return nil, nil, sealError{err}
	}
	return sealed, granted, nil
}

// IncomingSeal is the mailbox seal every mailbox-writing process installs (E2E_PGP.md,
// "Incoming mail encryption"): mail for an account with a usable key is encrypted to it
// before it is stored. global holds the admin policy; off stores mail as received. The
// owner's key is read under its incoming key hold, which the store keeps until the commit.
// members lists a shared mailbox's members besides its owner (multi mode; nil otherwise):
// the mail is encrypted to every member with a usable key as well (shared-mailbox fan-out).
func IncomingSeal(accounts *users.Store, stateDir string, global *state.Store, members func(ctx context.Context, mailbox string) ([]string, error)) mailbox.Seal {
	life := sso.NewLifecycleStore(accounts.ConfigDir())
	return func(ctx context.Context, owner mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		// The policy is about received mail; an own copy is sealed regardless.
		if global != nil && !mailbox.IsOwnCopy(ctx) {
			read, end := sso.HeldRead(ctx)
			off := global.IncomingEncryptionOffContext(read)
			end()
			if off {
				return raw, nil, func() {}, nil
			}
		}
		// Inside the users fence the owner comes from its snapshot: calling the Store
		// there deadlocks. An unreadable owner refuses: the mail stays in the buffer.
		u, ok := users.MailboxOwner(ctx, owner.Mailbox)
		if !ok || u.ID == owner.Mailbox && u.SSOSub != owner.Subject {
			var err error
			if u, err = mailboxOwner(ctx, accounts, life, owner); err != nil {
				return nil, nil, nil, fmt.Errorf("incoming encryption cannot read the mailbox owner: %w", err)
			}
		}
		// Members first, each under its own short hold, before the owner's hold is taken: a
		// delivery never waits for a hold while it keeps one, so concurrent deliveries
		// cannot fill the hold pool with owner holds and wait on each other.
		var shared []users.User
		if members != nil {
			var err error
			if shared, err = memberKeys(ctx, accounts, u, owner.Mailbox, members); err != nil {
				return nil, nil, nil, err
			}
		}
		// The lookup above only names the account; its key is read under the hold.
		u, release, err := accounts.HoldIncomingKey(ctx, u.ID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("incoming encryption cannot hold the owner's key: %w", err)
		}
		var opened []*state.Store
		devices := func(id string) func(context.Context) (*state.Store, error) {
			return func(ctx context.Context) (*state.Store, error) {
				st, err := state.OpenReadOnly(config.UserDir(stateDir, id), ctx)
				if st != nil {
					opened = append(opened, st)
				}
				return st, err
			}
		}
		sealed, granted, err := sealTo(ctx, u, raw, devices, shared)
		for _, st := range opened {
			_ = st.Close()
		}
		// An end-to-end encrypted account without a usable key keeps no readable
		// own copy: refused, so nothing is stored. A keyless account's is kept as is.
		if sealed == nil && errors.Is(err, errNoIncomingKey) && mailbox.IsOwnCopy(ctx) && u.PGPProtection() == users.PGPProtectionClient {
			release()
			return nil, nil, nil, mailbox.ErrOwnCopyUnsealable
		}
		if sealed == nil && (err == nil || errors.Is(err, errNoIncomingKey)) {
			return raw, nil, release, nil
		}
		if err != nil {
			release()
			return nil, nil, nil, err
		}
		return sealed, granted, release, nil
	}
}

// mailboxOwner is the account that owns the mailbox now. owner names its founder, whom its
// storage stays bound to: of an extra mailbox that has passed on, somebody else.
func mailboxOwner(ctx context.Context, accounts *users.Store, life *sso.LifecycleStore, owner mailbox.Owner) (users.User, error) {
	if u, err := accounts.GetBySSOSubIssuer(owner.Issuer, owner.Subject); err == nil && u.ID == owner.Mailbox {
		return u, nil
	}
	id, err := life.NativeMailboxUser(ctx, owner.Mailbox)
	if err != nil {
		return users.User{}, err
	}
	if id == "" { // no ledger mailbox: an unpublished or test one
		return accounts.GetBySSOSubIssuer(owner.Issuer, owner.Subject)
	}
	return accounts.Get(id)
}

// memberKeys reads the shared mailbox's members as they are under each one's own incoming
// key hold, taken and ended in turn before the owner's, so a delivery holds one key at a
// time while it waits (the hold pool is 32 sessions in table mode). Like an edge copy, the
// message is pinned to the keys read here. A deleted member, one of another org or one
// without a key that encrypts (its v4 key, the mixed-version fallback, must) is left out:
// they read nothing new until they have one and a member re-grants it.
func memberKeys(ctx context.Context, accounts *users.Store, owner users.User, mailboxID string, members func(context.Context, string) ([]string, error)) ([]users.User, error) {
	ids, err := members(ctx, mailboxID)
	if err != nil {
		return nil, fmt.Errorf("incoming encryption cannot read the mailbox members: %w", err)
	}
	var out []users.User
	for _, id := range ids {
		if id == owner.ID {
			continue
		}
		m, release, err := accounts.HoldIncomingKey(ctx, id)
		if errors.Is(err, users.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("incoming encryption cannot hold a member's key: %w", err)
		}
		release()
		if m.OrgID == owner.OrgID && usableIncomingKey(m) == nil && pgpmail.EncryptsStrongly(m.PGPPublicKey) {
			out = append(out, m)
		}
	}
	return out, nil
}

// backlogBatch bounds one tick's sweep. ponytail: a fixed count, not bytes; a backlog of
// large mail takes longer per tick, never more memory than one message at a time.
var backlogBatch = 100

// backlogSealer is the native mailbox surface the sweep needs.
type backlogSealer interface {
	MessagesAfter(context.Context, int64, int) ([]mailbox.Ref, error)
	GetRawMessage(context.Context, string, int) ([]byte, error)
	ReplaceRawMessageCAS(context.Context, string, int, string, []byte) (int, error)
	LostMessages(context.Context) ([]int64, error)
	MailSourceIdentity() string
	Scrub(context.Context)
}

// backlogCache is the mail cache surface the sweep scrubs.
type backlogCache interface {
	OmitBodies() error
	PinSealed(uid int, subject string) error
	Remove(mailbox string, uid int) error
}

type backlogCursor struct {
	Source string `json:"source"`
	After  int64  `json:"after"`
	// Pending is a message whose replacement may have committed but whose plaintext
	// residue (cache, decisions, notifications) is not yet confirmed gone.
	Pending int64 `json:"pending,omitempty"`
	// Lost are messages stepped over because their body counts as lost. One whose body is
	// back is encrypted then (returned).
	Lost []int64 `json:"lost,omitempty"`
}

// sealBacklog encrypts mail a native mailbox holds in plaintext (received while its
// owner had no usable key) once the owner has one: up to backlogBatch messages a tick,
// in ID order, resuming from a cursor bound to the mailbox's source. Idempotent: mail
// already encrypted is skipped, and each replacement is compare-and-swap on the bytes.
// A message whose body is lost is stepped over and remembered; any other failure stops it.
func (p *Poller) sealBacklog(ctx context.Context, uc userCtx, cache backlogCache) (passResult, error) {
	mail, ok := uc.mail.(backlogSealer)
	if !ok || uc.mailbox == "" || (p.globalStore != nil && p.globalStore.IncomingEncryptionOff()) {
		return passClean, nil
	}
	// The key is read under this sweep's own hold, kept through every commit below: the
	// key cannot be deleted or replaced while mail is being encrypted to it, however many
	// of the owner's mailboxes are swept at once.
	u, release, err := p.users.HoldIncomingKey(ctx, uc.id)
	if err != nil {
		return passFailed, err
	}
	defer release()
	if usableIncomingKey(u) != nil || u.IncomingEncryptionPending {
		return passClean, nil // no key, or a replacement job holds it: next tick
	}
	doc := vol.OpenDocument(filepath.Join(p.userStateDir(uc.id), "sealed-backlog-"+uc.mailbox+".json"))
	var cur backlogCursor
	if body, err := doc.Read(); err == nil {
		if json.Unmarshal(body, &cur) != nil {
			cur = backlogCursor{}
		}
	}
	// A recreated or restored mailbox is a new ID space: start over (sealed mail is skipped).
	// Checked first: a reused ID must never send another message's residue to cleanup.
	if cur.Source != mail.MailSourceIdentity() {
		cur = backlogCursor{Source: mail.MailSourceIdentity()}
	}
	// Cleanup a stopped or failed tick left owed, before the loop: the message is
	// already sealed, so the loop below would skip it. A replacement that failed before
	// its commit left it plaintext: its residue is kept, and the loop retries it.
	if cur.Pending != 0 {
		committed, err := replaced(ctx, mail, cur.Pending)
		if err != nil {
			return passFailed, err
		}
		if committed {
			if err := p.dropPlaintextResidue(uc, cache, cur.Pending); err != nil {
				return passFailed, err
			}
		}
		cur.Pending = 0
		if err := saveBacklog(doc, cur); err != nil {
			return passFailed, err
		}
	}
	// One batch for both: half for those that are back, so neither keeps the other waiting.
	back, err := returned(ctx, mail, cur.Lost, backlogBatch/2)
	if err != nil {
		return passFailed, err
	}
	refs, err := mail.MessagesAfter(ctx, cur.After, backlogBatch-len(back))
	if err != nil {
		return passFailed, err
	}
	refs = append(back, refs...)
	// What is left for a later pass. Lost messages are not: a mailbox may keep them for good,
	// and one whose body is back makes its mailbox due again (mailbox.LostBodies).
	before := cur
	left := func() passResult {
		switch {
		case cur.After > before.After || len(cur.Lost) < len(before.Lost):
			return passMore
		case len(refs) > 0:
			return passWaiting
		}
		return passClean
	}
	if len(refs) == 0 {
		return left(), nil
	}
	devices := func(string) func(context.Context) (*state.Store, error) {
		return func(context.Context) (*state.Store, error) { return uc.primary, nil }
	}
	cleared := false
	for _, ref := range refs {
		raw, err := mail.GetRawMessage(ctx, ref.Folder, int(ref.ID))
		if errors.Is(err, imapadapter.ErrMessageNotFound) {
			// Moved (same ID, new folder) or deleted since listed: keep the cursor so the
			// next tick re-lists it; a deleted one is simply not listed again.
			break
		}
		if errors.Is(err, imapadapter.ErrBodyLost) {
			p.log.Error("stored message is lost, so it was not encrypted; that happens when its content is back", "user_id", uc.id, "message_id", fmt.Sprint(ref.ID))
			cur.After = max(cur.After, ref.ID)
			if !slices.Contains(cur.Lost, ref.ID) {
				cur.Lost = append(cur.Lost, ref.ID)
			}
			continue
		}
		if err != nil {
			return passFailed, err
		}
		sealed, _, err := sealTo(ctx, u, raw, devices, nil)
		if errors.Is(err, errNoIncomingKey) {
			break // resume when there is a usable key
		}
		if err != nil {
			return passFailed, err
		}
		if sealed != nil {
			if !cleared {
				if err := cache.OmitBodies(); err != nil {
					return passFailed, err
				}
				cleared = true
			}
			// Owed before the replacement can commit, so a crash after it still cleans up.
			cur.Pending = ref.ID
			if err := saveBacklog(doc, cur); err != nil {
				return passFailed, err
			}
			sum := sha256.Sum256(raw)
			_, err = mail.ReplaceRawMessageCAS(ctx, ref.Folder, int(ref.ID), hex.EncodeToString(sum[:]), sealed)
			switch {
			case errors.Is(err, mailmsg.ErrMessageTooLarge):
				// Never silent: the one case that stays plaintext, logged per message.
				p.log.Error("stored message too large to encrypt within the mailbox limit; it stays as received", "user_id", uc.id, "message_id", fmt.Sprint(ref.ID))
			case errors.Is(err, imapadapter.ErrCASMismatch), errors.Is(err, imapadapter.ErrMessageNotFound):
				return passWaiting, saveBacklog(doc, cur) // changed under us: retry it next tick
			case err != nil:
				return passFailed, err
			default:
				if err := p.dropPlaintextResidue(uc, cache, ref.ID); err != nil {
					return passFailed, err
				}
			}
			cur.Pending = 0
		}
		cur.After = max(cur.After, ref.ID)
		cur.Lost = slices.DeleteFunc(cur.Lost, func(id int64) bool { return id == ref.ID })
	}
	if cleared {
		mail.Scrub(ctx)
	}
	return left(), saveBacklog(doc, cur)
}

// returned lists up to limit messages of lost whose body no longer counts as lost. A
// deleted one stays in lost and is not listed.
//
// ponytail: a deleted one costs a one-row read each tick; drop it from the cursor if a
// mailbox ever loses many.
func returned(ctx context.Context, mail backlogSealer, lost []int64, limit int) (out []mailbox.Ref, err error) {
	if len(lost) == 0 {
		return nil, nil
	}
	still, err := mail.LostMessages(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range lost {
		if slices.Contains(still, id) || len(out) == limit {
			continue
		}
		refs, err := mail.MessagesAfter(ctx, id-1, 1)
		if err != nil {
			return nil, err
		}
		if len(refs) == 1 && refs[0].ID == id {
			out = append(out, refs[0])
		}
	}
	return out, nil
}

// replaced reports whether pending message id's replacement committed: it is stored
// encrypted, or gone (its residue then names nothing readable). A lost body no longer says,
// so its residue goes too: only a cached plaintext subject is at stake.
func replaced(ctx context.Context, mail backlogSealer, id int64) (bool, error) {
	refs, err := mail.MessagesAfter(ctx, id-1, 1)
	if err != nil {
		return false, err
	}
	if len(refs) == 0 || refs[0].ID != id {
		return true, nil
	}
	raw, err := mail.GetRawMessage(ctx, refs[0].Folder, int(id))
	if errors.Is(err, imapadapter.ErrMessageNotFound) || errors.Is(err, imapadapter.ErrBodyLost) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return imapadapter.PGPEncrypted(raw), nil
}

// dropPlaintextResidue removes what still names a now-sealed message in plaintext: its
// cached entry in any folder's window (the next sync re-adds it from the sealed row; a
// stale sync's write keeps only the sealed subject),
// the subject in its decision history, and a content-preview pull notification.
func (p *Poller) dropPlaintextResidue(uc userCtx, cache backlogCache, id int64) error {
	// Pinned first: a sync that read the overview before the seal may still write it.
	if err := cache.PinSealed(int(id), pgpmail.OuterPlaceholderSubject); err != nil {
		return err
	}
	if err := cache.Remove("", int(id)); err != nil {
		return err
	}
	msgID := strconv.FormatInt(id, 10)
	if err := uc.store.RedactDecisionSubjects(msgID); err != nil {
		return err
	}
	ref := imapadapter.MessageReference(uc.mail, msgID)
	if ref == "" {
		return nil
	}
	title, body := buildNativeNotificationText(imapadapter.Message{}, false)
	return uc.primaryStore().RedactPullNotifications(ref, title, body)
}

func saveBacklog(doc *vol.Document, cur backlogCursor) error {
	data, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return doc.Write(data)
}
