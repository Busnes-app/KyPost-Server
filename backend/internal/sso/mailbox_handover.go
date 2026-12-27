package sso

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
)

// A shared mailbox outlives its owner. The founder in its ledger row never changes: storage,
// routes, bindings and queued mail are bound to it. When the owner's own access ends for good,
// the mailbox passes to a member, and the ledger names the account that owns it now in one meta
// row, handover:<mailbox ID> = ["issuer","subject"]. No row means the founder owns it. On the
// shared_v2 layout the row stays when a mailbox comes back to its founder, and names them.
//
// An owner who is only disabled or paused changes nothing for the members: they go on reading
// and mail goes on arriving. The row kept:<mailbox ID> says so, and whether a member has access
// now (open) or all of them are paused (paused: accepted mail is stored, new mail waits at its
// sender). It opens nothing for the owner, whose own admission doesn't look at it.

// Everything outside the ledger follows its commit: the mailbox's documents, the former
// owner's place among the members and their way back to earlier mail. Until all of it is done
// the row passed:<mailbox ID> = ["former owner's account ID", "erased" or ""] says that it is
// owed, so whoever comes next finishes it (finishHandOvers).

const (
	handoverPrefix = "handover:"
	keptPrefix     = "kept:"
	passedPrefix   = "passed:"

	MembersOpen   = "open"
	MembersPaused = "paused"
)

// Standing is what an account may do now.
type Standing int

const (
	StandingEnded  Standing = iota // gone, or deleted in the directory: it cannot come back
	StandingClosed                 // deactivated here or there, or its link revoked
	StandingPaused                 // users.User.Paused
	StandingOpen
)

// MailboxMembers are the accounts besides its owner that may own a mailbox, first choice
// first, or why nobody can say.
type MailboxMembers struct {
	Accounts []string
	Err      error
}

// SharedMailboxes is what the hand-over asks of the tenancy side. api sets it in multi-tenant
// mode; without it no mailbox changes hands.
type SharedMailboxes interface {
	// Of lists the mailboxes that may have user as a member.
	Of(ctx context.Context, user string) ([]string, error)
	// Look answers for mailboxes, each with the account that owns it, who else may own it, and
	// every one of these accounts' standing; one that is missing has ended. It costs the same
	// few statements for any number of them. err: the accounts can't be read.
	Look(ctx context.Context, owners map[string]string) (map[string]MailboxMembers, map[string]Standing, error)
	// Ready checks that HandOver can do its part, and unless from is being erased, lets them go
	// on reading the mail that is there now. It must be repeatable, and harmless while from
	// still owns the mailbox: the change may not be committed.
	Ready(ctx context.Context, mailbox, from, to string, erased bool) error
	// HandOver does what the committed change of owner needs outside the ledger, and records
	// it. It must be repeatable. erased says that the former owner is being erased and keeps
	// nothing.
	HandOver(ctx context.Context, mailbox, from, to string, erased bool) error
}

// account is the key of the account that owns the mailbox now.
func (m nativeLedgerMailbox) account() string {
	return cmp.Or(m.HandedTo, directoryKey(m.Owner.Issuer, m.Owner.Subject))
}

// passedOnValid: only an extra mailbox changes hands or is kept.
func (m nativeLedgerMailbox) passedOnValid() bool {
	return m.HandedTo == "" && m.Kept == "" && m.Passed == (passedFrom{}) ||
		m.Kind == "extra" && (m.Kept == "" || m.Kept == MembersOpen || m.Kept == MembersPaused)
}

func handoverRow(id, key string) []any {
	issuer, subject, _ := strings.Cut(key, "\x00")
	value, _ := json.Marshal([2]string{issuer, subject})
	return []any{handoverPrefix + id, string(value)}
}

// handoverRows are the meta rows about extra mailboxes, by mailbox ID.
type handoverRows struct {
	handed map[string]string // the account key it was handed to
	kept   map[string]string // nativeLedgerMailbox.Kept
	passed map[string]passedFrom
}

// passedFrom is the account that a mailbox has just passed from, while something is still owed.
type passedFrom struct {
	User   string
	Erased bool
}

func (p passedFrom) row(id string) []any {
	erased := ""
	if p.Erased {
		erased = "erased"
	}
	value, _ := json.Marshal([2]string{p.User, erased})
	return []any{passedPrefix + id, string(value)}
}

func (r handoverRows) len() int { return len(r.handed) + len(r.kept) + len(r.passed) }

// take moves id's rows into m.
func (r handoverRows) take(id string, m *nativeLedgerMailbox) {
	m.HandedTo, m.Kept, m.Passed = r.handed[id], r.kept[id], r.passed[id]
	delete(r.handed, id)
	delete(r.kept, id)
	delete(r.passed, id)
}

func handovers(meta [][]any) (handoverRows, error) {
	r := handoverRows{map[string]string{}, map[string]string{}, map[string]passedFrom{}}
	for _, row := range meta {
		name, _ := row[0].(string)
		value, _ := row[1].(string)
		prefix, id, ok := strings.Cut(name, ":")
		if !ok {
			continue
		}
		var pair []string
		if prefix += ":"; prefix != keptPrefix && (json.Unmarshal([]byte(value), &pair) != nil || len(pair) != 2) || id == "" {
			return r, ErrNativeProvisioning
		}
		switch {
		case prefix == keptPrefix && (value == MembersOpen || value == MembersPaused):
			r.kept[id] = value
		case prefix == handoverPrefix && directoryIdentifier(pair[0]) && directoryIdentifier(pair[1]):
			r.handed[id] = directoryKey(pair[0], pair[1])
		case prefix == passedPrefix && pair[0] != "" && (pair[1] == "" || pair[1] == "erased"):
			r.passed[id] = passedFrom{pair[0], pair[1] != ""}
		default:
			return r, ErrNativeProvisioning
		}
	}
	return r, nil
}

// passes is what the hand-over rule changes: the row of each mailbox before and after.
type passes map[string][2]nativeLedgerMailbox

var errMailboxChanged = errors.New("a mailbox changed while its hand-over was decided")

// into puts them into f, the ledger as its transaction reads it. The directory lock keeps
// everybody else from the rows since they were read; one that changed all the same is an error.
func (p passes) into(f *nativeAssignments) error {
	for id, row := range p {
		if f.stored.Mailboxes[id] != row[0] {
			return errMailboxChanged
		}
		f.stored.Mailboxes[id] = row[1]
	}
	return nil
}

// handedOver reports whether one of them is a hand-over of mailbox.
func (p passes) handedOver(mailbox string) bool { return p[mailbox][0].Passed != p[mailbox][1].Passed }

func allMailboxes(f nativeAssignments) []string { return slices.Collect(maps.Keys(f.stored.Mailboxes)) }

// decide is passOn on the ledger and the directory as they are now, after change where it is
// given. The caller holds a directory lock and has no transaction open: the rule asks other
// stores, and a transaction that waits for a second one can wait for the pool's other
// transactions, which wait for it.
func (s *LifecycleStore) decide(ctx context.Context, erased string, pick func(nativeAssignments) []string, change func(nativeAssignments, map[string]DirectoryState)) (passes, error) {
	if s.Shared == nil {
		return nil, nil
	}
	var f nativeAssignments
	var directory map[string]DirectoryState
	err := s.authority().View(ctx, func(r authorityReader) (err error) {
		f, directory, err = r.Snapshot()
		return err
	})
	if err != nil || len(f.Accounts) == 0 {
		return nil, err
	}
	if change != nil {
		directory = maps.Clone(directory)
		change(f, directory)
	}
	return s.passOn(ctx, f, directory, erased, pick(f))
}

// decideEvent is decide for a directory event that makes d the state of issuer's subject. It
// reads the whole ledger only if a shared mailbox depends on them.
func (s *LifecycleStore) decideEvent(ctx context.Context, issuer, subject string, d DirectoryState) (passes, error) {
	ids, err := s.mailboxesOf(ctx, issuer, subject)
	if err != nil && d.Active {
		return nil, err // one that ends their access never waits for it
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return s.decide(ctx, "", func(nativeAssignments) []string { return ids }, func(f nativeAssignments, directory map[string]DirectoryState) {
		key := directoryKey(issuer, subject)
		f.demote(key, d)
		directory[key] = d
	})
}

// passOn applies the hand-over rule to the extra mailboxes ids of f. It writes nothing but what
// SharedMailboxes.Ready does. Each whose owner has lost it goes to the first member who has
// access of their own, once everything outside the ledger is checked, and the others whose
// owner has no access now are kept for their members (Kept). The mailboxes of erased (an account key, "" for none) must not go with them
// while anybody is left: a member who is only disabled takes them then, and an error stops the
// erasure, with every mailbox where it was. Any other error leaves the mailbox with its owner and
// as open as it was; ReconcileNativeAddresses tries again.
func (s *LifecycleStore) passOn(ctx context.Context, f nativeAssignments, directory map[string]DirectoryState, erased string, ids []string) (passes, error) {
	owners := map[string]string{}
	for _, id := range ids {
		if m := f.stored.Mailboxes[id]; m.Kind == "extra" && m.Source != "" {
			owners[id] = f.Accounts[m.account()].Owner.Mailbox
		}
	}
	if len(owners) == 0 {
		return nil, nil
	}
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return nil, err
	}
	members, standings, unread := s.Shared.Look(ctx, owners)
	if unread != nil {
		if members = map[string]MailboxMembers{}; erased != "" {
			return nil, unread
		}
	}
	may := func(key string) bool { // own a mailbox at all
		a, d := f.Accounts[key], directory[key]
		return key != erased && a.Source != "" && d.Resource != nil && (!HasAdminRole(d.Resource.Roles) || a.LegacyMixedUse)
	}
	// both is an account's standing here and in the directory, which can be a step ahead.
	both := func(key, user string) Standing {
		if !may(key) || !directory[key].Active {
			return min(standings[user], StandingClosed)
		}
		return standings[user]
	}
	changed := passes{}
	for _, id := range slices.Sorted(maps.Keys(owners)) {
		m, owner := f.stored.Mailboxes[id], owners[id]
		before, key := m, m.account()
		if unread != nil { // the directory alone decides
			if may(key) && directory[key].Active {
				continue
			}
			members[id] = MailboxMembers{Err: unread}
		}
		own := both(key, owner)
		if own == StandingOpen {
			m.Kept = ""
		} else if err := members[id].Err; err != nil {
			if key == erased {
				return nil, err
			}
			if !may(key) {
				m.Kept = ""
			} else if m.Kept == "" && f.stored.delivers(id) {
				m.Kept = MembersOpen
			}
		} else {
			// The first member with the best standing. Nobody whose own access has ended.
			heir, to, best := "", "", StandingEnded
			for _, user := range members[id].Accounts {
				p := f.stored.Mailboxes[user] // an account's ID is its primary mailbox's
				k := directoryKey(p.Owner.Issuer, p.Owner.Subject)
				if st := both(k, user); p.Kind == "primary" && may(k) && user != owner && st > best {
					heir, to, best = user, k, st
				}
			}
			m.Kept = ""
			if may(key) && best >= StandingPaused {
				m.Kept = map[Standing]string{StandingOpen: MembersOpen, StandingPaused: MembersPaused}[best]
			}
			if heir != "" && (key == erased || own == StandingEnded && best == StandingOpen) {
				var err error
				if m.Passed != (passedFrom{}) {
					err = errHandOverOwed
				} else {
					err = s.Shared.Ready(ctx, id, owner, heir, key == erased)
				}
				if err != nil && key == erased {
					return nil, err
				}
				if err == nil {
					m.HandedTo, m.Kept, m.Passed = to, "", passedFrom{owner, key == erased}
					// Back with its founder, today's layout needs no row. On the shared one the row
					// stays: an erasure must see that the mailbox once passed on.
					if !shared && to == directoryKey(m.Owner.Issuer, m.Owner.Subject) {
						m.HandedTo = ""
					}
				}
			}
		}
		if m != before {
			changed[id] = [2]nativeLedgerMailbox{before, m}
		}
	}
	return changed, nil
}

var errHandOverOwed = errors.New("the mailbox's last hand-over is not finished")

// delivers reports whether the mailbox's own address is active.
func (l nativeLedger) delivers(id string) bool {
	for _, x := range l.Addresses {
		if x.Mailbox == id && x.Kind == "primary" {
			return x.State == "active"
		}
	}
	return false
}

// mailboxesOf lists the extra mailboxes that depend on subject's account: those it owns, and
// those it may be a member of.
func (s *LifecycleStore) mailboxesOf(ctx context.Context, issuer, subject string) (ids []string, err error) {
	if s.Shared == nil {
		return nil, nil
	}
	user := ""
	err = s.authority().View(ctx, func(r authorityReader) error {
		a, ok, err := r.Account(issuer, subject)
		if err != nil || !ok {
			return err
		}
		user = a.Owner.Mailbox
		f, err := r.OwnerMailboxes(user)
		for id, m := range f.stored.Mailboxes {
			if m.Kind == "extra" && m.account() == directoryKey(issuer, subject) {
				ids = append(ids, id)
			}
		}
		return err
	})
	if err != nil || user == "" {
		return nil, err
	}
	member, err := s.Shared.Of(ctx, user)
	return append(ids, member...), err
}

// The four below apply the hand-over rule outside a directory event. The caller holds a
// directory lock that excludes every other mutation (LockDirectoryContext or
// LockDirectorySubjectContext), so no event and no change of members can cross them.

// HandOverBeforeErasureHeld makes the mailboxes of subject somebody else's, wherever anybody
// is left, with all that belongs to it. After an error the erasure must not begin. What an
// earlier hand-over from them still owes is owed for an erased person from now on, whoever
// finishes it.
func (s *LifecycleStore) HandOverBeforeErasureHeld(ctx context.Context, issuer, subject string) error {
	if s.Shared == nil {
		return nil
	}
	if format, err := detectAuthority(filepath.Dir(s.path)); err != nil || format == authorityFresh {
		return err
	}
	erased := directoryKey(issuer, subject)
	owed, err := s.owedHandOvers(ctx)
	if err != nil {
		return err
	}
	for _, h := range owed {
		if h.from == erased && !h.erased {
			if err := s.setPassed(ctx, h.mailbox, passedFrom{h.fromUser, true}); err != nil {
				return err
			}
		}
	}
	finish := func() error {
		return s.finishHandOvers(ctx, func(h owedHandOver) bool { return h.from == erased || h.to == erased })
	}
	if err := finish(); err != nil {
		return err
	}
	ids, err := s.mailboxesOf(ctx, issuer, subject)
	if err != nil || len(ids) == 0 {
		return err
	}
	if _, err := s.pass(ctx, erased, func(nativeAssignments) []string { return ids }); err != nil {
		return err
	}
	return finish()
}

// PassMailboxesOfHeld is for a change of subject's account that is no directory event.
func (s *LifecycleStore) PassMailboxesOfHeld(ctx context.Context, issuer, subject string) error {
	ids, err := s.mailboxesOf(ctx, issuer, subject)
	if err != nil {
		return err
	}
	return s.PassMailboxesOnHeld(ctx, ids...)
}

// PassMailboxesOnHeld is for a change of these mailboxes' members, or of the mailboxes.
func (s *LifecycleStore) PassMailboxesOnHeld(ctx context.Context, ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.passHeld(ctx, func(nativeAssignments) []string { return ids })
}

// passOnNow is PassMailboxesOnHeld for a caller without the lock. After an error the worker's
// next pass does it.
func (s *LifecycleStore) passOnNow(ctx context.Context, id string) {
	if s.Shared == nil {
		return
	}
	if ctx, release, err := s.LockDirectoryContext(ctx); err == nil {
		_ = s.PassMailboxesOnHeld(ctx, id)
		release()
	}
}

// PassAllMailboxesOnHeld is for the end of a restore: until then nobody knew the members of a
// mailbox that staff had not confirmed.
func (s *LifecycleStore) PassAllMailboxesOnHeld(ctx context.Context) error {
	return s.passHeld(ctx, allMailboxes)
}

func (s *LifecycleStore) passHeld(ctx context.Context, pick func(nativeAssignments) []string) error {
	decided, err := s.pass(ctx, "", pick)
	if err == nil {
		s.finishDecided(ctx, decided)
	}
	return err
}

// pass applies the hand-over rule to the mailboxes that pick chooses and commits it.
func (s *LifecycleStore) pass(ctx context.Context, erased string, pick func(nativeAssignments) []string) (passes, error) {
	decided, err := s.decide(ctx, erased, pick, nil)
	if err != nil || len(decided) == 0 {
		return nil, err
	}
	err = s.authority().Update(ctx, func(w authorityWriter) error {
		f, _, err := w.Snapshot()
		if err == nil {
			err = decided.into(&f)
		}
		if err != nil {
			return err
		}
		return s.writeNative(w, f, nil, true)
	})
	if errors.Is(err, ErrNativeRoutesPending) { // it is committed; the worker writes the routes
		err = nil
	}
	return decided, err
}

// owedHandOver is a hand-over the ledger has committed. from and to are account keys.
type owedHandOver struct {
	mailbox, from, to string
	fromUser, toUser  string
	erased            bool
}

// owedHandOvers lists them. It reads the meta rows, and more only if there are any.
func (s *LifecycleStore) owedHandOvers(ctx context.Context) (owed []owedHandOver, err error) {
	err = s.authority().View(ctx, func(r authorityReader) error {
		ids, err := r.Passed()
		for _, id := range ids {
			a, m, ok, merr := r.Mailbox(id)
			if merr != nil || !ok {
				return cmp.Or(merr, ErrNativeProvisioning)
			}
			_, from, ok, merr := r.Mailbox(m.Passed.User)
			if merr != nil || !ok {
				return cmp.Or(merr, ErrNativeProvisioning)
			}
			owed = append(owed, owedHandOver{mailbox: id, from: directoryKey(from.Owner.Issuer, from.Owner.Subject), to: m.account(), fromUser: m.Passed.User, toUser: a.UserID(), erased: m.Passed.Erased})
		}
		return err
	})
	return owed, err
}

// HandOversOwed reports whether FinishHandOversHeld has anything to do.
func (s *LifecycleStore) HandOversOwed(ctx context.Context) (bool, error) {
	owed, err := s.owedHandOvers(ctx)
	return len(owed) > 0, err
}

// WaitingHandOvers lists the mailboxes whose unfinished hand-over, from subject or to them,
// lets no erasure of theirs begin.
func (s *LifecycleStore) WaitingHandOvers(ctx context.Context, issuer, subject string) (mailboxes []string, err error) {
	owed, err := s.owedHandOvers(ctx)
	for _, h := range owed {
		if key := directoryKey(issuer, subject); h.from == key || h.to == key {
			mailboxes = append(mailboxes, h.mailbox)
		}
	}
	return mailboxes, err
}

// FinishHandOversHeld does what committed hand-overs of mailbox, "" for any, still owe outside
// the ledger, after a crash or an error. The caller holds LockDirectoryContext.
func (s *LifecycleStore) FinishHandOversHeld(ctx context.Context, mailbox string) error {
	return s.finishHandOvers(ctx, func(h owedHandOver) bool { return mailbox == "" || h.mailbox == mailbox })
}

// finishDecided finishes the hand-overs that were just committed. One that fails stays owed,
// and the organisation poll tries it again.
func (s *LifecycleStore) finishDecided(ctx context.Context, decided passes) {
	if slices.ContainsFunc(slices.Collect(maps.Keys(decided)), decided.handedOver) {
		_ = s.finishHandOvers(ctx, func(h owedHandOver) bool { return decided.handedOver(h.mailbox) })
	}
}

// finishHandOvers finishes the committed hand-overs that which names, one by one. One that
// fails stays owed.
func (s *LifecycleStore) finishHandOvers(ctx context.Context, which func(owedHandOver) bool) error {
	if s.Shared == nil {
		return nil
	}
	owed, err := s.owedHandOvers(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, h := range owed {
		if !which(h) {
			continue
		}
		err := s.Shared.HandOver(ctx, h.mailbox, h.fromUser, h.toUser, h.erased)
		if err == nil {
			err = s.setPassed(ctx, h.mailbox, passedFrom{})
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *LifecycleStore) setPassed(ctx context.Context, mailbox string, p passedFrom) error {
	return s.authority().Update(ctx, func(w authorityWriter) error {
		_, m, ok, err := w.Mailbox(mailbox)
		if err != nil || !ok {
			return cmp.Or(err, ErrNativeProvisioning)
		}
		m.Passed = p
		if err := w.SetInitialized(); err != nil {
			return err
		}
		return w.PutMailbox(mailbox, m)
	})
}

// updateDirectory is the Update of a directory event, which puts decided into the ledger, with
// what these hand-overs owe right after it. An error there is not the event's: it is committed.
func (s *LifecycleStore) updateDirectory(ctx context.Context, decided passes, fn func(authorityWriter) error) error {
	err := s.authority().Update(ctx, fn)
	if err == nil || errors.Is(err, ErrNativeRoutesPending) {
		s.finishDecided(ctx, decided)
	}
	return err
}
