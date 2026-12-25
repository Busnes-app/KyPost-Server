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
)

// A shared mailbox outlives its owner. The founder in its ledger row never changes: storage,
// routes, bindings and queued mail are bound to it. When the owner's own access ends for good,
// the mailbox passes to a member, and the ledger names the account that owns it now in one meta
// row, handover:<mailbox ID> = ["issuer","subject"]. No row means the founder owns it.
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
	// Ready checks, without writing anything, that HandOver can do its part.
	Ready(ctx context.Context, mailbox, to string, erased bool) error
	// HandOver does what the committed change of owner needs outside the ledger, and records
	// it. It must be repeatable. erased says that the former owner is being erased and keeps
	// nothing.
	HandOver(ctx context.Context, mailbox, from, to string, erased bool) error
}

// account is the key of the account that owns the mailbox now.
func (m nativeLedgerMailbox) account() string {
	return cmp.Or(m.HandedTo, directoryKey(m.Owner.Issuer, m.Owner.Subject))
}

// passedOnValid: only an extra mailbox changes hands or is kept, and never to its founder,
// who owns it without a row.
func (m nativeLedgerMailbox) passedOnValid() bool {
	return m.HandedTo == "" && m.Kept == "" && m.Passed == (passedFrom{}) ||
		m.Kind == "extra" && m.HandedTo != directoryKey(m.Owner.Issuer, m.Owner.Subject) && (m.Kept == "" || m.Kept == MembersOpen || m.Kept == MembersPaused)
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

// passOn applies the hand-over rule to the extra mailboxes ids, in f alone: it writes nothing.
// Each whose owner has lost it goes to the first member who has access of their own, once
// everything outside the ledger is checked, and the others whose owner has no access now are
// kept for their members (Kept). The mailboxes of erased (an account key, "" for none) must not
// go with them while anybody is left: a member who is only disabled takes them then, and an
// error stops the erasure, with every mailbox where it was. Any other error leaves the mailbox
// with its owner and as open as it was; ReconcileNativeAddresses tries again.
func (s *LifecycleStore) passOn(ctx context.Context, f *nativeAssignments, directory map[string]DirectoryState, erased string, ids []string) (bool, error) {
	owners := map[string]string{}
	for _, id := range ids {
		if m := f.stored.Mailboxes[id]; m.Kind == "extra" && m.Source != "" {
			owners[id] = f.Accounts[m.account()].Owner.Mailbox
		}
	}
	if s.Shared == nil || len(owners) == 0 {
		return false, nil
	}
	members, standings, unread := s.Shared.Look(ctx, owners)
	if unread != nil {
		if members = map[string]MailboxMembers{}; erased != "" {
			return false, unread
		}
	}
	may := func(key string) bool { // own a mailbox at all
		a, d := f.Accounts[key], directory[key]
		return key != erased && a.Source != "" && (d.Resource == nil || !HasAdminRole(d.Resource.Roles) || a.LegacyMixedUse)
	}
	// both is an account's standing here and in the directory, which can be a step ahead.
	both := func(key, user string) Standing {
		if d := directory[key]; !may(key) || !d.Active || d.Resource == nil {
			return min(standings[user], StandingClosed)
		}
		return standings[user]
	}
	changed := false
	for _, id := range slices.Sorted(maps.Keys(owners)) {
		m, owner := f.stored.Mailboxes[id], owners[id]
		before, key := m, m.account()
		if unread != nil { // the directory alone decides
			if d := directory[key]; may(key) && d.Active && d.Resource != nil {
				continue
			}
			members[id] = MailboxMembers{Err: unread}
		}
		own := both(key, owner)
		if own == StandingOpen {
			m.Kept = ""
		} else if err := members[id].Err; err != nil {
			if key == erased {
				return false, err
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
					err = s.Shared.Ready(ctx, id, heir, key == erased)
				}
				if err != nil && key == erased {
					return false, err
				}
				if err == nil {
					m.HandedTo, m.Kept, m.Passed = to, "", passedFrom{owner, key == erased}
					if to == directoryKey(m.Owner.Issuer, m.Owner.Subject) {
						m.HandedTo = "" // back with its founder
					}
				}
			}
		}
		if m != before {
			f.stored.Mailboxes[id] = m
			changed = true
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

// keptMailboxes lists those kept for their members. An error can have kept one that should not
// be, or have stopped its hand-over.
func (f nativeAssignments) keptMailboxes() (ids []string) {
	for id, m := range f.stored.Mailboxes {
		if m.Kept != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// mailboxesOf lists the extra mailboxes that depend on the account key: those it owns, and
// those it may be a member of.
func (s *LifecycleStore) mailboxesOf(ctx context.Context, f nativeAssignments, key string) ([]string, error) {
	user := f.Accounts[key].Owner.Mailbox
	if s.Shared == nil || user == "" {
		return nil, nil
	}
	var ids []string
	for id, m := range f.stored.Mailboxes {
		if m.Kind == "extra" && m.account() == key {
			ids = append(ids, id)
		}
	}
	member, err := s.Shared.Of(ctx, user)
	return append(ids, member...), err
}

// The four below apply the hand-over rule outside a directory event. The caller holds a
// directory lock that excludes every other mutation (LockDirectoryContext or
// LockDirectorySubjectContext), so no event and no change of members can cross them.

// HandOverBeforeErasureHeld makes the mailboxes of subject somebody else's, wherever anybody
// is left, with all that belongs to it. After an error the erasure must not begin.
func (s *LifecycleStore) HandOverBeforeErasureHeld(ctx context.Context, issuer, subject string) error {
	erased := directoryKey(issuer, subject)
	return s.handOverHeld(ctx, erased, func(f nativeAssignments) ([]string, error) {
		return s.mailboxesOf(ctx, f, erased)
	})
}

// PassMailboxesOfHeld is for a change of subject's account that is no directory event.
func (s *LifecycleStore) PassMailboxesOfHeld(ctx context.Context, issuer, subject string) error {
	return s.handOverHeld(ctx, "", func(f nativeAssignments) ([]string, error) {
		return s.mailboxesOf(ctx, f, directoryKey(issuer, subject))
	})
}

// PassMailboxesOnHeld is for a change of these mailboxes' members.
func (s *LifecycleStore) PassMailboxesOnHeld(ctx context.Context, ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.handOverHeld(ctx, "", func(nativeAssignments) ([]string, error) { return ids, nil })
}

// PassAllMailboxesOnHeld is for the end of a restore: until then nobody knew the members of a
// mailbox that staff had not confirmed.
func (s *LifecycleStore) PassAllMailboxesOnHeld(ctx context.Context) error {
	return s.handOverHeld(ctx, "", func(f nativeAssignments) ([]string, error) {
		return slices.Collect(maps.Keys(f.stored.Mailboxes)), nil
	})
}

func (s *LifecycleStore) handOverHeld(ctx context.Context, erased string, pick func(nativeAssignments) ([]string, error)) error {
	if s.Shared == nil {
		return nil
	}
	if format, err := detectAuthority(filepath.Dir(s.path)); err != nil || format == authorityFresh {
		return err
	}
	finish := func() error {
		return s.finishHandOvers(ctx, func(h owedHandOver) bool { return erased != "" && (h.from == erased || h.to == erased) })
	}
	if err := finish(); err != nil {
		return err
	}
	err := s.authority().Update(ctx, func(w authorityWriter) error {
		f, directory, err := w.Snapshot()
		if err != nil || len(f.Accounts) == 0 {
			return err
		}
		ids, err := pick(f)
		if err != nil {
			return err
		}
		if changed, err := s.passOn(ctx, &f, directory, erased, ids); err != nil || !changed {
			return err
		}
		return s.writeNative(w, f, nil, true)
	})
	if err != nil && !errors.Is(err, ErrNativeRoutesPending) { // then it is committed; the worker writes the routes
		return err
	}
	return finish()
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

// FinishHandOversHeld does what committed hand-overs still owe outside the ledger, after a
// crash or an error. It reports what mailbox still owes, "" for any. The caller holds
// LockDirectoryContext.
func (s *LifecycleStore) FinishHandOversHeld(ctx context.Context, mailbox string) error {
	return s.finishHandOvers(ctx, func(h owedHandOver) bool { return mailbox == "" || h.mailbox == mailbox })
}

// finishHandOvers finishes every committed hand-over, one by one. One that fails stays owed;
// must says whether that is the caller's error.
func (s *LifecycleStore) finishHandOvers(ctx context.Context, must func(owedHandOver) bool) error {
	if s.Shared == nil {
		return nil
	}
	owed, err := s.owedHandOvers(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, h := range owed {
		err := s.Shared.HandOver(ctx, h.mailbox, h.fromUser, h.toUser, h.erased)
		if err == nil {
			err = s.authority().Update(ctx, func(w authorityWriter) error {
				_, m, ok, err := w.Mailbox(h.mailbox)
				if err != nil || !ok {
					return cmp.Or(err, ErrNativeProvisioning)
				}
				m.Passed = passedFrom{}
				if err := w.SetInitialized(); err != nil {
					return err
				}
				return w.PutMailbox(h.mailbox, m)
			})
		}
		if err != nil && must(h) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// updateDirectory is a directory event's Update, with what its hand-overs owe right after it.
// An error there is not the event's: it is committed, and the mailbox still owes.
func (s *LifecycleStore) updateDirectory(ctx context.Context, fn func(authorityWriter) error) error {
	err := s.authority().Update(ctx, fn)
	if err == nil || errors.Is(err, ErrNativeRoutesPending) {
		_ = s.finishHandOvers(ctx, func(owedHandOver) bool { return false })
	}
	return err
}
