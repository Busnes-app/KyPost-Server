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

const (
	handoverPrefix = "handover:"
	keptPrefix     = "kept:"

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

// SharedMailboxes is what the hand-over asks of the tenancy side. api sets it in multi-tenant
// mode; without it no mailbox changes hands.
type SharedMailboxes interface {
	// Members lists the accounts besides owner that may own mailbox, first choice first.
	Members(ctx context.Context, mailbox, owner string) ([]string, error)
	// Standings is each of the accounts' standing; one that is missing has ended.
	Standings(ctx context.Context, userIDs []string) (map[string]Standing, error)
	// HandOver makes everything outside the ledger ready for the new owner and records it.
	// It runs before the ledger change commits, so it must be repeatable. erased says that
	// the former owner is being erased and keeps nothing.
	HandOver(ctx context.Context, mailbox, from, to string, erased bool) error
}

// account is the key of the account that owns the mailbox now.
func (m nativeLedgerMailbox) account() string {
	return cmp.Or(m.HandedTo, directoryKey(m.Owner.Issuer, m.Owner.Subject))
}

func handoverRow(id, key string) []any {
	issuer, subject, _ := strings.Cut(key, "\x00")
	value, _ := json.Marshal([2]string{issuer, subject})
	return []any{handoverPrefix + id, string(value)}
}

// handovers reads the meta rows' handed-over mailboxes, mailbox ID to account key, and those
// kept for their members, mailbox ID to nativeLedgerMailbox.Kept.
func handovers(meta [][]any) (handed, kept map[string]string, err error) {
	handed, kept = map[string]string{}, map[string]string{}
	for _, row := range meta {
		name, _ := row[0].(string)
		value, _ := row[1].(string)
		if id, ok := strings.CutPrefix(name, keptPrefix); ok {
			if id == "" || value != MembersOpen && value != MembersPaused {
				return nil, nil, ErrNativeProvisioning
			}
			kept[id] = value
		}
		id, ok := strings.CutPrefix(name, handoverPrefix)
		if !ok {
			continue
		}
		var owner []string
		if json.Unmarshal([]byte(value), &owner) != nil || len(owner) != 2 || !directoryIdentifier(owner[0]) || !directoryIdentifier(owner[1]) || id == "" {
			return nil, nil, ErrNativeProvisioning
		}
		handed[id] = directoryKey(owner[0], owner[1])
	}
	return handed, kept, nil
}

// passOn gives every shared mailbox whose owner has lost it to the first member who has
// access of their own, and keeps the others whose owner has no access now for their members
// (Kept). The mailboxes of erased (an account key, "" for none) must not go with them while
// anybody is left: a member who is only disabled takes them then, and an error stops the
// erasure. Any other error leaves the mailbox with its owner and as open as it was; every
// directory event tries again.
//
// ponytail: each event asks for the members of every mailbox whose owner has no access; keep
// them apart if a cell ever has many.
func (s *LifecycleStore) passOn(ctx context.Context, f *nativeAssignments, directory map[string]DirectoryState, erased string) (bool, error) {
	if s.Shared == nil {
		return false, nil
	}
	var boxes, owners []string
	for _, id := range slices.Sorted(maps.Keys(f.stored.Mailboxes)) {
		if m := f.stored.Mailboxes[id]; m.Kind == "extra" && m.Source != "" {
			boxes, owners = append(boxes, id), append(owners, f.Accounts[m.account()].Owner.Mailbox)
		}
	}
	if len(boxes) == 0 {
		return false, nil
	}
	standings, unread := s.Shared.Standings(ctx, slices.Compact(slices.Sorted(slices.Values(owners))))
	if unread != nil && erased != "" {
		return false, unread
	}
	keys := make(map[string]string, len(f.Accounts))
	for key, a := range f.Accounts {
		keys[a.Owner.Mailbox] = key
	}
	may := func(key string) bool { // own a mailbox at all
		a, d := f.Accounts[key], directory[key]
		return key != erased && a.Source != "" && (d.Resource == nil || !HasAdminRole(d.Resource.Roles) || a.LegacyMixedUse)
	}
	// both is an account's standing here and in the directory, which can be a step ahead.
	both := func(key string, here Standing) Standing {
		if d := directory[key]; !may(key) || !d.Active || d.Resource == nil {
			return min(here, StandingClosed)
		}
		return here
	}
	changed := false
	for i, id := range boxes {
		m := f.stored.Mailboxes[id]
		before, key, here := m, m.account(), standings[owners[i]]
		if unread != nil {
			here = StandingOpen // the directory alone decides
		}
		own := both(key, here)
		if own == StandingOpen {
			if unread == nil {
				m.Kept = ""
			}
		} else if heir, best, err := s.heir(ctx, id, owners[i], func(user string, here Standing) (Standing, bool) { return both(keys[user], here), may(keys[user]) }); err != nil || unread != nil {
			if key == erased {
				return false, err
			}
			if m.Kept == "" && f.stored.delivers(id) {
				m.Kept = MembersOpen
			}
		} else {
			m.Kept = ""
			if may(key) && best >= StandingPaused {
				m.Kept = map[Standing]string{StandingOpen: MembersOpen, StandingPaused: MembersPaused}[best]
			}
			if heir != "" && (key == erased || own == StandingEnded && best == StandingOpen) {
				if err := s.Shared.HandOver(ctx, id, owners[i], heir, key == erased); err == nil {
					if m.HandedTo, m.Kept = keys[heir], ""; m.HandedTo == directoryKey(m.Owner.Issuer, m.Owner.Subject) {
						m.HandedTo = "" // back with its founder
					}
				} else if key == erased {
					return false, err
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

// delivers reports whether the mailbox's own address is active.
func (l nativeLedger) delivers(id string) bool {
	for _, x := range l.Addresses {
		if x.Mailbox == id && x.Kind == "primary" {
			return x.State == "active"
		}
	}
	return false
}

// heir is the first of the members with the best standing, "" with none. both answers a
// member's standing from the one here, and whether they may own a mailbox at all.
func (s *LifecycleStore) heir(ctx context.Context, mailbox, owner string, both func(string, Standing) (Standing, bool)) (heir string, best Standing, err error) {
	members, err := s.Shared.Members(ctx, mailbox, owner)
	if err != nil {
		return "", 0, err
	}
	standings, err := s.Shared.Standings(ctx, members)
	if err != nil {
		return "", 0, err
	}
	for _, user := range members {
		if st, ok := both(user, standings[user]); ok && user != owner && (heir == "" || st > best) {
			heir, best = user, st
		}
	}
	return heir, best, nil
}

// HandOverMailboxesHeld applies the hand-over rule outside a directory event: before an
// erasure (subject under issuer, whose mailboxes must not go with them), after a change of
// members, and after an account was switched on or off here. The caller holds
// LockDirectoryContext, so no directory event and no change of members can cross it.
func (s *LifecycleStore) HandOverMailboxesHeld(ctx context.Context, issuer, subject string) error {
	if s.Shared == nil {
		return nil
	}
	if format, err := detectAuthority(filepath.Dir(s.path)); err != nil || format == authorityFresh {
		return err
	}
	erased := ""
	if subject != "" {
		erased = directoryKey(issuer, subject)
	}
	err := s.authority().Update(ctx, func(w authorityWriter) error {
		f, directory, err := w.Snapshot()
		if err != nil || len(f.Accounts) == 0 {
			return err
		}
		if changed, err := s.passOn(ctx, &f, directory, erased); err != nil || !changed {
			return err
		}
		return s.writeNative(w, f, nil, true)
	})
	if errors.Is(err, ErrNativeRoutesPending) {
		return nil // the change is committed; the worker writes the routes
	}
	return err
}
