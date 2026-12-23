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

const handoverPrefix = "handover:"

// SharedMailboxes is what the hand-over asks of the tenancy side. api sets it in multi-tenant
// mode; without it no mailbox changes hands.
type SharedMailboxes interface {
	// Members lists the accounts besides owner that may own mailbox, first choice first.
	Members(ctx context.Context, mailbox, owner string) ([]string, error)
	// Closed names those of the accounts that are deactivated or gone, and of them those that
	// ended: they are gone or the directory deleted them, so they cannot come back.
	Closed(ctx context.Context, userIDs []string) (closed, ended map[string]bool, err error)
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

// handovers reads the meta rows' handed-over mailboxes: mailbox ID to account key.
func handovers(meta [][]any) (map[string]string, error) {
	out := map[string]string{}
	for _, row := range meta {
		name, _ := row[0].(string)
		id, ok := strings.CutPrefix(name, handoverPrefix)
		if !ok {
			continue
		}
		var owner []string
		if value, _ := row[1].(string); json.Unmarshal([]byte(value), &owner) != nil || len(owner) != 2 || !directoryIdentifier(owner[0]) || !directoryIdentifier(owner[1]) || id == "" {
			return nil, ErrNativeProvisioning
		}
		out[id] = directoryKey(owner[0], owner[1])
	}
	return out, nil
}

// passOn gives every shared mailbox whose owner has lost it to the first member who has
// access of their own. With nobody to take it, it waits with its owner. The mailboxes of
// erased (an account key, "" for none) must not go with them while anybody is left: a member
// who is only disabled takes them then, and an error stops the erasure. Other mailboxes'
// errors leave them waiting; every directory event tries again. staff is the mailbox whose
// member list staff have just saved, "" for none.
//
// ponytail: each event asks for the members of every waiting mailbox; keep them apart if a
// cell ever has many.
func (s *LifecycleStore) passOn(ctx context.Context, f *nativeAssignments, directory map[string]DirectoryState, erased, staff string) (bool, error) {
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
	closed, ended, err := s.Shared.Closed(ctx, slices.Compact(slices.Sorted(slices.Values(owners))))
	if err != nil {
		if erased != "" {
			return false, err
		}
		return false, nil
	}
	keys := make(map[string]string, len(f.Accounts))
	for key, a := range f.Accounts {
		keys[a.Owner.Mailbox] = key
	}
	member := func(key string) bool {
		a, d := f.Accounts[key], directory[key]
		return key != erased && a.Source != "" && (d.Resource == nil || !HasAdminRole(d.Resource.Roles) || a.LegacyMixedUse)
	}
	open := func(key string) bool {
		d := directory[key]
		return member(key) && d.Active && d.Resource != nil && !closed[f.Accounts[key].Owner.Mailbox]
	}
	// lost is the whole rule for when an owner without access loses the mailbox. Somebody who
	// is only disabled may come back, and an older directory reports a suspended organisation
	// the same way, so theirs waits for them or for staff.
	lost := func(id, key, owner string) bool { return key == erased || ended[owner] || id == staff }
	changed := false
	for i, id := range boxes {
		m := f.stored.Mailboxes[id]
		key := m.account()
		if open(key) || !lost(id, key, owners[i]) {
			continue
		}
		heir, err := s.heir(ctx, id, owners[i], closed, func(user string) bool { return open(keys[user]) }, func(user string) bool { return key == erased && member(keys[user]) })
		if err == nil && heir != "" {
			err = s.Shared.HandOver(ctx, id, owners[i], heir, key == erased)
		}
		if err != nil {
			if key == erased {
				return false, err
			}
			continue
		}
		if heir == "" {
			continue
		}
		if m.HandedTo = keys[heir]; m.HandedTo == directoryKey(m.Owner.Issuer, m.Owner.Subject) {
			m.HandedTo = "" // back with its founder
		}
		f.stored.Mailboxes[id] = m
		changed = true
	}
	return changed, nil
}

// heir is the first member open accepts, else the first one waiting accepts, else "".
func (s *LifecycleStore) heir(ctx context.Context, mailbox, owner string, closed map[string]bool, open, waiting func(string) bool) (string, error) {
	members, err := s.Shared.Members(ctx, mailbox, owner)
	if err != nil {
		return "", err
	}
	more, _, err := s.Shared.Closed(ctx, members)
	if err != nil {
		return "", err
	}
	maps.Copy(closed, more)
	for _, accept := range []func(string) bool{open, waiting} {
		for _, user := range members {
			if user != owner && accept(user) {
				return user, nil
			}
		}
	}
	return "", nil
}

// HandOverMailboxesHeld applies the hand-over rule outside a directory event: before an
// erasure (subject under issuer, whose mailboxes must not go with them), after a member was
// added, and after an account was switched on or off here. The caller holds
// LockDirectoryContext, so no directory event and no change of members can cross it.
func (s *LifecycleStore) HandOverMailboxesHeld(ctx context.Context, issuer, subject, staff string) error {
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
		if changed, err := s.passOn(ctx, &f, directory, erased, staff); err != nil || !changed {
			return err
		}
		return s.writeNative(w, f, nil, true)
	})
	if errors.Is(err, ErrNativeRoutesPending) {
		return nil // the change is committed; the worker writes the routes
	}
	return err
}
