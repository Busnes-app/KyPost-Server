package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// errMembersUnconfirmed: a restore takes away every member list, since it cannot know who left
// after the backup. Until the hold is released, a mailbox without a list may have members.
var errMembersUnconfirmed = errors.New("its members are not confirmed since the restore")

// sharedMailboxes is the ledger's view of a mailbox's members (sso.SharedMailboxes). Its
// methods run under the directory fence and outside the ledger's transactions.
type sharedMailboxes struct{ s *Server }

func (h sharedMailboxes) Of(ctx context.Context, user string) ([]string, error) {
	return tenancy.SharedMailboxCandidates(ctx, h.s.tenancy, user)
}

// Look lists the members who may own a mailbox, the oldest account first: a mail account of
// the owner's org, not being erased. Org administrators are our own staff and have no
// mailbox, so none is ever preferred. A recorded purge of the owner has the mailbox in its
// list already, so nobody can take it over any more. One whose owner has no account here
// has no org, so nobody can be found to be a member of it.
func (h sharedMailboxes) Look(ctx context.Context, owners map[string]string) (map[string]sso.MailboxMembers, map[string]sso.Standing, error) {
	accounts, standings := map[string]users.User{}, map[string]sso.Standing{}
	read := func(ids []string) error {
		return h.s.users.WithCurrentUsersByIDs(ctx, ids, func(all []users.User) error {
			for _, u := range all {
				accounts[u.ID], standings[u.ID] = u, standing(u)
			}
			return nil
		})
	}
	if err := read(slices.Collect(maps.Values(owners))); err != nil {
		return nil, nil, err
	}
	var orgs []string
	for _, u := range accounts {
		orgs = append(orgs, u.OrgID)
	}
	lists, purged, unread := tenancy.HandOverMembers(ctx, h.s.tenancy, slices.Collect(maps.Keys(owners)), slices.Compact(slices.Sorted(slices.Values(orgs))))
	if err := read(slices.Concat(slices.Collect(maps.Values(lists))...)); err != nil {
		return nil, nil, err
	}
	_, held := h.s.heldEpoch()
	erased := func(u users.User) bool {
		return purged[[2]string{u.OrgID, ""}] || purged[[2]string{u.OrgID, u.SSOSub}]
	}
	out := make(map[string]sso.MailboxMembers, len(owners))
	for box, ownerID := range owners {
		owner, ok := accounts[ownerID]
		list, listed := lists[box]
		switch {
		case unread != nil:
			out[box] = sso.MailboxMembers{Err: unread}
			continue
		case !ok || erased(owner):
			continue
		case held && !listed:
			out[box] = sso.MailboxMembers{Err: fmt.Errorf("mailbox %s: %w", box, errMembersUnconfirmed)}
			continue
		}
		list = slices.DeleteFunc(list, func(id string) bool {
			u, ok := accounts[id]
			return !ok || id == ownerID || u.OrgID != owner.OrgID || u.NativeMailboxSource == "" || erased(u)
		})
		slices.SortFunc(list, func(a, b string) int {
			return cmp.Or(strings.Compare(accounts[a].CreatedAt, accounts[b].CreatedAt), strings.Compare(a, b))
		})
		out[box] = sso.MailboxMembers{Accounts: list}
	}
	return out, standings, nil
}

func standing(u users.User) sso.Standing {
	switch {
	case !u.Active && u.DirectoryDeleted:
		return sso.StandingEnded
	case !u.Active || u.SSOLinkRevoked():
		return sso.StandingClosed
	case u.Paused:
		return sso.StandingPaused
	}
	return sso.StandingOpen
}

// Ready also grants the former owner the mail that is there. The ledger still names them, so
// however late HandOver finishes, no mail to the new owner is among it. What arrives between
// this and the ledger's commit isn't granted: their account has ended by then.
func (h sharedMailboxes) Ready(ctx context.Context, box, from, to string, erased bool) (err error) {
	defer h.failed(box, &err)
	if h.s.backup == nil {
		return errors.New("a mailbox hand-over needs the audit log")
	}
	a, err := h.assigned(box)
	if err != nil {
		return err
	}
	if err := vol.OpenDocument(a.Dir(h.s.stateDir)).ChangeOwner(ctx, to, true); err != nil || erased {
		return err
	}
	if listed, err := tenancy.MembersListed(ctx, h.s.tenancy, box); err != nil || !listed {
		return err
	}
	st, err := h.s.openAssigned(a)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.GrantReads(ctx, from, pgpmail.OuterPlaceholderSubject)
}

// handOverHook is a test seam: it runs before each step of HandOver, 1 to 3, and as 4 after
// the last one, while the ledger still says that all of it is owed.
var handOverHook func(step int) error

// HandOver keeps the former owner as a member, for the mail that Ready granted, or takes them off the
// list if they are being erased, gives the mailbox's documents to the new owner's account and
// writes the audit entry, with opaque account and mailbox IDs only. Stopped after that, it
// writes the entry again. A mailbox without a list lost it in a restore, since nobody knows who
// left after the backup: then the former owner is not put back either.
func (h sharedMailboxes) HandOver(ctx context.Context, box, from, to string, erased bool) (err error) {
	defer h.failed(box, &err)
	a, err := h.assigned(box)
	if err != nil {
		return err
	}
	listed, err := tenancy.MembersListed(ctx, h.s.tenancy, box)
	if err != nil {
		return err
	}
	for i, step := range []func() error{
		func() error { return vol.OpenDocument(a.Dir(h.s.stateDir)).ChangeOwner(ctx, to, false) },
		func() error {
			if !listed {
				return nil
			}
			if erased { // an earlier try may have put them there
				return tenancy.DropMember(ctx, h.s.tenancy, box, from, to)
			}
			return tenancy.KeepFormerOwner(ctx, h.s.tenancy, box, from)
		},
		func() error {
			if h.s.backup == nil {
				return errors.New("a mailbox hand-over needs the audit log")
			}
			return h.s.backup.Audit("mailbox.hand_over", "system", "mailbox:"+box, "completed", map[string]any{"from": from, "to": to})
		},
	} {
		if handOverHook != nil {
			if err := handOverHook(i + 1); err != nil {
				return err
			}
		}
		if err := step(); err != nil {
			return err
		}
	}
	if handOverHook != nil {
		if err := handOverHook(4); err != nil {
			return err
		}
	}
	h.s.logger.Info("native mailbox change", "actor", "system", "action", "hand_over", "target", box, "src", from, "dst", to, "result", "completed")
	return nil
}

func (h sharedMailboxes) failed(box string, err *error) {
	if *err != nil {
		h.s.logger.Error("a shared mailbox was not passed on, or not completely; it is tried again", "target", box, "error", (*err).Error())
	}
}

func (h sharedMailboxes) assigned(box string) (sso.NativeAssignment, error) {
	a, ok, err := h.s.ssoLifecycle.NativeMailboxAssignment(box)
	if err != nil || !ok {
		return a, cmp.Or(err, sso.ErrNativeMailboxUnknown)
	}
	return a, nil
}

func (s *Server) openAssigned(a sso.NativeAssignment) (*mailbox.Store, error) {
	return mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
}

// finishHandOvers finishes the hand-overs that the ledger has committed. It runs after every
// org poll, so a process that ends in between leaves nothing behind.
func (s *Server) finishHandOvers(ctx context.Context) error {
	if !s.nativeMail {
		return nil
	}
	if owed, err := s.ssoLifecycle.HandOversOwed(ctx); err != nil || !owed {
		return err
	}
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.ssoLifecycle.FinishHandOversHeld(ctx, "")
}

// passMailboxesOn applies the hand-over rule after u's account was switched on or off here,
// outside a directory event. A failure leaves the mailboxes to the worker's next pass.
func (s *Server) passMailboxesOn(ctx context.Context, u users.User) {
	if !s.multiTenant() || !s.nativeMail {
		return
	}
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err == nil {
		err = s.ssoLifecycle.PassMailboxesOfHeld(ctx, u.NativeMailboxIssuer, u.SSOSub)
		release()
	}
	if err != nil {
		s.logger.Error("shared mailboxes were not passed on; it is tried again", "error", err.Error())
	}
}

// passEveryMailboxOn applies it to all of them, once a restore has ended: while it was held,
// a mailbox whose members staff had not confirmed stayed as open as it was.
func (s *Server) passEveryMailboxOn(ctx context.Context) {
	if !s.multiTenant() || !s.nativeMail {
		return
	}
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err == nil {
		err = s.ssoLifecycle.PassAllMailboxesOnHeld(ctx)
		release()
	}
	if err != nil {
		s.logger.Error("shared mailboxes were not looked at after the restore; those kept for their members are tried again", "error", err.Error())
	}
}

// dropFromMailboxes takes erased accounts out of the member lists of mailboxes that stay. One
// that was kept for them alone closes.
func (s *Server) dropFromMailboxes(ctx context.Context, ids []string) error {
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	var left []string
	for _, id := range ids {
		boxes, err := tenancy.SharedMailboxCandidates(ctx, s.tenancy, id)
		if err != nil {
			return err
		}
		for _, box := range boxes {
			owner, err := s.extraMailboxOwner(box)
			if err != nil {
				return err
			}
			if err := tenancy.DropMember(ctx, s.tenancy, box, id, owner); err != nil {
				return err
			}
		}
		left = append(left, boxes...)
	}
	return s.ssoLifecycle.PassMailboxesOnHeld(ctx, left...)
}

// eachSharedMailbox runs fn on every additional mailbox of org that none of ids owns: theirs
// go with them. On the shared_v2 layout one that passed on stays without an owner instead
// (sso.PurgeOwner.Founded), so there it runs on every one the ledger still has.
//
// ponytail: it opens each of them; keep an index of the grants if erasures ever need it.
func (s *Server) eachSharedMailbox(ctx context.Context, org string, ids []string, fn func(*mailbox.Store) error) error {
	if !s.nativeMail {
		return nil
	}
	shared, err := dbbackend.ServesShared(ctx)
	if err != nil {
		return err
	}
	all, err := s.ssoLifecycle.NativeMailboxesWithoutAddresses()
	if err != nil {
		return err
	}
	for _, m := range all {
		if m.Kind != "extra" || !shared && slices.Contains(ids, m.User) {
			continue
		}
		if !shared {
			u, err := s.users.Get(m.User)
			if errors.Is(err, users.ErrNotFound) {
				continue // its own purge takes it
			}
			if err != nil {
				return err
			}
			if u.OrgID != org {
				continue
			}
		}
		a, ok, err := s.ssoLifecycle.NativeMailboxAssignment(m.ID)
		if err != nil {
			return err
		}
		if !ok || a.Source == "" {
			continue
		}
		if shared {
			of, err := tenancy.SubjectOrg(ctx, s.tenancy, a.Owner.Issuer, a.Owner.Subject)
			if err != nil {
				return err
			}
			if of != org {
				continue
			}
		}
		st, err := s.openAssigned(a)
		if err != nil {
			return err
		}
		err = fn(st)
		_ = st.Close()
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// dropReads takes erased accounts' grants out of the mailboxes that stay.
func (s *Server) dropReads(ctx context.Context, org string, ids []string) error {
	return s.eachSharedMailbox(ctx, org, ids, func(st *mailbox.Store) error {
		for _, id := range ids {
			if err := st.DropReads(ctx, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) readsLeft(ctx context.Context, org string, ids []string) (left int, err error) {
	err = s.eachSharedMailbox(ctx, org, ids, func(st *mailbox.Store) error {
		for _, id := range ids {
			n, err := st.ReadGrants(ctx, id)
			if err != nil {
				return err
			}
			left += n
		}
		return nil
	})
	return left, err
}
