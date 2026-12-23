package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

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
// methods run under the directory fence, inside the ledger's write.
type sharedMailboxes struct{ s *Server }

// Members lists the members who may own the mailbox, the oldest account first: a mail
// account of the owner's org, not being erased. Org administrators are our own staff and
// have no mailbox, so none is ever preferred.
func (h sharedMailboxes) Members(ctx context.Context, box, owner string) ([]string, error) {
	from, err := h.s.users.Get(owner)
	if err != nil {
		return nil, err
	}
	if _, held := h.s.heldEpoch(); held {
		if listed, err := tenancy.MembersListed(ctx, h.s.tenancy, box); err != nil {
			return nil, err
		} else if !listed {
			return nil, fmt.Errorf("mailbox %s: %w", box, errMembersUnconfirmed)
		}
	}
	ids, err := tenancy.MailboxMembers(ctx, h.s.tenancy, box)
	if err != nil {
		return nil, err
	}
	var members []users.User
	for _, id := range ids {
		u, err := h.s.users.Get(id)
		if errors.Is(err, users.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if u.ID == owner || u.OrgID != from.OrgID || u.NativeMailboxSource == "" {
			continue
		}
		if erased, err := tenancy.Purged(ctx, h.s.tenancy, u.OrgID, u.SSOSub); err != nil {
			return nil, err
		} else if !erased {
			members = append(members, u)
		}
	}
	slices.SortFunc(members, func(a, b users.User) int {
		return cmp.Or(strings.Compare(a.CreatedAt, b.CreatedAt), strings.Compare(a.ID, b.ID))
	})
	out := make([]string, len(members))
	for i, u := range members {
		out[i] = u.ID
	}
	return out, nil
}

func (h sharedMailboxes) Closed(ctx context.Context, userIDs []string) (map[string]bool, error) {
	closed := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		closed[id] = true
	}
	return closed, h.s.users.WithCurrentUsersByIDs(ctx, userIDs, func(all []users.User) error {
		for _, u := range all {
			if u.Active && !u.SSOLinkRevoked() {
				delete(closed, u.ID)
			}
		}
		return nil
	})
}

// HandOver keeps the former owner as a member who can go on reading, gives the mailbox's
// documents to the new owner's account and writes the audit entry.
func (h sharedMailboxes) HandOver(ctx context.Context, box, from, to string) error {
	if h.s.backup == nil {
		return errors.New("a mailbox hand-over needs the audit log")
	}
	a, ok, err := h.s.ssoLifecycle.NativeMailboxAssignment(box)
	if err != nil || !ok {
		return cmp.Or(err, sso.ErrNativeMailboxUnknown)
	}
	if err := tenancy.KeepFormerOwner(ctx, h.s.tenancy, box, from); err != nil {
		return err
	}
	if err := vol.OpenDocument(a.Dir(h.s.stateDir)).ChangeOwner(ctx, to); err != nil {
		return err
	}
	// What the former owner can still read is a comfort, never a reason to keep the
	// mailbox closed for everybody else.
	if err := h.grantReads(ctx, a, from); err != nil {
		h.s.logger.Error("a former mailbox owner may not see its earlier mail", "target", box, "error", err.Error())
	}
	if err := h.s.backup.Audit("mailbox.hand_over", "system", "mailbox:"+box, "verified", map[string]any{"from": from, "to": to}); err != nil {
		return err
	}
	h.s.logger.Info("native mailbox change", "actor", "system", "action", "hand_over", "target", box, "from", from, "to", to, "result", "ok")
	return nil
}

func (h sharedMailboxes) grantReads(ctx context.Context, a sso.NativeAssignment, member string) error {
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(h.s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.GrantReads(ctx, member, pgpmail.OuterPlaceholderSubject)
}

// passMailboxesOn applies the hand-over rule after an account was switched on or off here,
// outside a directory event. A failure leaves the mailboxes waiting for the next one.
func (s *Server) passMailboxesOn(ctx context.Context) {
	if !s.multiTenant() || !s.nativeMail {
		return
	}
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err == nil {
		err = s.ssoLifecycle.HandOverMailboxesHeld(ctx, "", "")
		release()
	}
	if err != nil {
		s.logger.Error("shared mailboxes were not passed on; the next directory event tries again", "error", err.Error())
	}
}

// dropFromMailboxes takes erased accounts out of the member lists of mailboxes that stay.
func (s *Server) dropFromMailboxes(ctx context.Context, ids []string) error {
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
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
	}
	return nil
}
