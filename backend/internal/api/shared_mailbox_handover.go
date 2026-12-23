package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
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
// have no mailbox, so none is ever preferred. A recorded purge of the owner has the mailbox in
// its list already, so nobody can take it over any more.
func (h sharedMailboxes) Members(ctx context.Context, box, owner string) ([]string, error) {
	from, err := h.s.users.Get(owner)
	if err != nil {
		return nil, err
	}
	if listed, err := tenancy.Purged(ctx, h.s.tenancy, from.OrgID, from.SSOSub); err != nil || listed {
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

func (h sharedMailboxes) Standings(ctx context.Context, userIDs []string) (map[string]sso.Standing, error) {
	out := make(map[string]sso.Standing, len(userIDs))
	return out, h.s.users.WithCurrentUsersByIDs(ctx, userIDs, func(all []users.User) error {
		for _, u := range all {
			switch {
			case !u.Active && u.DirectoryDeleted:
				out[u.ID] = sso.StandingEnded
			case !u.Active || u.SSOLinkRevoked():
				out[u.ID] = sso.StandingClosed
			case u.Paused:
				out[u.ID] = sso.StandingPaused
			default:
				out[u.ID] = sso.StandingOpen
			}
		}
		return nil
	})
}

const handOverAudit = "mailbox.hand_over"

type handOver struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
}

// HandOver records that the mailbox is to pass on, keeps the former owner as a member who can
// go on reading, unless they are being erased, and gives the mailbox's documents to the new
// owner's account. Every step can be repeated and any failure leaves the owner as it is. The
// ledger commits after it, so finishHandOvers records that it has happened.
func (h sharedMailboxes) HandOver(ctx context.Context, box, from, to string, erased bool) (err error) {
	defer func() {
		if err != nil {
			h.s.logger.Error("a shared mailbox was not passed on; it is tried again", "target", box, "error", err.Error())
		}
	}()
	a, ok, err := h.s.ssoLifecycle.NativeMailboxAssignment(box)
	if err != nil || !ok {
		return cmp.Or(err, sso.ErrNativeMailboxUnknown)
	}
	if err := h.s.startHandOver(ctx, box, from, to); err != nil {
		return err
	}
	if err := tenancy.KeepFormerOwner(ctx, h.s.tenancy, box, from); err != nil {
		return err
	}
	if !erased {
		st, err := h.s.openAssigned(a)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.GrantReads(ctx, from, pgpmail.OuterPlaceholderSubject); err != nil {
			return err
		}
	}
	return vol.OpenDocument(a.Dir(h.s.stateDir)).ChangeOwner(ctx, to)
}

func (s *Server) openAssigned(a sso.NativeAssignment) (*mailbox.Store, error) {
	return mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
}

// startHandOver writes the audit entry for a hand-over that is about to happen, once however
// often it is tried.
func (s *Server) startHandOver(ctx context.Context, box, from, to string) error {
	if s.backup == nil {
		return errors.New("a mailbox hand-over needs the audit log")
	}
	open, err := s.globalStore.UnfinishedAudits(ctx, handOverAudit)
	if err != nil {
		return err
	}
	for _, row := range open {
		var h handOver
		if row.Target != "mailbox:"+box || json.Unmarshal([]byte(row.Details), &h) != nil {
			continue
		}
		if h.From == from && h.To == to {
			return nil
		}
		if h.To == from { // happened, and the mailbox passes on again already
			if err := s.auditHandOver(box, "completed", h); err != nil {
				return err
			}
		}
	}
	id, err := fsutil.NewUUIDv4()
	if err != nil {
		return err
	}
	return s.auditHandOver(box, "started", handOver{ID: id, From: from, To: to})
}

// auditHandOver writes opaque account and mailbox IDs only.
func (s *Server) auditHandOver(box, outcome string, h handOver) error {
	if err := s.backup.Audit(handOverAudit, "system", "mailbox:"+box, outcome, map[string]any{"id": h.ID, "from": h.From, "to": h.To}); err != nil {
		return err
	}
	s.logger.Info("native mailbox change", "actor", "system", "action", "hand_over", "target", box, "src", h.From, "dst", h.To, "result", outcome)
	return nil
}

// handOverRetry is how long finishHandOvers itself repeats a hand-over that did not happen;
// after it only the next directory event does.
const handOverRetry = 24 * time.Hour

// finishHandOvers completes the audit entries of hand-overs the ledger has committed. One that
// has started and not happened is tried again. It runs after every org poll, so a process that
// ends in between leaves nothing behind.
func (s *Server) finishHandOvers(ctx context.Context, now time.Time) error {
	if s.backup == nil || !s.nativeMail {
		return nil
	}
	open, err := s.globalStore.UnfinishedAudits(ctx, handOverAudit)
	if err != nil {
		return err
	}
	tried := false
	for _, row := range open {
		var h handOver
		if err := json.Unmarshal([]byte(row.Details), &h); err != nil {
			return err
		}
		box := strings.TrimPrefix(row.Target, "mailbox:")
		owner, err := s.extraMailboxOwner(box)
		if at, atErr := time.Parse(time.RFC3339, row.At); err == nil && owner != h.To && !tried && atErr == nil && now.Sub(at) < handOverRetry {
			tried = true
			s.passMailboxesOn(ctx)
			owner, err = s.extraMailboxOwner(box)
		}
		if err != nil {
			return err
		}
		if owner == h.To {
			if err := s.auditHandOver(box, "completed", h); err != nil {
				return err
			}
		}
	}
	return nil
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

// dropFromMailboxes takes erased accounts out of the member lists of mailboxes that stay. One
// that was kept for them alone closes.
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
	return s.ssoLifecycle.HandOverMailboxesHeld(ctx, "", "")
}

// eachSharedMailbox runs fn on every additional mailbox of org that none of ids owns.
//
// ponytail: it opens each of them; keep an index of the grants if erasures ever need it.
func (s *Server) eachSharedMailbox(ctx context.Context, org string, ids []string, fn func(*mailbox.Store) error) error {
	if !s.nativeMail {
		return nil
	}
	all, err := s.ssoLifecycle.NativeMailboxesWithoutAddresses()
	if err != nil {
		return err
	}
	for _, m := range all {
		if m.Kind != "extra" || slices.Contains(ids, m.User) {
			continue
		}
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
		a, ok, err := s.ssoLifecycle.NativeMailboxAssignment(m.ID)
		if err != nil {
			return err
		}
		if !ok || a.Source == "" {
			continue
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
