package api

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handleMailboxMembers lists (GET) or replaces (POST {members:[userID]}) an extra
// mailbox's members besides its owner: multi mode only. New mail to the mailbox is
// encrypted to every member's key (shared-mailbox fan-out design). Members must be native
// accounts of the owner's org; an unknown, foreign or other-org mailbox is 404.
func (s *Server) handleMailboxMembers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		Members     []string `json:"members"`
		ReportGrant *struct {
			Actor   string `json:"actor"`
			Enabled *bool  `json:"enabled"`
		} `json:"reportGrant"`
	}
	if r.Method == http.MethodPost && !s.nativeDomainGate(w, r, &body) {
		return
	}
	if !s.multiTenant() {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "shared mailboxes need a multi-tenant install", "code": "multi_tenant_only"})
		return
	}
	id := r.PathValue("id")
	owner, err := s.sharedMailboxOwner(r, id)
	if errors.Is(err, users.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "mailbox not found"})
		return
	}
	if err != nil {
		http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if g := body.ReportGrant; g != nil {
			if body.Members != nil || g.Enabled == nil || g.Actor == "" {
				http.Error(w, "invalid report grant", 400)
				return
			}
			body.Members = []string{g.Actor}
		} else if body.Members == nil {
			http.Error(w, "missing members", 400)
			return
		}
		if len(body.Members) > tenancy.MaxMailboxMembers {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": tenancy.ErrTooManyMembers.Error(), "code": "too_many_members"})
			return
		}
		var change func(context.Context) error
		if g := body.ReportGrant; g != nil {
			change = func(ctx context.Context) error {
				return tenancy.SetReportGrant(ctx, s.tenancy, id, g.Actor, *g.Enabled)
			}
		} else {
			change = func(ctx context.Context) error {
				if err := tenancy.SetMailboxMembers(ctx, s.tenancy, id, body.Members); err != nil {
					return err
				}
				// A mailbox whose owner has no access opens for its first member, or passes to them.
				return s.ssoLifecycle.PassMailboxesOnHeld(ctx, id)
			}
		}
		refused, answer, err := s.changeMailboxMembers(r, id, owner, body.Members, change)
		if refused != 0 {
			writeJSON(w, refused, answer)
			return
		}
		if err != nil {
			http.Error(w, "mailbox members were not saved", http.StatusServiceUnavailable)
			return
		}
		ac, _ := authFromContext(r)
		action := "set_members"
		if body.ReportGrant != nil {
			action = "set_report_grant"
		}
		s.logger.Info("native mailbox change", "actor", ac.UserID, "action", action, "target", id, "result", "ok")
	}
	members, err := tenancy.MailboxMembers(r.Context(), s.tenancy, id)
	ownerID, ownerErr := s.extraMailboxOwner(id)
	if err = cmp.Or(err, ownerErr); err != nil {
		http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
		return
	}
	// After a hand-over the list still names the new owner.
	members = slices.DeleteFunc(members, func(m string) bool { return m == ownerID })
	writeJSON(w, http.StatusOK, map[string]any{"mailbox": id, "members": members})
}

// changeMailboxMembers runs change under the directory fence, which a hand-over and the start
// of an erasure take too. Everything is asked again there: owner, read before, still owns the
// mailbox, and neither they nor any of members is being erased. A refusal is a status and its
// answer.
func (s *Server) changeMailboxMembers(r *http.Request, id string, owner users.User, members []string, change func(context.Context) error) (int, map[string]any, error) {
	ctx, release, err := s.ssoLifecycle.LockDirectoryContext(r.Context())
	if err != nil {
		return 0, nil, err
	}
	defer release()
	if now, err := s.extraMailboxOwner(id); err != nil {
		return 0, nil, err
	} else if now != owner.ID {
		return http.StatusConflict, map[string]any{"error": "the mailbox has passed to another owner; reload and try again", "code": "owner_changed"}, nil
	}
	if erased, err := tenancy.Purged(ctx, s.tenancy, owner.OrgID, owner.SSOSub); err != nil {
		return 0, nil, err
	} else if erased {
		return http.StatusNotFound, map[string]any{"error": "mailbox not found"}, nil
	}
	if ok, err := s.membersValid(ctx, r, owner, members); err != nil {
		return 0, nil, err
	} else if !ok {
		return http.StatusBadRequest, map[string]any{"error": "each member must be another native account of the mailbox owner's org", "code": "invalid_member"}, nil
	}
	// What an earlier hand-over still owes would put its former owner back into the list later.
	if err := s.ssoLifecycle.FinishHandOversHeld(ctx, id); err != nil {
		return 0, nil, err
	}
	return 0, nil, change(ctx)
}

// membersValid reports whether each of members can be one beside owner: another org's account
// answers like a missing one, and so does one being erased. The caller holds the directory
// fence, which an erasure takes to begin.
func (s *Server) membersValid(ctx context.Context, r *http.Request, owner users.User, members []string) (bool, error) {
	for _, m := range members {
		u, err := s.users.Get(m)
		if errors.Is(err, users.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if u.ID == owner.ID || u.OrgID != owner.OrgID || !s.staffOrgAdmit(r, u) || u.NativeMailboxSource == "" {
			return false, nil
		}
		if erased, err := tenancy.Purged(ctx, s.tenancy, u.OrgID, u.SSOSub); err != nil || erased {
			return false, err
		}
	}
	return true, nil
}

// sharedMailboxOwner is the owner of extra mailbox id in the staff-selected org; anything
// else is users.ErrNotFound.
func (s *Server) sharedMailboxOwner(r *http.Request, id string) (users.User, error) {
	if !extraMailboxID.MatchString(id) {
		return users.User{}, users.ErrNotFound
	}
	if ok, err := s.staffMailboxAdmit(r, id); err != nil {
		return users.User{}, err
	} else if !ok {
		return users.User{}, users.ErrNotFound
	}
	ownerID, err := s.extraMailboxOwner(id)
	if err != nil {
		return users.User{}, err
	}
	u, err := s.users.Get(ownerID)
	if err == nil && !s.staffOrgAdmit(r, u) {
		err = users.ErrNotFound
	}
	if err == nil {
		// The mailbox goes with its owner's erasure.
		if erased, perr := tenancy.Purged(r.Context(), s.tenancy, u.OrgID, u.SSOSub); perr != nil {
			err = perr
		} else if erased {
			err = users.ErrNotFound
		}
	}
	return u, err
}
