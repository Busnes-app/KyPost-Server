package api

import (
	"cmp"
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
		for _, m := range body.Members {
			u, err := s.users.Get(m)
			if err != nil && !errors.Is(err, users.ErrNotFound) {
				http.Error(w, "mailbox authority is unavailable", http.StatusServiceUnavailable)
				return
			}
			// Another org's account answers like a missing one.
			if err != nil || u.ID == owner.ID || u.OrgID != owner.OrgID || !s.staffOrgAdmit(r, u) || u.NativeMailboxSource == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "each member must be another native account of the mailbox owner's org", "code": "invalid_member"})
				return
			}
		}
		ctx, release, err := s.ssoLifecycle.LockDirectoryContext(r.Context())
		if err == nil {
			// The checks above were against this owner; a hand-over may have come between.
			if now, ownerErr := s.extraMailboxOwner(id); ownerErr != nil {
				err = ownerErr
			} else if now != owner.ID {
				release()
				writeJSON(w, http.StatusConflict, map[string]any{"error": "the mailbox has passed to another owner; reload and try again", "code": "owner_changed"})
				return
			} else if g := body.ReportGrant; g != nil {
				err = tenancy.SetReportGrant(ctx, s.tenancy, id, g.Actor, *g.Enabled)
			} else {
				// A mailbox whose owner has no access opens for its first member, or passes to them.
				if err = tenancy.SetMailboxMembers(ctx, s.tenancy, id, body.Members); err == nil {
					err = s.ssoLifecycle.HandOverMailboxesHeld(ctx, "", "")
				}
			}
			release()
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
