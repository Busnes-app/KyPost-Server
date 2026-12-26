package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

var orgBlockRequestID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func orgBlocksPortalURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	return u.String()
}

func (s *Server) orgBlockRoutesEnabled() bool {
	return s.multiTenant() && s.nativeMail && s.orgBlocksPortal != "" && strings.HasPrefix(canonicalOrigin(s.serverBaseURL), "https://")
}

func (s *Server) routesOrgMailBlocks(mux *http.ServeMux) {
	if !s.orgBlockRoutesEnabled() {
		return
	}
	const path = "/api/org/mail/blocks"
	mux.HandleFunc("POST "+path+"/requests", s.withAuth(s.withSameOrigin(withActionDigestLimit(4096, s.handleStageOrgBlock))))
	mux.HandleFunc("POST "+path+"/requests/{id}/finish", s.withAuth(s.withSameOrigin(s.handleFinishOrgBlock)))
	mux.HandleFunc("POST "+path+"/approve", withPublicRoute(s.handleApproveOrgBlock))
}

func orgBlockReply(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tenancy.ErrStale):
		writeTryLater(w) // also the public approval route: no session to speak of
	case errors.Is(err, ingress.ErrOrgBlockApproval), errors.Is(err, tenancy.ErrNotServed), errors.Is(err, tenancy.ErrOrgCell):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Organization approval is missing, expired or no longer valid."})
	case errors.Is(err, ingress.ErrMailBlockNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Sender block not found."})
	case errors.Is(err, ingress.ErrBlockFull), errors.Is(err, ingress.ErrMailBlockExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeUnavailable(w)
	}
}

func (s *Server) orgBlockSession(w http.ResponseWriter, r *http.Request) (AuthContext, string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	if refuseOtherSession(w, r, ac) {
		return ac, "", false
	}
	sess, token, ok := s.sessionOf(r)
	if !ok || !sess.SSOKySignOn || sess.UserID != ac.UserID || ac.ExportOnly || ac.OrgID == "" || ac.OrgID == s.staffOrg {
		orgBlockReply(w, ingress.ErrOrgBlockApproval)
		return ac, "", false
	}
	return ac, token, true
}

func (s *Server) handleStageOrgBlock(w http.ResponseWriter, r *http.Request) {
	ac, token, ok := s.orgBlockSession(w, r)
	if !ok {
		return
	}
	var action ingress.OrgBlockAction
	if !decodeOrgBlockRequest(r.Body, &action) || !validateOrgBlockAction(&action) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid sender block request."})
		return
	}
	lifetime := int64(180)
	if action.Action != "list" {
		if !s.confirmSSOStepUp(w, r, ac.UserID, token) {
			return
		}
		lifetime = int64(ssoStepUpGrantTTL.Seconds())
	}
	id, err := sso.RandomToken(32)
	if err != nil {
		writeUnavailable(w)
		return
	}
	issuer := s.ssoStore.Load().IssuerURL
	err = s.withOrgBlockStore(r.Context(), ac.OrgID, ac.UserID, issuer, "", "", true, func(ctx context.Context, h *ingress.Store, scope ingress.MailBlockScope, _ int64) error {
		return h.StageOrgBlock(ctx, scope, sessionHash(token), id, action, lifetime)
	})
	if err != nil {
		orgBlockReply(w, err)
		return
	}
	q := url.Values{"request": {id}, "mail_origin": {canonicalOrigin(s.serverBaseURL)}}
	writeJSON(w, http.StatusAccepted, map[string]string{"request": id, "portalUrl": s.orgBlocksPortal + "#" + q.Encode()})
}

func validateOrgBlockAction(a *ingress.OrgBlockAction) bool {
	switch a.Action {
	case "list":
		return a.Kind == "" && a.Value == "" && a.ID == ""
	case "add":
		value, err := ingress.NormalizeMailBlock(a.Kind, a.Value)
		a.Value = value
		return err == nil && a.ID == ""
	case "remove":
		return a.Kind == "" && a.Value == "" && len(a.ID) == 32
	default:
		return false
	}
}

func decodeOrgBlockRequest(body io.Reader, dst any) bool {
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

func (s *Server) handleApproveOrgBlock(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.ssoRateLimited(w, r) {
		return
	}
	var req struct {
		Request string `json:"request"`
	}
	grant, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !bearer || grant == "" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" ||
		!decodeOrgBlockRequest(http.MaxBytesReader(w, r.Body, 1024), &req) || !orgBlockRequestID.MatchString(req.Request) {
		orgBlockReply(w, ingress.ErrOrgBlockApproval)
		return
	}
	settings := s.ssoStore.Load()
	p, _, err := s.ssoProvider(r, settings)
	if err != nil {
		writeUnavailable(w)
		return
	}
	g, err := p.VerifyOrgBlocksGrant(r.Context(), grant)
	if err != nil {
		orgBlockReply(w, ingress.ErrOrgBlockApproval)
		return
	}
	ctx := dbbackend.WithOrg(r.Context(), g.Org)
	u, err := s.users.GetBySSOSubIssuer(g.Issuer, g.Subject)
	if errors.Is(err, users.ErrNotFound) || err == nil && !s.orgAdmit(AuthContext{OrgID: g.Org}, u) {
		orgBlockReply(w, ingress.ErrOrgBlockApproval)
		return
	}
	if err != nil {
		writeUnavailable(w)
		return
	}
	err = s.withOrgBlockStore(ctx, g.Org, u.ID, g.Issuer, g.Subject, g.Cell, true, func(ctx context.Context, h *ingress.Store, scope ingress.MailBlockScope, floor int64) error {
		if g.Issued <= floor {
			return ingress.ErrOrgBlockApproval
		}
		return h.ApproveOrgBlock(ctx, scope, req.Request, g.Issuer, g.ID, g.Issued, g.Expires, floor)
	})
	if err != nil {
		orgBlockReply(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleFinishOrgBlock(w http.ResponseWriter, r *http.Request) {
	ac, token, ok := s.orgBlockSession(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !orgBlockRequestID.MatchString(id) {
		orgBlockReply(w, ingress.ErrOrgBlockApproval)
		return
	}
	issuer := s.ssoStore.Load().IssuerURL
	var result ingress.OrgBlockResult
	err := s.withOrgBlockStore(r.Context(), ac.OrgID, ac.UserID, issuer, "", "", false, func(ctx context.Context, h *ingress.Store, scope ingress.MailBlockScope, floor int64) error {
		sess, live, err := s.lookupSession(ctx, token)
		if err != nil {
			return err
		}
		now := time.Now()
		if !live || sess.UserID != ac.UserID || !sess.SSOKySignOn || sess.ExportOnly || s.sessionExpired(sess, now) {
			return ingress.ErrOrgBlockApproval
		}
		result, err = h.FinishOrgBlock(ctx, scope, sessionHash(token), id, issuer, floor)
		return err
	})
	if err != nil {
		orgBlockReply(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) withOrgBlockStore(ctx context.Context, org, account, issuer, subject, cell string, shared bool, work func(context.Context, *ingress.Store, ingress.MailBlockScope, int64) error) error {
	if org == "" || org == s.staffOrg || account == "" || issuer == "" {
		return ingress.ErrOrgBlockApproval
	}
	return s.withAccountOrgFence(ctx, org, shared, func(ctx context.Context) error {
		if err := s.orgServe(ctx, org); err != nil {
			return err
		}
		home, err := tenancy.OrgCell(ctx, s.tenancy, org, s.staffOrg, s.cells)
		if err != nil {
			return err
		}
		if cell != "" && home != cell {
			return ingress.ErrOrgBlockApproval
		}
		if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
			return err
		}
		released, found, err := s.ssoLifecycle.NativeRestoreReleased(s.stateDir)
		if err != nil {
			return err
		}
		// A restarted replica may be serving a promoted standby that lost recent spends.
		floor := s.orgBlockBootFloor
		if found {
			if released.CompletedAt == nil {
				return ingress.ErrOrgBlockApproval
			}
			floor = max(floor, released.CompletedAt.Unix())
		}
		u, err := s.users.Get(account)
		if err != nil {
			return err
		}
		if u.SSOSub == "" || u.SSOIssuer != issuer || u.OrgID != org || subject != "" && u.SSOSub != subject {
			return ingress.ErrOrgBlockApproval
		}
		bound, err := tenancy.SubjectOrg(ctx, s.tenancy, issuer, u.SSOSub)
		if err != nil {
			return err
		}
		if bound != org {
			return ingress.ErrOrgBlockApproval
		}
		return s.ssoLifecycle.WithNativeSharedAccess(ctx, s.stateDir, issuer, s.users, []string{account}, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
			actor := current[account]
			if actor.UserID() != account || actor.Owner.Subject != u.SSOSub {
				return ingress.ErrOrgBlockApproval
			}
			h, err := s.openHolding()
			if err != nil {
				return err
			}
			if h == nil {
				return ingress.ErrOrgBlockApproval
			}
			defer h.Close()
			return work(ctx, h, ingress.MailBlockScope{Org: org, Account: account}, floor)
		})
	})
}
