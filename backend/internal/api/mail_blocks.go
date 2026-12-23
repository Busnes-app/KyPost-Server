package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
)

func (s *Server) handleMailBlocks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	if refuseOtherSession(w, r, ac) {
		return
	}
	if !s.nativeMail || ac.ExportOnly {
		http.NotFound(w, r)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	if u.NativeMailboxSource == "" || !s.orgAdmit(ac, u) {
		http.NotFound(w, r)
		return
	}
	var kind, value, authSecret, code string
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var readErr error
		if r.Method == http.MethodPost {
			var body struct {
				Kind       string `json:"kind"`
				Value      string `json:"value"`
				AuthSecret string `json:"authSecret"`
				Code       string `json:"code"`
			}
			readErr = decoder.Decode(&body)
			kind, value, authSecret, code = body.Kind, body.Value, body.AuthSecret, body.Code
		} else {
			var body struct {
				AuthSecret string `json:"authSecret"`
				Code       string `json:"code"`
			}
			readErr = decoder.Decode(&body)
			authSecret, code = body.AuthSecret, body.Code
		}
		if readErr != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid sender block request", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			if _, err := ingress.NormalizeMailBlock(kind, value); err != nil {
				http.Error(w, "enter one sender address or exact domain", http.StatusBadRequest)
				return
			}
		}
		if ac.SSOSession {
			sess, token, ok := s.sessionOf(r)
			if !ok || !sess.SSOKySignOn || sess.UserID != ac.UserID {
				writeUnavailable(w)
				return
			}
			if !s.confirmSSOStepUp(w, r, sess.UserID, token) {
				return
			}
		} else {
			if !s.confirmAccountCredentialNoRecord(w, r, ac.UserID, authSecret) || u.TOTPEnabled && !s.confirmSecondFactor(w, r, u, strings.TrimSpace(code)) {
				return
			}
			s.passwordChangeLockout.recordSuccess(s.stepUpLockoutKey(ac.UserID, r))
			s.mfaLockout.recordSuccess(ac.UserID)
		}
	}
	holding, err := s.openHolding()
	if err != nil {
		writeUnavailable(w)
		return
	}
	if holding == nil {
		http.NotFound(w, r)
		return
	}
	defer holding.Close()
	scope := ingress.MailBlockScope{Org: ac.OrgID, Account: ac.UserID}
	if !s.multiTenant() {
		scope.Org = ""
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		blocks, days, err := holding.MailBlocks(r.Context(), scope)
		if err != nil {
			writeUnavailable(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"blocks": blocks, "days": days})
		return
	}
	issuer := s.ssoStore.Load().IssuerURL
	id := r.PathValue("id")
	var block ingress.MailBlock
	err = s.withAccountOrgFence(r.Context(), scope.Org, true, func(ctx context.Context) error {
		return s.ssoLifecycle.WithNativeMailAccess(ctx, s.stateDir, issuer, s.users, []string{ac.UserID}, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
			if current[ac.UserID].UserID() != ac.UserID {
				return ingress.ErrMailBlockNotFound
			}
			if err := s.orgServe(ctx, ac.OrgID); err != nil {
				return err
			}
			if r.Method == http.MethodPost {
				var err error
				block, err = holding.PutMailBlock(ctx, scope, kind, value)
				return err
			}
			return holding.RemoveMailBlock(ctx, scope, id)
		})
	})
	switch {
	case errors.Is(err, ingress.ErrMailBlockNotFound):
		http.NotFound(w, r)
	case errors.Is(err, ingress.ErrBlockFull), errors.Is(err, ingress.ErrMailBlockExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	case err != nil:
		writeUnavailable(w)
	case r.Method == http.MethodPost:
		writeJSON(w, http.StatusCreated, map[string]any{"block": block})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"removed": true})
	}
}
