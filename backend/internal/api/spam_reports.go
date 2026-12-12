package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/receipt"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func reportJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

func parseReport(w http.ResponseWriter, r *http.Request, action state.ReportAction) (string, state.ReportRequest, bool) {
	var req state.ReportRequest
	switch action {
	case state.ReadReport:
		var b struct {
			Ref   string `json:"messageRef"`
			Nonce string `json:"nonce"`
		}
		if reportJSON(w, r, 4096, &b) {
			n, err := base64.RawURLEncoding.Strict().DecodeString(b.Nonce)
			req.Nonce = b.Nonce
			return b.Ref, req, err == nil && len(n) == 12 && len(b.Nonce) == 16
		}
	case state.CancelReport:
		var b struct {
			Ref     string `json:"messageRef"`
			Receipt string `json:"receipt"`
		}
		if reportJSON(w, r, 16384, &b) {
			req.Header = b.Receipt
			return b.Ref, req, b.Receipt != ""
		}
	case state.SubmitReport:
		var b struct {
			Ref      string `json:"messageRef"`
			Receipt  string `json:"receipt"`
			Expected *int64 `json:"expected_generation"`
			Junk     bool   `json:"junkFuture"`
		}
		if reportJSON(w, r, 16384, &b) && b.Expected != nil && *b.Expected >= 0 {
			req.Header, req.Expected, req.JunkFuture = b.Receipt, *b.Expected, b.Junk
			return b.Ref, req, b.Receipt != ""
		}
	}
	return "", req, false
}

func reportError(w http.ResponseWriter, err error) {
	var code state.ReportError
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, receipt.ErrInvalid), errors.Is(err, state.ErrDirectFeedback):
		code = "invalid_receipt"
	case !errors.As(err, &code):
		writeUnavailable(w)
		return
	case code == state.ReportDenied:
		status = http.StatusForbidden
	case code == state.ReceiptExpired:
		status = http.StatusUnprocessableEntity
	case code == state.CleanupPending || code == state.GenerationMismatch:
		status = http.StatusConflict
	case code == state.JunkLimit || code == state.ReactivationLimit:
		status = http.StatusTooManyRequests
	}
	writeJSON(w, status, map[string]any{"error": code, "code": code})
}

// Resolve the owner without changing the actor. Removed members need this
// path for their own withdrawal, so final authorization lives in Report.
func (s *Server) reportMessage(r *http.Request, ref string, req *state.ReportRequest) error {
	ac, _ := authFromContext(r)
	ctx := r.Context()
	req.Actor = ac.UserID
	req.Mailbox = cmp.Or(r.Header.Get(mailboxHeader), ac.UserID)
	req.Multi = s.multiTenant()
	req.Cell = "install"
	req.LocalDir = filepath.Join(s.stateDir, "receiving", "receipt-signer")
	if config.HostedBuild {
		if len(s.cells) != 1 {
			return state.ReportDenied
		}
		cell, ok := tenancy.RelayCode(s.cells[0])
		if !ok {
			return state.ReportDenied
		}
		req.Cell, req.LocalDir, req.SecretDir = cell, "", config.SecretDir()
	}
	if !s.nativeMail || ac.ExportOnly || req.Mailbox != ac.UserID && !extraMailboxID.MatchString(req.Mailbox) {
		return state.ReportDenied
	}
	if _, native, err := s.nativeMailAssignment(ctx, ac.UserID); err != nil || !native {
		return state.ReportDenied
	}
	a, found, err := s.ssoLifecycle.NativeMailboxAssignment(req.Mailbox)
	if err != nil || !found {
		return state.ReportDenied
	}
	req.Owner = a.UserID()
	if req.Owner != ac.UserID && (!req.Multi || !extraMailboxID.MatchString(req.Mailbox)) {
		return state.ReportDenied
	}
	owner, err := s.users.Get(req.Owner)
	if err != nil || !s.orgAdmit(ac, owner) {
		return state.ReportDenied
	}
	a, native, err := s.nativeMailboxAssignment(ctx, owner.ID, req.Mailbox)
	if err != nil || !native {
		return state.ReportDenied
	}
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		return err
	}
	defer st.Close()
	client, err := mailbox.NewClient(st, a.Address)
	if err != nil {
		return err
	}
	id, err := imapadapter.ResolveMessageReference(client, ref)
	if err != nil {
		return state.ReportDenied
	}
	req.Message, err = strconv.ParseInt(id, 10, 64)
	if err != nil {
		return state.ReportDenied
	}
	req.CopyID, err = st.ReportCopy(ctx, req.Message)
	if err != nil || req.CopyID == "" {
		return state.ReportDenied
	}
	return nil
}

func (s *Server) spamReport(action state.ReportAction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ref, req, ok := parseReport(w, r, action)
		if !ok || ref == "" {
			http.Error(w, "invalid spam report request", 400)
			return
		}
		ac, _ := authFromContext(r)
		if refuseOtherSession(w, r, ac) || s.refuseUntilEncryptionSetup(w, r, ac) {
			return
		}
		if s.globalStore == nil {
			writeUnavailable(w)
			return
		}
		if err := s.reportMessage(r, ref, &req); err != nil {
			reportError(w, err)
			return
		}
		result, err := s.globalStore.Report(r.Context(), req, action)
		if err != nil {
			reportError(w, err)
			return
		}
		if action == state.ReadReport {
			result.Move, result.Junk = "", ""
		}
		if m := result.Work; m != nil {
			moved, err := s.applyReportMove(r.Context(), *m)
			if err != nil {
				if !m.Undo && m.Intent == "" {
					writeUnavailable(w)
					return
				}
				result.Move = "pending"
			} else if !m.Undo {
				result.Move = moved
			}
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func (s *Server) applyReportMove(ctx context.Context, m state.ReportMove) (string, error) {
	ac := AuthContext{UserID: m.Actor}
	if s.multiTenant() {
		org, err := tenancy.ReportActorOrg(ctx, s.tenancy, m.Actor)
		if err != nil {
			return "", err
		}
		ac.OrgID = org
	} else if m.Actor != m.Owner {
		return "", state.ReportDenied
	}
	owner, err := s.users.Get(m.Owner)
	if err != nil {
		return "", err
	}
	if !s.orgAdmit(ac, owner) {
		return "", state.ReportDenied
	}
	a, native, err := s.nativeMailboxAssignment(ctx, owner.ID, m.Mailbox)
	if err != nil {
		return "", err
	}
	if !native || a.UserID() != m.Owner || a.Owner.Mailbox != m.Mailbox {
		return "", state.ReportDenied
	}
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	if err != nil {
		return "", err
	}
	if m.SharedToken != "" {
		err = st.MoveSharedJunk(ctx, m.Actor, m.Reference, m.Message, m.Generation, m.Undo)
		st.Close()
		return "done", s.finishSharedJunk(ctx, m, err)
	}
	result, err := st.ApplyJunk(ctx, mailbox.JunkChange{Message: m.Message, Actor: m.Actor, Nonce: m.Nonce, Intent: m.Intent, Generation: m.Generation, LastActive: m.LastActive, Undo: m.Undo, MoveFolder: m.Folder})
	st.Close()
	if err != nil {
		return "", err
	}
	return result, s.globalStore.FinishReportMove(ctx, m, result)
}

// A stale selection, missing copy grant or active link is terminal.
// Never replay it later against a different folder state.
func (s *Server) finishSharedJunk(ctx context.Context, m state.ReportMove, moveErr error) error {
	if moveErr != nil && !errors.Is(moveErr, mailbox.ErrNotFound) {
		return moveErr
	}
	if err := tenancy.FinishSharedJunk(ctx, s.tenancy, m, false); err != nil {
		return err
	}
	return moveErr
}

func (s *Server) handleJunkSenders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ac, _ := authFromContext(r)
	if refuseOtherSession(w, r, ac) {
		return
	}
	if _, ok, err := s.nativeMailAssignment(r.Context(), ac.UserID); ac.ExportOnly || err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	if s.globalStore == nil {
		writeUnavailable(w)
		return
	}
	if r.Method == http.MethodDelete {
		var body struct {
			ID string `json:"id"`
		}
		if !reportJSON(w, r, 4096, &body) || len(body.ID) != 32 {
			http.Error(w, "invalid sender", 400)
			return
		}
		if err := s.globalStore.DeleteJunkSender(r.Context(), ac.UserID, body.ID); err != nil {
			writeUnavailable(w)
			return
		}
	}
	list, err := s.globalStore.JunkSenders(r.Context(), ac.UserID)
	if err != nil {
		writeUnavailable(w)
		return
	}
	writeJSON(w, 200, map[string]any{"senders": list})
}

func (s *Server) StartReportSweeper(ctx context.Context) {
	if s.globalStore == nil || !s.nativeMail {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		moves, err := s.globalStore.PendingReportMoves(ctx)
		if s.multiTenant() {
			shared, e := tenancy.PendingSharedJunk(ctx, s.tenancy)
			moves = append(moves, shared...)
			err = errors.Join(err, e)
		}
		for _, m := range moves {
			if ctx.Err() != nil {
				return
			}
			_, moveErr := s.applyReportMove(ctx, m)
			if moveErr != nil {
				if m.SharedToken != "" {
					if errors.Is(moveErr, mailbox.ErrNotFound) {
						continue
					}
					err = errors.Join(err, tenancy.FinishSharedJunk(ctx, s.tenancy, m, true))
				} else {
					err = errors.Join(err, s.globalStore.DeferReportMove(ctx, m))
				}
				err = errors.Join(err, moveErr)
			}
		}
		err = errors.Join(err, s.globalStore.PruneReportFences(ctx))
		if s.sendComplaint != nil || config.HostedBuild {
			err = errors.Join(err, s.globalStore.DispatchComplaints(ctx, config.SecretDir(), s.sendComplaint))
		}
		if err != nil && ctx.Err() == nil {
			s.logger.Error("spam report reconciliation deferred")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) SetComplaintSender(send state.ComplaintSender) {
	s.sendComplaint = send
}

// Never expose an owner client to a delegate. Only the existing Spam and
// reverse Junk move have a delegated form, including for historical mail.
func (s *Server) withSharedJunk(owner http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ac, _ := authFromContext(r)
		box := r.Header.Get(mailboxHeader)
		a, ok := s.sharedMailboxCandidate(r, ac, box)
		if !ok {
			owner(w, r)
			return
		}
		ctx := r.Context()
		if refuseOtherSession(w, r, ac) || s.refuseUntilEncryptionSetup(w, r, ac) {
			return
		}
		members, err := tenancy.MailboxMembers(ctx, s.tenancy, box)
		if err != nil {
			writeUnavailable(w)
			return
		}
		granted, err := tenancy.HasReportGrant(ctx, s.tenancy, box, ac.UserID)
		if err != nil {
			writeUnavailable(w)
			return
		}
		if !granted || !slices.Contains(members, ac.UserID) {
			reportError(w, state.ReportDenied)
			return
		}
		var req struct {
			Action     string   `json:"action"`
			MessageIDs []string `json:"messageIds"`
			Folder     string   `json:"mailbox"`
			Target     string   `json:"targetMailbox"`
		}
		if !reportJSON(w, r, 1<<20, &req) || len(req.MessageIDs) == 0 || len(req.MessageIDs) > maxInboxActionIDs {
			http.Error(w, "invalid message selection", 400)
			return
		}
		undo := req.Action == "move" && req.Folder == "Junk" && req.Target == "INBOX"
		if !undo && req.Action != "spam" {
			reportError(w, state.ReportDenied)
			return
		}
		st, err := mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		if err != nil {
			writeUnavailable(w)
			return
		}
		client, err := mailbox.NewClient(st, a.Address)
		if err != nil {
			st.Close()
			writeUnavailable(w)
			return
		}
		failed := []map[string]string{}
		fail := func(ref string) {
			failed = append(failed, map[string]string{"messageId": ref, "error": "message unavailable"})
		}
		var moves []state.ReportMove
		var refs []string
		for _, ref := range req.MessageIDs {
			raw, err := imapadapter.ResolveMessageReference(client, ref)
			id, parseErr := strconv.ParseInt(raw, 10, 64)
			if err != nil || parseErr != nil {
				fail(ref)
				continue
			}
			revision, err := st.SharedJunkRevision(ctx, ac.UserID, cmp.Or(req.Folder, "INBOX"), id)
			if err != nil {
				fail(ref)
				continue
			}
			refs = append(refs, ref)
			moves = append(moves, state.ReportMove{ReportKey: state.ReportKey{Message: id}, Reference: st.MessageReferenceGeneration(), Generation: revision, Undo: undo})
		}
		// The store handle holds no transaction between calls. Reuse it
		// across the batch, then close it before completing any work.
		k := state.ReportKey{Actor: ac.UserID, Owner: a.UserID(), Mailbox: box}
		if err = tenancy.AuthorizeSharedJunk(ctx, s.tenancy, k, moves); err != nil {
			st.Close()
			reportError(w, err)
			return
		}
		results := make([]error, len(moves))
		for i, m := range moves {
			results[i] = st.MoveSharedJunk(ctx, m.Actor, m.Reference, m.Message, m.Generation, m.Undo)
		}
		st.Close()
		for i, m := range moves {
			if err = s.finishSharedJunk(ctx, m, results[i]); err != nil {
				fail(refs[i])
			}
		}
		writeJSON(w, 200, map[string]any{"ok": len(failed) == 0, "action": req.Action, "processed": len(req.MessageIDs) - len(failed), "failed": failed})
	}
}
