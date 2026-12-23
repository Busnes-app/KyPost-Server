package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Busnes-app/ky-primitives/recoveryclient"

	"github.com/Busnes-app/kypost-server/backend/internal/backup"
)

// depositBudget is how long shutdown drains detached backups: the library's
// upload budget is 15 minutes, plus snapshotting. A run itself gets
// backup.RunBudget, which grows with bulk mail; shutdown abandons a run still
// going after the drain, and the next run sweeps its scratch.
const depositBudget = 16 * time.Minute

// detachedBackup runs one backup operation on context.WithoutCancel, so a closed
// browser tab does not abandon a half-uploaded capsule or a long drill, bounded
// by the run budget and tracked by the shutdown drain.
func (s *Server) detachedBackup(w http.ResponseWriter, r *http.Request) (context.Context, func(), bool) {
	if s.refuseWhileDraining(w) {
		return nil, nil, false
	}
	if !s.beginBackupRun() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "server is shutting down; retry the backup after restart"})
		return nil, nil, false
	}
	budget := s.backup.RunBudget()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), budget)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget))
	return ctx, func() { cancel(); s.backupRuns.Done() }, true
}

type backupCredential struct {
	AuthSecret string `json:"authSecret"`
}

// backupGate is the product's step-up for the routes that change backup
// state: admin session (withAdmin) plus the account credential in the body,
// or, for an SSO session, a fresh action-bound KySignOn authorization (see
// confirmActor). Returns the acting admin's user ID on success; the response
// is already written on failure.
func (s *Server) backupGate(w http.ResponseWriter, r *http.Request, into any) (actor string, ok bool) {
	ac, found := authFromContext(r)
	if !found {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return "", false
	}
	if s.backup == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "backup unavailable: state store did not open"})
		return "", false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<16))
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return "", false
	}
	var cred backupCredential
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cred); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return "", false
		}
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return "", false
			}
		}
	}
	if !s.confirmActor(w, r, ac.UserID, cred.AuthSecret) {
		return "", false
	}
	if !s.backupAudit(w, "admin.backup_intent", ac.UserID, r.URL.Path, "started", nil) {
		return "", false
	}
	return ac.UserID, true
}

func backupError(w http.ResponseWriter, err error) {
	msg := recoveryclient.AuditSafe(err.Error())
	switch {
	case errors.Is(err, backup.ErrSettingsUnreadable):
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "unavailable", "error": "the backup settings could not be read; nothing was changed or sent"})
	case errors.Is(err, backup.ErrTopologyPinned):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "this key is already pinned with another custodian topology; the stored topology is unchanged"})
	case errors.Is(err, backup.ErrPinNotRecorded):
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the key is pinned but its record was not stored; pin the same key again to store it"})
	case errors.Is(err, backup.ErrAnchor):
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": msg})
	case errors.Is(err, recoveryclient.ErrNotPaired):
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "no recovery key: pair with KyRecovery or pin the suite public key first"})
	case errors.Is(err, recoveryclient.ErrNoDestination):
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "a key is pinned but there is nowhere to send a capsule: pair with KyRecovery or set KYPOST_BACKUP_DIR"})
	case errors.Is(err, backup.ErrKeyAlreadyPinned):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "a different recovery key is already pinned; unpairing does not remove it"})
	case errors.Is(err, recoveryclient.ErrInProgress):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "busy", "error": "a backup is already running"})
	case errors.Is(err, recoveryclient.ErrKeyPinMissing), errors.Is(err, recoveryclient.ErrKeyMismatch):
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": msg})
	case errors.Is(err, recoveryclient.ErrRemote):
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": msg})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": msg})
	}
}

// backupAudit records durable intent before action and its outcome afterwards.
func (s *Server) backupAudit(w http.ResponseWriter, action, actor, target, outcome string, details map[string]any) bool {
	if err := s.backup.Audit(action, actor, target, outcome, details); err != nil {
		s.logger.Error("backup audit write failed", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "audit log unavailable; an action already started may have completed; check backup status before retrying"})
		return false
	}
	return true
}

// capsulesOff tells staff why a multi-tenant server makes no capsules.
const capsulesOff = "Sealed backups are off on a multi-tenant server. The hosting operator backs up its database and object storage instead."

// capsulesOffInMulti refuses the capsule routes in multi mode with the reason, before any
// credential, intent or pairing. A capsule would hold every organization's data, and cannot
// be made once a person was erased.
func (s *Server) capsulesOffInMulti(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.multiTenant() {
			writeJSON(w, http.StatusConflict, map[string]any{"code": "capsules_off", "error": capsulesOff})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleBackupStatus(w http.ResponseWriter, r *http.Request) {
	if s.backup == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "backup unavailable: state store did not open"})
		return
	}
	st, err := s.backup.Status()
	if errors.Is(err, recoveryclient.ErrInProgress) {
		backupError(w, err)
		return
	}
	if err != nil {
		// Unknown is never "not paired" or "no key pinned": the page shows it could not load.
		s.logger.Error("backup status unreadable", "error", recoveryclient.AuditSafe(err.Error()))
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "unavailable", "error": "backup status could not be read"})
		return
	}
	if s.multiTenant() {
		st.Off = capsulesOff
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.backupGate(w, r, nil)
	if !ok {
		return
	}
	ctx, done, ok := s.detachedBackup(w, r)
	if !ok {
		return
	}
	defer done()
	res, err := s.backup.Run(ctx)
	action, outcome, details := recoveryclient.Outcome(res, err)
	if !s.backupAudit(w, action, actor, res.Manifest.CapsuleID, outcome, details) {
		return
	}
	if err != nil && !errors.Is(err, recoveryclient.ErrReceiptUnrecorded) {
		if res.LocalPath != "" {
			writeJSON(w, http.StatusOK, map[string]any{"result": res, "warning": "Local capsule saved, but KyRecovery deposit failed: " + recoveryclient.AuditSafe(err.Error())})
			return
		}
		backupError(w, err)
		return
	}
	out := map[string]any{"result": res}
	if err != nil {
		out["warning"] = "KyRecovery holds the capsule but the receipt was not recorded here: " + recoveryclient.AuditSafe(err.Error())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleBackupDrill(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.backupGate(w, r, nil)
	if !ok {
		return
	}
	ctx, done, ok := s.detachedBackup(w, r)
	if !ok {
		return
	}
	defer done()
	res, err := s.backup.Drill(ctx)
	outcome := "success"
	details := map[string]any{}
	if err != nil {
		outcome, details["error"] = "failure", recoveryclient.AuditSafe(err.Error())
	} else {
		details["checks"] = res.Checks
		if !res.Passed {
			outcome = "failure"
		}
	}
	if !s.backupAudit(w, "admin.backup_drill", actor, "", outcome, details) {
		return
	}
	if err != nil {
		backupError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.backupGate(w, r, nil)
	if !ok {
		return
	}
	ctx, done, ok := s.detachedBackup(w, r)
	if !ok {
		return
	}
	defer done()
	raw, manifest, err := s.backup.Export(ctx)
	if err != nil {
		if !s.backupAudit(w, "admin.backup_export", actor, "", "failure", map[string]any{"error": recoveryclient.AuditSafe(err.Error())}) {
			return
		}
		backupError(w, err)
		return
	}
	if !s.backupAudit(w, "admin.backup_export", actor, manifest.CapsuleID, "success", map[string]any{"size_bytes": len(raw)}) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.kycap"`, recoveryclient.FilenameSafe(backup.AppName+"."+manifest.CapsuleID)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleBackupPair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL  string `json:"url"`
		Code string `json:"code"`
	}
	actor, ok := s.backupGate(w, r, &req)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	key, err := s.backup.Pair(ctx, req.URL, req.Code)
	details := map[string]any{"allow_private": s.backup.AllowPrivate()}
	if err != nil {
		details["error"] = recoveryclient.AuditSafe(err.Error())
		if !s.backupAudit(w, "admin.backup_pair", actor, "", "failure", details) {
			return
		}
		backupError(w, err)
		return
	}
	id := key.Public.ID()
	details["key_id"] = id
	if !s.backupAudit(w, "admin.backup_pair", actor, id, "success", details) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keyId": id, "threshold": key.Threshold, "totalShares": key.TotalShares})
}

func (s *Server) handleBackupUnpair(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.backupGate(w, r, nil)
	if !ok {
		return
	}
	err := s.backup.Unpair()
	outcome, details := "success", map[string]any{}
	if err != nil {
		outcome, details["error"] = "failure", recoveryclient.AuditSafe(err.Error())
	}
	if !s.backupAudit(w, "admin.backup_unpair", actor, "", outcome, details) {
		return
	}
	if err != nil {
		backupError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "KyRecovery URL and token rows removed. The key pin, receipts and local copies stay. The credential is dead only once a KyRecovery admin revokes it.",
	})
}

func (s *Server) handleBackupPinKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey   string `json:"publicKey"`
		Threshold   int    `json:"threshold"`
		TotalShares int    `json:"totalShares"`
	}
	actor, ok := s.backupGate(w, r, &req)
	if !ok {
		return
	}
	err := s.backup.PinKey(req.PublicKey, req.Threshold, req.TotalShares)
	outcome, details := "success", map[string]any{"threshold": req.Threshold, "total_shares": req.TotalShares}
	if err != nil {
		outcome, details["error"] = "failure", recoveryclient.AuditSafe(err.Error())
	}
	id := ""
	if err == nil {
		id, err = s.backup.PinnedKeyID()
		if err != nil {
			outcome = "failure"
		}
	}
	if !s.backupAudit(w, "admin.backup_pin_key", actor, id, outcome, details) {
		return
	}
	if err != nil {
		backupError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keyId": id})
}

func (s *Server) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IntervalSec int64 `json:"intervalSec"`
	}
	actor, ok := s.backupGate(w, r, &req)
	if !ok {
		return
	}
	if err := s.backup.SetIntervalSeconds(req.IntervalSec); err != nil {
		if !s.backupAudit(w, "admin.backup_schedule", actor, "", "failure", map[string]any{"error": recoveryclient.AuditSafe(err.Error())}) {
			return
		}
		backupError(w, err)
		return
	}
	interval, err := s.backup.IntervalSeconds()
	if err != nil {
		backupError(w, err)
		return
	}
	if !s.backupAudit(w, "admin.backup_schedule", actor, "", "success", map[string]any{"interval_sec": interval}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intervalSec": interval})
}

// Guard Add against Wait so a request still verifying credentials cannot start
// a detached deposit after shutdown has decided that backups are drained.
func (s *Server) beginBackupRun() bool {
	s.backupDrainMu.Lock()
	defer s.backupDrainMu.Unlock()
	if s.backupStopping {
		return false
	}
	s.backupRuns.Add(1)
	return true
}

// waitForBackups drains the entire handler, including its completion audit.
// It is separate from HTTP shutdown: ordinary requests get only the short grace.
func (s *Server) waitForBackups(ctx context.Context) error {
	s.backupDrainMu.Lock()
	s.backupStopping = true
	s.backupDrainMu.Unlock()
	done := make(chan struct{})
	go func() { s.backupRuns.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
