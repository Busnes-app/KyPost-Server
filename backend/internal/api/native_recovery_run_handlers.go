package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// The routes and the background repair of a recovery run of version 2: evidence for a set of
// people in signed parts (sso/native_recovery_run.go, docs/NATIVE_RESTORE_AUTHORITY.md). A hosted
// cell always uses it, a self-hosted server only past version 1's limit.

// maxNativeRecoveryPartUploadBytes holds the largest part in base64, and the rest.
const maxNativeRecoveryPartUploadBytes = 11 << 20

// signedRecoveryUpload is what KyIdentity signed, byte for byte, with its headers.
type signedRecoveryUpload struct {
	BodyBase64 string `json:"bodyBase64"`
	Signature  string `json:"signature"`
	Timestamp  string `json:"timestamp"`
	EventType  string `json:"eventType"`
	EventID    string `json:"eventId"`
}

func (u signedRecoveryUpload) decode(limit int) ([]byte, syncauth.Headers, bool) {
	body, err := base64.StdEncoding.Strict().DecodeString(u.BodyBase64)
	return body, syncauth.Headers{Signature: u.Signature, Timestamp: u.Timestamp, EventType: u.EventType, EventID: u.EventID},
		err == nil && len(body) > 0 && len(body) <= limit && base64.StdEncoding.EncodeToString(body) == u.BodyBase64
}

const invalidRecoveryUpload = "invalid evidence; preserve exact provider bytes in canonical base64"

// writeRecoveryRefused answers a refused step of a run with its reasons; other failures keep
// version 1's words.
func (s *Server) writeRecoveryRefused(w http.ResponseWriter, err error) {
	var refused *sso.NativeRecoveryRefusedError
	if errors.As(err, &refused) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "refused; the hold stays", "reasons": refused.Reasons, "restoreHeld": true})
		return
	}
	if errors.Is(err, sso.ErrNativeReleaseUnconfirmed) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "an earlier release has just gone through; repeat the release request to confirm it"})
		return
	}
	if !errors.Is(err, sso.ErrNativeRecovery) {
		s.logger.Error("native recovery step failed; restore remains held", "error", logging.WithoutAddresses(err.Error()))
	}
	http.Error(w, "recovery evidence refused; preserve the hold, sign in again and request fresh evidence for current authority", http.StatusConflict)
}

// handleNativeRecoveryPart imports one signed part. It asks for no step-up: the part is signed
// for this run, whose challenge asked for one, and changes nobody's access.
func (s *Server) handleNativeRecoveryPart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Before the large body is read.
	if open, err := s.ssoLifecycle.NativeRecoveryRunOpen(r.Context()); err != nil {
		writeUnavailable(w)
		return
	} else if !open {
		s.writeRecoveryRefused(w, &sso.NativeRecoveryRefusedError{Reasons: []string{"no run is open; request a challenge"}})
		return
	}
	var request signedRecoveryUpload
	if !decodeNativeRecoveryRequest(w, r, maxNativeRecoveryPartUploadBytes, &request) {
		return
	}
	body, headers, ok := request.decode(sso.MaxNativeRecoveryPartBytes)
	if !ok {
		http.Error(w, invalidRecoveryUpload, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	operator, ok := s.nativeRecoveryOperator(w, r.WithContext(ctx))
	if !ok {
		return
	}
	if err := s.withNativeRecoveryOperator(ctx, operator, func(ctx context.Context, settings sso.SSOSettings, _ []users.User) error {
		return s.ssoLifecycle.ImportNativeRecoveryPartHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), body, headers)
	}); err != nil {
		s.writeRecoveryRefused(w, err)
		return
	}
	nonce, part, _ := strings.Cut(headers.EventID, ".") // verified: the run's nonce and the part's number
	s.logger.Info("native recovery part recorded; restore remains held", "actor", operator.actor.ID, "correlation_id", recoveryRunName(nonce), "part", part)
	writeJSON(w, http.StatusOK, map[string]any{"partRecorded": true, "restoreHeld": true})
}

// handleNativeRecoveryConfirm closes exactly the named people: those KyIdentity has no record
// of and, with a statement, those whose open update nothing settles.
func (s *Server) handleNativeRecoveryConfirm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var request struct {
		nativeRecoveryCredential
		Nonce     string                `json:"nonce"`
		People    []string              `json:"people"`
		Statement *signedRecoveryUpload `json:"statement"`
	}
	if !decodeNativeRecoveryRequest(w, r, maxNativeRecoveryConfirmBytes, &request) {
		return
	}
	var statement []byte
	var headers syncauth.Headers
	if request.Statement != nil {
		var ok bool
		if statement, headers, ok = request.Statement.decode(sso.MaxNativeRecoveryStatementBytes); !ok {
			http.Error(w, invalidRecoveryUpload, http.StatusBadRequest)
			return
		}
	}
	if s.backup == nil {
		http.Error(w, "audit log unavailable: the state store did not open; the hold stays", http.StatusServiceUnavailable)
		return
	}
	ac, _ := authFromContext(r)
	if !s.nativeRecoveryAdmin(w, r, request.nativeRecoveryCredential, func(ctx context.Context, settings sso.SSOSettings, _ []users.User) error {
		return s.ssoLifecycle.CloseNativeRecoveryPeopleHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), request.Nonce, request.People, statement, headers, func() error {
			return s.backup.Audit("admin.native_recovery_confirm", ac.UserID, recoveryRunName(request.Nonce), "confirmed", map[string]any{"people": request.People})
		})
	}) {
		return
	}
	s.logger.Info("native recovery: people confirmed without access; restore remains held", "actor", ac.UserID, "people", strconv.Itoa(len(request.People)))
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": len(request.People), "restoreHeld": true})
}

// maxNativeRecoveryConfirmBytes holds every ID of a full run and a statement in base64.
const maxNativeRecoveryConfirmBytes = 2 << 20

// recoveryRunName names a run in the audit log by the start of its nonce.
func recoveryRunName(nonce string) string { return nonce[:min(len(nonce), 12)] }

// nativeRecoveryRunDecides reports whether repair and release follow version 2: always in a
// hosted cell, elsewhere while its run is the last one started.
func (s *Server) nativeRecoveryRunDecides(ctx context.Context) (bool, error) {
	run, err := s.ssoLifecycle.NativeRecoveryRunStarted(ctx)
	return run || s.multiTenant(), err
}

// requestRecoveryRunRepair starts the repair of a run; the provisioning worker carries it out.
func (s *Server) requestRecoveryRunRepair(w http.ResponseWriter, r *http.Request, credential nativeRecoveryCredential) {
	people := 0
	if !s.nativeRecoveryAdmin(w, r, credential, func(ctx context.Context, settings sso.SSOSettings, _ []users.User) (err error) {
		people, err = s.ssoLifecycle.RequestNativeRecoveryRunRepairHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret))
		return err
	}) {
		return
	}
	s.kickProvisioning()
	ac, _ := authFromContext(r)
	s.logger.Info("native recovery repair requested; restore remains held", "actor", ac.UserID, "people", strconv.Itoa(people))
	writeJSON(w, http.StatusAccepted, map[string]any{"repairRequested": true, "restoreHeld": true, "people": people})
}

const (
	// recoveryPersonTime bounds the repair of one person, waiting for their lock included.
	recoveryPersonTime = 30 * time.Second
	// maxRecoveryFailures bounds what the status keeps of a failed pass.
	maxRecoveryFailures = 100
)

// repairRecoveryRun works through the requested repair of the open run, one person at a time.
// Whoever fails is tried again with the next pass, a minute later. Only the owner of the
// api-sweepers role calls it.
func (s *Server) repairRecoveryRun(ctx context.Context) {
	repair, err := s.ssoLifecycle.NativeRecoveryRepairOpen(ctx)
	if err != nil {
		s.logger.Error("native recovery run unreadable; restore remains held", "error", logging.WithoutAddresses(err.Error()))
	}
	if err != nil || repair == nil {
		return
	}
	failed := map[string]string{}
	count := 0
	for _, i := range repair.Order {
		err := s.repairRecoveryPerson(ctx, repair, i)
		if errors.Is(err, sso.ErrNativeRecoveryRunOver) { // and so for everybody else
			s.logger.Warn("native recovery repair stopped; restore remains held", "error", logging.WithoutAddresses(err.Error()))
			return
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			continue
		}
		names := s.recoveryNames(repair, i)
		reason, cause := recoveryFailure(err)
		s.logger.Error("native recovery: person not repaired; tried again in a minute", "target", repair.Subject(i), "error", logging.WithoutAddresses(cause, names...))
		if count++; len(failed) < maxRecoveryFailures {
			failed[repair.Subject(i)] = logging.WithoutAddresses(reason, names...)
		}
	}
	err = func() error {
		ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
		if err != nil {
			return err
		}
		defer release()
		return s.ssoLifecycle.RecordNativeRecoveryFailuresHeld(ctx, repair, failed)
	}()
	if err != nil {
		s.logger.Error("native recovery failures not recorded", "error", logging.WithoutAddresses(err.Error()))
	}
	s.logger.Info("native recovery repair pass finished; restore remains held", "people", strconv.Itoa(len(repair.Order)), "failed", strconv.Itoa(count))
}

// recoveryFailure is what an administrator may read of err, and its whole cause for the log.
func recoveryFailure(err error) (reason, cause string) {
	reason, cause = "storage or a lock was unavailable; see the server log", err.Error()
	var refused *sso.NativeRecoveryRefusedError
	var refusal *syncRefusal
	switch {
	case errors.As(err, &refused):
		reason = refused.Reasons[0]
	case errors.As(err, &refusal):
		reason, err = refusal.Error(), refusal.err
	}
	var failure *syncFailure
	if errors.As(err, &failure) {
		cause = failure.what + ": " + failure.cause.Error()
	}
	return reason, cause
}

// recoveryNames is what an error about the person at i can quote: the names and addresses in the
// evidence, which has none for somebody inactive, and those KyPost has.
func (s *Server) recoveryNames(repair *sso.NativeRecoveryRepair, i int) []string {
	profiles := []sso.DirectoryUser{repair.Profile(i)}
	if d, _, err := s.ssoLifecycle.Directory(repair.Issuer, repair.Subject(i)); err == nil && d.Resource != nil {
		profiles = append(profiles, *d.Resource)
	}
	var names []string
	if u, err := s.users.GetBySSOSubIssuer(repair.Issuer, repair.Subject(i)); err == nil {
		names = append(names, u.Username, u.SSOUsername, u.SSOEmail)
	}
	for _, p := range profiles {
		names = append(names, p.UserName)
		for _, e := range p.Emails {
			names = append(names, e.Value)
		}
	}
	return names
}

func (s *Server) repairRecoveryPerson(ctx context.Context, repair *sso.NativeRecoveryRepair, i int) error {
	ctx, cancel := context.WithTimeout(ctx, recoveryPersonTime)
	defer cancel()
	subject := repair.Subject(i)
	settings := s.ssoStore.Load()
	org, err := s.recoveryOrg(ctx, repair.Issuer, subject, repair.OrgID(i))
	if err != nil {
		return err
	}
	work := func(ctx context.Context) error {
		ctx, release, err := s.ssoLifecycle.LockDirectorySubjectContext(ctx, repair.Issuer, subject)
		if err != nil {
			return err
		}
		defer release()
		return s.ssoLifecycle.RepairNativeRecoveryPersonHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), repair, i, s.recoverySteps(repair.Issuer, subject))
	}
	if org == "" { // self-hosted, or nobody KyPost has an account for
		return work(ctx)
	}
	return s.withAccountOrgFence(ctx, org, true, work)
}

// recoveryOrg is the organisation a repair of subject happens in: the evidence's, or the one the
// subject is bound to. "" is somebody without either, who never had an account.
func (s *Server) recoveryOrg(ctx context.Context, issuer, subject, evidence string) (string, error) {
	if !s.multiTenant() || evidence != "" {
		return evidence, nil
	}
	return tenancy.SubjectOrg(ctx, s.tenancy, issuer, subject)
}

// recoverySteps does for one person what a directory event does, and ends every credential.
func (s *Server) recoverySteps(issuer, subject string) sso.NativeRecoveryRepairSteps {
	paused := false
	account := func() (users.User, bool, error) {
		u, err := s.users.GetBySSOSubIssuer(issuer, subject)
		if errors.Is(err, users.ErrNotFound) {
			return u, false, nil
		}
		return u, err == nil, err
	}
	return sso.NativeRecoveryRepairSteps{
		Admit: func(ctx context.Context, u *sso.DirectoryUser, orgID, reason string) (bool, error) {
			org, err := s.recoveryOrg(ctx, issuer, subject, orgID)
			if err != nil {
				return false, err
			}
			body, _ := json.Marshal(map[string]string{"org_id": org, "ky_reason": reason})
			if paused, err = s.pauseEvent(issuer, "user.updated", u, body); err != nil || org == "" {
				return false, err
			}
			if _, status, err := s.bindDirectoryOrg(ctx, issuer, "native-recovery", body, u); err != nil {
				return false, &syncRefusal{status, err}
			}
			paused = paused && *u.Active
			return tenancy.Purged(ctx, s.tenancy, org, subject)
		},
		Account: func(ctx context.Context, u sso.DirectoryUser, again, pause bool) (bool, error) {
			keep := paused
			if again {
				existing, _, err := account()
				if err != nil {
					return false, err
				}
				keep = existing.Paused || pause
			}
			return s.applyDirectoryUserContext(ctx, issuer, u, keep)
		},
		Deleted: func() error { return s.markDirectoryDeleted(issuer, subject) },
		End: func(ctx context.Context) error {
			u, found, err := account()
			if err != nil || !found {
				return err
			}
			return s.revokeNativeRecoveryCredentials(ctx, []users.User{u}, func() {})
		},
	}
}
