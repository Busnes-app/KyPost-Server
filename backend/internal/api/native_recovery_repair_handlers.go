package api

import (
	"context"
	"net/http"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// nativeRecoveryStall is how long a repair may go without finishing a step. The whole run
// takes longer the more accounts there are; it ends when the evidence expires.
const nativeRecoveryStall = 30 * time.Second

// progressContext is a context that ends once limit has passed since its start or the last step.
func progressContext(parent context.Context, limit time.Duration) (ctx context.Context, step, cancel func()) {
	ctx, end := context.WithCancelCause(parent)
	t := time.AfterFunc(limit, func() { end(context.DeadlineExceeded) })
	return ctx, func() { t.Reset(limit) }, func() { t.Stop(); end(nil) }
}

// repairedAccounts reads plan's accounts again, as the repair left them.
func (s *Server) repairedAccounts(issuer string, plan []users.NativeAccountRepair) ([]users.User, error) {
	all, err := s.users.List()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]users.User, len(all))
	for _, u := range all {
		byID[u.ID] = u
	}
	out := make([]users.User, len(plan))
	for i, repair := range plan {
		u := byID[repair.ID]
		if u.ID == "" || u.NativeMailboxIssuer != issuer || u.SSOSub != repair.Subject || u.NativeMailboxSource != repair.Source {
			return nil, sso.ErrNativeRecovery
		}
		out[i] = u
	}
	return out, nil
}

func (s *Server) handleNativeRecoveryRepair(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var credential nativeRecoveryCredential
	if !decodeNativeRecoveryRequest(w, r, 8192, &credential) {
		return
	}
	if large, err := s.nativeRecoveryRunDecides(r.Context()); err != nil {
		writeUnavailable(w)
		return
	} else if large {
		s.requestRecoveryRunRepair(w, r, credential)
		return
	}
	ctx, step, cancel := progressContext(r.Context(), nativeRecoveryStall)
	defer cancel()
	r = r.WithContext(ctx)
	operator, ok := s.confirmNativeRecoveryOperator(w, r, credential)
	if !ok {
		return
	}
	step()
	var plan []users.NativeAccountRepair
	var expires time.Time
	err := s.withNativeRecoveryOperator(ctx, operator, func(ctx context.Context, settings sso.SSOSettings, all []users.User) error {
		var err error
		if plan, err = s.ssoLifecycle.NativeRecoveryRepairPlanHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), all); err != nil {
			return err
		}
		expires, err = s.ssoLifecycle.NativeRecoveryExpiryHeld()
		return err
	})
	if err == nil {
		step()
		// The run ends with the evidence, waiting for a lock included.
		var end context.CancelFunc
		ctx, end = context.WithDeadline(vol.WithLockDeadline(ctx, expires), expires)
		defer end()
		err = s.ssoStore.WithCurrentSettings(ctx, func(ctx context.Context, settings sso.SSOSettings) error {
			if settings != operator.settings {
				return sso.ErrNativeRecovery
			}
			ctx, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
			if err != nil {
				return err
			}
			defer release()
			return s.users.RepairNativeAccounts(ctx, settings.IssuerURL, plan, func(current, repaired []users.User) (func(), error) {
				release, err := s.lockNativeRecoveryOperator(operator, settings, current)
				if err != nil {
					return nil, err
				}
				// The users sink retains this session fence through its write.
				return release, s.ssoLifecycle.RecordNativeRecoveryRepairIntentHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), current, repaired)
			})
		})
	}
	if err == nil {
		step()
		// Account/session fences are released before cleanup reenters them.
		var repaired []users.User
		if repaired, err = s.repairedAccounts(operator.settings.IssuerURL, plan); err == nil {
			err = s.revokeNativeRecoveryCredentials(ctx, repaired, step)
		}
	}
	if err == nil {
		err = s.withNativeRecoveryOperator(ctx, operator, func(ctx context.Context, settings sso.SSOSettings, all []users.User) error {
			return s.ssoLifecycle.CompleteNativeRecoveryRepairHeld(ctx, s.stateDir, settings, []byte(s.pairingSecret), all)
		})
	}
	if err != nil {
		s.logger.Error("native recovery repair incomplete; restore remains held", "actor", operator.actor.ID)
		http.Error(w, "repair incomplete; preserve the hold, resolve storage or credential cleanup failures, sign in again and request fresh complete evidence", http.StatusConflict)
		return
	}
	s.logger.Info("native accounts repaired; restore remains held", "actor", operator.actor.ID)
	writeJSON(w, http.StatusOK, map[string]any{"accountsRepaired": true, "restoreHeld": true, "accounts": len(plan)})
}
