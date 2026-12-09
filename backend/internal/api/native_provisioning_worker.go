package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// nativeMailboxLimits are new mailboxes' limits; existing ones carry theirs in
// the ledger, which migrate-native keeps equal to these. No automatic eviction.
var nativeMailboxLimits = mailbox.NativeLimits(mailbox.DefaultQuotaBytes)

// SetMailboxQuota applies the deployment's quota to new mailboxes and to the
// import caps derived from it. Startup-only, before any request goroutine.
func SetMailboxQuota(quota int64) {
	nativeMailboxLimits = mailbox.NativeLimits(quota)
	importUploadCap = quota
	imapImportBytes = 2 * quota
}

func (s *Server) reconcileNativeSubject(ctx context.Context, issuer, subject string) error {
	if s.multiTenant() && users.TableMode(s.configDir) {
		org, err := s.subjectOrg(ctx, issuer, subject)
		if err != nil {
			return err
		}
		return s.withAccountOrgFence(ctx, org, true, func(ctx context.Context) error {
			if org != s.staffOrg {
				o, err := tenancy.LookupOrg(ctx, s.tenancy, org)
				if err != nil {
					return err
				}
				if o.Status == "deleted" {
					return tenancy.ErrNotServed
				}
			}
			return s.reconcileNativeSubjectHeld(ctx, issuer, subject)
		})
	}
	return s.reconcileNativeSubjectHeld(ctx, issuer, subject)
}

func (s *Server) reconcileNativeSubjectHeld(ctx context.Context, issuer, subject string) error {
	if err := sso.RequireNativeRestoreReleased(s.stateDir); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// held is the directory section's context only: after release, allocation resumes on ctx,
	// so it neither runs on a cancelled context nor ranks after the released directory fence.
	held, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	d, known, err := s.ssoLifecycle.Directory(issuer, subject)
	if err != nil || !known || d.Resource == nil {
		release()
		return sso.ErrNativeProvisioning
	}
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL != issuer {
		release()
		return sso.ErrNativeProvisioning
	}
	u, lookupErr := s.users.GetBySSOSubIssuer(issuer, subject)
	if lookupErr != nil && !errors.Is(lookupErr, users.ErrNotFound) {
		release()
		return lookupErr
	}
	if lookupErr == nil && u.NativeMailboxIssuer == "" && u.NativeMailboxSource == "" {
		release()
		return nil // existing IMAP and administrator accounts never migrate through directory repair
	}
	// Only the disable path may act on state the release evidence superseded.
	// Allocation rechecks; this also covers administrator provisioning and
	// keeps a floored subject a quiet no-op until a newer revision arrives.
	if err := s.ssoLifecycle.CheckNativeReleaseFloor(issuer, subject, d); err != nil {
		release()
		if !errors.Is(err, sso.ErrNativeReleaseFloor) {
			return err
		}
		if _, logged := s.releaseFloorLogged.LoadOrStore(issuer+"\x00"+subject, true); !logged {
			s.logger.Info("native subject held below restore release floor; run a KyIdentity resync", "target", subject)
		}
		return nil
	}
	if lookupErr != nil && d.Active && sso.HasAdminRole(d.Resource.Roles) {
		defer release()
		return s.provisionDirectoryUser(held, issuer, *d.Resource, users.RoleAdmin)
	}
	a, reserved, err := s.ssoLifecycle.NativeAssignment(issuer, subject)
	if err != nil {
		release()
		return err
	}
	// Retained revisions already applied access changes before persistence.
	// Storage retries must not replay those changes over local revocation.
	if lookupErr == nil && reserved && a.Status == "applied" && a.Revision == d.Revision && a.Digest == d.Digest {
		release()
		return nil
	}
	active := d.Active
	release()
	if !active {
		if !reserved {
			return nil
		}
		// Disabling needs no proof; the reserved address's domain may be retired.
		domains, err := s.nativeDomains.ReadSet()
		domain := sso.AddressDomain(a.Address)
		if a.Address == "" {
			domain = domains.Founding
		}
		if err != nil || domains.Issuer != issuer || !domains.Known(domain) {
			return sso.ErrNativeProvisioning
		}
		_, err = s.ssoLifecycle.DisableNativeMailboxContext(ctx, s.stateDir, issuer, subject, a.Owner.Mailbox, domain, a.Limits)
		return err
	}
	limits := nativeMailboxLimits
	if reserved {
		limits = a.Limits
	}
	org, err := s.subjectOrg(ctx, issuer, subject)
	if err != nil {
		return err
	}
	u, err = s.ssoLifecycle.AllocateNativeAccount(ctx, s.stateDir, issuer, subject, s.nativeDomains, s.users, limits, org)
	if err != nil || u.ID == "" {
		return err
	}
	return s.bindNewAccount(ctx, u)
}

// StartNativeProvisioning retries durable desired work, including a restart
// after directory acknowledgment but before account publication. Healthy
// acknowledged accounts do not trigger repeated DNS lookups.
func (s *Server) StartNativeProvisioning(ctx context.Context) {
	if !s.nativeMail {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	full := true
	for {
		settings := s.ssoStore.Load()
		if full && sso.RequireNativeRestoreReleased(s.stateDir) == nil {
			if err := s.ssoLifecycle.ReconcileNativeAddresses(ctx); err != nil {
				s.logger.Error("native address reconcile pending", "error", err.Error())
			}
			s.sweepMaskedAddresses(ctx)
		}
		if settings.Enabled {
			s.repairPass(ctx, settings.IssuerURL)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			full = true
		case <-s.provisionKick:
			full = false
		}
	}
}

// repairPass reconciles every subject with unfinished work, repairWorkers at a time, so a
// burst of directory events is drained in one pass instead of one subject at a time.
func (s *Server) repairPass(ctx context.Context, issuer string) {
	subjects, err := s.ssoLifecycle.NativeDirectoryRepairSubjects(ctx, issuer, s.users)
	if err != nil {
		s.logger.Error("native directory repair unavailable", "error", err.Error())
		return
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, repairWorkers)
	for _, subject := range subjects {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := s.reconcileNativeSubject(ctx, issuer, subject); err != nil {
				s.logger.Error("native mailbox repair pending", "error", err.Error())
			}
		})
	}
	wg.Wait()
}

const repairWorkers = 4

// kickProvisioning asks the sweepers' provisioning worker, if this replica runs it, to pass now.
// Any other replica's worker finds the work at its next minute.
func (s *Server) kickProvisioning() {
	select {
	case s.provisionKick <- struct{}{}:
	default:
	}
}

// Inline provisioning during a directory event: a few at a time, each bounded, so a burst
// of events is acknowledged at the rate it arrives and the worker drains the backlog.
const (
	inlineProvisionSlots = 4
	inlineProvisionBurst = 16 // then one a second
)

var inlineProvisionBudget = time.Second

// provisionInline reconciles subject within the event's request when a slot is free and the
// budget allows. Otherwise the worker owns it and the answer is "pending".
func (s *Server) provisionInline(ctx context.Context, reconcile func(context.Context, string, string) error, issuer, subject string) error {
	// Past a few a second, events are a burst: acknowledge them at once, provision later.
	if ok, _ := s.inlineProvisionRate.allow("inline"); !ok {
		s.kickProvisioning()
		return errProvisioningDeferred
	}
	select {
	case s.inlineProvision <- struct{}{}:
		defer func() { <-s.inlineProvision }()
	default:
		s.kickProvisioning()
		return errProvisioningDeferred
	}
	ctx, cancel := context.WithTimeout(ctx, inlineProvisionBudget)
	defer cancel()
	err := reconcile(ctx, issuer, subject)
	if err != nil {
		s.kickProvisioning()
	}
	return err
}

var errProvisioningDeferred = errors.New("native mailbox provisioning deferred to the worker")
