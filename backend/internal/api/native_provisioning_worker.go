package api

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// nativeMailboxLimits are new mailboxes' limits; existing ones carry theirs in
// the ledger, which migrate-native, or StartMailboxLimits on the shared_v2 layout,
// brings to these. No automatic eviction.
var nativeMailboxLimits = mailbox.NativeLimits(mailbox.DefaultQuotaBytes)

// SetMailboxQuota applies the deployment's quota to new mailboxes and to the
// import caps derived from it. Startup-only, before any request goroutine.
func SetMailboxQuota(quota int64) {
	nativeMailboxLimits = mailbox.NativeLimits(quota)
	importUploadCap = quota
	imapImportBytes = 2 * quota
}

type repairVersionKey struct{}

type repairVersionSink struct {
	ver sso.DirectoryVersion
	ok  bool
}

func withRepairVersionSink(ctx context.Context) (context.Context, *repairVersionSink) {
	sink := &repairVersionSink{}
	return context.WithValue(ctx, repairVersionKey{}, sink), sink
}

func captureRepairVersion(ctx context.Context, revision int64, digest string) {
	if sink, ok := ctx.Value(repairVersionKey{}).(*repairVersionSink); ok && sink != nil {
		sink.ver = sso.DirectoryVersion{Revision: revision, Digest: digest}
		sink.ok = true
	}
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
					// Nobody gets a mailbox there any more. A removal is still finished, or it
					// would count as unfinished for as long as the record is kept.
					d, known, derr := s.ssoLifecycle.Directory(issuer, subject)
					if derr != nil || !known || d.Resource == nil || d.Active {
						if derr == nil && known {
							captureRepairVersion(ctx, d.Revision, d.Digest)
						}
						return tenancy.ErrNotServed
					}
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
	// Inspect desired state under the shared directory fence so concurrent SSO
	// logins do not stall behind repair checks. Only first-time administrator
	// provisioning writes under the directory fence and upgrades to exclusive.
	// held is the directory section's context only: after release, allocation resumes on ctx,
	// so it neither runs on a cancelled context nor ranks after the released directory fence.
	_, release, err := s.ssoLifecycle.LockDirectorySharedContext(ctx)
	if err != nil {
		return err
	}
	d, known, err := s.ssoLifecycle.Directory(issuer, subject)
	if err != nil || !known || d.Resource == nil {
		release()
		if err == nil && known {
			captureRepairVersion(ctx, d.Revision, d.Digest)
		}
		return sso.ErrNativeProvisioning
	}
	captureRepairVersion(ctx, d.Revision, d.Digest)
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
			s.logger.Info("native subject held below restore release floor; run a KyIdentity resync")
		}
		return nil
	}
	if lookupErr != nil && d.Active && sso.HasAdminRole(d.Resource.Roles) {
		release()
		return s.reconcileNativeAdminHeld(ctx, issuer, subject)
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
		if lookupErr != nil {
			if err := s.ssoLifecycle.DiscardUnclaimedStorage(ctx, s.stateDir, issuer, subject, s.users); err != nil {
				return err
			}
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
		_, err = s.ssoLifecycle.DisableNativeMailboxContext(ctx, s.stateDir, issuer, subject, a.Owner.Mailbox, domain, a.Limits, s.users)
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
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	full, waiting := true, false
	for {
		settings := s.ssoStore.Load()
		// Nothing is allocated while a restore is held: every account would fail, in every
		// pass. An administrator has no mailbox, only an account, and applying their directory
		// event makes it (applyDirectoryUserContext), held or not. So the repair of a large
		// recovery run has this loop to itself, also with native mail turned off.
		hold := sso.RequireNativeRestoreReleased(s.stateDir)
		released := hold == nil
		if !released {
			if !waiting {
				s.logger.Warn("native mailbox provisioning waits for the release of the restored server", "reason", logging.WithoutAddresses(hold.Error()))
			}
			s.repairRecoveryRun(ctx)
		}
		waiting = !released
		if full && released && s.nativeMail {
			if err := s.ssoLifecycle.ReconcileNativeAddresses(ctx); err != nil {
				s.logger.Error("native address reconcile pending", "error", err.Error())
			}
			s.sweepMaskedAddresses(ctx)
			if n, err := s.ssoLifecycle.SweepAbandonedStages(ctx, s.stateDir); err != nil {
				s.logger.Error("abandoned mailbox preparation not removed", "error", err.Error())
			} else if n > 0 {
				s.logger.Info("abandoned mailbox preparation removed", "count", strconv.Itoa(n))
			}
		}
		if settings.Enabled && released && s.nativeMail {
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

// StartMailboxLimits brings every mailbox of the shared_v2 layout to the configured limits
// after a start, and hourly any that took a predecessor's since. One that fails is
// tried again after five minutes, and a database that can't be read after one.
func (s *Server) StartMailboxLimits(ctx context.Context) {
	if !s.nativeMail {
		return
	}
	for {
		wait := time.Minute // also while a restore is held
		shared, err := dbbackend.ServesShared(ctx)
		if err == nil && !shared {
			return
		}
		if err == nil {
			err = sso.RequireNativeRestoreReleased(s.stateDir)
		}
		if err == nil {
			var n int
			wait = time.Hour
			if n, err = s.ssoLifecycle.ConvergeNativeLimits(ctx, nativeMailboxLimits); err != nil {
				wait = 5 * time.Minute
			}
			if n > 0 {
				s.logger.Info("configured mailbox limits applied", "count", strconv.Itoa(n))
			}
		}
		if err != nil && !errors.Is(err, sso.ErrNativeRestoreHold) && ctx.Err() == nil {
			s.logger.Error("configured mailbox limits not applied everywhere", "error", logging.WithoutAddresses(err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// reconcileNativeAdminHeld acquires the exclusive directory fence and
// re-verifies directory state before provisioning a new administrator account.
func (s *Server) reconcileNativeAdminHeld(ctx context.Context, issuer, subject string) error {
	held, release, err := s.ssoLifecycle.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	d, known, err := s.ssoLifecycle.Directory(issuer, subject)
	if err != nil || !known || d.Resource == nil {
		if err == nil && known {
			captureRepairVersion(ctx, d.Revision, d.Digest)
		}
		return sso.ErrNativeProvisioning
	}
	captureRepairVersion(ctx, d.Revision, d.Digest)
	settings := s.ssoStore.Load()
	if !settings.Enabled || settings.IssuerURL != issuer {
		return sso.ErrNativeProvisioning
	}
	_, lookupErr := s.users.GetBySSOSubIssuer(issuer, subject)
	if lookupErr != nil && !errors.Is(lookupErr, users.ErrNotFound) {
		return lookupErr
	}
	if lookupErr == nil {
		return nil
	}
	if err := s.ssoLifecycle.CheckNativeReleaseFloor(issuer, subject, d); err != nil {
		if !errors.Is(err, sso.ErrNativeReleaseFloor) {
			return err
		}
		if _, logged := s.releaseFloorLogged.LoadOrStore(issuer+"\x00"+subject, true); !logged {
			s.logger.Info("native subject held below restore release floor; run a KyIdentity resync")
		}
		return nil
	}
	if !d.Active || !sso.HasAdminRole(d.Resource.Roles) {
		return nil
	}
	return s.provisionDirectoryUser(held, issuer, *d.Resource, users.RoleAdmin)
}

type repairBackoffEntry struct {
	revision  int64
	digest    string
	domainGen int64
	attempts  int
	nextRetry time.Time
}

var (
	repairBackoffSchedule = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour}
	repairNow             = time.Now
)

func repairBackoffKey(issuer, subject string) string { return issuer + "\x00" + subject }

// generatedID is an account's or an extra mailbox's: a lock is named after it, a path holds it.
var generatedID = regexp.MustCompile(`(?:mbx-)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`)

// repairErrorText is a repair's error for the log, without what tells whose it is.
func repairErrorText(err error, subject string) string {
	return generatedID.ReplaceAllString(logging.WithoutAddresses(err.Error(), subject), "[id]")
}

// shouldBackoffRepair reports a refusal. A temporary error is none, even one that carries a
// refusal too: that subject is asked again in the next pass, which only the minute or a new
// directory event starts, so an outage makes no loop.
func shouldBackoffRepair(err error) bool {
	if sso.Temporary(err) {
		return false
	}
	return errors.Is(err, sso.ErrNativeProvisioning) || errors.Is(err, tenancy.ErrNotServed)
}

func (s *Server) repairDomainGeneration() (int64, error) {
	if s.nativeDomains == nil {
		return 0, nil
	}
	set, err := s.nativeDomains.ReadSet()
	if err != nil {
		return 0, err
	}
	return set.Generation, nil
}

func (s *Server) recordRepairBackoff(issuer, subject string, ver sso.DirectoryVersion, domainGen int64) {
	key := repairBackoffKey(issuer, subject)
	attempts := 1
	if raw, ok := s.repairBackoff.Load(key); ok {
		prev := raw.(repairBackoffEntry)
		if prev.revision > ver.Revision || (prev.revision == ver.Revision && prev.domainGen > domainGen) {
			return
		}
		if prev.revision == ver.Revision && prev.digest == ver.Digest && prev.domainGen == domainGen {
			attempts = prev.attempts + 1
		}
	}
	delay := repairBackoffSchedule[min(attempts-1, len(repairBackoffSchedule)-1)]
	s.repairBackoff.Store(key, repairBackoffEntry{
		revision:  ver.Revision,
		digest:    ver.Digest,
		domainGen: domainGen,
		attempts:  attempts,
		nextRetry: repairNow().Add(delay),
	})
}

// repairBindings writes the user_orgs row (step 3) that an account lacks because its
// provisioning ended right before it. The account counts as finished by then, so nothing else
// comes back to it before its next directory event or sign-in, and until then its mailbox
// isn't served. BindUserAccount decides: the organisation is the subject's, and a row that is
// there stays as it is.
func (s *Server) repairBindings(ctx context.Context, issuer string) {
	if !s.multiTenant() || !users.TableMode(s.configDir) {
		return
	}
	unbound, err := tenancy.UnboundAccounts(ctx, s.tenancy, s.stateDir, issuer)
	if err != nil {
		s.logger.Error("account binding repair unavailable", "error", logging.WithoutAddresses(err.Error()))
		return
	}
	bound := 0
	for _, a := range unbound {
		err := s.withAccountOrgFence(ctx, a.Org, true, func(ctx context.Context) error {
			return tenancy.BindUserAccount(ctx, s.tenancy, s.stateDir, a.User, a.Org, s.staffOrg)
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.logger.Error("account binding repair pending", "user_id", a.User, "error", logging.WithoutAddresses(err.Error()))
			continue
		}
		bound++
	}
	if bound > 0 {
		s.logger.Info("accounts bound to their organisation", "count", strconv.Itoa(bound))
	}
}

// repairPass reconciles every subject with unfinished work, repairWorkers at a time, so a
// burst of directory events is drained in one pass instead of one subject at a time.
// Permanently refused subjects back off per (revision, digest, domainGen) so they do not
// hammer the directory and domain fences every minute; a new directory revision/digest or
// durable domain configuration/verification on any replica resets the backoff immediately.
func (s *Server) repairPass(ctx context.Context, issuer string) {
	s.repairBindings(ctx, issuer)
	subjects, err := s.ssoLifecycle.NativeDirectoryRepairSubjects(ctx, issuer, s.users)
	if err != nil {
		s.logger.Error("native directory repair unavailable", "error", err.Error())
		return
	}
	activeSet := make(map[string]struct{}, len(subjects))
	now := repairNow()
	var backedOff []string
	backedEntries := map[string]repairBackoffEntry{}
	for _, subject := range subjects {
		activeSet[subject] = struct{}{}
		if raw, ok := s.repairBackoff.Load(repairBackoffKey(issuer, subject)); ok {
			entry := raw.(repairBackoffEntry)
			if now.Before(entry.nextRetry) {
				backedOff = append(backedOff, subject)
				backedEntries[subject] = entry
			}
		}
	}
	prefix := issuer + "\x00"
	for _, m := range []*sync.Map{&s.repairBackoff, &s.repairFailingSince} {
		m.Range(func(k, _ any) bool {
			if ks, ok := k.(string); ok {
				if sub, match := strings.CutPrefix(ks, prefix); match {
					if _, still := activeSet[sub]; !still {
						m.Delete(k)
					}
				}
			}
			return true
		})
	}
	if len(subjects) == 0 {
		return
	}
	defer s.logStuckProvisioning(prefix, now)

	// Snapshot durable domain generation before reconciling so a concurrent
	// configure or verify on another replica is never bound to an older failure.
	domainGen, domainErr := s.repairDomainGeneration()

	skip := map[string]bool{}
	if len(backedOff) > 0 {
		versions, verr := s.ssoLifecycle.DirectoryVersions(ctx, issuer, backedOff)
		for _, subject := range backedOff {
			entry := backedEntries[subject]
			if verr != nil || domainErr != nil {
				// Transient read error: keep the active backoff window rather
				// than hammering exclusive fences while the database is under load.
				skip[subject] = true
				continue
			}
			if v, ok := versions[subject]; ok && v.Revision == entry.revision && v.Digest == entry.digest && domainGen == entry.domainGen {
				skip[subject] = true
			} else {
				s.repairBackoff.Delete(repairBackoffKey(issuer, subject))
			}
		}
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, repairWorkers)
	for _, subject := range subjects {
		if ctx.Err() != nil {
			break
		}
		if skip[subject] {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			rctx, sink := withRepairVersionSink(ctx)
			// Whoever waits for an organisation on hold isn't failing: asked again next pass.
			if err := s.reconcileNativeSubject(rctx, issuer, subject); err != nil && !errors.Is(err, sso.ErrOrgOnHold) {
				s.logger.Error("native mailbox repair pending", "error", repairErrorText(err, subject))
				s.repairFailingSince.LoadOrStore(repairBackoffKey(issuer, subject), now)
				if domainErr == nil && sink.ok && shouldBackoffRepair(err) {
					s.recordRepairBackoff(issuer, subject, sink.ver, domainGen)
				}
				return
			}
			s.repairBackoff.Delete(repairBackoffKey(issuer, subject))
			s.repairFailingSince.Delete(repairBackoffKey(issuer, subject))
		})
	}
	wg.Wait()
}

const repairWorkers = 4

// stuckProvisioningAfter is how long a subject's repair may keep failing before each pass
// logs the backlog. A directory event for such a subject was acknowledged, so nothing
// else reports it. ponytail: the age is this process's, so a restart restarts it (the
// subjects stay listed and reappear after another stuckProvisioningAfter); a durable
// first-failure time is the upgrade if that proves too slow.
const stuckProvisioningAfter = 15 * time.Minute

// logStuckProvisioning logs how many subjects under prefix have failed for at least
// stuckProvisioningAfter and the oldest one's age, never who they are.
func (s *Server) logStuckProvisioning(prefix string, now time.Time) {
	n, oldest := 0, time.Duration(0)
	s.repairFailingSince.Range(func(k, v any) bool {
		if ks, _ := k.(string); strings.HasPrefix(ks, prefix) {
			if age := now.Sub(v.(time.Time)); age >= stuckProvisioningAfter {
				n, oldest = n+1, max(oldest, age)
			}
		}
		return true
	})
	if n > 0 {
		s.logger.Warn("native mailbox provisioning stuck", "deferred", strconv.Itoa(n),
			"unhealthy_for_seconds", strconv.Itoa(int(oldest.Seconds())),
			"remedy", "these accounts were acknowledged to KyIdentity but have no mailbox; see the native mailbox repair pending errors")
	}
}

// kickProvisioning asks the sweepers' provisioning worker, if this replica runs it, to pass now.
// Any other replica's worker finds the work at its next minute.
func (s *Server) kickProvisioning() {
	select {
	case s.provisionKick <- struct{}{}:
	default:
	}
}

// Provisioning started by a directory event: a few at a time. The event waits for its own no
// longer than inlineProvisionBudget; the work itself goes on, holding its slot, until it is done
// or provisionLimit ends it. What finds no slot waits in provisionQueue.
const (
	inlineProvisionSlots = 4
	inlineProvisionBurst = 16 // then one a second
	provisionLimit       = 30 * time.Second
	provisionQueueMax    = 1024
	provisionTries       = 3 // for one that only waited for a lock, or ran out of time
	provisionStopWait    = 5 * time.Second
)

var inlineProvisionBudget = time.Second

var errProvisioningDeferred = errors.New("native mailbox provisioning goes on after the event")

// provisionJob is one subject's provisioning after a directory event.
type provisionJob struct {
	reconcile       func(ctx context.Context, issuer, subject string) error
	issuer, subject string
	eventID         string
	errorText       func(error) string // the error for the log, without the person's data
	asked           time.Time
	tries           int
	done            chan error  // buffered: the outcome, for the event that waits
	settled         atomic.Bool // set by the event when it stops waiting, or by the job when it ends first
}

// provisionJobs are the jobs of this process. They run on ctx, not on their event's request,
// and hold no fence of it.
type provisionJobs struct {
	mu     sync.Mutex // also held while a slot is taken, so a waiting job is never overlooked
	queue  []*provisionJob
	max    int // provisionQueueMax
	closed bool
	ctx    context.Context
	cancel context.CancelFunc
	runs   sync.WaitGroup
}

// provisionInline provisions job's subject and waits for it as long as the budget and ctx allow.
// errProvisioningDeferred means "pending": the work goes on, waits for a slot, or is the worker's.
func (s *Server) provisionInline(ctx context.Context, job *provisionJob) error {
	job.asked, job.done = time.Now(), make(chan error, 1)
	// Past a few a second, events are a burst: acknowledge them at once, provision later.
	if ok, _ := s.inlineProvisionRate.allow("inline"); !ok || !s.startProvisioning(job) {
		s.queueProvisioning(job)
		return errProvisioningDeferred
	}
	budget := time.NewTimer(inlineProvisionBudget)
	defer budget.Stop()
	select {
	case err := <-job.done:
		return err
	case <-budget.C:
	case <-ctx.Done():
	}
	if job.settled.CompareAndSwap(false, true) {
		return errProvisioningDeferred
	}
	return <-job.done
}

// startProvisioning runs job now if a slot is free and nobody waits for one: a new event never
// overtakes the queue.
func (s *Server) startProvisioning(job *provisionJob) bool {
	s.provisioning.mu.Lock()
	defer s.provisioning.mu.Unlock()
	return len(s.provisioning.queue) == 0 && s.startProvisioningLocked(job)
}

func (s *Server) startProvisioningLocked(job *provisionJob) bool {
	p := &s.provisioning
	if p.closed {
		return false
	}
	release, ok := s.provisionSlot()
	if !ok {
		return false
	}
	if p.ctx == nil {
		p.ctx, p.cancel = context.WithCancel(context.Background())
	}
	ctx := p.ctx
	p.runs.Go(func() {
		s.runProvisioning(ctx, job)
		release()
		s.startQueuedProvisioning()
	})
	return true
}

func (s *Server) provisionSlot() (release func(), ok bool) {
	select {
	case s.inlineProvision <- struct{}{}:
	default:
		return nil, false
	}
	if !dbbackend.Postgres() || s.inlineProvisionPG == nil {
		return func() { <-s.inlineProvision }, true
	}
	select {
	case s.inlineProvisionPG <- struct{}{}:
		return func() { <-s.inlineProvisionPG; <-s.inlineProvision }, true
	default:
		<-s.inlineProvision
		return nil, false
	}
}

// queueProvisioning leaves job to the next free slot. A subject waits once: the job reads its
// newest state when it runs. With the queue full or closed the worker finds it.
func (s *Server) queueProvisioning(job *provisionJob) {
	if job.asked.IsZero() {
		job.asked, job.done = time.Now(), make(chan error, 1)
	}
	job.settled.Store(true) // no event waits for it
	p := &s.provisioning
	p.mu.Lock()
	if p.closed || len(p.queue) >= p.max {
		p.mu.Unlock()
		s.kickProvisioning()
		return
	}
	if !slices.ContainsFunc(p.queue, func(w *provisionJob) bool { return w.issuer == job.issuer && w.subject == job.subject }) {
		p.queue = append(p.queue, job)
	}
	p.mu.Unlock()
	s.startQueuedProvisioning()
}

func (s *Server) startQueuedProvisioning() {
	p := &s.provisioning
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.queue) > 0 && s.startProvisioningLocked(p.queue[0]) {
		p.queue[0] = nil
		p.queue = p.queue[1:]
	}
}

func (s *Server) runProvisioning(ctx context.Context, job *provisionJob) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, provisionLimit)
	defer cancel()
	err := job.reconcile(ctx, job.issuer, job.subject)
	job.tries++
	if isSyncBusy(err) && job.tries < provisionTries && job.settled.Load() {
		s.queueProvisioning(job)
		return
	}
	if err != nil {
		s.kickProvisioning()
	}
	job.done <- err
	if job.settled.CompareAndSwap(false, true) {
		return // the event answers with the outcome and logs it
	}
	times := []string{"event_id", job.eventID, "waited_ms", strconv.FormatInt(started.Sub(job.asked).Milliseconds(), 10),
		"duration_ms", strconv.FormatInt(time.Since(started).Milliseconds(), 10)}
	switch {
	case err == nil:
		s.logger.Info("native mailbox provisioned after its event", times...)
	case !errors.Is(err, sso.ErrOrgOnHold): // that one waits for its organisation
		s.logger.Error("native mailbox provisioning pending", append(times, "error", job.errorText(err))...)
	}
}

// stopProvisioning starts nothing more, ends what runs and waits for it, at most until ctx ends.
// What is unfinished is in the directory state, where the worker of the next process finds it.
func (s *Server) stopProvisioning(ctx context.Context) {
	p := &s.provisioning
	p.mu.Lock()
	p.closed, p.queue = true, nil
	if p.cancel != nil {
		p.cancel()
	}
	p.mu.Unlock()
	ended := make(chan struct{})
	go func() { p.runs.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-ctx.Done():
		s.logger.Warn("native mailbox provisioning still running at shutdown")
	}
}
