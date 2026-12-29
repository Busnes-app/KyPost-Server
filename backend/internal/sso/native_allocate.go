package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// AllocateNativeAccount prepares new accounts for the opt-in native runtime.
// DNS happens before locks. Lock order: domain -> directory -> users -> account.
// The storage is built first, under the directory fence and outside the account
// transaction: that transaction is serializable, and PostgreSQL keeps every finished
// serializable transaction of the whole cluster while one stays open. The account row
// follows after point checks (confirmPrepared), then the ledger acknowledges the source, under
// a second hold of the directory fence and after the same checks.
// Until then the ledger row stays pending without a source, so nothing is admitted or
// delivered, and in table mode the schemas stay pending too. If an attempt ends in between,
// the next one keeps the reserved ID: before the account exists it may build the storage
// anew, after that it only finishes the account's own. DiscardUnclaimedStorage removes it
// once the person is inactive and has no account. Existing IMAP accounts are never adopted.
// org is the account's write-once OrgID, "" in a single-tenant install.
func (s *LifecycleStore) AllocateNativeAccount(ctx context.Context, stateRoot, issuer, subject string, domains *NativeDomainStore, accounts *users.Store, limits mailbox.Limits, org string) (users.User, error) {
	if stateRoot == "" || domains == nil || accounts == nil {
		return users.User{}, ErrNativeProvisioning
	}
	if err := RequireNativeRestoreReleased(stateRoot); err != nil {
		return users.User{}, err
	}
	root, err := filepath.Abs(stateRoot)
	if err != nil {
		return users.User{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	set, err := domains.ReadSet()
	if err != nil {
		return users.User{}, err
	}
	if set.Issuer != issuer {
		return users.User{}, ErrNativeDomain
	}
	// Prove the requested primary address's domain; reconcile rechecks the
	// address against it under the directory fence.
	requested, _, err := s.Directory(issuer, subject)
	if err != nil {
		return users.User{}, err
	}
	// Before DNS and the instance-wide fences: whoever waits for a held organisation asks on
	// every repair pass. confirmPrepared asks again.
	if _, err := accounts.GetBySSOSubIssuer(issuer, subject); errors.Is(err, users.ErrNotFound) {
		if err := s.orgOpen(ctx, org); err != nil {
			return users.User{}, err
		}
	}
	domain := ""
	if requested.Resource != nil {
		for _, email := range requested.Resource.Emails {
			if org == "" && email.Primary || org != "" && email.Type == "mailbox" {
				domain = AddressDomain(email.Value)
			}
		}
	}
	// A primary missing or off the configured domains is recorded as a durable
	// failure below, without DNS, instead of being retried as a lapsed proof.
	_, configured := set.Domains[domain]
	eligible := configured
	if org != "" && domain != "" {
		allowed, err := s.hostedMailDomains(ctx, issuer)
		if err != nil {
			return users.User{}, err
		}
		eligible = configured && slices.Contains(allowed, domain)
	}
	var proof NativeDomain
	if eligible {
		if proof, err = domains.VerifyDomain(ctx, domain); err != nil {
			return users.User{}, err
		}
		var proofCancel context.CancelFunc
		ctx, proofCancel = context.WithDeadline(ctx, time.Unix(proof.VerifiedUntil, 0))
		defer proofCancel()
	}
	ctx, release, err := vol.Lock(ctx, domains.path, vol.FenceNativeDomains, vol.Exclusive)
	if err != nil {
		return users.User{}, err
	}
	defer release()
	current, err := domains.ReadSet()
	if err != nil {
		return users.User{}, err
	}
	if _, nowConfigured := current.Domains[domain]; configured != nowConfigured || eligible && !current.CurrentProof(proof) {
		return users.User{}, ErrNativeDomain
	}
	domainCtx := ctx
	ctx, releaseDirectory, err := s.LockDirectoryContext(domainCtx)
	if err != nil {
		return users.User{}, err
	}
	defer func() { releaseDirectory() }()
	d, found, err := s.Directory(issuer, subject)
	if err != nil {
		return users.User{}, err
	}
	if !found || !d.Active || d.Resource == nil || d.Resource.Active == nil || !*d.Resource.Active || d.Resource.ID != subject {
		return users.User{}, ErrNativeProvisioning
	}
	reserved, _, err := s.NativeAssignment(issuer, subject)
	if err != nil {
		return users.User{}, err
	}
	id := reserved.Owner.Mailbox
	if id == "" {
		id, err = fsutil.NewUUIDv4()
		if err != nil {
			return users.User{}, err
		}
	}
	role := users.RoleUser
	if HasAdminRole(d.Resource.Roles) {
		role = users.RoleAdmin
	}
	username := d.Resource.UserName
	if users.ValidateUsername(username) != nil {
		username = "native-" + id
	}
	if !eligible {
		_, err = s.reconcileNativeMailboxLocked(ctx, root, issuer, subject, id, "", limits, false, org != "", false, nil)
		return users.User{}, err
	}
	// Refuse before anything is reserved or built what the account transaction would refuse.
	existing, err := accounts.GetBySSOSubIssuer(issuer, subject)
	isNew := errors.Is(err, users.ErrNotFound)
	switch {
	case errors.Is(err, users.ErrNativeAccountConflict) || err == nil && existing.ID != id:
		return users.User{}, users.ErrSSOSubTaken
	case err == nil && (existing.OrgID != org || existing.NativeMailboxSource == "" || existing.NativeMailboxIssuer != issuer):
		return users.User{}, users.ErrNativeAccountConflict
	case err != nil && !isNew:
		return users.User{}, err
	}
	// Another attempt finished while this one waited for the fences.
	if !isNew && reserved.Status == "applied" && reserved.Revision == d.Revision && reserved.Digest == d.Digest {
		return existing, nil
	}
	// Storage is built only while no account exists. An existing account's is finished.
	prepare := prepareStorage(mailbox.PrepareAccountStorageContext)
	if !isNew {
		prepare = finishAccount(existing)
	}
	prepared, err := s.reconcileNativeMailboxLocked(ctx, root, issuer, subject, id, proof.Domain, limits, false, org != "", isNew, prepare)
	if err != nil {
		return users.User{}, err
	}
	if err := allocationStep("storage"); err != nil {
		return users.User{}, err
	}
	confirm := func() (string, error) {
		if err := s.confirmPrepared(ctx, root, issuer, subject, org, d, prepared, domains, proof, isNew); err != nil {
			return "", err
		}
		if isNew {
			if err := accounts.HoldPreparedStorage(root, id, prepared.Source); err != nil {
				return "", err
			}
		}
		return prepared.Source, nil
	}
	user, err := accounts.PublishPreparedSSOUser(ctx, id, username, role, issuer, subject, d.Resource.UserName, d.Resource.Email(), org, confirm)
	if errors.Is(err, users.ErrUsernameTaken) {
		user, err = accounts.PublishPreparedSSOUser(ctx, id, "native-"+id, role, issuer, subject, d.Resource.UserName, d.Resource.Email(), org, confirm)
	}
	if err != nil {
		return users.User{}, err
	}
	if prepared.Status == "applied" {
		return user, nil
	}
	if err := allocationStep("account"); err != nil {
		return users.User{}, err
	}
	// Directory events wait for this fence, and their sender not for long. Whoever waits goes
	// first; then everything is checked again, as an attempt that found the account would.
	releaseDirectory()
	releaseDirectory = func() {}
	if err := allocationStep("between"); err != nil {
		return users.User{}, err
	}
	ctx, releaseAgain, err := s.LockDirectoryContext(domainCtx)
	if err != nil {
		return users.User{}, err
	}
	releaseDirectory = releaseAgain
	if err := s.confirmPrepared(ctx, root, issuer, subject, org, d, prepared, domains, proof, false); err != nil {
		return users.User{}, err
	}
	_, err = s.reconcileNativeMailboxLocked(ctx, root, issuer, subject, id, proof.Domain, limits, false, org != "", false, finishAccount(user))
	if err != nil {
		return users.User{}, err
	}
	return user, nil
}

// allocationStep lets a test act, or end the attempt, once the storage or the account is
// committed, and "between" the two holds of the directory fence.
var allocationStep = func(string) error { return nil }

// SetAllocationStepForTest puts step there for another package's test; restore takes it away.
func SetAllocationStepForTest(step func(string) error) (restore func()) {
	if !testing.Testing() {
		panic("allocation step override outside tests")
	}
	prior := allocationStep
	allocationStep = step
	return func() { allocationStep = prior }
}

// ErrOrgOnHold defers a new account: its organisation is suspended or being deleted.
// Nothing about the person is wrong, so the attempt is simply repeated later.
var ErrOrgOnHold = errors.New("the organisation is on hold; no new account is created for it")

func (s *LifecycleStore) orgOpen(ctx context.Context, org string) error {
	if s.OrgOnHold == nil || org == "" {
		return nil
	}
	held, err := s.OrgOnHold(ctx, org)
	if err == nil && held {
		err = ErrOrgOnHold
	}
	return err
}

// confirmPrepared runs inside the account transaction and checks again everything the
// storage step relied on: no restore hold, the domain's proof, the same active directory
// revision, the release floor, the reservation that keeps the address this subject's, and an
// organisation not on hold. Point reads only: no mailbox, no network, no fence. The directory
// fence already excludes the writers of all of these but the organisation; the checks refuse
// an attempt that lost the fence.
func (s *LifecycleStore) confirmPrepared(ctx context.Context, root, issuer, subject, org string, d DirectoryState, prepared NativeAssignment, domains *NativeDomainStore, proof NativeDomain, isNew bool) error {
	if err := RequireNativeRestoreReleased(root); err != nil {
		return err
	}
	set, err := domains.ReadSet()
	if err != nil {
		return err
	}
	if !set.CurrentProof(proof) {
		return ErrNativeDomain
	}
	now, found, err := s.Directory(issuer, subject)
	if err != nil {
		return err
	}
	if !found || !now.Active || now.Revision != d.Revision || now.Digest != d.Digest {
		return ErrNativeProvisioning
	}
	if err := s.CheckNativeReleaseFloor(issuer, subject, now); err != nil {
		return err
	}
	a, reserved, err := s.NativeAssignment(issuer, subject)
	if err != nil {
		return err
	}
	if !reserved || a.Owner != prepared.Owner || a.Address != prepared.Address || a.Status != prepared.Status || a.Revision != prepared.Revision || !a.DesiredActive {
		return ErrNativeProvisioning
	}
	if isNew {
		if err := s.orgOpen(ctx, org); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// DiscardUnclaimedStorage removes the storage prepared for a subject who became inactive or
// was deleted before the account existed. It holds the directory fence, under which every
// preparation runs, so no attempt is in progress; the reservation and its ID stay, and a
// reactivation prepares anew. Storage with an account or an acknowledged source, which may
// hold mail, is never touched.
func (s *LifecycleStore) DiscardUnclaimedStorage(ctx context.Context, stateRoot, issuer, subject string, accounts *users.Store) error {
	unclaimed := func() (string, error) {
		d, known, err := s.Directory(issuer, subject)
		if err != nil || known && d.Active {
			return "", err
		}
		a, reserved, err := s.NativeAssignment(issuer, subject)
		if err != nil || !reserved || a.Source != "" {
			return "", err
		}
		if found, err := mailbox.HasPreparation(stateRoot, a.Owner.Mailbox); err != nil || !found {
			return "", err
		}
		if _, err = accounts.Get(a.Owner.Mailbox); !errors.Is(err, users.ErrNotFound) {
			return "", err
		}
		return a.Owner.Mailbox, nil
	}
	// The repair asks this for every such subject on every pass: look before locking.
	if id, err := unclaimed(); err != nil || id == "" {
		return err
	}
	ctx, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return err
	}
	defer release()
	id, err := unclaimed()
	if err != nil || id == "" {
		return err
	}
	return mailbox.DiscardPreparation(ctx, stateRoot, id)
}

// abandonedStages bounds how many abandoned stages one sweep removes while it holds the
// directory fence; the next sweep goes on.
const abandonedStages = 20

// SweepAbandonedStages removes what preparations cut short by a crash left under their
// stage names. Every preparation runs under the exclusive directory fence, so while this
// holds it no stage belongs to a running attempt. With nothing left behind it takes no fence.
func (s *LifecycleStore) SweepAbandonedStages(ctx context.Context, stateRoot string) (removed int, err error) {
	for _, parent := range []string{filepath.Join(stateRoot, "users"), filepath.Join(stateRoot, nativeMailboxesDir)} {
		n, err := s.sweepStages(ctx, parent)
		removed += n
		if err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func (s *LifecycleStore) sweepStages(ctx context.Context, parent string) (removed int, err error) {
	if left, err := mailbox.Stages(ctx, parent); err != nil || len(left) == 0 {
		return 0, err
	}
	ctx, release, err := s.LockDirectoryContext(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	left, err := mailbox.Stages(ctx, parent)
	if err != nil {
		return 0, err
	}
	for _, stage := range left[:min(len(left), abandonedStages)] {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		if err := mailbox.RemoveStage(ctx, stage); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// hostedMailDomains reads the suite allowlist only for hosted allocation. DNS proof
// remains independently required. No cached answer can outlive a domain removal.
// ponytail: suitedir has no email-domains reader yet; reuse the SSO transport policy.
func (s *LifecycleStore) hostedMailDomains(ctx context.Context, issuer string) ([]string, error) {
	settings := NewStore(filepath.Dir(s.path)).Load()
	if settings.IssuerURL != issuer {
		return nil, ErrNativeDomain
	}
	return settings.SuiteEmailDomains(ctx)
}

// SuiteEmailDomains reads the issuer's app-wide domain policy, not any account's email.
func (settings SSOSettings) SuiteEmailDomains(ctx context.Context) ([]string, error) {
	dir, ok := settings.SuiteDirectory()
	if !ok {
		return nil, ErrNativeDomain
	}
	issuer := dir.Issuer
	base, err := url.Parse(issuer)
	if err != nil || requireSafeURL("suite issuer", issuer, false) != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, ErrNativeDomain
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.JoinPath("api", "suite", "email-domains").String(), nil)
	if err != nil {
		return nil, ErrNativeDomain
	}
	req.SetBasicAuth(settings.ClientID, settings.ClientSecret)
	resp, err := httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("suite email-domains: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, fmt.Errorf("suite email-domains: unexpected status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err != nil {
		return nil, fmt.Errorf("suite email-domains: %w", err)
	}
	var answer struct {
		Domains []string `json:"domains"`
	}
	if resp.StatusCode != http.StatusOK || len(raw) > 64<<10 || json.Unmarshal(raw, &answer) != nil || answer.Domains == nil {
		return nil, ErrNativeDomain
	}
	for _, domain := range answer.Domains {
		if !nativeDomain(domain) || strings.ToLower(domain) != domain {
			return nil, ErrNativeDomain
		}
	}
	return answer.Domains, nil
}
