package app

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/fsutil"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/logging"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// Multi-mode receiving import (RX R8): one obligation per bound mailbox, imported by
// workers on every daemon process under a per-mailbox lease, so no mailbox waits on
// another. Single mode keeps startReceivingImport's daemon importer.

const (
	importWorkers  = 16               // per daemon process
	importBatch    = 100              // obligations a lease holder attempts before letting go
	importBatchFor = 60 * time.Second // and the longest it holds a mailbox
	importSweep    = time.Minute      // the backstop Completion sweep
)

var (
	errBindingRetired = errors.New("the binding can never import")
	errImportWait     = errors.New("the mailbox's organisation is not in the entitlement cache yet")
	errLeaseLost      = errors.New("the mailbox's import lease was lost")
)

// startLeasedImport runs the import workers on every daemon process, outside the daemon
// role's election. It starts nothing unless KYPOST_TENANCY=multi.
func startLeasedImport(ctx context.Context, d runDeps) (<-chan struct{}, error) {
	done := make(chan struct{})
	mode, _, err := config.Tenancy()
	if err != nil {
		return nil, err
	}
	if !d.nativeReceiving || mode != config.TenancyMulti {
		close(done)
		return done, nil
	}
	r, err := openReceivingRuntime(ctx, false)
	if err != nil {
		return nil, err
	}
	r.hostedPoller, err = processor.New(d.cfg, d.logger, r.state, r.accounts, r.stateDir, r.configDir, nil, nil, nil)
	if err != nil {
		_ = r.close()
		return nil, err
	}
	r.hostedPoller.SetOrgGate(&tenancy.Gate{DB: r.tenancy, StaffOrg: d.staffOrg, Cells: d.cells})
	r.hostedPoller.SetMemberKeys(memberKeys(d))
	holders := make([]string, importWorkers)
	for i := range holders {
		holder, err := fsutil.NewUUIDv4()
		if err != nil {
			_ = r.close()
			return nil, err
		}
		holders[i] = holder
	}
	go func() {
		r.importCoordinator(ctx, holders, d.logger)
		_ = r.close()
		close(done)
	}()
	return done, nil
}

// importCoordinator polls PendingMailboxes on a single 5-second cadence and
// fans pending mailboxes out across up to len(holders) concurrent workers,
// avoiding len(holders) independent idle database polls when no mail is staged.
func (r *receivingRuntime) importCoordinator(ctx context.Context, holders []string, logger *logging.Logger) {
	jobs := make(chan ingress.PendingMailbox, len(holders))
	doneCh := make(chan struct{}, 1)
	var mu sync.Mutex
	inFlight := map[string]bool{}
	nextSkip := map[string]bool{}
	hadMore := false

	var workers sync.WaitGroup
	for _, holder := range holders {
		workers.Go(func() {
			for m := range jobs {
				more, err := r.importMailbox(ctx, holder, m, logger)
				if err != nil {
					logger.Error("receiving import deferred; holding bytes retained", "error", err.Error())
				}
				mu.Lock()
				delete(inFlight, m.Mailbox)
				if more {
					nextSkip[m.Mailbox] = true
					hadMore = true
				}
				mu.Unlock()
				select {
				case doneCh <- struct{}{}:
				default:
				}
			}
		})
	}
	defer func() {
		close(jobs)
		workers.Wait()
	}()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	var skip map[string]bool
	for {
		if ctx.Err() != nil {
			return
		}
		mailboxes, err := r.holding.PendingMailboxes(ctx)
		if err != nil {
			logger.Error("receiving buffer unavailable; preserve storage and repair", "error", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			continue
		}

		mu.Lock()
		skip = nextSkip
		nextSkip = map[string]bool{}
		hadMore = false
		ready := make([]ingress.PendingMailbox, 0, len(mailboxes))
		skippedPending := false
		for _, m := range mailboxes {
			if inFlight[m.Mailbox] {
				continue
			}
			if skip[m.Mailbox] {
				skippedPending = true
				continue
			}
			ready = append(ready, m)
		}
		// If every pending mailbox was skipped for fairness and nothing else is
		// running, clear skip so a single active mailbox does not sit idle 5s.
		if len(ready) == 0 && len(mailboxes) > 0 && len(inFlight) == 0 && len(skip) > 0 {
			skippedPending = false
			ready = mailboxes
		}
		overflow := false
		for _, m := range ready {
			inFlight[m.Mailbox] = true
			select {
			case jobs <- m:
			default:
				delete(inFlight, m.Mailbox)
				overflow = true
			}
			if overflow {
				break
			}
		}
		busy := len(inFlight) > 0
		morePending := hadMore
		mu.Unlock()

		if overflow || morePending {
			select {
			case <-ctx.Done():
				return
			case <-doneCh:
			case <-ticker.C:
			}
			continue
		}
		if busy {
			select {
			case <-ctx.Done():
				return
			case <-doneCh:
				mu.Lock()
				recheck := hadMore || skippedPending
				mu.Unlock()
				if recheck {
					continue
				}
			case <-ticker.C:
				continue
			}
		}
		if skippedPending {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// batchMailbox holds the opened mailbox.Store for the current importMailbox
// batch so consecutive obligations for the same mailbox avoid reopening it
// three times per delivery. Closed when importMailbox returns.
type batchMailbox struct {
	owner  mailbox.Owner
	source string
	limits mailbox.Limits
	store  *mailbox.Store
}

func (b *batchMailbox) open(dir string, owner mailbox.Owner, limits mailbox.Limits, source string) (*mailbox.Store, error) {
	if b.store != nil && b.owner == owner && b.source == source && b.limits == limits {
		return b.store, nil
	}
	b.close()
	store, err := mailbox.OpenExisting(dir, owner, limits, source)
	if err != nil {
		return nil, err
	}
	b.owner, b.source, b.limits, b.store = owner, source, limits, store
	return store, nil
}

func (b *batchMailbox) close() {
	if b.store != nil {
		_ = b.store.Close()
		b.store = nil
	}
}

// importMailbox takes mailbox m's lease and attempts its outstanding obligations in
// arrival order: at most importBatch, for at most importBatchFor, renewing the lease
// before each. An obligation that fails is logged and retried next pass, as the single
// mode importer does. An org that is deleted or not cached stops the whole mailbox. more
// reports a batch cut short by its bound.
func (r *receivingRuntime) importMailbox(ctx context.Context, holder string, pending ingress.PendingMailbox, logger *logging.Logger) (more bool, err error) {
	m := pending.Mailbox
	if pending.Org == "" {
		return false, errImportWait
	}
	ctx = dbbackend.WithOrg(ctx, pending.Org)
	start := time.Now()
	ok, err := tenancy.TakeImportLease(ctx, r.tenancy, m, holder)
	if err != nil || !ok {
		return false, err
	}
	defer func() {
		err = errors.Join(err, tenancy.ReleaseImportLease(context.WithoutCancel(ctx), r.tenancy, m, holder))
	}()
	var batch batchMailbox
	defer batch.close()
	var after int64
	attempted := 0
	for {
		page, err := r.holding.Obligations(ctx, m, after, 100)
		if err != nil || len(page) == 0 {
			return false, err
		}
		for _, o := range page {
			after = o.Sequence
			if attempted >= importBatch || time.Since(start) >= importBatchFor {
				return true, nil
			}
			if ok, err := tenancy.TakeImportLease(ctx, r.tenancy, m, holder); err != nil || !ok {
				return false, errors.Join(errLeaseLost, err)
			}
			tried, err := r.importObligationWithBatch(ctx, holder, o, m, &batch)
			if tried {
				attempted++
			}
			switch {
			case errors.Is(err, errImportWait), errors.Is(err, tenancy.ErrImportDeleted):
				return false, nil
			case errors.Is(err, imapadapter.ErrOpenBusy):
				logger.Info("receiving import of a large message waits for memory", "correlation_id", o.ID)
			case err != nil:
				batch.close()
				logger.Error("receiving import deferred; holding bytes retained", "error", err.Error(), "correlation_id", o.ID)
			}
		}
	}
}

// importObligationWithBatch imports delivery o into mailbox m unless m's obligation is done, then
// runs Completion. tried reports an attempt, as opposed to a done obligation skipped.
func (r *receivingRuntime) importObligationWithBatch(ctx context.Context, holder string, o ingress.Obligation, m string, batch *batchMailbox) (tried bool, err error) {
	bindings, err := r.holding.Bindings(ctx, o.Gateway, o.ID)
	if err != nil {
		return false, err
	}
	if state, err := r.obligationDone(ctx, o.Gateway, o.ID, bindings, m, batch); err != nil || state != ingress.NotDone {
		return false, err
	}
	size, err := r.holding.SizeFor(ctx, o.Gateway, o.ID, m)
	if err != nil {
		return false, err
	}
	var owner mailbox.Owner
	for _, b := range bindings {
		if b.Mailbox == m {
			owner = mailbox.Owner{Issuer: b.Issuer, Subject: b.Subject, Mailbox: m}
		}
	}
	if owner.Mailbox == "" {
		return false, nil // unbound since Obligations listed it, so there is nobody to take memory for
	}
	ctx, done, err := mailbox.Importing(ctx, owner, size)
	if err != nil {
		return true, err
	}
	defer done()
	d, err := r.holding.GetFor(ctx, o.Gateway, o.ID, m)
	if err != nil || d.State != "pending" {
		return false, err
	}
	// Bytes permanent storage refuses can import nowhere: quarantine the delivery, as
	// importDeliveryTo does.
	if d.Copies == nil && mailbox.ImportValid(d.Raw, receivingLimits.MessageBytes) != nil {
		return true, r.holding.QuarantinePending(ctx, d.Gateway, d.ID)
	}
	if err := r.writeObligationWithBatch(ctx, holder, d, m, batch); errors.Is(err, mailbox.ErrSealTooLarge) {
		return true, r.holding.QuarantinePending(ctx, d.Gateway, d.ID) // as importDeliveryTo does
	} else if err != nil {
		return true, err
	}
	return true, r.completeWithBatch(ctx, d.Gateway, d.ID, d.Bindings, m, batch)
}

// writeObligationWithBatch is one obligation's steps 1 and 2: check the org, then record a durably
// retired binding, or write the message into m under its quota lock.
func (r *receivingRuntime) writeObligationWithBatch(ctx context.Context, holder string, d ingress.Delivery, m string, batch *batchMailbox) error {
	var mine []ingress.Binding
	for _, b := range d.Bindings {
		if b.Mailbox == m {
			mine = append(mine, b)
		}
	}
	if len(mine) == 0 || !fsutil.SafePathComponent(m) {
		return sso.ErrNativeProvisioning
	}
	owner := mailbox.Owner{Issuer: mine[0].Issuer, Subject: mine[0].Subject, Mailbox: m}
	switch imp, err := tenancy.MailboxImport(ctx, r.tenancy, owner.Issuer, owner.Subject); {
	case err != nil:
		return err
	case imp == tenancy.ImportWait:
		return errImportWait
	case imp == tenancy.ImportNever:
		return tenancy.ErrImportDeleted
	}
	err := r.writeMailboxWithBatch(ctx, holder, d, owner, mine, batch)
	if errors.Is(err, errBindingRetired) || err != nil && !errors.Is(err, sso.ErrNativeRestoreHold) && !errors.Is(err, tenancy.ErrImportDeleted) && !errors.Is(err, errLeaseLost) && r.bindingsRetired(ctx, mine) {
		return tenancy.RecordRetired(ctx, r.tenancy, d.Gateway, d.ID, m, time.Now())
	}
	return err
}

// writeMailboxWithBatch writes d's one copy into owner's mailbox under the authority fences, as
// importFrozen does for every mailbox. Under the quota lock it re-reads the org: the purge
// marks the org deleted before it takes the same lock to remove the storage, so a write
// either lands before the removal or sees deleted and writes nothing. It also renews
// holder's lease there, so a worker whose lease ran out while it waited for the locks
// writes nothing and cannot overtake the mailbox's new holder.
func (r *receivingRuntime) writeMailboxWithBatch(ctx context.Context, holder string, d ingress.Delivery, owner mailbox.Owner, mine []ingress.Binding, batch *batchMailbox) error {
	a, found, err := r.life.NativeMailboxAssignment(owner.Mailbox)
	if err != nil || !found || a.Owner != owner || !d.FitsMessage(owner.Mailbox, a.Limits.MessageBytes) {
		return sso.ErrNativeProvisioning
	}
	dir := filepath.Join(a.Dir(r.stateDir), "mailbox")
	var store *mailbox.Store
	if batch != nil {
		store, err = batch.open(dir, owner, a.Limits, a.Source)
	} else {
		store, err = mailbox.OpenExisting(dir, owner, a.Limits, a.Source)
		if err == nil {
			defer store.Close()
		}
	}
	if err != nil {
		return err
	}
	client, err := mailbox.NewClient(store, a.Address)
	if err != nil {
		return err
	}
	source := client.MailSourceIdentity()
	addresses := make([]string, 0, len(mine))
	for _, b := range mine {
		addresses = append(addresses, b.Address)
	}
	copy := d.Copies[owner.Mailbox]
	if v := copy.Verdict; v != nil {
		ctx = mailbox.WithVerdicts(ctx, map[mailbox.Owner]mailbox.Verdict{owner: *v})
	}
	var replyFrom string
	err = r.withAuthority(ctx, true, []string{owner.Mailbox}, addresses, nil, func(ctx context.Context, current map[string]sso.NativeAssignment) error {
		admitted := current[owner.Mailbox]
		if admitted.Owner != owner {
			return errBindingRetired
		}
		for _, b := range mine {
			read, end := context.WithTimeout(ctx, sso.HeldReadWait)
			x, err := r.life.NativeAddressContext(read, b.Address)
			if err != nil {
				end()
				return err
			}
			if x.Mailbox != b.Mailbox || x.State != "active" || x.Generation != b.Generation {
				end()
				return errBindingRetired
			}
			stands, err := r.life.CustomKeyStands(read, b.Address, b.Issuer, b.Subject)
			end()
			if err != nil {
				return err
			} else if !stands {
				return errBindingRetired
			}
		}
		if admitted.Source != source {
			return sso.ErrNativeProvisioning
		}
		return r.quotaFence(ctx, map[string]sso.NativeAssignment{owner.Mailbox: admitted}, func(ctx context.Context) error {
			imp, err := tenancy.MailboxImport(ctx, r.tenancy, owner.Issuer, owner.Subject)
			if err != nil {
				return err
			}
			if imp == tenancy.ImportNever {
				return tenancy.ErrImportDeleted
			}
			if ok, err := tenancy.TakeImportLease(ctx, r.tenancy, owner.Mailbox, holder); err != nil || !ok {
				return errors.Join(errLeaseLost, err)
			}
			reply := r.hostedPoller != nil && copy.Kind == ingress.CopyOwner && copy.Verdict != nil && copy.Verdict.AutoReplyPeriod != ""
			if reply {
				if found, err := store.HasReceipt(ctx, d.Gateway, d.ID); err != nil || found {
					return err
				}
			}
			if err := r.holding.ImportMailbox(ctx, d, "INBOX", store); err != nil {
				return err
			}
			if reply {
				replyFrom = admitted.Address
			}
			return nil
		})
	})
	if err == nil && replyFrom != "" {
		replyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		r.hostedPoller.SendHostedReply(replyCtx, owner, replyFrom, copy.Verdict.AutoReplyPeriod, addresses, copy.Raw, r.domains)
	}
	return err
}

// obligationDone reads mailbox m's obligation for delivery (gateway, id): retired when
// recorded so, imported when m holds the receipt.
func (r *receivingRuntime) obligationDone(ctx context.Context, gateway, id string, bindings []ingress.Binding, m string, batch *batchMailbox) (ingress.Done, error) {
	retired, err := tenancy.Retired(ctx, r.tenancy, gateway, id, m)
	if err != nil || retired {
		return ingress.Retired, err
	}
	i := slices.IndexFunc(bindings, func(b ingress.Binding) bool { return b.Mailbox == m })
	if i < 0 || !fsutil.SafePathComponent(m) {
		return ingress.NotDone, nil
	}
	owner := mailbox.Owner{Issuer: bindings[i].Issuer, Subject: bindings[i].Subject, Mailbox: m}
	a, found, err := r.life.NativeMailboxAssignment(m)
	if err != nil || !found || a.Owner != owner {
		return ingress.NotDone, err
	}
	dir := filepath.Join(a.Dir(r.stateDir), "mailbox")
	var store *mailbox.Store
	if batch != nil {
		store, err = batch.open(dir, owner, a.Limits, a.Source)
	} else {
		store, err = mailbox.OpenExisting(dir, owner, a.Limits, a.Source)
		if err == nil {
			defer store.Close()
		}
	}
	if err != nil {
		return ingress.NotDone, err
	}
	has, err := store.HasReceipt(ctx, gateway, id)
	if err != nil || !has {
		return ingress.NotDone, err
	}
	return ingress.Imported, nil
}

// complete is Completion: it reads every bound mailbox's obligation, after the caller's
// own write committed, and ends the delivery when all are done. It stops at the first
// open one.
func (r *receivingRuntime) complete(ctx context.Context, gateway, id string, bindings []ingress.Binding) error {
	return r.completeWithBatch(ctx, gateway, id, bindings, "", nil)
}

func (r *receivingRuntime) completeWithBatch(ctx context.Context, gateway, id string, bindings []ingress.Binding, batchMailboxID string, batch *batchMailbox) error {
	done := map[string]ingress.Done{}
	for _, b := range bindings {
		if _, seen := done[b.Mailbox]; seen {
			continue
		}
		var reusable *batchMailbox
		if batch != nil && b.Mailbox == batchMailboxID {
			reusable = batch
		}
		state, err := r.obligationDone(ctx, gateway, id, bindings, b.Mailbox, reusable)
		if err != nil || state == ingress.NotDone {
			return err
		}
		done[b.Mailbox] = state
	}
	_, err := r.holding.Complete(ctx, gateway, id, done)
	return err
}

// sweepCompletions is the backstop: Completion for every pending delivery, for one whose
// last obligation committed before its worker crashed.
func (r *receivingRuntime) sweepCompletions(ctx context.Context, logger *logging.Logger) {
	gateways, err := r.holding.PendingGateways(ctx)
	if err != nil {
		logger.Error("receiving buffer unavailable; preserve storage and repair", "error", err.Error())
		return
	}
	for _, gateway := range gateways {
		var after int64
		for ctx.Err() == nil {
			rows, err := r.holding.List(ctx, gateway, after, 100)
			if err != nil || len(rows) == 0 {
				break
			}
			for _, row := range rows {
				after = row.Sequence
				if row.State != "pending" {
					continue
				}
				bindings, err := r.holding.Bindings(ctx, gateway, row.ID)
				if err == nil {
					err = r.complete(ctx, gateway, row.ID, bindings)
				}
				if err != nil {
					logger.Error("receiving completion deferred; holding bytes retained", "error", err.Error(), "correlation_id", row.ID)
				}
			}
		}
	}
}
