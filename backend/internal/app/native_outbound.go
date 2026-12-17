package app

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// Each API/daemon process may discover the same work: durable claims arbitrate.
// Cancellation stops new claims and shutdown joins bounded in-flight SMTP/finalization.
func startNativeOutbound(ctx context.Context, d runDeps) <-chan struct{} {
	done := make(chan struct{})
	if !d.nativeMail {
		close(done)
		return done
	}
	sender := sso.NativeOutbound{ConfigDir: d.configDir, StateRoot: d.stateDir, SecretDir: config.SecretDir(), Accounts: d.users, Domains: sso.NewNativeDomainStore(d.configDir), Settings: sso.NewStore(d.configDir), Logger: d.logger, SendLedger: d.store, Install: d.cfg.SendQuota, Safety: d.store, CellSigner: d.feedbackSigner}
	if d.tenancy != nil {
		sender.Orgs = &tenancy.Gate{DB: d.tenancy, StaffOrg: d.staffOrg, Cells: d.cells}
	}
	if d.store != nil {
		sender.Feedback = d.store
	}
	if v, _ := config.SESVerifier(); v != nil {
		sender.SESConfigSet = v.ConfigSet()
	}
	if d.tenancy != nil {
		sender.Admission = func(ctx context.Context, id string, u users.User, recipients []string, install config.SendQuota, now time.Time) (time.Duration, error) {
			a := sendadmit.Admitter{Store: d.store, Tenancy: d.tenancy, StaffOrg: d.staffOrg, LocalDomains: sender.Domains.InternalSendDomains()}
			return a.Admit(ctx, id, u, recipients, install, now)
		}
	}
	return startNativeOutboundRuntime(ctx, d, sender)
}

func startNativeOutboundRuntime(ctx context.Context, d runDeps, sender sso.NativeOutbound) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			all, err := d.users.List()
			var mailboxes []sso.NativeMailbox
			if err == nil {
				mailboxes, err = sso.NewLifecycleStore(sender.ConfigDir).NativeMailboxesWithoutAddresses()
			}
			if err != nil {
				d.logger.Error("native outbox discovery deferred; retain queued mail", "error", "account storage unavailable")
			} else {
				// ponytail: four concurrent mailboxes, sequential jobs per owner; raise only
				// after measuring relay limits and storage contention with representative load.
				dirs := make(map[string]string, len(mailboxes))
				for _, m := range mailboxes {
					dirs[m.ID] = m.Dir
				}
				ids := outboxMailboxes(all, mailboxes)
				probeDirs := make([]string, 0, len(ids))
				for _, id := range ids {
					if dir := dirs[id]; dir != "" {
						probeDirs = append(probeDirs, filepath.Join(dir, "mailbox"))
					}
				}
				batched, _ := mailbox.HasPendingOutboundMany(ctx, probeDirs)
				slots := make(chan struct{}, 4)
				var workers sync.WaitGroup
				for _, mailboxID := range ids {
					dir := dirs[mailboxID]
					batchPending, inBatch := false, false
					if dir != "" && len(batched) > 0 {
						batchPending, inBatch = batched[filepath.Join(dir, "mailbox")]
						if inBatch && !batchPending {
							continue
						}
					}
					select {
					case slots <- struct{}{}:
					case <-ctx.Done():
						workers.Wait()
						return
					}
					workers.Add(1)
					go func(mailboxID, dir string, alreadyPending bool) {
						defer workers.Done()
						defer func() { <-slots }()
						// The hint can only defer an empty queue. All positive/error
						// paths retain fresh storage/owner validation and recovery claims.
						if dir != "" && !alreadyPending {
							pending, err := mailbox.HasPendingOutbound(ctx, filepath.Join(dir, "mailbox"))
							if err == nil && !pending {
								return
							}
						}
						ids, err := sender.Pending(ctx, mailboxID, 50)
						if err != nil {
							if ctx.Err() == nil {
								d.logger.Error("native outbox discovery deferred; retain queued mail", "error", "mailbox storage unavailable")
							}
							return
						}
						for _, id := range ids {
							if ctx.Err() != nil {
								return
							}
							if err := sender.Recover(ctx, mailboxID, id); err != nil && ctx.Err() == nil {
								d.logger.Error("native outbox recovery deferred; inspect delivery evidence before resubmitting", "correlation_id", id, "error", "storage, sender authority or relay unavailable")
							}
						}
					}(mailboxID, dir, inBatch && batchPending)
				}
				workers.Wait()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}

// outboxMailboxes lists every mailbox (primary or extra) of a published
// native user with storage: each has its own outbox, and disabled ones still
// finish Sent filing. An unprepared mailbox has no storage, hence no outbox.
func outboxMailboxes(all []users.User, mailboxes []sso.NativeMailbox) []string {
	native := map[string]bool{}
	for _, u := range all {
		native[u.ID] = u.NativeMailboxSource != "" && u.NativeMailboxIssuer != ""
	}
	ids := []string{}
	for _, m := range mailboxes {
		if native[m.User] && m.Prepared {
			ids = append(ids, m.ID)
		}
	}
	return ids
}
