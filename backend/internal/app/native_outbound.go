package app

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"time"

	imapadapter "github.com/Busnes-app/kypost-server/backend/internal/adapters/imap"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sendadmit"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// outboxQuietRecheck bounds how long a PostgreSQL mailbox proven empty of
// unfinished outbound work is skipped while its catalog stamp stays unchanged.
const outboxQuietRecheck = 10 * time.Minute

type outboxQuietEntry struct {
	stamp int64
	at    time.Time
}

// outboxAllQuiet reports whether every PostgreSQL mailbox schema in stamps was
// proven to have zero unfinished outbound deliveries at that exact stamp within
// outboxQuietRecheck. Any new, mutated, active, dropped, or expired schema
// returns false so the pass probes dirty mailboxes.
func outboxAllQuiet(initialized bool, quiet map[string]outboxQuietEntry, stamps map[string]int64, now time.Time) bool {
	if !initialized || stamps == nil || len(quiet) != len(stamps) {
		return false
	}
	for schema, stamp := range stamps {
		q, ok := quiet[schema]
		if !ok || q.stamp != stamp || now.Sub(q.at) >= outboxQuietRecheck {
			return false
		}
	}
	return true
}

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
		sender.Customers = processor.DomainSending(d.tenancy, sender.Settings, d.store, d.cells)
	}
	if d.store != nil {
		sender.Feedback = d.store
	}
	if v, _ := config.SESVerifier(); v != nil {
		sender.SESConfigSet = v.ConfigSet()
	}
	if d.tenancy != nil {
		sender.Admission = func(ctx context.Context, id string, u users.User, recipients []string, newDomain string, install config.SendQuota, now time.Time) (time.Duration, error) {
			local, err := sender.Domains.InternalSendDomainsContext(ctx)
			if err != nil {
				return 0, err
			}
			a := sendadmit.Admitter{Store: d.store, Tenancy: d.tenancy, StaffOrg: d.staffOrg, LocalDomains: local}
			return a.AdmitFrom(ctx, id, u, recipients, newDomain, install, now)
		}
		sender.Sealed = d.sealed
		sender.Arrived = d.localReplies
	}
	return startNativeOutboundRuntime(ctx, d, sender)
}

func startNativeOutboundRuntime(ctx context.Context, d runDeps, sender sso.NativeOutbound) <-chan struct{} {
	done := make(chan struct{})
	life := sso.NewLifecycleStore(sender.ConfigDir)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		wait := time.NewTimer(finishOutboxFirst)
		defer wait.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-wait.C:
				finishOutbox(ctx, d, sender, life)
				wait.Reset(finishOutboxEvery)
			}
		}
	}()
	go func() {
		defer close(done)
		defer func() { <-finished }()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		quiet := map[string]outboxQuietEntry{}
		quietInitialized := false
		var after mailbox.MailboxRef
		for {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			shared, err := dbbackend.ServesShared(ctx)
			if err == nil && shared {
				err = outboxPassShared(ctx, now, &after, func(ctx context.Context, mailboxID string) { drainOutbox(ctx, d, sender, mailboxID) })
			}
			if err != nil && ctx.Err() == nil {
				d.logger.Error("native outbox discovery deferred; retain queued mail", "error", "mailbox storage unavailable")
			}
			if err != nil || shared {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				continue
			}
			var stamps map[string]int64
			if dbbackend.Postgres() {
				if s, err := dbbackend.StoreStamps(ctx, mailbox.Kind); err == nil {
					stamps = s
					if outboxAllQuiet(quietInitialized, quiet, stamps, now) {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							continue
						}
					}
					for schema := range quiet {
						if _, exists := stamps[schema]; !exists {
							delete(quiet, schema)
						}
					}
				}
			}
			all, err := d.users.List()
			var mailboxes []sso.NativeMailbox
			if err == nil {
				mailboxes, err = life.NativeMailboxesWithoutAddresses()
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
				skippedQuiet := make(map[string]bool)
				for _, id := range ids {
					dir := dirs[id]
					if dir == "" {
						continue
					}
					mbDir := filepath.Join(dir, "mailbox")
					if stamps != nil {
						if schema, _, err := dbbackend.SchemaName(filepath.Join(mbDir, "mailbox.db")); err == nil {
							if q, ok := quiet[schema]; ok && stamps[schema] == q.stamp && now.Sub(q.at) < outboxQuietRecheck {
								skippedQuiet[id] = true
								continue
							}
						}
					}
					probeDirs = append(probeDirs, mbDir)
				}
				batched, _ := mailbox.HasPendingOutboundMany(ctx, probeDirs)
				if stamps != nil {
					for _, res := range batched {
						if res.Schema == "" {
							continue
						}
						if stamp, ok := stamps[res.Schema]; ok && !res.Due && !res.Active {
							quiet[res.Schema] = outboxQuietEntry{stamp: stamp, at: now}
						} else {
							delete(quiet, res.Schema)
						}
					}
					quietInitialized = true
				}
				slots := make(chan struct{}, 4)
				var workers sync.WaitGroup
				for _, mailboxID := range ids {
					if skippedQuiet[mailboxID] {
						continue
					}
					dir := dirs[mailboxID]
					batchDue, inBatch := false, false
					if dir != "" && len(batched) > 0 {
						res, ok := batched[filepath.Join(dir, "mailbox")]
						batchDue, inBatch = res.Due, ok
						if inBatch && !batchDue {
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
						drainOutbox(ctx, d, sender, mailboxID)
					}(mailboxID, dir, inBatch && batchDue)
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

// finishOutbox runs hourly: often enough that a message the server stopped comes back the same
// hour, and seldom enough to look at every mailbox. A person who saw their message refused has
// had time to send it again from the open window.
const (
	finishOutboxFirst = 10 * time.Minute
	finishOutboxEvery = time.Hour
)

// finishOutboxMax is what one mailbox may take of a pass, so that a stuck one doesn't hold up
// those after it. A large message must fit. A var for tests.
var finishOutboxMax = 5 * time.Minute

// finishOutbox ends the messages of every mailbox that no attempt will end
// (sso.NativeOutbound.Finish).
// ponytail: each replica looks; whoever commits first ends a message, the others find nothing.
func finishOutbox(ctx context.Context, d runDeps, sender sso.NativeOutbound, life *sso.LifecycleStore) {
	finish := func(id string) {
		one, cancel := context.WithTimeout(ctx, finishOutboxMax)
		err := sender.Finish(one, id)
		cancel()
		if err != nil && ctx.Err() == nil && !errors.Is(err, sso.ErrNativeRestoreHold) {
			d.logger.Error("unfinished outgoing mail waits; it is tried again within the hour", "target", id, "error", "mailbox storage unavailable")
		}
	}
	shared, err := dbbackend.ServesShared(ctx)
	if err == nil && shared {
		err = finishOutboxShared(ctx, time.Now(), finish)
	}
	if err != nil || shared {
		if err != nil && ctx.Err() == nil {
			d.logger.Error("unfinished outgoing mail waits", "error", "mailbox storage unavailable")
		}
		return
	}
	all, err := d.users.List()
	var mailboxes []sso.NativeMailbox
	if err == nil {
		mailboxes, err = life.NativeMailboxesWithoutAddresses()
	}
	if err != nil {
		d.logger.Error("unfinished outgoing mail waits", "error", "account storage unavailable")
		return
	}
	dirs := map[string]string{}
	var paths []string
	for _, m := range mailboxes {
		dirs[m.ID] = filepath.Join(m.Dir, "mailbox")
		paths = append(paths, dirs[m.ID])
	}
	// A mailbox without a hint, as every SQLite file, is looked at.
	hints, _ := mailbox.HasPendingOutboundMany(ctx, paths)
	for _, id := range outboxMailboxes(all, mailboxes) {
		if ctx.Err() != nil {
			return
		}
		if hint, ok := hints[dirs[id]]; ok && !hint.Unfinished {
			continue
		}
		finish(id)
	}
}

// finishOutboxShared calls finish for every mailbox of the shared_v2 layout that has such a
// message at now, so that a pass opens no other.
func finishOutboxShared(ctx context.Context, now time.Time, finish func(mailboxID string)) error {
	var after mailbox.MailboxRef
	for {
		page, err := mailbox.UnfinishedOutboxShared(ctx, now, after, outboxSharedPage)
		if err != nil {
			return err
		}
		for _, m := range page {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			finish(m.Mailbox)
		}
		if len(page) < outboxSharedPage {
			return nil
		}
		after = page[len(page)-1]
	}
}

// drainOutbox recovers up to 50 of mailboxID's pending outbox jobs.
func drainOutbox(ctx context.Context, d runDeps, sender sso.NativeOutbound, mailboxID string) {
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
		// What waits for memory or its turn is due again in the next pass.
		if err := sender.Recover(ctx, mailboxID, id); err != nil && ctx.Err() == nil && !errors.Is(err, imapadapter.ErrOpenBusy) {
			d.logger.Error("native outbox recovery deferred; inspect delivery evidence before resubmitting", "correlation_id", id, "error", "storage, sender authority or relay unavailable")
		}
	}
}

// outboxPassShared is one pass of the native outbox loop on the shared_v2
// layout (KyPost database redesign PR 3c, spec §3.1 row 9): discovery is one
// sys_pending_outbox_mailboxes call naming only the mailboxes with due work
// (a due delivery, or an accepted one still owing its Sent copy or
// feedback: what drainOutbox's Pending returns), instead of every mailbox's
// catalog stamp and outbox probe, and each is passed to drain (the legacy
// loop's drainOutbox), four at a time. A mailbox whose only work is in
// flight is left to its submitter.
//
// Discovery pages on (org, mailbox) from *after, the caller's cursor, so
// mailboxes that stay due (say, held by their org's sending policy) never
// hide later ones. A pass reads at most outboxSharedPages pages of
// outboxSharedPage; one that stops there leaves *after at its last mailbox
// for the next pass, and the last page resets it to the start.
func outboxPassShared(ctx context.Context, now time.Time, after *mailbox.MailboxRef, drain func(ctx context.Context, mailboxID string)) error {
	slots := make(chan struct{}, 4)
	var workers sync.WaitGroup
	defer workers.Wait()
	for range outboxSharedPages {
		pending, err := mailbox.PendingOutboxShared(ctx, now, *after, outboxSharedPage)
		if err != nil {
			return err
		}
		for _, p := range pending {
			if !p.Due {
				continue
			}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			workers.Add(1)
			go func(mailboxID string) {
				defer workers.Done()
				defer func() { <-slots }()
				drain(ctx, mailboxID)
			}(p.Mailbox)
		}
		if len(pending) < outboxSharedPage {
			*after = mailbox.MailboxRef{}
			return nil
		}
		*after = pending[len(pending)-1].MailboxRef
	}
	return nil
}

// One pass considers at most 20,000 mailboxes with outbox work; tests
// shrink these.
var outboxSharedPage, outboxSharedPages = 1000, 20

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
