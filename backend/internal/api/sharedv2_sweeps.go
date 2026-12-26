package api

import (
	"context"
	"fmt"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// The api's background sweeps on the shared_v2 layout (KyPost database
// redesign PR 3c, spec §3.1 row 9). Each finds its work with one discovery
// call instead of opening every mailbox or user store, then does the work
// as the legacy sweep does.

// orgUsagesShared is the storage report's per-org usage for chunk: photos and
// held bytes as orgUsage counts them, and stored mail from one
// sys_org_usage_totals call for the chunk instead of a read of every member
// mailbox. Mail is read before held bytes, as orgUsage's per-mailbox path
// reads them, so an import moving out of holding is never counted twice. An
// org whose members cannot be read is returned in failed.
func (s *Server) orgUsagesShared(ctx context.Context, h *ingress.Store, chunk []tenancy.StorageReportOrg, photos map[string]int64, mailboxesOf func(string) ([]sso.NativeMailbox, error)) (sums map[string]int64, failed []tenancy.StorageReportOrg, err error) {
	ids := make([]string, len(chunk))
	for i, org := range chunk {
		ids[i] = org.ID
	}
	mail, err := mailbox.OrgUsageShared(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	var held map[string]int64
	if h != nil {
		if held, err = h.HeldBytesByMailbox(ctx); err != nil {
			return nil, nil, err
		}
	}
	sums = make(map[string]int64, len(chunk))
	for _, org := range chunk {
		total, ok := mail[org.ID].Bytes, true
		for _, id := range org.UserIDs {
			p, have := photos[id]
			if !have {
				if p, err = s.contactPhotoBytesUsed(id); err != nil {
					ok = false
					break
				}
			}
			boxes, err := mailboxesOf(id)
			if err != nil {
				ok = false
				break
			}
			total += p
			for _, m := range boxes {
				total += held[m.ID]
			}
		}
		if !ok {
			failed = append(failed, org)
			continue
		}
		sums[org.ID] = total
	}
	return sums, failed, nil
}

// lookupUserByRouteShared is lookupUserByDevice and lookupUserBySubscriber on
// the shared_v2 layout: one sys_lookup_routing_owner call instead of an
// index rebuilt by rescanning every user store. kind is state.RouteDevice or
// state.RouteSubscriber; the caller still verifies the device secret or the
// pairing under the returned user's own scope. shared is false on today's layout.
func lookupUserByRouteShared(ctx context.Context, kind, key string) (userID string, ok, shared bool, err error) {
	if shared, err = dbbackend.ServesShared(ctx); err != nil || !shared {
		return "", false, shared, err
	}
	_, userID, ok, err = state.RoutingOwnerShared(ctx, kind, key)
	return userID, ok, true, err
}

// bodySweepFull is how often the shared_v2 body sweep visits every mailbox (sweepBodies). The
// hourly passes in between find their mailboxes with one query each, so only what no query
// can find waits for it: an object whose row never committed, which takes a listing of the
// mailbox's objects, and expunged rows past retention in a mailbox without stored objects.
const bodySweepFull = 24 * time.Hour

// sharedBodyPass is what one hourly pass hands to the next: the cursors, and the last
// complete visit of every mailbox.
type sharedBodyPass struct {
	full                       time.Time
	tombstones, reads, threads mailbox.MailboxRef
}

// sweepDueBodiesShared is an hourly pass of sweepBodies on the shared_v2 layout.
func (s *Server) sweepDueBodiesShared(ctx context.Context, now time.Time, p *sharedBodyPass) (deleted, lost int, complete bool) {
	deleted = s.sweepBodiesShared(ctx, now, &p.tombstones)
	lost, complete = s.lostBodiesShared(ctx, &p.reads)
	return deleted, lost, complete
}

// sweepBodiesShared visits only the mailboxes with an object-body tombstone past retention
// (sys_due_body_tombstones), each under its own capability, paging from the caller's cursor
// *after (bodySweepPassShared).
//
// As in sweepBodies, nothing is deleted while a restore hold stands, and a pass handles at most
// bodySweepObjects. Mailboxes it no longer reached stay due.
func (s *Server) sweepBodiesShared(ctx context.Context, now time.Time, after *mailbox.MailboxRef) (deleted int) {
	if _, held := s.heldEpoch(); held {
		return 0
	}
	left := bodySweepObjects
	err := bodySweepPassShared(ctx, now, after, func(m mailbox.MailboxRef) {
		err := s.withSharedMailbox(ctx, m, func(box *mailbox.Store) error {
			n, err := box.SweepBodies(ctx, &left)
			deleted += n
			return err
		})
		if err != nil {
			s.logger.Error("message body sweep failed for a mailbox", "target", m.Mailbox, "error", err.Error())
		}
	})
	if err != nil && ctx.Err() == nil {
		s.logger.Error("message body sweep could not list due mailboxes", "error", err.Error())
	}
	return deleted
}

// lostBodiesShared is the lost-body half of sweepBodies on the shared_v2 layout: it reads
// again only in mailboxes with a counted failed read (sys_missing_bodies). complete is false
// when a mailbox was not checked, or when the pass did not cover all of them from the first.
//
// ponytail: past 1,000 such mailboxes the number is one pass's share, and never complete.
func (s *Server) lostBodiesShared(ctx context.Context, after *mailbox.MailboxRef) (lost int, complete bool) {
	complete = *after == mailbox.MailboxRef{}
	err := mailboxPassShared(ctx, after, mailbox.MissingBodiesShared, func(m mailbox.MailboxRef) {
		err := s.withSharedMailbox(ctx, m, func(box *mailbox.Store) error {
			n, waiting, err := box.LostBodies(ctx)
			lost += n
			s.logWaitingBodies(m.Mailbox, waiting)
			return err
		})
		if err != nil {
			complete = false
			s.logger.Error("lost message body check failed for a mailbox", "target", m.Mailbox, "error", err.Error())
		}
	})
	if err != nil && ctx.Err() == nil {
		s.logger.Error("lost message body check could not list mailboxes", "error", err.Error())
	}
	return lost, complete && err == nil && *after == mailbox.MailboxRef{}
}

// withSharedMailbox opens m under its own capability and runs fn on it; a
// mailbox no longer assigned is skipped.
func (s *Server) withSharedMailbox(ctx context.Context, m mailbox.MailboxRef, fn func(*mailbox.Store) error) error {
	a, ok, err := s.ssoLifecycle.NativeMailboxAssignment(m.Mailbox)
	if err != nil || !ok {
		return err
	}
	box, err := mailbox.OpenShared(ctx, m.Org, a.Owner, a.Limits)
	if err != nil {
		return err
	}
	defer func() { _ = box.Close() }()
	return fn(box)
}

// backfillThreadsShared brings the threading tokens of each mailbox that
// sys_thread_backfill_mailboxes lists to its active version (spec §4.3),
// each under its own capability, paging from *after as the body sweep does.
// A mailbox that fails is logged and retried by a later pass; the others go
// on. A body the backfill confirms lost is logged once, by ids only.
func (s *Server) backfillThreadsShared(ctx context.Context, after *mailbox.MailboxRef) (rewritten int) {
	err := mailboxPassShared(ctx, after, mailbox.ThreadBackfillDueShared, func(m mailbox.MailboxRef) {
		err := s.withSharedMailbox(ctx, m, func(box *mailbox.Store) error {
			res, err := box.BackfillThreadsShared(ctx)
			rewritten += res.Rewritten
			for _, l := range res.Lost {
				s.logger.Warn("stored message body is lost; its threading ids are unknown", "target", m.Mailbox,
					"message_id", fmt.Sprint(l.ID), "reason", l.Reason, "remedy", "restore the body from a backup, or expunge the message")
			}
			return err
		})
		if err != nil {
			s.logger.Error("threading token backfill failed for a mailbox", "target", m.Mailbox, "error", err.Error())
		}
	})
	if err != nil && ctx.Err() == nil {
		s.logger.Error("threading token backfill could not list due mailboxes", "error", err.Error())
	}
	return rewritten
}

// bodySweepPassShared passes each mailbox with a due body tombstone to
// sweep, paging on (org, mailbox) from *after, so mailboxes whose sweep
// keeps failing (their tombstones stay due) never hide later ones. A pass
// reads at most bodySweepPages pages of bodySweepPage; one that stops there
// leaves *after at its last mailbox for the next pass, and the last page
// resets it to the start.
func bodySweepPassShared(ctx context.Context, now time.Time, after *mailbox.MailboxRef, sweep func(mailbox.MailboxRef)) error {
	return mailboxPassShared(ctx, after, func(ctx context.Context, after mailbox.MailboxRef, limit int) ([]mailbox.MailboxRef, error) {
		return mailbox.DueBodyTombstonesShared(ctx, now, after, limit)
	}, sweep)
}

// mailboxPassShared is one paged pass over the mailboxes list returns, as
// bodySweepPassShared describes.
func mailboxPassShared(ctx context.Context, after *mailbox.MailboxRef, list func(context.Context, mailbox.MailboxRef, int) ([]mailbox.MailboxRef, error), sweep func(mailbox.MailboxRef)) error {
	for range bodySweepPages {
		due, err := list(ctx, *after, bodySweepPage)
		if err != nil {
			return err
		}
		for _, m := range due {
			if err := ctx.Err(); err != nil {
				return err
			}
			sweep(m)
		}
		if len(due) < bodySweepPage {
			*after = mailbox.MailboxRef{}
			return nil
		}
		*after = due[len(due)-1]
	}
	return nil
}

// One pass visits at most 1,000 mailboxes, as before paging; tests shrink
// these.
var bodySweepPage, bodySweepPages = 500, 2
