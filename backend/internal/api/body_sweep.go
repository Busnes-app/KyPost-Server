package api

import (
	"context"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// bodySweepObjects is how many objects and marks one pass of the body sweep handles, over every
// mailbox: the bucket's requests are shared with everybody's mail, and the first pass after a
// long pause or a shorter retention can find very many. The next pass goes on.
const bodySweepObjects = 5000

// UseObjects sets the deployment's message-body store (MH11, multi only): the purge empties
// its prefixes and StartBodySweeper runs over it.
func (s *Server) UseObjects(o *vol.Object) { s.objects = o }

// StartBodySweeper runs each mailbox's late delete (mailbox.SweepBodies) hourly, on the
// elected api-sweepers worker. Without object storage it returns at once.
func (s *Server) StartBodySweeper(ctx context.Context) {
	if s.objects == nil {
		return
	}
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	var due sharedBodyPass
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			deleted, lost, complete := 0, 0, false
			if shared, err := dbbackend.ServesShared(ctx); err != nil {
				s.logger.Error("message body sweep could not read the storage layout", "error", err.Error())
			} else if shared && now.Sub(due.full) < bodySweepFull {
				deleted, lost, complete = s.sweepDueBodiesShared(ctx, now, &due)
				s.backfillThreadsShared(ctx, &due.threads)
			} else if deleted, lost, complete = s.sweepBodies(ctx); complete {
				due.full = now
			}
			if deleted > 0 {
				s.logger.Info("deleted message bodies past their retention", "removed", strconv.Itoa(deleted))
			}
			s.reportLostBodies(lost, complete)
		}
	}
}

// sweepBodies is one pass over every native mailbox. One mailbox's failure is logged and
// skipped, so it cannot stop the others' cleanup. Purged mailboxes have already had their
// storage and object prefixes removed by runPurges and are skipped without error. complete
// is false when a mailbox was not checked, so lost may be too low. While a restore hold stands
// nothing is deleted, and no unnamed object is recorded: its retention starts after the release.
func (s *Server) sweepBodies(ctx context.Context) (deleted, lost int, complete bool) {
	all, err := s.ssoLifecycle.NativeMailboxesWithoutAddresses()
	if err != nil {
		s.logger.Error("message body sweep could not list mailboxes", "error", err.Error())
		return 0, 0, false
	}
	var purged map[string]bool
	if s.tenancy != nil {
		purged, err = tenancy.PurgedMailboxes(ctx, s.tenancy)
		if err != nil {
			s.logger.Error("message body sweep could not list purged mailboxes", "error", err.Error())
			return 0, 0, false
		}
	}
	_, held := s.heldEpoch()
	left := bodySweepObjects
	complete = true
	for _, m := range all {
		if ctx.Err() != nil {
			return deleted, lost, false
		}
		if !m.Prepared || purged[m.ID] {
			continue
		}
		a, ok, err := s.ssoLifecycle.NativeMailboxAssignment(m.ID)
		if err == nil && (!ok || a.Source == "") {
			continue
		}
		var box *mailbox.Store
		if err == nil {
			box, err = mailbox.OpenExisting(filepath.Join(a.Dir(s.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
		}
		if err == nil {
			var n int
			if !held {
				n, err = box.SweepBodies(ctx, &left)
			}
			deleted += n
			if err == nil {
				var waiting int
				n, waiting, err = box.LostBodies(ctx)
				lost += n
				s.logWaitingBodies(m.ID, waiting)
			}
			_ = box.Close()
		}
		if err != nil {
			if s.tenancy != nil {
				if gone, perr := tenancy.MailboxPurged(ctx, s.tenancy, m.ID); perr == nil && gone {
					continue
				}
			}
			complete = false
			s.logger.Error("message body sweep failed for a mailbox", "target", m.ID, "error", err.Error())
		}
	}
	return deleted, lost, complete
}

// logWaitingBodies says every pass that a mailbox waits at bodies that are gone but do not
// count as lost, for want of an older body that reads (mailbox/lost.go) or of time.
func (s *Server) logWaitingBodies(mailboxID string, n int) {
	if n > 0 {
		s.logger.Error("stored message bodies are missing or damaged and hold up their mailbox", "target", mailboxID, "messages", strconv.Itoa(n), "remedy", "check the bucket and prefix, then restore the objects from the bucket's older versions; a body counts as lost only while an older one of the mailbox reads")
	}
}

// reportLostBodies publishes how many message bodies are lost (mailbox/lost.go) for the
// staff status page, and logs an error every pass while there are any. An incomplete pass
// can raise the published number but never lower it.
func (s *Server) reportLostBodies(lost int, complete bool) {
	if !complete {
		last, err := s.globalStore.LostBodies()
		if err != nil {
			s.logger.Error("could not read the number of lost message bodies", "error", err.Error())
			return
		}
		lost = max(lost, last)
	}
	if lost > 0 {
		s.logger.Error("stored message bodies are lost", "messages", strconv.Itoa(lost), "remedy", "restore the objects from the bucket's older versions; the messages then read again by themselves")
	}
	if err := s.globalStore.SetLostBodies(lost); err != nil {
		s.logger.Error("could not record the number of lost message bodies", "error", err.Error())
	}
}
