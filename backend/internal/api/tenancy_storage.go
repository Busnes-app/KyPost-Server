package api

import (
	"cmp"
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
)

// The org storage pool (tenancy design "Quotas"; KyIdentity "Org storage pool"). KyPost
// counts each org's stored mail, queued sends with their reserved Sent copies, mail held
// for import and contact photos; reports it with the org poll; and checks every write
// that adds bytes against the grant. Receiving is not checked (open question 16, the
// owner's), nor the held-mail import or a reserved Sent copy, already charged.

// minStorageWant is the least headroom asked for; more when the org grew faster.
const minStorageWant = 256 << 20

// storageRefreshLead refreshes an idle org's grant once half of GrantTTL remains, leaving
// several retry cycles before fail-closed expiry without scanning quiet orgs every minute.
const storageRefreshLead = tenancy.GrantTTL / 2

// readOrgMailboxUsage is the report's per-mailbox storage-read seam; writes never call it.
var readOrgMailboxUsage = mailbox.ReadUsage

// storageScanHook, when set by tests, runs at chunk measurement boundaries so tests can
// interleave holding imports between held-byte and mailbox-usage reads.
var storageScanHook func(stage string)

// reportMailboxes reads the ledger's mailbox rows once for a whole report and answers each
// member from them. It only sizes storage and grants nothing. If the one read fails, each
// member is read on its own, so a bad row skips one org as before.
func (s *Server) reportMailboxes() func(id string) ([]sso.NativeMailbox, error) {
	all, err := s.ssoLifecycle.NativeMailboxesWithoutAddresses()
	if err != nil {
		return s.ssoLifecycle.NativeMailboxesOf
	}
	byUser := map[string][]sso.NativeMailbox{}
	for _, m := range all {
		byUser[m.User] = append(byUser[m.User], m)
	}
	return func(id string) ([]sso.NativeMailbox, error) { return byUser[id], nil }
}

// orgUsage measures only the supplied members' mailboxes and photos, during a report.
// Mailboxes present in mailboxUsages pair with the post-scan heldByMailbox snapshot;
// unbatched mailboxes read mailbox usage first and live held bytes second so an import
// moving a message out of holding cannot be double-counted.
func (s *Server) orgUsage(ids []string, photoBytes map[string]int64, mailboxUsages map[string]mailbox.Usage, heldByMailbox map[string]int64, heldLive func(mailbox string) (int64, error), mailboxesOf func(id string) ([]sso.NativeMailbox, error)) (int64, error) {
	var total int64
	for _, id := range ids {
		photos, ok := photoBytes[id]
		if !ok {
			var err error
			if photos, err = s.contactPhotoBytesUsed(id); err != nil {
				return 0, err
			}
		}
		total += photos
		boxes, err := mailboxesOf(id)
		if err != nil {
			return 0, err
		}
		for _, m := range boxes {
			if m.Dir == "" {
				continue
			}
			dir := filepath.Join(m.Dir, "mailbox")
			u, ok := mailboxUsages[dir]
			var h int64
			if ok {
				h = heldByMailbox[m.ID]
			} else {
				if u, err = readOrgMailboxUsage(dir); err != nil {
					return 0, err
				}
				if h, err = heldLive(m.ID); err != nil {
					return 0, err
				}
			}
			total += u.Bytes + h
		}
	}
	return total, nil
}

func batchMailboxUsage() bool {
	return dbbackend.Postgres() && reflect.ValueOf(readOrgMailboxUsage).Pointer() == reflect.ValueOf(mailbox.ReadUsage).Pointer()
}

func chunkHasHeld(orgs []tenancy.StorageReportOrg, mailboxesOf func(id string) ([]sso.NativeMailbox, error), held map[string]int64) bool {
	if len(held) == 0 {
		return false
	}
	for _, org := range orgs {
		for _, id := range org.UserIDs {
			boxes, err := mailboxesOf(id)
			if err != nil {
				continue
			}
			for _, m := range boxes {
				if held[m.ID] > 0 {
					return true
				}
			}
		}
	}
	return false
}

func dropShrunkHeld(orgs []tenancy.StorageReportOrg, mailboxesOf func(id string) ([]sso.NativeMailbox, error), usages map[string]mailbox.Usage, before, after map[string]int64) {
	for _, org := range orgs {
		for _, id := range org.UserIDs {
			boxes, err := mailboxesOf(id)
			if err != nil {
				continue
			}
			for _, m := range boxes {
				if m.Dir != "" && after[m.ID] < before[m.ID] {
					delete(usages, filepath.Join(m.Dir, "mailbox"))
				}
			}
		}
	}
}

// mailboxUsagesOf reads every member mailbox's usage counters for orgs across bounded
// read-only PostgreSQL batch transactions. Tests that replace readOrgMailboxUsage exercise
// the single-mailbox seam directly. A failed or partial batch returns what it read, and
// orgUsage falls back per mailbox so one unreadable schema skips only its own org.
func (s *Server) mailboxUsagesOf(ctx context.Context, orgs []tenancy.StorageReportOrg, mailboxesOf func(id string) ([]sso.NativeMailbox, error)) map[string]mailbox.Usage {
	if reflect.ValueOf(readOrgMailboxUsage).Pointer() != reflect.ValueOf(mailbox.ReadUsage).Pointer() {
		return nil
	}
	var dirs []string
	for _, org := range orgs {
		for _, id := range org.UserIDs {
			boxes, err := mailboxesOf(id)
			if err != nil {
				continue
			}
			for _, m := range boxes {
				if m.Dir != "" {
					dirs = append(dirs, filepath.Join(m.Dir, "mailbox"))
				}
			}
		}
	}
	usages, err := mailbox.ReadUsageMany(ctx, dirs)
	if err != nil && ctx.Err() != nil {
		return nil
	}
	return usages
}

// photoBytesOf reads every member's photo directory of orgs in one query. A failed read
// returns what it has, and orgUsage reads the rest one at a time, as before.
func (s *Server) photoBytesOf(orgs []tenancy.StorageReportOrg) map[string]int64 {
	var dirs []string
	byDir := map[string]string{}
	for _, org := range orgs {
		for _, id := range org.UserIDs {
			d := s.userContactPhotosDir(id)
			dirs, byDir[d] = append(dirs, d), id
		}
	}
	sizes, err := vol.DirectoryBytesMany(dirs)
	if err != nil {
		return nil
	}
	out := make(map[string]int64, len(sizes))
	for d, n := range sizes {
		out[byDir[d]] = n
	}
	return out
}

// withHolding runs f with the receiving spool, or nil when receiving was never set up.
func (s *Server) withHolding(f func(h *ingress.Store) error) error {
	h, err := s.openHolding()
	if err != nil {
		return err
	}
	if h != nil {
		defer h.Close()
	}
	return f(h)
}

// orgPoolRoom is nil when org may store add more bytes now. The staff org is exempt; an
// org with no grant, one KyIdentity has not renewed for a day, or one it would pass gets mailbox.ErrPoolFull.
func (s *Server) orgPoolRoom(ctx context.Context, org string, add int64) error {
	if !s.multiTenant() || add <= 0 || org != "" && org == s.staffOrg {
		return nil
	}
	if org == "" {
		return mailbox.ErrPoolFull
	}
	ok, err := tenancy.ReserveStorage(ctx, s.tenancy, org, add, time.Now())
	if err != nil {
		return err
	}
	if !ok {
		return mailbox.ErrPoolFull
	}
	return nil
}

// StoragePoolCheck is the mailbox.PoolCheck for this server's tenancy.db: the owner's org
// from subject_orgs, as receiving reads it.
func (s *Server) StoragePoolCheck(ctx context.Context, owner mailbox.Owner, add int64) error {
	if !s.multiTenant() {
		return nil
	}
	org, err := tenancy.SubjectOrg(ctx, s.tenancy, owner.Issuer, owner.Subject)
	if err != nil {
		return err
	}
	return s.orgPoolRoom(ctx, org, add)
}

// StoragePoolCommit is the mailbox.PoolCommit for this server's tenancy.db: durably marks
// the owner's org dirty after a mailbox write commits so reportDueStorage picks it up even
// if earlier reports ran while the writer was paused between reservation and commit.
func (s *Server) StoragePoolCommit(ctx context.Context, owner mailbox.Owner) {
	if !s.multiTenant() {
		return
	}
	org, err := tenancy.SubjectOrg(ctx, s.tenancy, owner.Issuer, owner.Subject)
	if err != nil || org == "" || org == s.staffOrg {
		return
	}
	_ = tenancy.MarkStorageDirty(ctx, s.tenancy, org)
}

func (s *Server) markOrgStorageDirty(ctx context.Context, org string) {
	if !s.multiTenant() || org == "" || org == s.staffOrg {
		return
	}
	_ = tenancy.MarkStorageDirty(ctx, s.tenancy, org)
}

// reportDueStorage reports only orgs that need a refresh now: missing or approaching
// expiry, local reservations since the last report, low remaining headroom, or an active
// overrun. StartOrgPoller calls it every minute so idle orgs skip measurement until due.
func (s *Server) reportDueStorage(ctx context.Context, now time.Time) error {
	orgs, err := tenancy.StorageReportOrgs(ctx, s.tenancy, s.staffOrg, tenancy.StorageReportDue{
		RenewBefore: now.Add(storageRefreshLead),
		MinHeadroom: minStorageWant / 2,
	})
	if err != nil {
		return err
	}
	return s.reportStorageOrgs(ctx, orgs, true)
}

func (s *Server) reportStorageOrgs(ctx context.Context, orgs []tenancy.StorageReportOrg, skipIfEmpty bool) error {
	if skipIfEmpty && len(orgs) == 0 {
		return nil
	}
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	if len(orgs) == 0 {
		return nil
	}
	// Open the spool once per report; each chunk coordinates held-byte snapshots with
	// mailbox reads so an import moving a message out of holding is never double-counted.
	return s.withHolding(func(h *ingress.Store) error {
		heldLive := func(id string) (int64, error) {
			if h == nil {
				return 0, nil
			}
			return h.HeldBytes(ctx, id)
		}
		mailboxesOf := s.reportMailboxes()
		var batch []tenancy.StorageReport
		used := map[string]tenancy.Grant{}
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			sent := time.Now()
			results, err := tenancy.ReportStorage(ctx, dir, batch)
			if err != nil {
				return err
			}
			var writes []tenancy.GrantWrite
			badGrant := false
			for i, r := range results {
				rep := batch[i]
				g := used[rep.OrgID]
				switch r.Result {
				case "stale":
					continue
				case "ok":
					if !r.ValidGrant(rep.Seq) {
						badGrant = true
						continue
					}
					g.Ceiling = r.CeilingBytes
					g.Expires = sent.Add(time.Duration(r.TTLSeconds) * time.Second)
					g.PoolBytes, g.OrgUsed = r.PoolBytes, r.OrgUsedBytes
					if r.OverSince != nil {
						g.OverSince = time.Unix(*r.OverSince, 0)
					}
				}
				writes = append(writes, tenancy.GrantWrite{Org: rep.OrgID, Seq: rep.Seq, Grant: g})
			}
			if badGrant {
				s.logger.Error("storage report: a grant had another seq, bytes out of range or a lifetime not 1 to 900 seconds; that organisation keeps its last grant")
			}
			if err := tenancy.SetGrants(ctx, s.tenancy, writes); err != nil {
				return err
			}
			batch = batch[:0]
			return nil
		}
		// Soonest-expiring grants go first, so a pass cut short never starves the same orgs.
		slices.SortStableFunc(orgs, func(a, b tenancy.StorageReportOrg) int { return cmp.Compare(a.Expires, b.Expires) })
		// An org whose usage cannot be read is retried once after the rest, then left to
		// expire (fail closed); every readable org is reported, however many there are.
		var pending, failed []tenancy.StorageReportOrg
		for round := 0; round < 2 && len(orgs) > 0; round++ {
			for len(orgs) > 0 {
				chunk := orgs[:min(len(orgs), tenancy.MaxStorageReports)]
				orgs = orgs[len(chunk):]
				pending = pending[:0]
				sums := make([]int64, 0, len(chunk))
				photos := s.photoBytesOf(chunk)
				var usages map[string]mailbox.Usage
				var heldByMailbox map[string]int64
				var shared map[string]int64
				onShared, err := dbbackend.ServesShared(ctx)
				if err != nil {
					return err
				}
				if onShared {
					if shared, _, err = s.orgUsagesShared(ctx, h, chunk, photos, mailboxesOf); err != nil {
						return err
					}
				} else if round == 0 && batchMailboxUsage() {
					var heldBefore map[string]int64
					if h != nil {
						var err error
						if heldBefore, err = h.HeldBytesByMailbox(ctx); err != nil {
							return err
						}
					}
					if storageScanHook != nil {
						storageScanHook("before_mailbox")
					}
					usages = s.mailboxUsagesOf(ctx, chunk, mailboxesOf)
					if err := ctx.Err(); err != nil {
						return err
					}
					if storageScanHook != nil {
						storageScanHook("after_mailbox")
					}
					if h != nil && len(usages) > 0 {
						if chunkHasHeld(chunk, mailboxesOf, heldBefore) {
							var err error
							if heldByMailbox, err = h.HeldBytesByMailbox(ctx); err != nil {
								return err
							}
							dropShrunkHeld(chunk, mailboxesOf, usages, heldBefore, heldByMailbox)
						} else {
							heldByMailbox = heldBefore
						}
					}
				} else if storageScanHook != nil {
					storageScanHook("before_mailbox")
					storageScanHook("after_mailbox")
				}
				for _, org := range chunk {
					if onShared {
						if n, ok := shared[org.ID]; ok {
							pending, sums = append(pending, org), append(sums, n)
						} else {
							failed = append(failed, org)
						}
						continue
					}
					n, err := s.orgUsage(org.UserIDs, photos, usages, heldByMailbox, heldLive, mailboxesOf)
					if err != nil {
						failed = append(failed, org)
						continue
					}
					pending, sums = append(pending, org), append(sums, n)
				}
				ids := make([]string, len(pending))
				for i, org := range pending {
					ids[i] = org.ID
				}
				seqs, lasts, err := tenancy.NextStorageSeqs(ctx, s.tenancy, ids)
				if err != nil {
					return err
				}
				for i, org := range pending {
					used[org.ID] = tenancy.Grant{Used: sums[i], Admitted: org.Admitted, DirtyGen: org.DirtyGen}
					batch = append(batch, tenancy.StorageReport{OrgID: org.ID, UsedBytes: sums[i], Seq: seqs[i], WantBytes: max(minStorageWant, 2*(sums[i]-lasts[i].Reported))})
				}
				if err := flush(); err != nil {
					return err
				}
			}
			orgs, failed = failed, nil
		}
		if len(orgs) > 0 {
			// The errors carry paths and IDs; the line carries only the count.
			s.logger.Error("storage report: skipped orgs whose usage could not be read; their grants expire", "skipped", strconv.Itoa(len(orgs)))
		}
		return nil
	})
}
