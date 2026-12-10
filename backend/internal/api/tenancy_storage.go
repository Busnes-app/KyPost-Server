package api

import (
	"cmp"
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"time"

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

// readOrgMailboxUsage is the report's storage-read seam; writes never call it.
var readOrgMailboxUsage = mailbox.ReadUsage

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
func (s *Server) orgUsage(ids []string, photoBytes map[string]int64, held func(mailbox string) (int64, error), mailboxesOf func(id string) ([]sso.NativeMailbox, error)) (int64, error) {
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
			u, err := readOrgMailboxUsage(filepath.Join(m.Dir, "mailbox"))
			if err != nil {
				return 0, err
			}
			h, err := held(m.ID)
			if err != nil {
				return 0, err
			}
			total += u.Bytes + h
		}
	}
	return total, nil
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
// org with no grant, an expired one, or one it would pass gets mailbox.ErrPoolFull.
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

// reportStorage sends KyPost's usage for every cached org but the staff org and deleted
// ones, and records each grant. The expiry runs from the time the request was sent, so a
// slow answer only shortens it. A stale answer keeps the current grant; an unknown org's
// grant is zeroed. A failed batch is retried at the next poll.
func (s *Server) reportStorage(ctx context.Context) error {
	orgs, err := tenancy.StorageReportOrgs(ctx, s.tenancy, s.staffOrg)
	if err != nil {
		return err
	}
	dir, ok := s.ssoStore.Load().SuiteDirectory()
	if !ok {
		return errNoSuiteDirectory
	}
	// Open the spool once per report, but read only each org's own mailboxes.
	return s.withHolding(func(h *ingress.Store) error {
		heldOf := func(id string) (int64, error) {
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
			for i, r := range results {
				rep := batch[i]
				g := used[rep.OrgID]
				switch r.Result {
				case "stale":
					continue
				case "ok":
					g.Ceiling = r.CeilingBytes
					g.Expires = sent.Add(time.Duration(min(r.TTLSeconds, int64(tenancy.GrantTTL/time.Second))) * time.Second)
					g.PoolBytes, g.OrgUsed = r.PoolBytes, r.OrgUsedBytes
					if r.OverSince != nil {
						g.OverSince = time.Unix(*r.OverSince, 0)
					}
				}
				writes = append(writes, tenancy.GrantWrite{Org: rep.OrgID, Seq: rep.Seq, Grant: g})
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
				for _, org := range chunk {
					n, err := s.orgUsage(org.UserIDs, photos, heldOf, mailboxesOf)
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
					used[org.ID] = tenancy.Grant{Used: sums[i], Admitted: org.Admitted}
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
