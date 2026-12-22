package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

// storageIdP is KyIdentity's POST /api/suite/storage (KyIdentity tenancy spec "Org storage
// pool"): it records each report and answers with room(org, used) more bytes as an ok
// grant, or with result for every org when result is set.
type storageIdP struct {
	*httptest.Server
	mu      sync.Mutex
	reports map[string]tenancy.StorageReport
	order   []string // org IDs in the order their reports arrived
	status  int
	result  string
	room    func(org string, used int64) int64
	// answer, when set, changes one org's result before it is sent.
	answer func(*tenancy.StorageResult)
	// overSince is the org's over_since in every answer, nil while within the pool.
	overSince *int64
}

func newStorageIdP(t *testing.T) *storageIdP {
	idp := &storageIdP{reports: map[string]tenancy.StorageReport{}, room: func(string, int64) int64 { return 1 << 30 }}
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); r.Method != http.MethodPost || r.URL.Path != "/api/suite/storage" || !ok || id != "kypost" || secret != "suite-secret" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			Reports []tenancy.StorageReport `json:"reports"`
		}
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		idp.mu.Lock()
		defer idp.mu.Unlock()
		if idp.status != 0 {
			http.Error(w, "down", idp.status)
			return
		}
		results := []tenancy.StorageResult{}
		for _, rep := range body.Reports {
			idp.reports[rep.OrgID] = rep
			idp.order = append(idp.order, rep.OrgID)
			res := tenancy.StorageResult{OrgID: rep.OrgID, Result: "ok", Seq: rep.Seq, CeilingBytes: rep.UsedBytes + idp.room(rep.OrgID, rep.UsedBytes), TTLSeconds: 900,
				PoolBytes: 1 << 40, OrgUsedBytes: rep.UsedBytes + 5, OverSince: idp.overSince}
			if idp.result != "" {
				res.Result = idp.result
			}
			if idp.answer != nil {
				idp.answer(&res)
			}
			results = append(results, res)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(idp.Close)
	return idp
}

func (idp *storageIdP) set(f func(idp *storageIdP)) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	f(idp)
}

func (idp *storageIdP) report(org string) (tenancy.StorageReport, bool) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	r, ok := idp.reports[org]
	return r, ok
}

// openMailbox opens m's primary mailbox store.
func (fx *orgFixture) openMailbox(m orgMember) *mailbox.Store {
	fx.t.Helper()
	a, err := fx.srv.ssoLifecycle.AdmitNativeMailbox(context.Background(), fx.srv.stateDir, "https://idp.example", m.ID, m.ID, fx.srv.users)
	check(fx, err)
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(fx.srv.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(fx, err)
	fx.t.Cleanup(func() { _ = store.Close() })
	return store
}

var poolDraft = mailmsg.Message{From: "a@example.test", To: []string{"x@outside.test"}, Subject: "draft", Body: "draft body"}.Build()

// The org storage pool, KyPost's side (tenancy design "Quotas"): KyPost reports each org's
// own bytes (mail in every mailbox of every member, and contact photos), never another
// org's or the staff org's; checks every write that adds bytes against the grant, exactly
// to the byte; fails closed with no grant, an expired one, an unknown org or the grant
// zeroed for an org over its pool; keeps the grant through a failed or stale report; and
// still imports mail receiving accepted. A deletion frees room at the next report.
func TestOrgStoragePool(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	setOrg(t, db, staffOrg, "active", true, `{}`)
	mailbox.SetPoolCheck(srv.StoragePoolCheck)
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})
	boxA, boxB := fx.openMailbox(fx.a), fx.openMailbox(fx.b)
	draft := func(box *mailbox.Store) error {
		_, err := box.Append(ctx, "Drafts", bytes.NewReader(poolDraft), true)
		return err
	}

	// No grant yet: nothing new is stored, but mail receiving accepted still imports.
	if err := draft(boxA); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a write before any grant: %v", err)
	}
	// A send is refused at enqueue, naming the pool, before anything is queued or sent.
	_, err := mailmsg.SaveDomainRelay(ctx, filepath.Join(srv.configDir, "native-relay.json"), filepath.Join(config.SecretDir(), "native-relay.key"), mailmsg.DomainRelay{Domains: []string{"example.test"}, Issuer: "https://idp.example", Host: "127.0.0.1", Port: 1, Username: "u", Password: "p"})
	check(fx, err)
	if w := fx.call(fx.a, http.MethodPost, "/api/mail/send", `{"to":"x@outside.test","subject":"s","body":"b"}`, nil); w.Code != http.StatusInsufficientStorage || !strings.Contains(w.Body.String(), "organisation's storage is full") || strings.Contains(w.Body.String(), "outboxId") {
		t.Fatalf("send over the pool: %d %s", w.Code, w.Body)
	}
	if pending, err := boxA.PendingOutbound(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("a refused send was queued: %v %v", pending, err)
	}
	if got := importFailure(mailbox.ErrPoolFull); !strings.Contains(got, "organisation's storage is full") {
		t.Fatalf("import answer: %s", got)
	}
	// Pointing at KyIdentity enables SSO sign-in, which the send above did not need.
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	fx.message(fx.a)
	fx.message(fx.other)
	if _, err := srv.storeContactPhoto(fx.other.ID, testPNG(t, 1)); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a photo before any grant: %v", err)
	}

	check(fx, srv.reportStorage(ctx))
	repA, okA := idp.report(orgA)
	repB, okB := idp.report(orgB)
	if _, staff := idp.report(staffOrg); staff || !okA || !okB {
		t.Fatalf("reported A %v, B %v, staff %v", okA, okB, staff)
	}
	usedA := orgUsageNow(t, srv, orgA)
	if repA.UsedBytes != usedA || usedA < 2*int64(len(poolDraft)) {
		t.Fatalf("org A reported %d, holds %d", repA.UsedBytes, usedA)
	}
	// The pool and every app's usage are recorded beside the grant (receiving reads them).
	if g, _ := tenancy.StorageGrant(ctx, db, orgA); g.PoolBytes != 1<<40 || g.OrgUsed != repA.UsedBytes+5 || !g.OverSince.IsZero() {
		t.Fatalf("pool not recorded: %+v", g)
	}
	since := time.Now().Add(-time.Hour).Unix()
	idp.set(func(idp *storageIdP) { idp.overSince = &since })
	check(fx, srv.reportStorage(ctx))
	if g, _ := tenancy.StorageGrant(ctx, db, orgA); g.OverSince.Unix() != since {
		t.Fatalf("over_since not recorded: %+v", g)
	}
	idp.set(func(idp *storageIdP) { idp.overSince = nil })
	check(fx, srv.reportStorage(ctx))
	// Org B's figure holds none of org A's mail.
	if repB.UsedBytes != 0 {
		t.Fatalf("org B reported %d bytes it does not hold", repB.UsedBytes)
	}

	// A grant with a wrong number is no answer for its org alone: org A's last grant stands,
	// and org B, gone from KyIdentity in the same answer, loses its own.
	last, _ := tenancy.StorageGrant(ctx, db, orgA)
	zero := int64(0)
	for name, spoil := range map[string]func(*tenancy.StorageResult){
		"negative ttl":     func(r *tenancy.StorageResult) { r.TTLSeconds = -1 },
		"zero ttl":         func(r *tenancy.StorageResult) { r.TTLSeconds = 0 },
		"ttl 901":          func(r *tenancy.StorageResult) { r.TTLSeconds = 901 },
		"huge ttl":         func(r *tenancy.StorageResult) { r.TTLSeconds = 1 << 62 },
		"another seq":      func(r *tenancy.StorageResult) { r.Seq++ },
		"negative seq":     func(r *tenancy.StorageResult) { r.Seq = -1 },
		"negative ceiling": func(r *tenancy.StorageResult) { r.CeilingBytes = -1 },
		"oversize ceiling": func(r *tenancy.StorageResult) { r.CeilingBytes = 1<<53 + 1 },
		"negative pool":    func(r *tenancy.StorageResult) { r.PoolBytes = -1 },
		"oversize pool":    func(r *tenancy.StorageResult) { r.PoolBytes = 1<<53 + 1 },
		"negative usage":   func(r *tenancy.StorageResult) { r.OrgUsedBytes = -1 },
		"oversize usage":   func(r *tenancy.StorageResult) { r.OrgUsedBytes = 1<<53 + 1 },
		"zero over_since":  func(r *tenancy.StorageResult) { r.OverSince = &zero },
	} {
		check(fx, srv.reportStorage(ctx))
		if g, _ := tenancy.StorageGrant(ctx, db, orgB); g.Ceiling == 0 {
			t.Fatalf("org B has no grant to lose: %+v", g)
		}
		idp.set(func(idp *storageIdP) {
			idp.answer = func(r *tenancy.StorageResult) {
				if r.OrgID == orgA {
					r.CeilingBytes = 1
					spoil(r)
				} else {
					r.Result = "unknown_org"
				}
			}
		})
		check(fx, srv.reportStorage(ctx))
		idp.set(func(idp *storageIdP) { idp.answer = nil })
		if g, _ := tenancy.StorageGrant(ctx, db, orgA); g.Ceiling != last.Ceiling || !g.Expires.After(time.Now()) || g.Expires.After(time.Now().Add(tenancy.GrantTTL)) {
			t.Fatalf("%s for org A: %+v, want the last grant %+v", name, g, last)
		}
		if g, _ := tenancy.StorageGrant(ctx, db, orgB); g.Ceiling != 0 || g.Expires.After(time.Now()) {
			t.Fatalf("%s for org A kept org B's grant: %+v", name, g)
		}
	}
	check(fx, srv.reportStorage(ctx))

	// Within the grant every write path stores; the photo counts at once.
	check(fx, draft(boxA))
	if _, err := srv.storeContactPhoto(fx.other.ID, testPNG(t, 2)); err != nil {
		t.Fatal(err)
	}
	withPhoto := orgUsageNow(t, srv, orgA)
	if photos, _ := srv.contactPhotoBytesUsed(fx.other.ID); photos == 0 || withPhoto != usedA+int64(len(poolDraft))+photos {
		t.Fatalf("usage %d after a draft and %d photo bytes, from %d", withPhoto, photos, usedA)
	}

	// Room for exactly one more draft: it fits, the next does not, and nothing is stored.
	idp.set(func(idp *storageIdP) {
		idp.room = func(org string, _ int64) int64 {
			if org == orgA {
				return int64(len(poolDraft))
			}
			return 1 << 30
		}
	})
	check(fx, srv.reportStorage(ctx))
	check(fx, draft(boxA))
	full := orgUsageNow(t, srv, orgA)
	if err := draft(boxA); !errors.Is(err, mailbox.ErrPoolFull) || !errors.Is(err, mailbox.ErrCapacity) {
		t.Fatalf("one draft past the grant: %v", err)
	}
	if _, err := srv.storeContactPhoto(fx.a.ID, testPNG(t, 3)); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a photo past the grant: %v", err)
	}
	if now := orgUsageNow(t, srv, orgA); now != full {
		t.Fatalf("refused writes stored %d bytes", now-full)
	}
	// Org B has its own grant.
	check(fx, draft(boxB))
	// Mail receiving accepted imports over the pool.
	fx.message(fx.a)

	// A deletion frees room at the next report.
	ids, err := boxA.List(ctx, "Drafts", 0, 10)
	check(fx, err)
	if len(ids) == 0 {
		t.Fatal("no draft to delete")
	}
	check(fx, boxA.Delete(ctx, "Drafts", ids[0].ID))
	// The held message imported above still takes the room the delete freed.
	check(fx, boxA.Delete(ctx, "INBOX", mustInboxID(t, boxA)))
	check(fx, srv.reportStorage(ctx))
	check(fx, draft(boxA))

	// KyIdentity down: the report fails and the grant stands until it expires.
	idp.set(func(idp *storageIdP) {
		idp.status, idp.room = http.StatusInternalServerError, func(string, int64) int64 { return 1 << 30 }
	})
	if err := srv.reportStorage(ctx); err == nil {
		t.Fatal("a failed report succeeded")
	}
	before, err := tenancy.StorageGrant(ctx, db, orgA)
	check(fx, err)
	// A stale answer keeps the grant too.
	idp.set(func(idp *storageIdP) { idp.status, idp.result = 0, "stale" })
	check(fx, srv.reportStorage(ctx))
	if after, _ := tenancy.StorageGrant(ctx, db, orgA); after != before {
		t.Fatalf("a stale answer changed the grant: %+v -> %+v", before, after)
	}
	// An expired grant fits nothing.
	_, err = db.ExecContext(ctx, `UPDATE org_storage SET ceiling_bytes = ?, expires_at = ? WHERE org_id = ?`, int64(1<<40), 1, orgA)
	check(fx, err)
	if err := draft(boxA); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a write on an expired grant: %v", err)
	}
	// KyIdentity no longer knows the org: its grant, live until now, ends at once, for writes
	// and for incoming mail. The day an outage gives does not apply: this is an answer.
	check(fx, draft(boxB))
	mail := func() tenancy.PoolMail {
		g, err := tenancy.StorageGrant(ctx, db, orgB)
		check(fx, err)
		answer, _, _ := g.Mail(g.Used, 1, time.Now())
		return answer
	}
	if got := mail(); got != tenancy.PoolMailAccept {
		t.Fatalf("mail on a live grant: %v", got)
	}
	idp.set(func(idp *storageIdP) { idp.result = "unknown_org" })
	check(fx, srv.reportStorage(ctx))
	if g, _ := tenancy.StorageGrant(ctx, db, orgB); g.Ceiling != 0 {
		t.Fatalf("unknown org kept a grant: %+v", g)
	}
	if got := mail(); got != tenancy.PoolMailTemporary {
		t.Fatalf("mail for an unknown org: %v, want temporary", got)
	}
	if err := draft(boxB); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a write for an unknown org: %v", err)
	}
	// Over the pool KyIdentity grants zero (S5): nothing new is stored.
	idp.set(func(idp *storageIdP) { idp.result, idp.room = "", func(string, int64) int64 { return 0 } })
	check(fx, srv.reportStorage(ctx))
	if err := draft(boxB); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("a write with a zero grant: %v", err)
	}

	// The staff org is exempt, and an account with no org is refused.
	if err := srv.orgPoolRoom(ctx, staffOrg, 1<<40); err != nil {
		t.Fatalf("staff org: %v", err)
	}
	if err := srv.orgPoolRoom(ctx, "", 1); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("no org: %v", err)
	}
}

// reportStorage forces a full report across every cached non-deleted, non-staff org.
func (s *Server) reportStorage(ctx context.Context) error {
	orgs, err := tenancy.StorageReportOrgs(ctx, s.tenancy, s.staffOrg)
	if err != nil {
		return err
	}
	return s.reportStorageOrgs(ctx, orgs, false)
}

// orgUsageNow is org's usage as the write check computes it.
func orgUsageNow(t *testing.T, srv *Server, org string) int64 {
	t.Helper()
	ids, err := tenancy.OrgUsers(t.Context(), srv.tenancy, org)
	if err != nil {
		t.Fatal(err)
	}
	n, err := srv.orgUsage(ids, nil, nil, nil, func(string) (int64, error) { return 0, nil }, srv.reportMailboxes())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustInboxID(t *testing.T, box *mailbox.Store) int64 {
	t.Helper()
	ids, err := box.List(context.Background(), "INBOX", 0, 10)
	if err != nil || len(ids) == 0 {
		t.Fatalf("inbox: %v %v", ids, err)
	}
	return ids[0].ID
}

// Single-tenant: no report is sent, no write is checked, and nothing reaches tenancy.db.
func TestSingleTenantHasNoStoragePool(t *testing.T) {
	srv := newTestServer(t)
	idp := newStorageIdP(t)
	if err := srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.StartOrgPoller(ctx)
	if len(idp.reports) != 0 {
		t.Fatal("a single-tenant install reported storage")
	}
	if err := srv.orgPoolRoom(context.Background(), "", 1<<40); err != nil {
		t.Fatal(err)
	}
	if err := srv.StoragePoolCheck(context.Background(), mailbox.Owner{Issuer: "https://idp.example", Subject: "x"}, 1<<40); err != nil {
		t.Fatal(err)
	}
	u := srv.mustBootstrapUserID(t)
	if err := srv.photoPoolRoom(u, 1<<40); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.storeContactPhoto(u, testPNG(t, 4)); err != nil {
		t.Fatal(err)
	}
}

// Mail held for import counts in the report and in the write check, for the org whose
// mailbox it is bound to only.
func TestOrgStoragePoolCountsHeldMail(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	holding, err := ingress.Open(filepath.Join(srv.stateDir, "receiving"), ingress.ReceivingLimits)
	check(fx, err)
	defer holding.Close()
	for _, r := range []struct{ address, subject, mailbox string }{
		{"member-a@example.test", "member-a", fx.a.ID}, {"member-b@example.test", "member-b", fx.b.ID},
	} {
		check(fx, holding.SetRoute(ctx, ingress.Route{Address: r.address, Issuer: srv.ssoStore.Load().IssuerURL, Subject: r.subject, Mailbox: r.mailbox, Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}))
	}
	raw := mailmsg.Message{From: "sender@outside.test", To: []string{"member-a@example.test"}, Subject: "held", Body: strings.Repeat("held ", 200)}.Build()
	check(fx, holding.Bind(ctx, purgeGateway, "held-a", "sender@outside.test", "member-a@example.test"))
	check(fx, holding.Accept(ctx, purgeGateway, "held-a", "sender@outside.test", bytes.NewReader(raw)))
	held, err := holding.HeldBytes(ctx, fx.a.ID)
	check(fx, err)
	if held == 0 {
		t.Fatal("nothing held")
	}

	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	check(fx, srv.reportStorage(ctx))
	stored := orgUsageNow(t, srv, orgA) // without the spool
	if a, _ := idp.report(orgA); a.UsedBytes != stored+held {
		t.Fatalf("org A reported %d, want %d stored + %d held", a.UsedBytes, stored, held)
	}
	if b, _ := idp.report(orgB); b.UsedBytes != 0 {
		t.Fatalf("org B reported org A's held mail: %d", b.UsedBytes)
	}
	// A ceiling with room for the write only if held mail were not counted.
	_, err = db.ExecContext(ctx, `UPDATE org_storage SET ceiling_bytes = ? WHERE org_id = ?`, stored+int64(len(poolDraft)), orgA)
	check(fx, err)
	if err := srv.orgPoolRoom(ctx, orgA, int64(len(poolDraft))); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("the write check ignored held mail: %v", err)
	}
	_, err = db.ExecContext(ctx, `UPDATE org_storage SET ceiling_bytes = ? WHERE org_id = ?`, stored+held+int64(len(poolDraft)), orgA)
	check(fx, err)
	if err := srv.orgPoolRoom(ctx, orgA, int64(len(poolDraft))); err != nil {
		t.Fatalf("a write that fits with held mail counted: %v", err)
	}
}

// One org whose usage cannot be read is skipped: the orgs after it are still reported and
// granted, its own grant and sequence stay as they were, and the log names no org.
func TestOrgStorageReportSkipsAFailingOrg(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory")
	}
	fx, logs := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	check(fx, srv.reportStorage(ctx))
	seqOf := func(org string) (seq int64) {
		check(fx, db.QueryRowContext(ctx, `SELECT seq FROM org_storage WHERE org_id = ?`, org).Scan(&seq))
		return seq
	}
	seqA, seqB := seqOf(orgA), seqOf(orgB)
	grantA, err := tenancy.StorageGrant(ctx, db, orgA)
	check(fx, err)

	// Org A sorts first; its member's photo directory answers EACCES.
	photos := srv.userContactPhotosDir(fx.a.ID)
	check(fx, os.MkdirAll(photos, 0o700))
	check(fx, os.Chmod(photos, 0))
	t.Cleanup(func() { _ = os.Chmod(photos, 0o700) })
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })

	check(fx, srv.reportStorage(ctx))
	if _, reported := idp.report(orgA); reported {
		t.Fatal("org A was reported with an unreadable usage")
	}
	if b, ok := idp.report(orgB); !ok || b.Seq != seqB+1 {
		t.Fatalf("org B after org A failed: %+v %v", b, ok)
	}
	if g, _ := tenancy.StorageGrant(ctx, db, orgB); !g.Expires.After(time.Now()) {
		t.Fatalf("org B has no fresh grant: %+v", g)
	}
	if got, _ := tenancy.StorageGrant(ctx, db, orgA); got != grantA || seqOf(orgA) != seqA {
		t.Fatalf("org A's grant or seq moved: %+v seq %d, was %+v seq %d", got, seqOf(orgA), grantA, seqA)
	}
	out := logs.take()
	if !strings.Contains(out, "storage report: skipped") || !strings.Contains(out, `"skipped":"1"`) {
		t.Fatalf("no skip line: %s", out)
	}
	if strings.Contains(out, orgA) || strings.Contains(out, fx.a.ID) || strings.Contains(out, photos) {
		t.Fatalf("the log names the org, the user or the path: %s", out)
	}
}

// A batch import does zero storage reads per write, regardless of batch size or
// unrelated orgs. Only the shared grant row and immutable subject binding are read.
func TestOrgStorageBatchImportUsesCachedUsage(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, ctx := fx.srv, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	box := fx.openMailbox(fx.a)
	client, err := mailbox.NewClient(box, "a@example.test")
	check(fx, err)
	mailbox.SetPoolCheck(srv.StoragePoolCheck)
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})
	var reads atomic.Int64
	old := readOrgMailboxUsage
	readOrgMailboxUsage = func(dir string) (mailbox.Usage, error) { reads.Add(1); return old(dir) }
	t.Cleanup(func() { readOrgMailboxUsage = old })
	check(fx, srv.reportStorage(ctx))
	if reads.Load() == 0 {
		t.Fatal("report did not measure mailbox usage")
	}
	// No write may touch authority storage or the spool. The binding is in tenancy.db.
	srv.ssoLifecycle = nil
	for _, orgs := range []int{0, 100} {
		for i := 0; i < orgs; i++ {
			setOrg(t, srv.tenancy, fmt.Sprintf("1a2b3c4d-1000-4000-8000-%012d", i), "active", true, `{}`)
		}
		for _, n := range []int{1, 64} {
			reads.Store(0)
			for i := 0; i < n; i++ {
				raw := []byte(fmt.Sprintf("From: a@example.test\r\nSubject: batch-%d-%d-%d\r\n\r\nbody", orgs, n, i))
				err := client.ImportMessage(ctx, "Drafts", raw, mailbox.ImportMeta{})
				check(fx, err)
			}
			if got := reads.Load(); got != 0 {
				t.Fatalf("%d writes, %d orgs: %d storage reads; want 0", n, orgs, got)
			}
		}
	}
}

// Separate mailbox writer transactions cannot spend the same org's final message.
func TestOrgStorageConcurrentWriters(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, ctx := fx.srv, context.Background()
	idp := newStorageIdP(t)
	idp.room = func(string, int64) int64 { return int64(len(poolDraft)) }
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	boxes := []*mailbox.Store{fx.openMailbox(fx.a), fx.openMailbox(fx.other)}
	mailbox.SetPoolCheck(srv.StoragePoolCheck)
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})
	check(fx, srv.reportStorage(ctx))
	results, start := make(chan error, len(boxes)), make(chan struct{})
	for _, box := range boxes {
		go func(box *mailbox.Store) {
			<-start
			_, err := box.Append(ctx, "Drafts", bytes.NewReader(poolDraft), true)
			results <- err
		}(box)
	}
	close(start)
	accepted := 0
	for range boxes {
		err := <-results
		if err == nil {
			accepted++
		} else if !errors.Is(err, mailbox.ErrPoolFull) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("%d writers spent one message of headroom", accepted)
	}
}

// Imports consume cached Used immediately; only Reported is the previous measurement.
// Successive real imports must therefore grow want_bytes even when reservations have
// already caught up with every stored byte. An idle report must not repeat that growth.
func TestOrgStorageWantTracksReportedGrowth(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, ctx := fx.srv, context.Background()
	idp := newStorageIdP(t)
	idp.room = func(org string, _ int64) int64 { return idp.reports[org].WantBytes }
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	box := fx.openMailbox(fx.a)
	client, err := mailbox.NewClient(box, "a@example.test")
	check(fx, err)
	mailbox.SetPoolCheck(srv.StoragePoolCheck)
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})
	check(fx, srv.reportStorage(ctx))
	initial, _ := idp.report(orgA)
	if initial.WantBytes != minStorageWant {
		t.Fatalf("initial want %d", initial.WantBytes)
	}
	const size = 4 << 20
	raw := bytes.Repeat([]byte("x"), size)
	next := 0
	for _, count := range []int{33, 34} {
		before, err := tenancy.StorageGrant(ctx, srv.tenancy, orgA)
		check(fx, err)
		for range count {
			copy(raw, fmt.Sprintf("From: a@example.test\r\nSubject: growth-%03d\r\n\r\n", next))
			next++
			check(fx, client.ImportMessage(ctx, "Drafts", raw, mailbox.ImportMeta{}))
		}
		cached, err := tenancy.StorageGrant(ctx, srv.tenancy, orgA)
		check(fx, err)
		growth := int64(count * size)
		if cached.Used != before.Used+growth || cached.Reported != before.Reported {
			t.Fatalf("import did not separate cached and reported usage: %+v -> %+v", before, cached)
		}
		check(fx, srv.reportStorage(ctx))
		rep, _ := idp.report(orgA)
		if rep.UsedBytes != cached.Used || rep.WantBytes != 2*growth {
			t.Fatalf("after %d imported bytes: report %+v; want usage %d, headroom %d", growth, rep, cached.Used, 2*growth)
		}
	}
	check(fx, srv.reportStorage(ctx))
	if rep, _ := idp.report(orgA); rep.WantBytes != minStorageWant {
		t.Fatalf("idle report repeated old growth: %+v", rep)
	}
}

// A report answers every member from one ledger read, and the answers are the ones a read
// per member gives; a member with no mailboxes has none.
func TestReportMailboxesMatchPerMemberReads(t *testing.T) {
	fx, _ := newOrgFixture(t)
	snapshot := fx.srv.reportMailboxes()
	for _, id := range []string{fx.a.ID, fx.b.ID, "no-such-member"} {
		want, err := fx.srv.ssoLifecycle.NativeMailboxesOf(id)
		check(fx, err)
		got, err := snapshot(id)
		check(fx, err)
		if len(got) != len(want) {
			t.Fatalf("%s: snapshot has %d mailboxes, a member read %d", id, len(got), len(want))
		}
		for i := range want {
			if got[i].ID != want[i].ID || got[i].Dir != want[i].Dir || got[i].User != want[i].User {
				t.Fatalf("%s: snapshot %+v, member read %+v", id, got[i], want[i])
			}
		}
		if id != "no-such-member" && len(want) == 0 {
			t.Fatalf("%s has no mailbox in the fixture; the comparison proves nothing", id)
		}
	}
}

// An org whose usage read fails once under load is retried in the same pass: every org is
// reported and granted, and no grant is left to expire.
func TestOrgStorageReportRetriesATransientFailure(t *testing.T) {
	fx, logs := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	fx.openMailbox(fx.a)
	fx.openMailbox(fx.other)
	var calls atomic.Int64
	old := readOrgMailboxUsage
	readOrgMailboxUsage = func(dir string) (mailbox.Usage, error) {
		if calls.Add(1) <= 2 { // the first read of each org's pass
			return mailbox.Usage{}, errors.New("database is busy")
		}
		return old(dir)
	}
	t.Cleanup(func() { readOrgMailboxUsage = old })
	check(fx, srv.reportStorage(ctx))
	for _, org := range []string{orgA, orgB} {
		if g, _ := tenancy.StorageGrant(ctx, db, org); !g.Expires.After(time.Now()) {
			t.Fatalf("org %s was skipped and its grant is not fresh: %+v", org, g)
		}
	}
	if out := logs.take(); strings.Contains(out, "storage report: skipped") {
		t.Fatalf("a transient failure was left to expire: %s", out)
	}
	if calls.Load() < 3 {
		t.Fatal("no usage read failed; the test proves nothing")
	}
}

// The org whose grant expires soonest is reported first, so a pass cut short by load or a
// restart leaves the longest-lived grants unreported, never the ones about to lapse.
func TestOrgStorageReportServesTheSoonestExpiryFirst(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	for org, in := range map[string]time.Duration{orgA: 10 * time.Minute, orgB: time.Minute} { // org A sorts first by ID
		seq, last, err := tenancy.NextStorageSeq(ctx, db, org)
		check(fx, err)
		check(fx, tenancy.SetGrant(ctx, db, org, seq, tenancy.Grant{Admitted: last.Admitted, Ceiling: 1 << 30, Expires: time.Now().Add(in), PoolBytes: 1 << 40}))
	}
	check(fx, srv.reportStorage(ctx))
	idp.mu.Lock()
	order := slices.Clone(idp.order)
	idp.mu.Unlock()
	if len(order) < 2 || order[0] != orgB {
		t.Fatalf("report order %v: the grant expiring in a minute was not first", order)
	}
}

// reportDueStorage reports all orgs initially, skips quiet orgs while their grant has
// more than half of GrantTTL left, immediately reports an org whose local reservations
// changed or whose headroom is low (so deletions free space), and renews idle orgs once
// their grant enters the refresh lead window.
func TestReportDueStorageSkipsQuietOrgsAndReportsActiveOrExpiring(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	mailbox.SetPoolCheck(srv.StoragePoolCheck)
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})
	boxA := fx.openMailbox(fx.a)

	var reads atomic.Int64
	old := readOrgMailboxUsage
	readOrgMailboxUsage = func(dir string) (mailbox.Usage, error) { reads.Add(1); return old(dir) }
	t.Cleanup(func() { readOrgMailboxUsage = old })

	// 1. Initial pass: neither org has a grant yet, so both are reported.
	now := time.Now()
	check(fx, srv.reportDueStorage(ctx, now))
	if _, ok := idp.report(orgA); !ok {
		t.Fatal("initial pass missed org A")
	}
	if _, ok := idp.report(orgB); !ok {
		t.Fatal("initial pass missed org B")
	}

	// 2. Immediately after: both orgs are quiet with fresh grants -> 0 reports, 0 mailbox reads.
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	reads.Store(0)
	check(fx, srv.reportDueStorage(ctx, now.Add(time.Minute)))
	if reads.Load() != 0 {
		t.Fatalf("quiet pass performed %d mailbox usage reads, want 0", reads.Load())
	}
	if _, ok := idp.report(orgA); ok {
		t.Fatal("quiet pass re-reported org A")
	}
	if _, ok := idp.report(orgB); ok {
		t.Fatal("quiet pass re-reported org B")
	}

	// 3. A write in org A marks org A dirty: next due pass reports org A only, not quiet org B.
	_, err := boxA.Append(ctx, "Drafts", bytes.NewReader(poolDraft), true)
	check(fx, err)
	check(fx, srv.reportDueStorage(ctx, now.Add(2*time.Minute)))
	repA, okA := idp.report(orgA)
	if !okA || repA.UsedBytes != int64(len(poolDraft)) {
		t.Fatalf("active org A report = %+v (ok=%v), want %d bytes", repA, okA, len(poolDraft))
	}
	if _, okB := idp.report(orgB); okB {
		t.Fatal("quiet org B was reported during org A's write pass")
	}

	// 4. A later stable scan confirms org A's bytes did not change and clears its dirty
	// generation; after that, the next quiet pass skips both orgs again.
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	check(fx, srv.reportDueStorage(ctx, now.Add(3*time.Minute)))
	if repA, okA := idp.report(orgA); !okA || repA.UsedBytes != int64(len(poolDraft)) {
		t.Fatalf("confirming pass for org A = %+v (ok=%v), want %d bytes", repA, okA, len(poolDraft))
	}
	if _, okB := idp.report(orgB); okB {
		t.Fatal("quiet org B was reported during org A's confirming pass")
	}

	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	reads.Store(0)
	check(fx, srv.reportDueStorage(ctx, now.Add(4*time.Minute)))
	if reads.Load() != 0 || len(idp.reports) != 0 {
		t.Fatalf("post-write quiet pass: reads=%d reports=%v, want 0", reads.Load(), idp.reports)
	}

	// 5. When org B enters the refresh lead window while org A still has a fresh grant,
	// only org B is renewed before expiry.
	_, err = db.ExecContext(ctx, `UPDATE org_storage SET expires_at = ? WHERE org_id = ?`, now.Add(storageRefreshLead-time.Minute).Unix(), orgB)
	check(fx, err)
	check(fx, srv.reportDueStorage(ctx, now))
	if _, okB := idp.report(orgB); !okB {
		t.Fatal("expiring org B was not renewed inside refresh lead")
	}
	if _, okA := idp.report(orgA); okA {
		t.Fatal("fresh org A was renewed before its refresh lead")
	}

	// 6. A near-full org is reported on the next tick so a deletion frees room promptly.
	_, err = db.ExecContext(ctx, `UPDATE org_storage SET ceiling_bytes = used_bytes WHERE org_id = ?`, orgA)
	check(fx, err)
	ids, err := boxA.List(ctx, "Drafts", 0, 10)
	check(fx, err)
	check(fx, boxA.Delete(ctx, "Drafts", ids[0].ID))
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	check(fx, srv.reportDueStorage(ctx, now.Add(4*time.Minute)))
	if rep, ok := idp.report(orgA); !ok || rep.UsedBytes != 0 {
		t.Fatalf("full org A after deletion: %+v (ok=%v), want 0 bytes", rep, ok)
	}
}

// A writer that reserves bytes before StorageReportOrgs captures admitted_bytes and commits
// its mailbox write after the report measures usage must not be hidden until half-TTL refresh:
// the next due report must still re-scan the org, record the committed bytes, and enforce the
// resulting ceiling immediately, clearing the dirty mark only after a later stable scan.
func TestReportDueStorageCatchesWriterPausedBetweenReserveAndCommit(t *testing.T) {
	fx, _ := newOrgFixture(t)
	srv, db, ctx := fx.srv, fx.srv.tenancy, context.Background()
	idp := newStorageIdP(t)
	check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
	boxA := fx.openMailbox(fx.a)

	now := time.Now()
	// Initial pass gives both orgs fresh grants with generous headroom (1 GiB >> minStorageWant/2).
	check(fx, srv.reportDueStorage(ctx, now))

	reserved := make(chan struct{})
	releaseWriter := make(chan struct{})
	var paused atomic.Bool
	mailbox.SetPoolCheck(func(ctx context.Context, owner mailbox.Owner, add int64) error {
		if err := srv.StoragePoolCheck(ctx, owner, add); err != nil {
			return err
		}
		if paused.CompareAndSwap(false, true) {
			close(reserved)
			<-releaseWriter
		}
		return nil
	})
	mailbox.SetPoolCommit(srv.StoragePoolCommit)
	t.Cleanup(func() {
		mailbox.SetPoolCheck(nil)
		mailbox.SetPoolCommit(nil)
	})

	writeErr := make(chan error, 1)
	go func() {
		_, err := boxA.Append(ctx, "Drafts", bytes.NewReader(poolDraft), true)
		writeErr <- err
	}()
	<-reserved

	// Report 1 and Report 2 both run while the writer is still paused between ReserveStorage
	// and mailbox.db commit: both measure 0 bytes and reconcile used_bytes == reported_bytes == 0
	// with a fresh grant (even advancing clean_gen on the second equal scan).
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	check(fx, srv.reportDueStorage(ctx, now.Add(time.Minute)))
	if repA, ok := idp.report(orgA); !ok || repA.UsedBytes != 0 {
		t.Fatalf("raced report 1 for org A = %+v (ok=%v), want 0 bytes", repA, ok)
	}
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	check(fx, srv.reportDueStorage(ctx, now.Add(2*time.Minute)))
	if repA, ok := idp.report(orgA); !ok || repA.UsedBytes != 0 {
		t.Fatalf("raced report 2 for org A = %+v (ok=%v), want 0 bytes", repA, ok)
	}
	if g, err := tenancy.StorageGrant(ctx, db, orgA); err != nil || g.Used != 0 || g.Reported != 0 {
		t.Fatalf("after raced report 2: grant = %+v err = %v, want Used=0 Reported=0", g, err)
	}

	// Let the paused writer commit its mailbox bytes now.
	close(releaseWriter)
	if err := <-writeErr; err != nil {
		t.Fatalf("paused writer failed: %v", err)
	}

	// Report 3 (well before half-TTL refresh) must still scan org A and catch the committed bytes.
	// Give org A zero additional room so quota enforcement is also proved immediately.
	idp.set(func(idp *storageIdP) {
		idp.reports = map[string]tenancy.StorageReport{}
		idp.room = func(org string, _ int64) int64 {
			if org == orgA {
				return 0
			}
			return 1 << 30
		}
	})
	check(fx, srv.reportDueStorage(ctx, now.Add(3*time.Minute)))
	repA, okA := idp.report(orgA)
	if !okA || repA.UsedBytes != int64(len(poolDraft)) {
		t.Fatalf("report 3 missed committed bytes after reserve/report race: %+v (ok=%v), want %d", repA, okA, len(poolDraft))
	}
	if _, okB := idp.report(orgB); okB {
		t.Fatal("quiet org B was reported during org A recovery pass")
	}
	if g, err := tenancy.StorageGrant(ctx, db, orgA); err != nil || g.Used != int64(len(poolDraft)) || g.Reported != int64(len(poolDraft)) {
		t.Fatalf("after report 3: grant = %+v err = %v, want Used=Reported=%d", g, err, len(poolDraft))
	}
	if _, err := boxA.Append(ctx, "Drafts", bytes.NewReader(poolDraft), true); !errors.Is(err, mailbox.ErrPoolFull) {
		t.Fatalf("write past ceiling after recovery report: %v, want ErrPoolFull", err)
	}

	// Restore generous headroom; report 4 observes the same bytes at the same dirty generation
	// (later stable scan) and clears the dirty mark, so report 5 skips org A again.
	idp.set(func(idp *storageIdP) {
		idp.reports = map[string]tenancy.StorageReport{}
		idp.room = func(string, int64) int64 { return 1 << 30 }
	})
	check(fx, srv.reportDueStorage(ctx, now.Add(4*time.Minute)))
	if repA, ok := idp.report(orgA); !ok || repA.UsedBytes != int64(len(poolDraft)) {
		t.Fatalf("stable report 4 for org A = %+v (ok=%v), want %d", repA, ok, len(poolDraft))
	}

	var reads atomic.Int64
	old := readOrgMailboxUsage
	readOrgMailboxUsage = func(dir string) (mailbox.Usage, error) { reads.Add(1); return old(dir) }
	t.Cleanup(func() { readOrgMailboxUsage = old })
	idp.set(func(idp *storageIdP) { idp.reports = map[string]tenancy.StorageReport{} })
	check(fx, srv.reportDueStorage(ctx, now.Add(5*time.Minute)))
	if reads.Load() != 0 || len(idp.reports) != 0 {
		t.Fatalf("after stable scan, quiet pass did reads=%d reports=%v, want 0", reads.Load(), idp.reports)
	}
}

// Moving a held message into its mailbox during a storage report must neither double-count
// it (held snapshot taken before mailbox read) nor drop it (moved between batched mailbox
// read and post-scan held snapshot), so an org near its storage ceiling keeps its exact
// headroom.
func TestOrgStorageReportDoesNotDoubleCountImportedHeldMail(t *testing.T) {
	for _, stage := range []string{"before_mailbox", "after_mailbox"} {
		t.Run(stage, func(t *testing.T) {
			fx, _ := newOrgFixture(t)
			srv, ctx := fx.srv, context.Background()
			holding, err := ingress.Open(filepath.Join(srv.stateDir, "receiving"), ingress.ReceivingLimits)
			check(fx, err)
			defer holding.Close()

			issuer := srv.ssoStore.Load().IssuerURL
			check(fx, holding.SetRoute(ctx, ingress.Route{
				Address: "member-a@example.test", Issuer: issuer, Subject: "member-a",
				Mailbox: fx.a.ID, Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour),
			}))
			deliveryID := "held-import-" + stage
			raw := mailmsg.Message{
				From: "sender@outside.test", To: []string{"member-a@example.test"},
				Subject: "held import", Body: strings.Repeat("import ", 300),
			}.Build()
			check(fx, holding.Bind(ctx, purgeGateway, deliveryID, "sender@outside.test", "member-a@example.test"))
			check(fx, holding.Accept(ctx, purgeGateway, deliveryID, "sender@outside.test", bytes.NewReader(raw)))
			heldBytes, err := holding.HeldBytes(ctx, fx.a.ID)
			check(fx, err)
			if heldBytes == 0 {
				t.Fatal("nothing held")
			}

			boxA := fx.openMailbox(fx.a)
			var imported atomic.Bool
			var importErr error
			storageScanHook = func(got string) {
				if got != stage || !imported.CompareAndSwap(false, true) {
					return
				}
				d, err := holding.Get(ctx, purgeGateway, deliveryID)
				if err != nil {
					importErr = err
					return
				}
				if err := holding.ImportMailbox(ctx, d, "INBOX", boxA); err != nil {
					importErr = err
					return
				}
				if _, err := holding.Complete(ctx, purgeGateway, deliveryID, map[string]ingress.Done{fx.a.ID: ingress.Imported}); err != nil {
					importErr = err
					return
				}
			}
			t.Cleanup(func() { storageScanHook = nil })

			idp := newStorageIdP(t)
			check(fx, srv.ssoStore.Save(sso.SSOSettings{Enabled: true, IssuerURL: idp.URL, ClientID: "kypost", ClientSecret: "suite-secret"}))
			check(fx, srv.reportStorage(ctx))
			if importErr != nil {
				t.Fatalf("interleaved import failed: %v", importErr)
			}
			if !imported.Load() {
				t.Fatalf("storageScanHook(%q) did not run", stage)
			}
			stored := orgUsageNow(t, srv, orgA)
			if stored == 0 {
				t.Fatal("imported message did not land in mailbox")
			}
			repA, ok := idp.report(orgA)
			if !ok {
				t.Fatal("org A was not reported")
			}
			if repA.UsedBytes != stored {
				t.Fatalf("stage %s: org A reported %d bytes, want %d stored (held was %d; double-count would be %d)", stage, repA.UsedBytes, stored, heldBytes, stored+heldBytes)
			}
		})
	}
}
