package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/vol/objecttest"
)

// TestMemberErasurePurgesOnlyThatMember: a household member's signed user.erased removes
// their account, mailboxes, addresses and data, and nothing of the other member or org B;
// a repeat is a no-op, and the subject never returns (K "Delete everything").
func TestMemberErasurePurgesOnlyThatMember(t *testing.T) {
	px := newPurgeFixture(t)
	checkMemberErasure(t, px, func(ctx context.Context) error { return px.srv.runPurges(ctx, time.Now()) })
}

// noProfile: the directory entry of sub is inactive and holds nothing but its revision.
func (px *purgeFixture) noProfile(sub string) {
	px.t.Helper()
	issuer := px.srv.ssoStore.Load().IssuerURL
	d, known, err := px.srv.ssoLifecycle.Directory(issuer, sub)
	check(px.orgFixture, err)
	if !known || d.Active || d.Resource != nil || d.Revision == 0 {
		px.t.Errorf("%s: known %v, %+v", sub, known, d)
	}
}

// TestDeletedOrgStoresNoProfile: an event for somebody of a deleted organisation leaves no
// name or address, also before the organisation's erasure is recorded; the erasure still ends.
func TestDeletedOrgStoresNoProfile(t *testing.T) {
	px := newPurgeFixture(t)
	setOrg(t, px.db, orgA, "deleted", false, `{}`)
	for _, sub := range []string{px.a.SSOSub, "never-seen"} {
		w := postDirectory(t, px.srv, testSyncKey, "user.updated", "ev-late-"+sub, 9, orgUser(sub, orgA, true))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "pending") {
			t.Fatal(sub, w.Code, w.Body)
		}
		px.noProfile(sub)
	}
	if done, err := tenancy.Purged(t.Context(), px.db, orgA, ""); err != nil || done {
		t.Fatal("the erasure is recorded already", err)
	}
	check(px.orgFixture, px.srv.runPurges(t.Context(), time.Now()))
	var left int
	check(px.orgFixture, px.db.QueryRow(`SELECT count(*) FROM org_purges WHERE org_id = ? AND done_at IS NULL`, orgA).Scan(&left))
	if _, err := px.srv.users.Get(px.a.ID); left != 0 || !errors.Is(err, users.ErrNotFound) {
		t.Fatal("the erasure doesn't end", left, err)
	}
}

// TestStaffErasureKeepsTheEntry: nobody of the staff organisation is purged, so a
// user.erased for one of them ends their access and changes no more than a removal does.
func TestStaffErasureKeepsTheEntry(t *testing.T) {
	px := newPurgeFixture(t)
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-staff-erased", 9, orgUser("staff-gone", staffOrg, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	d, known, err := px.srv.ssoLifecycle.Directory(px.srv.ssoStore.Load().IssuerURL, "staff-gone")
	check(px.orgFixture, err)
	if !known || d.Active || d.Resource == nil {
		t.Errorf("known %v, %+v", known, d)
	}
	if done, err := tenancy.Purged(t.Context(), px.db, staffOrg, "staff-gone"); err != nil || done {
		t.Error("a purge is recorded for the staff organisation", err)
	}
}

func checkMemberErasure(t *testing.T, px *purgeFixture, purge func(context.Context) error) {
	t.Helper()
	ctx := context.Background()
	srv := px.srv
	if px.other.ID == px.other.SSOSub {
		t.Fatal("the fixture needs distinct account and subject IDs")
	}
	holding, err := srv.openHolding()
	check(px.orgFixture, err)
	defer holding.Close()
	blockScope := func(m orgMember) ingress.MailBlockScope {
		return ingress.MailBlockScope{Org: m.OrgID, Account: m.ID}
	}
	forwarding := map[string]ingress.ForwardConfirmation{}
	for _, m := range []orgMember{px.a, px.other, px.b} {
		c, err := holding.RequestForwardConfirmation(ctx, m.ID, "", m.SSOSub+"@outside.test", "fixture-authority", make([]byte, 32))
		check(px.orgFixture, err)
		forwarding[m.ID] = c
	}
	for _, m := range []orgMember{px.a, px.other} {
		const sender = "sender@blocked.test"
		scope := blockScope(m)
		_, err := holding.PutMailBlock(ctx, scope, "address", sender)
		check(px.orgFixture, err)
		address, id := m.SSOSub+"@example.test", "blocked-"+m.SSOSub
		check(px.orgFixture, holding.SetRoute(ctx, ingress.Route{Address: address, Issuer: srv.ssoStore.Load().IssuerURL, Subject: m.SSOSub, Mailbox: m.ID, Generation: 1, Active: true, ValidUntil: time.Now().Add(time.Hour)}))
		check(px.orgFixture, holding.Bind(ctx, purgeGateway, id, sender, address))
		d, err := holding.Get(ctx, purgeGateway, id)
		check(px.orgFixture, err)
		check(px.orgFixture, holding.AcceptSettling(ctx, purgeGateway, id, sender, []byte("From: "+sender+"\r\n\r\nsynthetic mail\r\n"), nil, d.Bindings, map[string]ingress.MailBlockScope{m.ID: scope}, ingress.ScanUnknown))
	}
	// An address on the organisation's own domain, with a delivery that already ended.
	ownDomains(t, px.orgFixture)
	own, err := srv.ssoLifecycle.AddNativeAlias(px.domainHolder(ctx, "info@acme.example"), srv.stateDir, px.other.extra, "info@acme.example")
	check(px.orgFixture, err)
	ownKey := own.Key()
	check(px.orgFixture, holding.SetRoute(ctx, ingress.Route{Address: ownKey, Issuer: srv.ssoStore.Load().IssuerURL, Subject: px.other.SSOSub, Mailbox: px.other.extra, Generation: own.Generation, Active: true, ValidUntil: time.Now().Add(time.Hour)}))
	check(px.orgFixture, holding.Bind(ctx, purgeGateway, "own-domain", "sender@outside.test", ownKey))
	check(px.orgFixture, holding.Accept(ctx, purgeGateway, "own-domain", "sender@outside.test", strings.NewReader("Subject: own\r\n\r\nown\r\n")))
	delivery, err := holding.Claim(ctx, purgeGateway, "own-domain", time.Minute)
	check(px.orgFixture, err)
	check(px.orgFixture, holding.Acknowledge(ctx, purgeGateway, "own-domain", delivery.Lease, delivery.Digest))
	archived := func() int {
		n, err := holding.PurgeLeft(ctx, nil, nil, func(a string) bool { return a == ownKey })
		check(px.orgFixture, err)
		return n
	}
	// The tombstone knows its recipient again without naming the address, so the purge has
	// nothing to look for in it and leaves a colleague's alone.
	if n := archived(); n != 0 {
		t.Fatalf("the ended delivery names the address %d times", n)
	}
	replay := func() error {
		return holding.Bind(ctx, purgeGateway, "own-domain", "sender@outside.test", ownKey)
	}
	check(px.orgFixture, replay())
	aDigest := px.orgDigest(px.a)
	cell := objecttest.Cell()
	objects, client := objecttest.NewFake(t, true, cell)
	srv.objects, srv.cells = objects, []string{cell}
	erasedKey := objects.BodyPrefix(cell, orgA, px.other.extra) + "erase-me"
	keepKey := objects.BodyPrefix(cell, orgA, px.a.extra) + "keep-me"
	for _, key := range []string{erasedKey, keepKey} {
		_, err := objects.Write(ctx, key, []byte("body"), 0)
		check(px.orgFixture, err)
	}
	originalKey := px.keptOriginal(t, objects, cell, px.other)
	if w := postDirectory(t, srv, testSyncKey, "user.erased", "ev-erase", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal("user.erased", w.Code, w.Body)
	}
	if _, err := srv.users.Get(px.other.ID); err != nil {
		t.Fatal("the erased member's account went before the purge ran", err)
	}
	px.noProfile(px.other.SSOSub) // at once, however long the purge waits
	t.Setenv("KYPOST_S3_VERSION_DAYS", "32")
	if err := purge(ctx); err != nil {
		t.Fatal(err)
	}
	assertPurgeBodyMarked(t, client, erasedKey)
	assertPurgeBodyMarked(t, client, originalKey) // at once, not after BodyRetention
	px.assertErasureWindow(t, px.other.SSOSub, 32)
	if keys, err := objects.List(ctx, vol.BodyPrefix(vol.DefaultAppPrefix, cell, orgA)); err != nil || len(keys) != 1 || keys[0] != keepKey {
		t.Fatal("member erasure touched another mailbox or left a body current:", keys, err)
	}
	if _, err := srv.users.Get(px.other.ID); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("the erased member's account survived", err)
	}
	for _, dir := range []string{config.UserDir(srv.configDir, px.other.ID), filepath.Join(srv.stateDir, "mailboxes", px.other.extra)} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived: %v", dir, err)
		}
	}
	for _, a := range []string{"member-a2@example.test", "member-a2-box@example.test"} {
		if _, err := srv.ssoLifecycle.AddNativeAlias(ctx, srv.stateDir, px.b.extra, a); !errors.Is(err, sso.ErrNativeAddressConflict) {
			t.Fatalf("erased %s reissued: %v", a, err)
		}
	}
	check(px.orgFixture, replay())
	for i, member := range []orgMember{px.other, px.a} {
		blocks, days, err := holding.MailBlocks(ctx, blockScope(member))
		if err != nil || len(blocks) != i || len(days) != 30 || days[29].Count != int64(i) {
			t.Fatalf("member erase retained or removed the wrong sender blocks/counts: want %d, got %d/%v (%v)", i, len(blocks), days, err)
		}
	}
	for _, member := range []orgMember{px.other, px.a, px.b} {
		want := 3
		if member.ID == px.other.ID {
			want = 0
		}
		n, err := holding.ForwardOwnerRows(ctx, []string{member.ID})
		if err != nil || n != want {
			t.Fatalf("member erase left %d forwarding rows, want %d: %v", n, want, err)
		}
		_, err = holding.ForwardChallenge(ctx, forwarding[member.ID].Token)
		if want == 0 && !errors.Is(err, ingress.ErrForwardChallenge) || want != 0 && err != nil {
			t.Fatalf("member erase changed the wrong forwarding challenge: %v", err)
		}
	}
	// The other member and org B are untouched.
	if after := px.orgDigest(px.a); after != aDigest {
		t.Fatalf("the other household member changed:\n%s", orgDigestDiff(aDigest, after))
	}
	if after := px.orgDigest(px.b); after != px.bDigest {
		t.Fatalf("org B changed:\n%s", orgDigestDiff(px.bDigest, after))
	}
	// The organisation goes on using its address, which no platform address could.
	if again, err := srv.ssoLifecycle.AddNativeAlias(px.domainHolder(ctx, "info@acme.example"), srv.stateDir, px.a.extra, "info@acme.example"); err != nil || again.Key() != ownKey || again.State != "active" {
		t.Fatalf("a colleague takes the organisation's address: %+v %v", again, err)
	}
	if addresses, err := srv.ssoLifecycle.NativeAddresses(); err != nil || addresses["member-a@example.test"].Mailbox != px.a.ID {
		t.Fatal("the other member's address was touched", err)
	}
	// A repeat, and an active event for the same subject, change nothing.
	if w := postDirectory(t, srv, testSyncKey, "user.erased", "ev-erase", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal("repeated user.erased", w.Code, w.Body)
	}
	postDirectory(t, srv, testSyncKey, "user.updated", "ev-back", 9, orgUser("member-a2", orgA, true))
	if _, err := srv.users.GetBySSOSub("member-a2"); !errors.Is(err, users.ErrNotFound) {
		t.Fatal("an erased subject was provisioned again", err)
	}
	if live, err := tenancy.LivePurges(ctx, px.db); err != nil || len(live) != 0 {
		t.Fatal("a repeat started another purge", live, err)
	}
}

// keptOriginal seals a copy m stored readable, as KYPOST_SEAL_STORED_COPIES=on does, and
// returns the object that keeps its original for BodyRetention.
func (px *purgeFixture) keptOriginal(t *testing.T, objects *vol.Object, cell string, m orgMember) string {
	t.Helper()
	ctx := context.Background()
	mailbox.SetObjectBodies(func(mailbox.Owner) (*vol.Object, mailbox.BodyScope, error) {
		return objects, mailbox.BodyScope{Cell: cell, Org: m.OrgID}, nil
	})
	defer mailbox.SetObjectBodies(nil)
	t.Cleanup(mailbox.InstallSeal(func(_ context.Context, _ mailbox.Owner, raw []byte) ([]byte, []string, func(), error) {
		return raw, nil, func() {}, nil
	}))
	a, found, err := px.srv.ssoLifecycle.NativeMailboxAssignment(m.ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	store, err := mailbox.OpenExisting(filepath.Join(a.Dir(px.srv.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(px.orgFixture, err)
	defer store.Close()
	client, err := mailbox.NewClient(store, a.Address)
	check(px.orgFixture, err)
	raw := []byte("From: a@example.test\r\nSubject: s\r\n\r\nreadable\r\n")
	id, err := store.Append(ctx, "Sent", bytes.NewReader(raw), false)
	check(px.orgFixture, err)
	prefix := objects.BodyPrefix(cell, m.OrgID, m.ID)
	before, err := objects.List(ctx, prefix)
	check(px.orgFixture, err)
	sum := sha256.Sum256(raw)
	check(px.orgFixture, client.ReplaceStoredCopy(ctx, "Sent", id, hex.EncodeToString(sum[:]), []byte("Subject: ...\r\n\r\nsealed\r\n")))
	after, err := objects.List(ctx, prefix)
	check(px.orgFixture, err)
	for _, key := range after {
		if body, _, err := objects.Read(ctx, key); err == nil && bytes.Equal(body, raw) && !slices.Contains(before, key) {
			return key
		}
	}
	t.Fatalf("no original among %v", after)
	return ""
}

// TestMemberErasureRefusals: an erasure naming another org than the subject's is refused and
// records nothing; an active user.erased is malformed; a single-tenant install refuses the
// type as before.
func TestMemberErasureRefusals(t *testing.T) {
	px := newPurgeFixture(t)
	ctx := context.Background()
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-cross", 2, orgUser("member-b", orgA, false)); w.Code != http.StatusUnprocessableEntity {
		t.Fatal("an erasure for another org's subject", w.Code, w.Body)
	}
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-active", 2, orgUser("member-a2", orgA, true)); w.Code != http.StatusBadRequest {
		t.Fatal("an active user.erased", w.Code, w.Body)
	}
	if w := postDirectory(t, px.srv, testSyncKey, "user.erased", "ev-noorg", 2, orgUser("member-a2", "", false)); w.Code != http.StatusBadRequest {
		t.Fatal("a user.erased without org_id", w.Code, w.Body)
	}
	if live, err := tenancy.LivePurges(ctx, px.db); err != nil || len(live) != 0 {
		t.Fatal("a refused erasure recorded a purge", live, err)
	}
	if _, err := px.srv.users.Get(px.b.ID); err != nil {
		t.Fatal(err)
	}

	single := newDirectoryTestServer(t)
	directoryStatus(t, postDirectory(t, single, testSyncKey, "user.created", "ev-1", 1, scimUser("solo", "solo", true)))
	if w := postDirectory(t, single, testSyncKey, "user.erased", "ev-2", 2, scimUser("solo", "solo", false)); w.Code != http.StatusBadRequest {
		t.Fatal("single-tenant accepted user.erased", w.Code, w.Body)
	}
	if u, err := single.users.GetBySSOSub("solo"); err != nil || !u.Active {
		t.Fatal("single-tenant user.erased changed the account", err)
	}
}

// H-19 (Part B): replaying user.erased with the same event_id must hit the
// directory replay ledger before calling beginPurge, never re-inserting an
// org_purges row; reusing an event_id with a different body must return 422
// without calling beginPurge.
func TestMemberErasureReplayDoesNotCallBeginPurgeTwice(t *testing.T) {
	px := newPurgeFixture(t)
	ctx := context.Background()
	srv := px.srv

	purgeRows := func(org, subject string) int {
		t.Helper()
		var n int
		if err := px.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_purges WHERE org_id = ? AND subject = ?`, org, subject).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// First delivery applies and records one purge row.
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.erased", "ev-h19-erase", 2, orgUser("member-a2", orgA, false))); got != "applied" {
		t.Fatalf("first user.erased: status %q, want applied", got)
	}
	if n := purgeRows(orgA, "member-a2"); n != 1 {
		t.Fatalf("org_purges rows after first erase = %d, want 1", n)
	}

	// Clear org_purges to detect whether a replay invokes beginPurge again.
	if _, err := px.db.ExecContext(ctx, `DELETE FROM org_purge_members WHERE org_id = ? AND subject = ?`, orgA, "member-a2"); err != nil {
		t.Fatal(err)
	}
	if _, err := px.db.ExecContext(ctx, `DELETE FROM org_purges WHERE org_id = ? AND subject = ?`, orgA, "member-a2"); err != nil {
		t.Fatal(err)
	}

	// Exact replay must return already_applied and must NOT re-insert into org_purges.
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.erased", "ev-h19-erase", 2, orgUser("member-a2", orgA, false))); got != "already_applied" {
		t.Fatalf("replayed user.erased: status %q, want already_applied", got)
	}
	if n := purgeRows(orgA, "member-a2"); n != 0 {
		t.Fatalf("replayed user.erased called beginPurge again and inserted %d org_purges row(s)", n)
	}

	// Reusing the same event_id with a different body must return 422 and must NOT call beginPurge.
	if w := postDirectory(t, srv, testSyncKey, "user.erased", "ev-h19-erase", 3, orgUser("member-a2", orgA, false)); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("conflicting event_id user.erased: status %d %s, want 422", w.Code, w.Body.String())
	}
	if n := purgeRows(orgA, "member-a2"); n != 0 {
		t.Fatalf("conflicting event_id user.erased called beginPurge and inserted %d row(s)", n)
	}

	// A user.erased arriving at the same revision as a prior user.deleted still
	// purges once (status=erased), and replaying THAT event_id does not call beginPurge twice.
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.deleted", "ev-h19-del", 3, orgUser("member-a", orgA, false))); got != "applied" {
		t.Fatalf("prior user.deleted: status %q, want applied", got)
	}
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.erased", "ev-h19-erase-after-del", 3, orgUser("member-a", orgA, false))); got != "erased" {
		t.Fatalf("user.erased after user.deleted at same rev: status %q, want erased", got)
	}
	if n := purgeRows(orgA, "member-a"); n != 1 {
		t.Fatalf("org_purges rows after erase-after-delete = %d, want 1", n)
	}
	if _, err := px.db.ExecContext(ctx, `DELETE FROM org_purge_members WHERE org_id = ? AND subject = ?`, orgA, "member-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := px.db.ExecContext(ctx, `DELETE FROM org_purges WHERE org_id = ? AND subject = ?`, orgA, "member-a"); err != nil {
		t.Fatal(err)
	}
	if got := directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.erased", "ev-h19-erase-after-del", 3, orgUser("member-a", orgA, false))); got != "already_applied" {
		t.Fatalf("replayed erase-after-delete: status %q, want already_applied", got)
	}
	if n := purgeRows(orgA, "member-a"); n != 0 {
		t.Fatalf("replayed erase-after-delete called beginPurge again and inserted %d row(s)", n)
	}
}

// runMemberErasureConcurrentTwoOrgCollision proves that simultaneous user.erased
// events for two different local orgs reusing one event_id serialize on the
// global replay fence: exactly one wins (200) and persists a purge, the other
// returns 422 without calling beginPurgeHeld, and the losing org is untouched.
func runMemberErasureConcurrentTwoOrgCollision(t *testing.T, tableMode bool) {
	t.Helper()
	px := newPurgeFixture(t)
	if tableMode {
		mountServerDocuments(t, px.srv)
	}
	ctx := context.Background()
	srv := px.srv

	beforeDigest := map[string]string{
		orgA: px.orgDigest(px.other),
		orgB: px.orgDigest(px.b),
	}

	var entered atomic.Int32
	secondEntered := make(chan struct{})
	var closeSecond sync.Once
	eraseBeforePurgeHook = func(tenancy.PurgeScope) {
		if entered.Add(1) == 1 {
			select {
			case <-secondEntered:
			case <-time.After(150 * time.Millisecond):
			}
			return
		}
		closeSecond.Do(func() { close(secondEntered) })
	}
	t.Cleanup(func() { eraseBeforePurgeHook = nil })

	type outcome struct {
		org     string
		subject string
		member  orgMember
		rec     *httptest.ResponseRecorder
	}
	targets := []struct {
		org     string
		subject string
		member  orgMember
	}{
		{org: orgA, subject: "member-a2", member: px.other},
		{org: orgB, subject: "member-b", member: px.b},
	}

	start := make(chan struct{})
	results := make(chan outcome, len(targets))
	for _, tgt := range targets {
		go func() {
			<-start
			rec := postDirectory(t, srv, testSyncKey, "user.erased", "ev-two-org-collide", 2, orgUser(tgt.subject, tgt.org, false))
			results <- outcome{org: tgt.org, subject: tgt.subject, member: tgt.member, rec: rec}
		}()
	}
	close(start)

	var won, lost *outcome
	for range targets {
		res := <-results
		switch res.rec.Code {
		case http.StatusOK:
			if won != nil {
				t.Fatalf("both colliding orgs succeeded: %s (%s) and %s (%s)", won.org, won.rec.Body.String(), res.org, res.rec.Body.String())
			}
			c := res
			won = &c
		case http.StatusUnprocessableEntity:
			if lost != nil {
				t.Fatalf("both colliding orgs returned 422: %s and %s", lost.org, res.org)
			}
			c := res
			lost = &c
		default:
			t.Fatalf("unexpected status for %s: %d %s", res.org, res.rec.Code, res.rec.Body.String())
		}
	}
	if won == nil || lost == nil {
		t.Fatalf("expected exactly one winner (200) and one loser (422); won=%v lost=%v", won, lost)
	}
	if got := directoryStatus(t, won.rec); got != sso.DirectoryApplied {
		t.Fatalf("winning erasure status = %q, want %q", got, sso.DirectoryApplied)
	}
	var totalPurges, winPurges, losePurges int
	if err := px.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_purges`).Scan(&totalPurges); err != nil {
		t.Fatal(err)
	}
	if err := px.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_purges WHERE org_id = ? AND subject = ?`, won.org, won.subject).Scan(&winPurges); err != nil {
		t.Fatal(err)
	}
	if err := px.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_purges WHERE org_id = ?`, lost.org).Scan(&losePurges); err != nil {
		t.Fatal(err)
	}
	if totalPurges != 1 || winPurges != 1 || losePurges != 0 {
		t.Fatalf("org_purges rows after collision: total=%d winner(%s)=%d loser(%s)=%d, want 1/1/0",
			totalPurges, won.org, winPurges, lost.org, losePurges)
	}
	if got := entered.Load(); got != 1 {
		t.Fatalf("beginPurgeHeld reached %d times for one colliding event_id, want 1", got)
	}

	// Execute purges and prove the winning member is erased while the losing org is untouched.
	if err := srv.runPurges(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.users.Get(won.member.ID); !errors.Is(err, users.ErrNotFound) {
		t.Fatalf("winning erased member %s survived purge: %v", won.subject, err)
	}
	u, err := srv.users.Get(lost.member.ID)
	if err != nil || !u.Active {
		t.Fatalf("losing org member %s was affected by conflicting event: user=%+v err=%v", lost.subject, u, err)
	}
	if after := px.orgDigest(lost.member); after != beforeDigest[lost.org] {
		t.Fatalf("losing org %s changed:\n%s", lost.org, orgDigestDiff(beforeDigest[lost.org], after))
	}
}

func TestMemberErasureConcurrentTwoOrgEventIDCollision(t *testing.T) {
	runMemberErasureConcurrentTwoOrgCollision(t, false)
}

func TestTableDocumentsMemberErasureConcurrentTwoOrgEventIDCollision(t *testing.T) {
	dbbackend.RequirePostgres(t)
	runMemberErasureConcurrentTwoOrgCollision(t, true)
}

// erasureReplica is a second multi-tenant server on srv's volumes and databases.
func erasureReplica(t *testing.T, srv *Server) *Server {
	t.Helper()
	b := replicaOf(t, srv)
	b.pairingSecret = testSyncKey
	b.EnableNativeMail()
	b.accountWriteLimiter = newKeyedLimiter(1<<20, 1<<20)
	db, err := tenancy.Open(srv.stateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	b.useTenancy(db, staffOrg)
	return b
}

// A crash after the purge committed but before the replay ledger was completed must
// leave the event ID held: a conflicting delivery of the same ID for another org, on
// another server instance, is refused and purges nothing; the identical retry resumes
// on that instance without a second purge row.
func runMemberErasureCrashBetweenPurgeAndLedger(t *testing.T, tableMode bool) {
	t.Helper()
	px := newPurgeFixture(t)
	if tableMode {
		mountServerDocuments(t, px.srv)
	}
	ctx := context.Background()
	a, b := px.srv, erasureReplica(t, px.srv)
	const id = "ev-crash-between"
	purges := func(org string) int {
		t.Helper()
		var n int
		if err := px.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_purges WHERE org_id = ?`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeB := px.orgDigest(px.b)

	errCrash := errors.New("crash after the purge committed")
	eraseAfterPurgeHook = func() error { return errCrash }
	t.Cleanup(func() { eraseAfterPurgeHook = nil })
	if w := postDirectory(t, a, testSyncKey, "user.erased", id, 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("crashed erasure: status %d %s, want 503", w.Code, w.Body.String())
	}
	eraseAfterPurgeHook = nil
	if purges(orgA) != 1 {
		t.Fatalf("org A purge rows after the crash = %d, want 1", purges(orgA))
	}

	var reached atomic.Int32
	eraseBeforePurgeHook = func(tenancy.PurgeScope) { reached.Add(1) }
	t.Cleanup(func() { eraseBeforePurgeHook = nil })
	if w := postDirectory(t, b, testSyncKey, "user.erased", id, 2, orgUser("member-b", orgB, false)); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("conflicting erasure after the crash: status %d %s, want 422", w.Code, w.Body.String())
	}
	if purges(orgB) != 0 || reached.Load() != 0 {
		t.Fatalf("conflicting erasure reached the purge: org B rows=%d, purge calls=%d", purges(orgB), reached.Load())
	}
	if after := px.orgDigest(px.b); after != beforeB {
		t.Fatalf("org B changed:\n%s", orgDigestDiff(beforeB, after))
	}

	if got := directoryStatus(t, postDirectory(t, b, testSyncKey, "user.erased", id, 2, orgUser("member-a2", orgA, false))); got != sso.DirectoryApplied {
		t.Fatalf("identical retry on the other instance: status %q, want %q", got, sso.DirectoryApplied)
	}
	if purges(orgA) != 1 {
		t.Fatalf("org A purge rows after the retry = %d, want 1", purges(orgA))
	}
	if got := directoryStatus(t, postDirectory(t, a, testSyncKey, "user.erased", id, 2, orgUser("member-a2", orgA, false))); got != sso.DirectoryAlreadyApplied {
		t.Fatalf("replay after completion: status %q, want %q", got, sso.DirectoryAlreadyApplied)
	}
	if w := postDirectory(t, a, testSyncKey, "user.erased", id, 2, orgUser("member-b", orgB, false)); w.Code != http.StatusUnprocessableEntity || purges(orgB) != 0 {
		t.Fatalf("conflicting erasure after completion: status %d, org B rows=%d", w.Code, purges(orgB))
	}
}

func TestMemberErasureCrashBetweenPurgeAndLedger(t *testing.T) {
	runMemberErasureCrashBetweenPurgeAndLedger(t, false)
}

func TestTableDocumentsMemberErasureCrashBetweenPurgeAndLedger(t *testing.T) {
	dbbackend.RequirePostgres(t)
	runMemberErasureCrashBetweenPurgeAndLedger(t, true)
}
