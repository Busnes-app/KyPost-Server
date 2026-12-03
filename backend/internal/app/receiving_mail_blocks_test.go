//go:build linux

package app

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/cfreceiving"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
)

func TestSenderBlockFrozenRecipients(t *testing.T) {
	r, users := importFixture(t, receivingOrgA, receivingOrgB)
	ctx := context.Background()
	one, two := users[0].ID, users[1].ID
	extra, err := r.life.CreateNativeMailbox(ctx, r.stateDir, one, "extra@example.test")
	if err != nil {
		t.Fatal(err)
	}
	shared, err := r.life.CreateNativeMailbox(ctx, r.stateDir, one, "shared@example.test")
	if err != nil {
		t.Fatal(err)
	}
	// This fixture has two orgs. The shared row marks the extra as shared;
	// member authorization/grants are independently checked by the fan-out tests.
	if err := tenancy.SetMailboxMembers(ctx, r.tenancy, shared.ID, []string{"member-of-org-a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.life.AddNativeAlias(ctx, r.stateDir, one, "alias@example.test"); err != nil {
		t.Fatal(err)
	}
	scope := ingress.MailBlockScope{Org: receivingOrgA, Account: one}
	block, err := r.holding.PutMailBlock(ctx, scope, "address", tlsSender)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, r, "mixed", "one@example.test", "alias@example.test", "extra@example.test", "shared@example.test", "two@example.test")
	d, err := r.holding.Get(ctx, receivingGateway, "mixed")
	if err != nil || len(d.Bindings) != 2 || len(d.Copies) != 2 || len(d.Raw) != 0 || d.Copies[shared.ID].Kind == "" || d.Copies[two].Kind == "" {
		t.Fatalf("blocked scope or sealed fan-out is wrong: %v %v", d.Bindings, err)
	}
	for _, blocked := range []string{one, extra.ID} {
		if got, err := r.holding.HeldBytes(ctx, blocked); err != nil || got != 0 {
			t.Fatalf("blocked mailbox charged %v bytes: %v", got, err)
		}
	}
	pass(t, r, "replica-1")
	pass(t, r, "replica-2")
	if stateOf(t, r, receivingGateway, "mixed") != "archived" || len(inbox(t, r, users[0])) != 0 || !slices.Equal(inbox(t, r, users[1]), []string{"mixed"}) {
		t.Fatal("hosted importer delivered a blocked copy or lost the other org's copy")
	}
	if err := r.holding.RemoveMailBlock(ctx, scope, block.ID); err != nil {
		t.Fatal(err)
	}
	deliver(t, r, "new-after-unblock", "one@example.test")
	pass(t, r, "replica-2")
	if !slices.Equal(inbox(t, r, users[0]), []string{"new-after-unblock"}) {
		t.Fatal("unblock did not admit new mail")
	}
	_, days, err := r.holding.MailBlocks(ctx, scope)
	if err != nil || len(days) != 30 || days[29].Count != 2 {
		t.Fatalf("personal stats should count two owned mailboxes, not shared: %+v %v", days, err)
	}
	const issuer, request, session = "issuer", "org-request", "session-hash"
	now := time.Now().Unix()
	if err := r.holding.StageOrgBlock(ctx, scope, session, request, ingress.OrgBlockAction{Action: "add", Kind: "address", Value: tlsSender}, 60); err != nil {
		t.Fatal(err)
	}
	if err := r.holding.ApproveOrgBlock(ctx, scope, request, issuer, "grant-id", now, now+60, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.holding.FinishOrgBlock(ctx, scope, session, request, issuer, 0); err != nil {
		t.Fatal(err)
	}
	deliver(t, r, "org-block", "one@example.test", "shared@example.test")
	if got := stateOf(t, r, receivingGateway, "org-block"); got != "archived" {
		t.Fatalf("org block did not settle ordinary and shared mail after personal unblock; state=%s", got)
	}
	deliver(t, r, "org-mixed", "one@example.test", "two@example.test")
	d, err = r.holding.Get(ctx, receivingGateway, "org-mixed")
	if err != nil || len(d.Bindings) != 1 || len(d.Copies) != 1 || d.Copies[two].Kind == "" || len(d.Raw) != 0 {
		t.Fatalf("org block affected the other org or admitted blocked payload: %v %v", d.Bindings, err)
	}
}

func TestSenderBlockCloudflareSettlement(t *testing.T) {
	e := cfFixture(t)
	ctx := context.Background()
	scope := ingress.MailBlockScope{Account: e.users[0].ID}
	if _, err := e.r.holding.PutMailBlock(ctx, scope, "address", "blocked@outside.test"); err != nil {
		t.Fatal(err)
	}
	e.cycle(t)
	if len(e.w.lastPut().BlockedSenders) != 0 {
		t.Fatal("private list was published to the Worker")
	}
	key := e.w.capture("one@example.test", "blocked@outside.test", "do not file this", nil)
	original, _ := e.w.object(key)
	seen := false
	e.l.crash = func(point string) error {
		if point == "accepted" {
			seen = true
			return errCrash
		}
		return nil
	}
	_ = e.l.cycle(ctx)
	d, err := e.r.holding.Get(ctx, cfGateway, key)
	if !seen || err != nil || d.State != "archived" || len(d.Raw) != 0 || e.w.waiting() != 1 {
		t.Fatalf("not settled before provider deletion: %s %v, waiting=%d", d.State, err, e.w.waiting())
	}
	e.l = e.restart()
	e.cycle(t)
	if e.w.waiting() != 0 || len(cfFolder(t, e.r, e.users[0], "INBOX")) != 0 || len(cfFolder(t, e.r, e.users[0], "Junk")) != 0 {
		t.Fatal("provider copy retained, or blocked message filed locally")
	}
	e.w.put(key, original)
	e.cycle(t)
	_, days, err := e.r.holding.MailBlocks(ctx, scope)
	if e.w.waiting() != 0 || err != nil || len(days) != 30 || days[29].Count != 1 {
		t.Fatal("an exact provider replay counted a second drop or was not deleted")
	}
	unknown := e.w.capture("one@example.test", "blocked@outside.test", "unknown revision", func(env *cfreceiving.Envelope) { env.TableRevision = 12345 })
	e.cycle(t)
	d, err = e.r.holding.Get(ctx, cfGateway, unknown)
	if err != nil || d.State != "quarantined" || len(d.Bindings) != 1 || !d.Bindings[0].Unresolved() {
		t.Fatalf("block guessed the owner of mismatched provenance: %s %v", d.State, err)
	}
	if err := e.r.life.ReleaseQuarantined(ctx, e.r.stateDir, "https://identity.example.test", e.r.accounts, e.r.holding, cfGateway, unknown, ""); err == nil {
		t.Fatal("unresolved quarantine released without an admitted owner")
	}
	if err := e.r.life.ReleaseQuarantined(ctx, e.r.stateDir, "https://identity.example.test", e.r.accounts, e.r.holding, cfGateway, unknown, e.users[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(cfFolder(t, e.r, e.users[0], "INBOX")) != 0 || stateOf(t, e.r, cfGateway, unknown) != "archived" {
		t.Fatal("quarantine release bypassed the active block")
	}
}

func TestSenderBlockPilotQuarantineReleaseUnchanged(t *testing.T) {
	r, users := importFixture(t, receivingOrgA, receivingOrgB)
	ctx := context.Background()
	a := assignment(t, r, users[0])
	policy := ingress.MailBlockScope{Org: receivingOrgA, Account: users[0].ID}
	if _, err := r.holding.PutMailBlock(ctx, policy, "address", tlsSender); err != nil {
		t.Fatal(err)
	}
	const gateway = ingress.CloudflarePilotGateway
	if tenancy.ValidGatewayID(gateway) {
		t.Fatal("the pilot namespace must not be enrollable by a hosted gateway")
	}
	const id = "pilot-q"
	raw := []byte("From: " + tlsSender + "\r\nSubject: release from the pilot\r\n\r\nbody\r\n")
	b := ingress.Binding{Address: a.Address, Issuer: a.Owner.Issuer, Subject: a.Owner.Subject, Mailbox: a.Owner.Mailbox, Generation: 1}
	if err := r.holding.Quarantine(ctx, gateway, id, tlsSender, b, raw); err != nil {
		t.Fatal(err)
	}
	if err := r.life.ReleaseQuarantined(ctx, r.stateDir, a.Owner.Issuer, r.accounts, r.holding, gateway, id, "", tenancy.MailBlockOwner(r.tenancy)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inbox(t, r, users[0]), []string{"release from the pilot"}) {
		t.Fatal("pilot quarantine release was affected by a personal block")
	}
}
