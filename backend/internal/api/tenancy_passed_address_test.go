package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/Busnes-app/kypost-server/backend/internal/ingress"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// passedFixture is a purgeFixture whose aliases an administrator moves through the routes.
type passedFixture struct {
	*purgeFixture
	staff users.User
}

func newPassedFixture(t *testing.T) *passedFixture {
	t.Helper()
	return passing(t, newPurgeFixture(t))
}

func passing(t *testing.T, px *purgeFixture) *passedFixture {
	t.Helper()
	namePolicyFixture(t, px.srv, allowTestName)
	directoryStatus(t, postDirectory(t, px.srv, testSyncKey, "user.created", "ev-staff", 1, orgUser("staff-1", staffOrg, true, "kypost.admin")))
	staff, err := px.srv.users.GetBySSOSub("staff-1")
	check(px.orgFixture, err)
	_, err = px.srv.users.ClearMustChangePassword(staff.ID)
	check(px.orgFixture, err)
	return &passedFixture{px, staff}
}

func (p *passedFixture) admin(t *testing.T, method, path, body string) {
	t.Helper()
	if w := p.staffCall(p.staff, method, path, body, orgA); w.Code != http.StatusOK {
		t.Fatal(method, path, w.Code, w.Body)
	}
}

// pass creates address for the first mailbox and hands it to each following one.
func (p *passedFixture) pass(t *testing.T, address string, mailboxes ...string) {
	t.Helper()
	const base = "/api/admin/mail-addresses"
	p.admin(t, http.MethodPost, base, fmt.Sprintf(`{"mailbox":%q,"address":%q}`, mailboxes[0], address))
	for _, m := range mailboxes[1:] {
		p.admin(t, http.MethodDelete, base+"/"+address, `{}`)
		p.admin(t, http.MethodPost, base+"/"+address+"/reassign", fmt.Sprintf(`{"mailbox":%q}`, m))
	}
}

// eraseOther erases member-a2 through the signed event, killing the purge at step kill first.
func (p *passedFixture) eraseOther(t *testing.T, kill int, between func()) {
	t.Helper()
	ctx := t.Context()
	directoryStatus(t, postDirectory(t, p.srv, testSyncKey, "user.erased", "ev-erase", 2, orgUser("member-a2", orgA, false)))
	if kill != 0 {
		purgeStepHook = func(step int) error {
			if step == kill {
				return errKilled
			}
			return nil
		}
		defer func() { purgeStepHook = nil }()
		if err := p.srv.runPurges(ctx, time.Now()); !errors.Is(err, errKilled) {
			t.Fatalf("kill at %d: %v", kill, err)
		}
		purgeStepHook = nil
	}
	if between != nil {
		between()
	}
	for range 2 { // the second pass changes nothing
		if err := p.srv.runPurges(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if live, err := tenancy.LivePurges(ctx, p.db); err != nil || len(live) != 0 {
		t.Fatal("the purge is not done:", live, err)
	}
	left, err := p.srv.ssoLifecycle.NativePurgeLeft(ctx, []sso.PurgeOwner{{Issuer: p.srv.ssoStore.Load().IssuerURL, Subject: p.other.SSOSub}}, []string{p.other.ID, p.other.extra})
	if err != nil || left != 0 {
		t.Fatal("the ledger still names the erased member:", left, err)
	}
}

func (p *passedFixture) tombstoned(t *testing.T, address string) bool {
	t.Helper()
	gone, err := p.srv.ssoLifecycle.Tombstoned(address)
	check(p.orgFixture, err)
	return gone
}

// TestMemberErasureKeepsAPassedAddress: an alias the erased member once held and a
// colleague holds now stays the colleague's, unchanged and receiving; the addresses the
// erased member still held, a released one included, are tombstoned.
func TestMemberErasureKeepsAPassedAddress(t *testing.T) {
	for _, kill := range []int{0, 4, -4, -5} {
		t.Run(fmt.Sprint("kill=", kill), func(t *testing.T) {
			p := newPassedFixture(t)
			ctx := context.Background()
			life := p.srv.ssoLifecycle
			erased, colleague := p.other.ID, p.a.ID
			kept := map[string]string{"moved@example.test": colleague, "back@example.test": colleague, "chain@example.test": p.a.extra, "late@example.test": colleague}
			p.pass(t, "moved@example.test", erased, colleague)
			p.pass(t, "back@example.test", colleague, erased, colleague)
			p.pass(t, "chain@example.test", colleague, erased, p.a.extra)
			p.pass(t, "late@example.test", erased, p.other.extra, colleague)
			gone := []string{"member-a2@example.test", "member-a2-box@example.test", "held@example.test", "released@example.test", "returned@example.test"}
			p.pass(t, "held@example.test", colleague, erased)
			p.pass(t, "returned@example.test", erased, colleague, erased)
			p.pass(t, "released@example.test", erased)
			p.admin(t, http.MethodDelete, "/api/admin/mail-addresses/released@example.test", `{}`)
			before, err := life.NativeAddresses()
			check(p.orgFixture, err)

			holding, err := p.srv.openHolding()
			check(p.orgFixture, err)
			defer holding.Close()
			deliver := func(id, address string) ingress.Delivery {
				t.Helper()
				raw := mailmsg.Message{From: "sender@outside.test", To: []string{address}, Subject: "s", Body: "b"}.Build()
				check(p.orgFixture, holding.Bind(ctx, purgeGateway, id, "sender@outside.test", address))
				check(p.orgFixture, holding.Accept(ctx, purgeGateway, id, "sender@outside.test", strings.NewReader(string(raw))))
				d, err := holding.Get(ctx, purgeGateway, id)
				check(p.orgFixture, err)
				return d
			}
			x := before["moved@example.test"]
			check(p.orgFixture, holding.SetRoute(ctx, ingress.Route{Address: "moved@example.test", Issuer: p.srv.ssoStore.Load().IssuerURL, Subject: p.a.SSOSub, Mailbox: colleague, Generation: x.Generation, Active: true, ValidUntil: time.Now().Add(time.Hour)}))
			deliver("moved-before", "moved@example.test")
			d, err := holding.Claim(ctx, purgeGateway, "moved-before", time.Minute)
			check(p.orgFixture, err)
			check(p.orgFixture, holding.Acknowledge(ctx, purgeGateway, "moved-before", d.Lease, d.Digest))

			p.eraseOther(t, kill, nil)

			after, err := life.NativeAddresses()
			if err != nil {
				t.Fatal("the ledger does not open after the purge:", err)
			}
			for address, mailbox := range kept {
				if x := after[address]; x != before[address] || x.State != "active" || x.Mailbox != mailbox {
					t.Errorf("%s changed: %+v, was %+v", address, x, before[address])
				}
				if p.tombstoned(t, address) {
					t.Errorf("%s is tombstoned", address)
				}
			}
			for _, address := range gone {
				if x, ok := after[address]; ok || !p.tombstoned(t, address) {
					t.Errorf("%s was not purged: %+v", address, x)
				}
			}
			if t.Failed() {
				return
			}
			if d := deliver("moved-after", "moved@example.test"); len(d.Bindings) != 1 || d.Bindings[0].Mailbox != colleague {
				t.Fatalf("mail for the kept address: %+v", d.Bindings)
			}
			// The colleague's own delivery record still names the address.
			if n, err := holding.PurgeLeft(ctx, nil, nil, func(a string) bool { return a == "moved@example.test" }); err != nil || n != 1 {
				t.Fatalf("records naming the kept address: %d %v, want 1", n, err)
			}
			// It can pass on again, and the organisation's own purge still takes everything.
			p.admin(t, http.MethodDelete, "/api/admin/mail-addresses/moved@example.test", `{}`)
			p.admin(t, http.MethodPost, "/api/admin/mail-addresses/moved@example.test/reassign", fmt.Sprintf(`{"mailbox":%q}`, p.a.extra))
			p.purgeOrgA(t, 0)
			after, err = life.NativeAddresses()
			check(p.orgFixture, err)
			for address := range kept {
				if _, ok := after[address]; ok || !p.tombstoned(t, address) {
					t.Errorf("the organisation's purge kept %s", address)
				}
			}
		})
	}
}

// TestInterruptedErasureAndReassign: a purge stopped before its ledger step leaves a
// released address free to pass on, and keeps it then. Once the tombstone is written (it
// commits before the ledger does), the address passes to nobody.
func TestInterruptedErasureAndReassign(t *testing.T) {
	p := newPassedFixture(t)
	ctx := context.Background()
	for _, address := range []string{"free@example.test", "taken@example.test"} {
		p.pass(t, address, p.other.ID)
		p.admin(t, http.MethodDelete, "/api/admin/mail-addresses/"+address, `{}`)
	}
	p.eraseOther(t, -3, func() {
		p.admin(t, http.MethodPost, "/api/admin/mail-addresses/free@example.test/reassign", fmt.Sprintf(`{"mailbox":%q}`, p.a.ID))
		key, err := tenancy.TombstoneKey(ctx, p.db, config.SecretDir())
		check(p.orgFixture, err)
		check(p.orgFixture, tenancy.AddTombstones(ctx, p.db, []string{tenancy.Tombstone(key, "taken@example.test")}))
		if w := p.staffCall(p.staff, http.MethodPost, "/api/admin/mail-addresses/taken@example.test/reassign", fmt.Sprintf(`{"mailbox":%q}`, p.a.ID), orgA); w.Code != http.StatusConflict {
			t.Fatal("a tombstoned address passed on:", w.Code, w.Body)
		}
	})
	after, err := p.srv.ssoLifecycle.NativeAddresses()
	check(p.orgFixture, err)
	if x := after["free@example.test"]; x.Mailbox != p.a.ID || x.State != "active" || p.tombstoned(t, "free@example.test") {
		t.Fatalf("the address that passed on during the purge: %+v", x)
	}
	if x, ok := after["taken@example.test"]; ok {
		t.Fatalf("the tombstoned address survived: %+v", x)
	}
}
