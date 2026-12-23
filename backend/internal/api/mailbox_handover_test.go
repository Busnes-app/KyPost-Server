package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/mailmsg"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail"
	"github.com/Busnes-app/kypost-server/backend/internal/pgpmail/pgpmailtest"
	"github.com/Busnes-app/kypost-server/backend/internal/processor"
	"github.com/Busnes-app/kypost-server/backend/internal/sso"
	"github.com/Busnes-app/kypost-server/backend/internal/state"
	"github.com/Busnes-app/kypost-server/backend/internal/tenancy"
	"github.com/Busnes-app/kypost-server/backend/internal/users"
)

// handoverFixture is org A's additional mailbox, founded by member-a2, with the purge
// fixture's data around it. person's directory events count their own revisions.
type handoverFixture struct {
	*purgeFixture
	box, address string
	generation   int64
	revision     int
	keys         map[string]*pgpmail.Identity
}

func newHandoverFixture(t *testing.T, tableMode bool) *handoverFixture {
	t.Helper()
	hx := &handoverFixture{purgeFixture: newPurgeFixture(t), address: "member-a2-box@example.test", revision: 1, keys: map[string]*pgpmail.Identity{}}
	if hx.box = hx.other.extra; tableMode {
		mountServerDocuments(t, hx.srv)
	}
	addresses, err := hx.srv.ssoLifecycle.NativeAddresses()
	check(hx.orgFixture, err)
	hx.generation = addresses[hx.address].Generation
	for _, m := range []orgMember{hx.a, hx.other} {
		hx.key(m.User)
	}
	s := hx.srv
	t.Cleanup(mailbox.InstallSeal(processor.IncomingSeal(s.users, s.stateDir, s.globalStore, func(ctx context.Context, box string) ([]string, error) {
		return tenancy.MailboxMembers(ctx, s.tenancy, box)
	})))
	return hx
}

func (hx *handoverFixture) key(u users.User) {
	hx.t.Helper()
	key, err := pgpmailtest.GenerateIdentity(u.ID, "member@example.test")
	check(hx.orgFixture, err)
	_, err = hx.srv.users.SetPGPIdentityClientProtected(u.ID, key.Fingerprint, key.KeyID, key.ArmoredPublicKey, `{"v":1}`, "generated", "now", nil)
	check(hx.orgFixture, err)
	hx.keys[u.ID] = key
}

// join gives org A one more mail account.
func (hx *handoverFixture) join(sub string) users.User {
	hx.t.Helper()
	resp := postDirectory(hx.t, hx.srv, testSyncKey, "user.created", "ev-"+sub, 1, orgUser(sub, orgA, true))
	finishProvisioning(hx.t, hx.srv, resp, sub)
	directoryStatus(hx.t, resp)
	u, err := hx.srv.users.GetBySSOSub(sub)
	check(hx.orgFixture, err)
	hx.key(u)
	return u
}

func (hx *handoverFixture) event(kind, sub string, active bool) {
	hx.t.Helper()
	hx.revision++
	if w := postDirectory(hx.t, hx.srv, testSyncKey, kind, "ev-"+sub+strconv.Itoa(hx.revision), hx.revision, orgUser(sub, orgA, active)); w.Code != http.StatusOK {
		hx.t.Fatal(kind, sub, w.Code, w.Body)
	}
}

// staffPass is what saving the mailbox's member list does for a mailbox that waits.
func (hx *handoverFixture) staffPass() {
	hx.t.Helper()
	ctx, release, err := hx.srv.ssoLifecycle.LockDirectoryContext(context.Background())
	check(hx.orgFixture, err)
	defer release()
	check(hx.orgFixture, hx.srv.ssoLifecycle.HandOverMailboxesHeld(ctx, "", "", hx.box))
}

func (hx *handoverFixture) erase(sub string) {
	hx.t.Helper()
	hx.event("user.erased", sub, false)
	check(hx.orgFixture, hx.srv.runPurges(context.Background(), time.Now()))
	if live, err := tenancy.LivePurges(context.Background(), hx.db); err != nil || len(live) != 0 {
		hx.t.Fatal("the erasure did not finish", live, err)
	}
}

func (hx *handoverFixture) members(ids ...string) {
	hx.t.Helper()
	check(hx.orgFixture, tenancy.SetMailboxMembers(context.Background(), hx.db, hx.box, ids))
}

// deliver imports one message, sealed as it is for a delivery now.
func (hx *handoverFixture) deliver(subject string) string {
	hx.t.Helper()
	a, ok, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
	if err != nil || !ok {
		hx.t.Fatal("no mailbox to deliver to", err)
	}
	st, err := mailbox.OpenExisting(filepath.Join(a.Dir(hx.srv.stateDir), "mailbox"), a.Owner, a.Limits, a.Source)
	check(hx.orgFixture, err)
	defer st.Close()
	raw := []byte("From: a@example.test\r\nTo: " + a.Address + "\r\nSubject: " + subject + "\r\n\r\nsecret text\r\n")
	id, err := st.Import(context.Background(), mailbox.Receipt{Gateway: "handover", Delivery: newID(hx.orgFixture), Sender: "a@example.test", Recipients: []mailbox.Recipient{{Address: a.Address, Generation: 1}}}, bytes.NewReader(raw))
	check(hx.orgFixture, err)
	return "n1:" + st.MessageReferenceGeneration() + ":" + strconv.FormatInt(id, 10)
}

// reads reports whether u opens the message in the mailbox and decrypts it.
func (hx *handoverFixture) reads(u users.User, id string) bool {
	hx.t.Helper()
	w := hx.call(orgMember{User: u}, http.MethodGet, "/api/mail/pgp-payload?messageId="+id, "", map[string]string{mailboxHeader: hx.box})
	var payload struct{ EncryptedPayload string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil {
		return false
	}
	_, err := pgpmailtest.DecryptMIME(payload.EncryptedPayload, hx.keys[u.ID], nil)
	return err == nil
}

// owner asserts who owns the mailbox, and whether it is open: its address delivers under the
// generation it always had, and the owner admits it.
func (hx *handoverFixture) owner(want users.User, open bool) {
	hx.t.Helper()
	hx.holds(want, open)
	addresses, err := hx.srv.ssoLifecycle.NativeAddresses()
	x := addresses[hx.address]
	if err != nil || x.Mailbox != hx.box || (x.State == "active") != open || open && x.Generation != hx.generation {
		hx.t.Fatalf("address %+v, want open %v: %v", x, open, err)
	}
}

// holds is owner without the address, whose generation rises when its owner is disabled.
func (hx *handoverFixture) holds(want users.User, open bool) {
	hx.t.Helper()
	got, err := hx.srv.extraMailboxOwner(hx.box)
	if err != nil || got != want.ID {
		hx.t.Fatalf("the mailbox belongs to %q, want %q: %v", got, want.ID, err)
	}
	a, native, err := hx.srv.nativeMailboxAssignment(context.Background(), want.ID, hx.box)
	if admitted := err == nil && native && a.Address == hx.address; admitted != open {
		hx.t.Fatalf("the owner's mailbox admits %v, want %v: %+v %v", admitted, open, a, err)
	}
}

// restorable asserts that a backup of the ledger as it is now would restore. Only SQLite
// installs archive their files.
func (hx *handoverFixture) restorable() {
	hx.t.Helper()
	if dbbackend.Postgres() {
		return
	}
	var list []users.User
	check(hx.orgFixture, hx.srv.users.WithCurrentUsers(context.Background(), func(all []users.User) error { list = slices.Clone(all); return nil }))
	if _, err := hx.srv.ssoLifecycle.ValidateNativeSnapshot(hx.srv.stateDir, list); err != nil {
		hx.t.Fatal("a backup of this ledger would not restore:", err)
	}
}

func (hx *handoverFixture) audited() (rows []state.BackupAudit) {
	hx.t.Helper()
	all, err := hx.srv.globalStore.RecentBackupAudit(100)
	check(hx.orgFixture, err)
	for _, r := range all {
		if r.Action == "mailbox.hand_over" {
			rows = append(rows, r)
		}
	}
	return rows
}

// passed asserts that the audit log holds one hand-over, started and completed under one ID,
// with opaque IDs only.
func (hx *handoverFixture) passed(from, to users.User) {
	hx.t.Helper()
	check(hx.orgFixture, hx.srv.finishHandOvers(context.Background(), time.Now()))
	check(hx.orgFixture, hx.srv.finishHandOvers(context.Background(), time.Now()))
	rows := hx.audited() // newest first
	if len(rows) != 2 || rows[0].Outcome != "completed" || rows[1].Outcome != "started" || rows[0].Details != rows[1].Details {
		hx.t.Fatalf("audit %+v", rows)
	}
	var h map[string]string
	check(hx.orgFixture, json.Unmarshal([]byte(rows[0].Details), &h))
	if rows[0].Actor != "system" || rows[0].Target != "mailbox:"+hx.box || len(h) != 3 || len(h["id"]) != 36 || h["from"] != from.ID || h["to"] != to.ID || len(from.ID) != 36 {
		hx.t.Fatalf("audit %+v", rows[0])
	}
}

// TestErasingAnOwnerKeepsTheSharedMailbox: a shared mailbox outlives its owner. It passes to
// a member, with its address and its mail, before anything of the erased owner is deleted,
// and goes on receiving, sealed to those who are left. It goes only with its last owner.
func TestErasingAnOwnerKeepsTheSharedMailbox(t *testing.T) { runEraseOwner(t, false) }

func TestTableDocumentsErasingAnOwnerKeepsTheSharedMailbox(t *testing.T) {
	dbbackend.RequirePostgres(t)
	runEraseOwner(t, true)
}

func runEraseOwner(t *testing.T, tableMode bool) {
	hx := newHandoverFixture(t, tableMode)
	first, late := hx.a.User, hx.join("member-a5")
	if first.CreatedAt == late.CreatedAt && first.ID > late.ID { // the same second
		first, late = late, first
	}
	hx.members(late.ID, first.ID)
	early := hx.deliver("before")
	hx.erase("member-a2")
	hx.owner(first, true) // the older account
	if !hx.reads(first, early) || !hx.reads(late, early) {
		t.Fatal("the members lost earlier mail")
	}
	left, err := tenancy.MailboxMembers(context.Background(), hx.db, hx.box)
	if err != nil || !slices.Equal(left, []string{late.ID}) {
		t.Fatal("members after the erasure", left, err)
	}
	next := hx.deliver("after")
	if !hx.reads(first, next) || !hx.reads(late, next) {
		t.Fatal("new mail is not sealed to the new owner and the member")
	}
	hx.passed(hx.other.User, first)
	hx.erase(first.SSOSub)
	hx.owner(late, true)
	last := hx.deliver("last")
	if !hx.reads(late, last) || !hx.reads(late, early) {
		t.Fatal("the second new owner cannot read")
	}
	// With nobody left the mailbox goes with its owner.
	hx.erase(late.SSOSub)
	if _, ok, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box); ok || err != nil {
		t.Fatal("the mailbox outlived everybody", err)
	}
	if after := hx.orgDigest(hx.b); after != hx.bDigest {
		t.Fatalf("org B changed:\n%s", orgDigestDiff(hx.bDigest, after))
	}
}

// TestAClosedOwnersSharedMailboxPassesOn: a deleted owner loses the mailbox at once. A disabled
// one, in the directory or here, finds it as it was, unless staff gave it away. A former owner
// who comes back is an ordinary member who can read the earlier mail.
func TestAClosedOwnersSharedMailboxPassesOn(t *testing.T) {
	ctx := context.Background()
	here := func(off, on func(*handoverFixture) (users.User, error)) func(*handoverFixture, bool) {
		return func(hx *handoverFixture, active bool) {
			set := off
			if active {
				set = on
			}
			_, err := set(hx)
			check(hx.orgFixture, err)
			hx.srv.passMailboxesOn(ctx)
		}
	}
	for name, set := range map[string]func(*handoverFixture, bool){
		"disabled": func(hx *handoverFixture, active bool) { hx.event("user.updated", "member-a2", active) },
		"deleted": func(hx *handoverFixture, active bool) {
			hx.event(map[bool]string{true: "user.updated", false: "user.deleted"}[active], "member-a2", active)
		},
		"deactivated here": here(
			func(hx *handoverFixture) (users.User, error) { return hx.srv.users.Deactivate(hx.other.ID) },
			func(hx *handoverFixture) (users.User, error) { return hx.srv.users.Reactivate(hx.other.ID) }),
	} {
		t.Run(name, func(t *testing.T) {
			hx := newHandoverFixture(t, false)
			owned := hx.deliver("the owner's only")
			hx.members(hx.a.ID)
			early := hx.deliver("before")
			set(hx, false)
			if name != "deleted" {
				hx.holds(hx.other.User, false)
				set(hx, true)
				hx.holds(hx.other.User, true)
				set(hx, false)
				hx.holds(hx.other.User, false)
				if n := len(hx.audited()); n != 0 {
					t.Fatal("a hand-over began for a disabled owner", n)
				}
				hx.staffPass()
			}
			open := hx.holds
			if name == "deleted" {
				open = hx.owner
			}
			open(hx.a.User, true)
			between := hx.deliver("while closed")
			if hx.reads(hx.other.User, early) || !hx.reads(hx.a.User, early) || !hx.reads(hx.a.User, between) {
				t.Fatal("a closed account reads, or the new owner does not")
			}
			// Mail sealed to the former owner alone stays where it is, unreadable for others.
			if hx.reads(hx.a.User, owned) {
				t.Fatal("the new owner opened mail encrypted to the former owner alone")
			}
			hx.restorable()
			set(hx, true)
			open(hx.a.User, true)
			after := hx.deliver("back")
			for _, id := range []string{owned, early, after} {
				if !hx.reads(hx.other.User, id) {
					t.Fatal("the former owner came back and cannot read", id)
				}
			}
			if w := hx.call(hx.other, http.MethodPost, "/api/inbox/folders", `{"mailbox":"x"}`, map[string]string{mailboxHeader: hx.box}); w.Code != http.StatusNotFound {
				t.Fatal("the former owner still writes as the owner", w.Code, w.Body)
			}
			hx.passed(hx.other.User, hx.a.User)
		})
	}
}

// TestASuspensionPersonByPersonChangesNoOwner: a directory that gives no reason suspends an
// organisation by disabling everybody in it, one after the other.
func TestASuspensionPersonByPersonChangesNoOwner(t *testing.T) {
	hx := newHandoverFixture(t, false)
	hx.members(hx.a.ID, hx.join("member-a5").ID)
	people := []string{"member-a2", "member-a", "member-a5"}
	for range people {
		for _, sub := range people {
			hx.event("user.updated", sub, false)
			hx.srv.passMailboxesOn(context.Background())
		}
		hx.owner(hx.other.User, false)
		for _, sub := range people {
			hx.event("user.updated", sub, true)
		}
		hx.holds(hx.other.User, true)
		people = append(people[1:], people[0])
	}
	if n := len(hx.audited()); n != 0 {
		t.Fatal("hand-overs began", n)
	}
}

// TestAClosedOwnersSharedMailboxWaits: with nobody to take it the mailbox stays with its
// owner, closed, until somebody comes back or staff adds a member.
func TestAClosedOwnersSharedMailboxWaits(t *testing.T) {
	hx := newHandoverFixture(t, false)
	hx.event("user.updated", "member-a2", false)
	hx.owner(hx.other.User, false)
	hx.event("user.updated", "member-a2", true)
	addresses, err := hx.srv.ssoLifecycle.NativeAddresses()
	if err != nil || addresses[hx.address].State != "active" || len(hx.audited()) != 0 {
		t.Fatalf("the owner came back to a closed mailbox: %+v %v", addresses[hx.address], err)
	}
	// The owner deleted and the others disabled: it opens again with the first one back.
	hx.members(hx.a.ID)
	hx.event("user.updated", "member-a", false)
	hx.event("user.deleted", "member-a2", false)
	if owner, err := hx.srv.extraMailboxOwner(hx.box); err != nil || owner != hx.other.ID {
		t.Fatal("a mailbox passed to a closed account", owner, err)
	}
	hx.event("user.updated", "member-a", true)
	if owner, err := hx.srv.extraMailboxOwner(hx.box); err != nil || owner != hx.a.ID {
		t.Fatal("the mailbox did not open with the member who came back", owner, err)
	}
	if _, native, err := hx.srv.nativeMailboxAssignment(context.Background(), hx.a.ID, hx.box); err != nil || !native {
		t.Fatal("the new owner is not admitted", err)
	}
	// Erased while the only other person is disabled: their mail is not the owner's to take.
	hx.event("user.updated", "member-a2", true)
	hx.event("user.updated", "member-a2", false)
	hx.erase("member-a")
	if owner, err := hx.srv.extraMailboxOwner(hx.box); err != nil || owner != hx.other.ID {
		t.Fatal("an erasure took a disabled member's mailbox along", owner, err)
	}
	hx.event("user.updated", "member-a2", true)
	if _, native, err := hx.srv.nativeMailboxAssignment(context.Background(), hx.other.ID, hx.box); err != nil || !native {
		t.Fatal("the mailbox did not open for the last member", err)
	}
	if left, err := tenancy.MailboxMembers(context.Background(), hx.db, hx.box); err != nil || len(left) != 0 {
		t.Fatal("members left behind", left, err)
	}
}

// TestStaffAddAMemberToAWaitingMailbox: the member takes it over at once, and a list that
// was made against the former owner is refused.
func TestStaffAddAMemberToAWaitingMailbox(t *testing.T) {
	fx, _, staff := staffFixture(t)
	box, ctx := fx.other.extra, context.Background()
	if w := postDirectory(t, fx.srv, testSyncKey, "user.updated", "ev-off", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	set := func(id string) (int, string) {
		w := fx.staffCall(staff, "POST", "/api/admin/mailboxes/"+box+"/members", `{"members":["`+id+`"]}`, orgA)
		return w.Code, w.Body.String()
	}
	if code, body := set(fx.a.ID); code != http.StatusOK || strings.Contains(body, fx.a.ID) || !strings.Contains(body, fx.other.ID) {
		t.Fatalf("adding a member: %d %s", code, body)
	}
	if owner, err := fx.srv.extraMailboxOwner(box); err != nil || owner != fx.a.ID {
		t.Fatal("the mailbox still waits", owner, err)
	}
	if _, native, err := fx.srv.nativeMailboxAssignment(ctx, fx.a.ID, box); err != nil || !native {
		t.Fatal("the new owner is not admitted", err)
	}
	if code, body := set(fx.a.ID); code != http.StatusBadRequest || !strings.Contains(body, "invalid_member") {
		t.Fatalf("the owner as a member: %d %s", code, body)
	}
}

// TestAnInterruptedHandOverIsRepeated: the ledger changes last, so a hand-over that fails
// changes no owner and deletes nothing, and the same erasure finishes it. A purge killed
// after the hand-over never takes the mailbox along.
func TestAnInterruptedHandOverIsRepeated(t *testing.T) {
	hx := newHandoverFixture(t, false)
	hx.members(hx.a.ID)
	early := hx.deliver("before")
	audit := hx.srv.backup
	hx.srv.backup = nil // the audit log is unavailable
	event := orgUser("member-a2", orgA, false)
	if w := postDirectory(t, hx.srv, testSyncKey, "user.erased", "ev-erase", 2, event); w.Code == http.StatusOK {
		t.Fatal("an erasure went on without the hand-over", w.Body)
	}
	if owner, err := hx.srv.extraMailboxOwner(hx.box); err != nil || owner != hx.other.ID || len(hx.audited()) != 0 {
		t.Fatal("a failed hand-over changed the owner", owner, err)
	}
	if live, err := tenancy.LivePurges(context.Background(), hx.db); err != nil || len(live) != 0 {
		t.Fatal("a purge began before the hand-over", live, err)
	}
	hx.srv.backup = audit
	if w := postDirectory(t, hx.srv, testSyncKey, "user.erased", "ev-erase", 2, event); w.Code != http.StatusOK {
		t.Fatal("the repeated erasure", w.Code, w.Body)
	}
	hx.owner(hx.a.User, true)
	purgeStepHook = func(step int) error {
		if step == 4 {
			return errKilled
		}
		return nil
	}
	defer func() { purgeStepHook = nil }()
	if err := hx.srv.runPurges(context.Background(), time.Now()); !errors.Is(err, errKilled) {
		t.Fatal("kill", err)
	}
	purgeStepHook = nil
	check(hx.orgFixture, hx.srv.runPurges(context.Background(), time.Now()))
	hx.owner(hx.a.User, true)
	if !hx.reads(hx.a.User, early) {
		t.Fatal("the new owner lost mail")
	}
}

// TestOrgPurgeTakesHandedOverMailboxes: with the whole org goes every mailbox, whoever
// founded it and whoever owns it.
func TestOrgPurgeTakesHandedOverMailboxes(t *testing.T) {
	hx := newHandoverFixture(t, false)
	hx.members(hx.a.ID)
	hx.event("user.deleted", "member-a2", false)
	hx.owner(hx.a.User, true)
	hx.purgeOrgA(t, 0)
	hx.assertPurged(t)
	if _, err := hx.srv.ssoLifecycle.AddNativeAlias(context.Background(), hx.srv.stateDir, hx.b.extra, hx.address); !errors.Is(err, sso.ErrNativeAddressConflict) {
		t.Fatal("the address was given out again", err)
	}
}

// TestAMemberChangeCannotCrossAHandOver: staff's list was checked against the owner of that
// moment. If the mailbox passes on while the change waits for the fence, it is refused.
func TestAMemberChangeCannotCrossAHandOver(t *testing.T) {
	fx, _, staff := staffFixture(t)
	box, life := fx.other.extra, fx.srv.ssoLifecycle
	check(fx, tenancy.SetMailboxMembers(context.Background(), fx.srv.tenancy, box, []string{fx.a.ID}))
	ctx, release, err := life.LockDirectoryContext(context.Background())
	check(fx, err)
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		answer <- fx.staffCall(staff, "POST", "/api/admin/mailboxes/"+box+"/members", `{"members":[]}`, orgA)
	}()
	select {
	case w := <-answer:
		release()
		t.Fatal("the change did not wait for the fence", w.Code, w.Body)
	case <-time.After(time.Second):
	}
	_, err = fx.srv.users.Deactivate(fx.other.ID)
	check(fx, err)
	_, err = fx.srv.users.SetDirectoryDeleted(fx.other.ID)
	check(fx, err)
	check(fx, life.HandOverMailboxesHeld(ctx, "", "", ""))
	release()
	if w := <-answer; w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "owner_changed") {
		t.Fatal("a list made for the former owner was taken", w.Code, w.Body)
	}
	left, err := tenancy.MailboxMembers(context.Background(), fx.srv.tenancy, box)
	if owner, ownerErr := fx.srv.extraMailboxOwner(box); err != nil || ownerErr != nil || owner != fx.a.ID || !slices.Contains(left, fx.other.ID) {
		t.Fatal("after the hand-over", owner, left, err, ownerErr)
	}
}

// TestARestoreDoesNotEraseASharedMailbox: a restore takes the member lists away, and then
// KyIdentity names who was erased since the backup. The erased owner's mailbox waits until
// staff confirm its members, or that it has none.
func TestARestoreDoesNotEraseASharedMailbox(t *testing.T) {
	for name, confirmed := range map[string]bool{"a member": true, "nobody": false} {
		t.Run(name, func(t *testing.T) {
			fx, _, staff := staffFixture(t)
			px, ctx, box := &purgeFixture{orgFixture: fx, db: fx.srv.tenancy}, context.Background(), fx.other.extra
			check(fx, tenancy.SetMailboxMembers(ctx, px.db, box, []string{fx.a.ID}))
			epoch := heldAfterRestore(t, px)
			_, err := px.db.Exec(`DELETE FROM mailbox_members`)
			check(fx, err)
			idp := newOrgsIdP(t)
			pointAtOrgs(t, fx.srv, idp, "suite-secret")
			idp.mu.Lock()
			idp.erased = []erasedSubject{{Sub: "member-a2", OrgID: orgA, Revision: 1}}
			idp.mu.Unlock()
			idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6))
			if err := fx.srv.restoreReads(ctx, epoch, time.Now()); !errors.Is(err, errMembersUnconfirmed) {
				t.Fatal("the erasure did not wait for the members:", err)
			}
			check(fx, fx.srv.runPurges(ctx, time.Now()))
			if owner, err := fx.srv.extraMailboxOwner(box); err != nil || owner != fx.other.ID {
				t.Fatal("the mailbox did not wait with its owner", owner, err)
			}
			if read, err := tenancy.RestoreRead(ctx, px.db, epoch); err != nil || read {
				t.Fatal("the hold could be released", err)
			}
			body := `{"members":[]}`
			if confirmed {
				body = `{"members":["` + fx.a.ID + `"]}`
			}
			if w := fx.staffCall(staff, "POST", "/api/admin/mailboxes/"+box+"/members", body, orgA); w.Code != http.StatusOK {
				t.Fatal("staff could not confirm the members", w.Code, w.Body)
			}
			check(fx, fx.srv.restoreReads(ctx, epoch, time.Now()))
			check(fx, fx.srv.runPurges(ctx, time.Now()))
			owner, err := fx.srv.extraMailboxOwner(box)
			if confirmed && (err != nil || owner != fx.a.ID) {
				t.Fatal("the mailbox did not pass to its member", owner, err)
			}
			if _, ok, err := fx.srv.ssoLifecycle.NativeMailboxAssignment(box); !confirmed && (ok || err != nil) {
				t.Fatal("a mailbox confirmed as nobody else's stayed", err)
			}
		})
	}
}

// grants counts who may read the mailbox's mail as a member.
func (hx *handoverFixture) grants(u users.User) int {
	hx.t.Helper()
	a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
	check(hx.orgFixture, err)
	st, err := hx.srv.openAssigned(a)
	check(hx.orgFixture, err)
	defer st.Close()
	n, err := st.ReadGrants(context.Background(), u.ID)
	check(hx.orgFixture, err)
	return n
}

// TestAnErasedOwnerLeavesNoReadGrants: neither the erasure nor an earlier hand-over leaves
// rows of theirs in the mailbox that stays, and the final check counts them.
func TestAnErasedOwnerLeavesNoReadGrants(t *testing.T) {
	for name, deletedFirst := range map[string]bool{"erased": false, "deleted before": true} {
		t.Run(name, func(t *testing.T) {
			hx, ctx := newHandoverFixture(t, false), context.Background()
			hx.members(hx.a.ID)
			hx.deliver("before")
			if deletedFirst {
				hx.event("user.deleted", "member-a2", false)
				if hx.grants(hx.other.User) != 1 {
					t.Fatal("the deleted owner has no way back to earlier mail")
				}
			}
			hx.event("user.erased", "member-a2", false)
			hx.owner(hx.a.User, true)
			if !deletedFirst && hx.grants(hx.other.User) != 0 {
				t.Fatal("an erased owner was given grants")
			}
			// A message sealed in the meantime grants them again after the step that drops them.
			a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
			check(hx.orgFixture, err)
			late := true
			purgeStepHook = func(step int) error {
				if step != -5 || !late {
					return nil
				}
				late = false
				st, err := hx.srv.openAssigned(a)
				check(hx.orgFixture, err)
				defer st.Close()
				return st.GrantReads(ctx, hx.other.ID, pgpmail.OuterPlaceholderSubject)
			}
			defer func() { purgeStepHook = nil }()
			if err := hx.srv.runPurges(ctx, time.Now()); !errors.Is(err, errPurgeLeft) || !strings.Contains(err.Error(), "shared_reads: 1") {
				t.Fatal("the final check overlooked a grant:", err)
			}
			check(hx.orgFixture, hx.srv.runPurges(ctx, time.Now()))
			if hx.grants(hx.other.User) != 0 {
				t.Fatal("grants of an erased account stay")
			}
		})
	}
}

// TestAHandOverThatStoppedHalfwayIsRepeated: the former owner's way back to earlier mail is
// part of the hand-over, so it fails with it, and the org poll repeats it without another
// directory event. The audit entry says completed only once the ledger has the new owner.
func TestAHandOverThatStoppedHalfwayIsRepeated(t *testing.T) {
	hx, ctx := newHandoverFixture(t, false), context.Background()
	hx.members(hx.a.ID)
	early := hx.deliver("before")
	a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
	check(hx.orgFixture, err)
	db := openMailboxDB(t, filepath.Join(a.Dir(hx.srv.stateDir), "mailbox", "mailbox.db"))
	stop, undo := "CREATE TRIGGER stop BEFORE INSERT ON shared_reads BEGIN SELECT RAISE(ABORT, 'stopped'); END", "DROP TRIGGER stop"
	if dbbackend.Postgres() {
		stop, undo = "ALTER TABLE shared_reads ADD CONSTRAINT stop CHECK (message_id < 0) NOT VALID", "ALTER TABLE shared_reads DROP CONSTRAINT stop"
	}
	_, err = db.Exec(stop)
	check(hx.orgFixture, err)
	hx.event("user.deleted", "member-a2", false)
	hx.owner(hx.other.User, false)
	_, err = db.Exec(undo)
	check(hx.orgFixture, err)
	if rows := hx.audited(); len(rows) != 1 || rows[0].Outcome != "started" {
		t.Fatalf("audit of a hand-over that has not happened: %+v", rows)
	}
	check(hx.orgFixture, hx.srv.finishHandOvers(ctx, time.Now().Add(2*handOverRetry)))
	hx.owner(hx.other.User, false) // given up: only a directory event tries again
	hx.passed(hx.other.User, hx.a.User)
	if _, native, err := hx.srv.nativeMailboxAssignment(ctx, hx.a.ID, hx.box); err != nil || !native {
		t.Fatal("the new owner is not admitted", err)
	}
	hx.event("user.updated", "member-a2", true)
	if !hx.reads(hx.other.User, early) {
		t.Fatal("the former owner came back and cannot read earlier mail")
	}
}

// TestAHandOverSendsNothingOfTheFormerOwner: two accounts without keys can hold the very same
// send authority, so a queued job names its account. An automatic answer is dropped, a
// scheduled message goes to the mailbox's Drafts.
func TestAHandOverSendsNothingOfTheFormerOwner(t *testing.T) {
	px, ctx := newPurgeFixture(t), context.Background()
	fx, s, box := px.orgFixture, px.srv, px.other.extra
	check(fx, tenancy.SetMailboxMembers(ctx, px.db, box, []string{fx.a.ID}))
	from, to := "member-a2-box@example.test", "member-a@example.test"
	job := func(u users.User, account string) mailbox.OutboundJob {
		raw, err := mailmsg.NormalizeSMTPMessage(mailmsg.Message{From: from, To: []string{to}, Subject: "queued", Body: "queued"}.Build())
		check(fx, err)
		return mailbox.OutboundJob{From: from, Deliveries: []mailbox.OutboundDelivery{{Recipients: []string{to}, Raw: raw}}, NativeSendEpoch: u.NativeSendEpoch, PGPRevision: u.PGPRevision, Account: account, AutoReply: true}
	}
	waiting := map[string]string{"its own": newID(fx), "from before accounts were named": newID(fx)}
	check(fx, s.nativeOutbound().Queue(ctx, box, waiting["its own"], job(fx.other.User, fx.other.ID)))
	check(fx, s.nativeOutbound().Queue(ctx, box, waiting["from before accounts were named"], job(fx.other.User, "")))
	at := sendTime()
	body, _ := json.Marshal(map[string]any{"to": to, "subject": "later", "body": "later", "sendAt": at.Format(time.RFC3339)})
	id := scheduledID(t, fx.call(fx.other, http.MethodPost, "/api/mail/send", string(body), map[string]string{mailboxHeader: box}))

	if w := postDirectory(t, s, testSyncKey, "user.deleted", "ev-off", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if owner, err := s.extraMailboxOwner(box); err != nil || owner != fx.a.ID {
		t.Fatal("the mailbox did not pass on", owner, err)
	}
	heir, err := s.users.Get(fx.a.ID)
	check(fx, err)
	if heir.NativeSendEpoch != fx.other.NativeSendEpoch || heir.PGPRevision != fx.other.PGPRevision {
		t.Fatal("the accounts differ, so this would show nothing")
	}
	for name, id := range waiting {
		if _, err := s.nativeOutbound().Submit(ctx, box, id, 0); !errors.Is(err, sso.ErrNativeOutboundStale) {
			t.Fatal("the former owner's queued answer,", name, err)
		}
	}
	if err := s.nativeOutbound().Queue(ctx, box, newID(fx), job(heir, fx.other.ID)); !errors.Is(err, sso.ErrNativeOutboundStale) {
		t.Fatal("a job made before the hand-over was queued after it", err)
	}
	check(fx, s.nativeOutbound().Queue(ctx, box, newID(fx), job(heir, heir.ID)))

	s.sweepScheduledSends(ctx, clockAt(at))
	if row, _, err := s.globalStore.GetScheduledSend(ctx, id); err != nil || row.Status != "returned" {
		t.Fatal("scheduled by the former owner:", row.Status, row.Reason, err)
	}
	a, _, err := s.ssoLifecycle.NativeMailboxAssignment(box)
	check(fx, err)
	st, err := s.openAssigned(a)
	check(fx, err)
	defer st.Close()
	if drafts, err := st.List(ctx, "Drafts", 0, 10); err != nil || len(drafts) != 1 {
		t.Fatal("the draft is not in the mailbox", drafts, err)
	}
}
