package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kypost-server/backend/internal/config"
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
	"github.com/Busnes-app/kypost-server/backend/internal/vol"
	"github.com/Busnes-app/kypost-server/backend/internal/volumes"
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
	px := newPurgeFixture(t)
	if tableMode {
		mountServerDocuments(t, px.srv)
	}
	return handoversOf(px)
}

func handoversOf(px *purgeFixture) *handoverFixture {
	hx := &handoverFixture{purgeFixture: px, box: px.other.extra, address: "member-a2-box@example.test", revision: 1, keys: map[string]*pgpmail.Identity{}}
	addresses, err := hx.srv.ssoLifecycle.NativeAddresses()
	check(hx.orgFixture, err)
	hx.generation = addresses[hx.address].Generation
	for _, m := range []orgMember{hx.a, hx.other} {
		hx.key(m.User)
	}
	s := hx.srv
	hx.t.Cleanup(mailbox.InstallSeal(processor.IncomingSeal(s.users, s.stateDir, s.globalStore, func(ctx context.Context, box string) ([]string, error) {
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
	w := postDirectory(hx.t, hx.srv, testSyncKey, kind, "ev-"+sub+"-"+strconv.Itoa(hx.revision), hx.revision, orgUser(sub, orgA, active))
	if w.Code != http.StatusOK {
		hx.t.Fatal(kind, sub, w.Code, w.Body)
	}
	finishProvisioning(hx.t, hx.srv, w, sub) // no worker runs here
}

// pause turns the app off or on for one person as KyIdentity does for an organisation.
func (hx *handoverFixture) pause(sub string, paused bool) {
	hx.t.Helper()
	if !paused {
		hx.event("user.updated", sub, true)
		return
	}
	hx.revision++
	resource := orgUser(sub, orgA, false)
	resource["ky_reason"] = sso.LogoutOrgNotActive
	if w := postDirectory(hx.t, hx.srv, testSyncKey, "user.updated", "ev-"+sub+"-"+strconv.Itoa(hx.revision), hx.revision, resource); w.Code != http.StatusOK {
		hx.t.Fatal("pause", sub, w.Code, w.Body)
	}
	if u, err := hx.srv.users.GetBySSOSub(sub); err != nil || !u.Active || !u.Paused {
		hx.t.Fatalf("%s is not paused: %+v %v", sub, u, err)
	}
}

// kept asserts that the mailbox is still want's, who has no way in, and is there for its
// members under the address and generation it always had.
func (hx *handoverFixture) kept(want users.User, as string) {
	hx.t.Helper()
	hx.holds(want, false)
	addresses, err := hx.srv.ssoLifecycle.NativeAddresses()
	x := addresses[hx.address]
	a, _, aerr := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box)
	if err != nil || aerr != nil || a.Kept != as || as != "" && (x.State != "active" || x.Generation != hx.generation) {
		hx.t.Fatalf("kept %q, want %q: %+v %v %v", a.Kept, as, x, err, aerr)
	}
	err = hx.srv.ssoLifecycle.WithNativeSharedAccess(context.Background(), hx.srv.stateDir, hx.srv.ssoStore.Load().IssuerURL, hx.srv.users, []string{hx.box}, func(context.Context, map[string]sso.NativeAssignment) error { return nil })
	if (err == nil) != (as != "") {
		hx.t.Fatalf("a delivery to the mailbox kept as %q: %v", as, err)
	}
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
	// Whoever writes to its address gets an answer about its key: the owner's while it is open
	// and theirs alone, else nobody's, and never an error.
	members, err := tenancy.MailboxMembers(context.Background(), hx.db, hx.box)
	check(hx.orgFixture, err)
	hosted, who, err := hx.srv.keyOwnerOf(context.Background(), "", hx.address)
	if err != nil || !hosted || (who != nil) != (open && len(members) == 0) || who != nil && who.ID != want.ID {
		hx.t.Fatalf("the key of the mailbox's address, open %v with the list %v: %v %v %v", open, members, hosted, who, err)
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

// passed asserts that the audit log holds one hand-over, with opaque IDs only, and that
// nothing is left to do for it.
func (hx *handoverFixture) passed(from, to users.User) { hx.t.Helper(); hx.passedTimes(from, to, 1) }

func (hx *handoverFixture) passedTimes(from, to users.User, entries int) {
	hx.t.Helper()
	check(hx.orgFixture, hx.srv.finishHandOvers(context.Background()))
	hx.owed(false)
	rows := hx.audited()
	if len(rows) != entries || rows[0].Outcome != "completed" || rows[len(rows)-1].Details != rows[0].Details {
		hx.t.Fatalf("audit %+v", rows)
	}
	var h map[string]string
	check(hx.orgFixture, json.Unmarshal([]byte(rows[0].Details), &h))
	if rows[0].Actor != "system" || rows[0].Target != "mailbox:"+hx.box || len(h) != 2 || h["from"] != from.ID || h["to"] != to.ID || len(from.ID) != 36 {
		hx.t.Fatalf("audit %+v", rows[0])
	}
}

// owed asserts whether a committed hand-over is not finished yet.
func (hx *handoverFixture) owed(want bool) {
	hx.t.Helper()
	if owed, err := hx.srv.ssoLifecycle.HandOversOwed(context.Background()); err != nil || owed != want {
		hx.t.Fatal("owed", owed, "want", want, err)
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

// TestADeletedOwnersSharedMailboxPassesOn: at once. A former owner who comes back is an
// ordinary member who can read the earlier mail.
func TestADeletedOwnersSharedMailboxPassesOn(t *testing.T) {
	hx := newHandoverFixture(t, false)
	owned := hx.deliver("the owner's only")
	hx.members(hx.a.ID)
	early := hx.deliver("before")
	hx.event("user.deleted", "member-a2", false)
	hx.owner(hx.a.User, true)
	between := hx.deliver("after")
	if hx.reads(hx.other.User, early) || !hx.reads(hx.a.User, early) || !hx.reads(hx.a.User, between) {
		t.Fatal("a closed account reads, or the new owner does not")
	}
	// Mail sealed to the former owner alone stays where it is, unreadable for others.
	if hx.reads(hx.a.User, owned) {
		t.Fatal("the new owner opened mail encrypted to the former owner alone")
	}
	hx.restorable()
	hx.event("user.updated", "member-a2", true)
	hx.owner(hx.a.User, true)
	after := hx.deliver("back")
	for _, id := range []string{owned, early, after} {
		if !hx.reads(hx.other.User, id) {
			t.Fatal("the former owner came back and cannot read", id)
		}
	}
	hx.cannotWrite(hx.other, "the former owner")
	hx.passed(hx.other.User, hx.a.User)
}

func (hx *handoverFixture) cannotWrite(m orgMember, who string) {
	hx.t.Helper()
	if w := hx.call(m, http.MethodPost, "/api/inbox/folders", `{"mailbox":"x"}`, map[string]string{mailboxHeader: hx.box}); w.Code != http.StatusNotFound {
		hx.t.Fatal(who, "writes as the owner", w.Code, w.Body)
	}
}

// TestADisabledOwnersSharedMailboxStaysOpen: an owner disabled in the directory or here changes
// nothing for the members. They read, new mail arrives and is theirs to read, and the owner,
// who can do nothing meanwhile, finds the mailbox as it was.
func TestADisabledOwnersSharedMailboxStaysOpen(t *testing.T) {
	here := func(off, on func(*handoverFixture) (users.User, error)) func(*handoverFixture, bool) {
		return func(hx *handoverFixture, active bool) {
			set := off
			if active {
				set = on
			}
			_, err := set(hx)
			check(hx.orgFixture, err)
			hx.srv.passMailboxesOn(context.Background(), hx.other.User)
		}
	}
	for name, set := range map[string]func(*handoverFixture, bool){
		"disabled": func(hx *handoverFixture, active bool) { hx.event("user.updated", "member-a2", active) },
		"deactivated here": here(
			func(hx *handoverFixture) (users.User, error) { return hx.srv.users.Deactivate(hx.other.ID) },
			func(hx *handoverFixture) (users.User, error) { return hx.srv.users.Reactivate(hx.other.ID) }),
	} {
		t.Run(name, func(t *testing.T) {
			hx := newHandoverFixture(t, false)
			late := hx.join("member-a5")
			hx.members(hx.a.ID)
			early := hx.deliver("before")
			set(hx, false)
			hx.kept(hx.other.User, sso.MembersOpen)
			between := hx.deliver("without the owner")
			if hx.reads(hx.other.User, early) || !hx.reads(hx.a.User, early) || !hx.reads(hx.a.User, between) || hx.reads(late, between) {
				t.Fatal("the disabled owner reads, or the member does not")
			}
			hx.cannotWrite(hx.a, "a member")
			// With no member who has a key it is the owner's to read, never plain text.
			_, err := hx.srv.users.ClearPGPIdentity(hx.a.ID, nil)
			check(hx.orgFixture, err)
			keyless := hx.deliver("for a member without a key")
			hx.key(hx.a.User)
			hx.restorable()
			// Whoever joins now gets the mail from now on.
			hx.members(hx.a.ID, late.ID)
			if next := hx.deliver("for both"); !hx.reads(late, next) || !hx.reads(hx.a.User, next) {
				t.Fatal("new mail is not the new member's")
			}
			set(hx, true)
			hx.owner(hx.other.User, true)
			if !hx.reads(hx.other.User, early) || !hx.reads(hx.other.User, between) || !hx.reads(hx.other.User, keyless) {
				t.Fatal("the owner came back and cannot read")
			}
			// It is open for as long as one member is.
			set(hx, false)
			hx.event("user.updated", "member-a", false)
			hx.kept(hx.other.User, sso.MembersOpen)
			hx.pause("member-a5", true)
			hx.kept(hx.other.User, sso.MembersPaused)
			hx.pause("member-a5", false)
			hx.kept(hx.other.User, sso.MembersOpen)
			hx.event("user.updated", "member-a5", false)
			hx.kept(hx.other.User, "")
			hx.event("user.updated", "member-a5", true)
			set(hx, true)
			hx.holds(hx.other.User, true)
			if n := len(hx.audited()); n != 0 {
				t.Fatal("a hand-over began for a disabled owner", n)
			}
		})
	}
}

// TestAPauseChangesNoOwner: the app turned off for the owner, or for everybody, ends nobody's
// access. A paused member isn't given a mailbox while another one is there, and one that
// waits for them passes on when the app is on again.
func TestAPauseChangesNoOwner(t *testing.T) {
	hx := newHandoverFixture(t, false)
	late := hx.join("member-a5")
	hx.members(hx.a.ID, late.ID)
	early := hx.deliver("before")
	kept := func(as string) {
		t.Helper()
		hx.owner(hx.other.User, true) // admission doesn't look at a pause
		if a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box); err != nil || a.Kept != as {
			t.Fatalf("kept %q, want %q: %v", a.Kept, as, err)
		}
	}
	people := []string{"member-a2", "member-a", "member-a5"}
	hx.pause(people[0], true)
	kept(sso.MembersOpen)
	if between := hx.deliver("without the owner"); !hx.reads(hx.a.User, early) || !hx.reads(hx.a.User, between) {
		t.Fatal("the member lost the paused owner's mailbox")
	}
	hx.pause(people[1], true)
	kept(sso.MembersOpen)
	hx.pause(people[2], true)
	kept(sso.MembersPaused)
	hx.restorable()
	for _, sub := range people {
		hx.pause(sub, false)
	}
	kept("")
	if n := len(hx.audited()); n != 0 {
		t.Fatal("hand-overs began", n)
	}
	// The owner is deleted while everybody else is paused: nobody new yet.
	hx.pause("member-a", true)
	hx.pause("member-a5", true)
	hx.event("user.deleted", "member-a2", false)
	hx.kept(hx.other.User, sso.MembersPaused)
	hx.pause("member-a5", false)
	hx.owner(late, true) // the only one there, though not the first
	hx.passed(hx.other.User, late)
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
			check(hx.orgFixture, hx.srv.ssoLifecycle.ReconcileNativeAddresses(context.Background()))
		}
		hx.kept(hx.other.User, "")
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

// TestStaffAddAMemberToAWaitingMailbox: a disabled owner's mailbox opens for the member and
// stays the owner's. A deleted owner's passes to the member at once, and a list that was made
// against the former owner is refused.
func TestStaffAddAMemberToAWaitingMailbox(t *testing.T) {
	fx, _, staff := staffFixture(t)
	box, ctx, life := fx.other.extra, context.Background(), fx.srv.ssoLifecycle
	off := func(kind string, revision int) {
		t.Helper()
		if w := postDirectory(t, fx.srv, testSyncKey, kind, "ev-"+kind, revision, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body)
		}
	}
	set := func(members string) (int, string) {
		w := fx.staffCall(staff, "POST", "/api/admin/mailboxes/"+box+"/members", `{"members":[`+members+`]}`, orgA)
		return w.Code, w.Body.String()
	}
	is := func(owner users.User, kept string) {
		t.Helper()
		if a, _, err := life.NativeMailboxAssignment(box); err != nil || a.UserID() != owner.ID || a.Kept != kept {
			t.Fatalf("owner %q kept %q, want %q %q: %v", a.UserID(), a.Kept, owner.ID, kept, err)
		}
	}
	one := `"` + fx.a.ID + `"`
	off("user.updated", 2)
	is(fx.other.User, "")
	if code, body := set(one); code != http.StatusOK || !strings.Contains(body, fx.a.ID) {
		t.Fatalf("adding a member: %d %s", code, body)
	}
	is(fx.other.User, sso.MembersOpen)
	if code, body := set(""); code != http.StatusOK {
		t.Fatalf("removing the member: %d %s", code, body)
	}
	is(fx.other.User, "")
	off("user.deleted", 3)
	is(fx.other.User, "")
	if code, body := set(one); code != http.StatusOK || strings.Contains(body, fx.a.ID) || !strings.Contains(body, fx.other.ID) {
		t.Fatalf("adding a member: %d %s", code, body)
	}
	is(fx.a.User, "")
	if _, native, err := fx.srv.nativeMailboxAssignment(ctx, fx.a.ID, box); err != nil || !native {
		t.Fatal("the new owner is not admitted", err)
	}
	if code, body := set(one); code != http.StatusBadRequest || !strings.Contains(body, "invalid_member") {
		t.Fatalf("the owner as a member: %d %s", code, body)
	}
}

// TestAnInterruptedHandOverIsRepeated: everything is checked before the ledger changes, so a
// hand-over that isn't ready changes no owner and deletes nothing, and the same erasure finishes it. A purge killed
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

// TestAnErasureInProgressHandsNothingOver: once an owner's purge is recorded, its list has the
// mailbox and its storage goes, so a member added now can't get it.
func TestAnErasureInProgressHandsNothingOver(t *testing.T) {
	hx := newHandoverFixture(t, false)
	hx.event("user.deleted", "member-a2", false)
	hx.event("user.erased", "member-a2", false)
	purgeStepHook = func(step int) error {
		if step == 3 {
			return errKilled
		}
		return nil
	}
	defer func() { purgeStepHook = nil }()
	if err := hx.srv.runPurges(context.Background(), time.Now()); !errors.Is(err, errKilled) {
		t.Fatal("kill", err)
	}
	hx.members(hx.a.ID)
	hx.srv.passEveryMailboxOn(context.Background())
	if a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box); err != nil || a.UserID() != hx.other.ID || a.Kept != "" || len(hx.audited()) != 0 {
		t.Fatalf("a mailbox passed on or reopened in the middle of its erasure: %+v %v", a, err)
	}
}

// And staff can't add one: the mailbox is gone for them already.
func TestStaffCannotShareAMailboxBeingErased(t *testing.T) {
	fx, _, staff := staffFixture(t)
	path, body := "/api/admin/mailboxes/"+fx.other.extra+"/members", `{"members":["`+fx.a.ID+`"]}`
	if w := fx.staffCall(staff, "POST", path, body, orgA); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if w := fx.staffCall(staff, "POST", path, `{"members":[]}`, orgA); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if w := postDirectory(t, fx.srv, testSyncKey, "user.erased", "ev-erase", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if w := fx.staffCall(staff, "POST", path, body, orgA); w.Code != http.StatusNotFound {
		t.Fatal(w.Code, w.Body)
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
	for atFence := false; !atFence; { // it has checked the list by then
		select {
		case w := <-answer:
			release()
			t.Fatal("the change did not wait for the fence", w.Code, w.Body)
		case <-time.After(20 * time.Millisecond):
		}
		stacks := make([]byte, 4<<20)
		for _, g := range strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			atFence = atFence || strings.Contains(g, ".handleMailboxMembers(") && strings.Contains(g, ".LockDirectoryContext(")
		}
	}
	_, err = fx.srv.users.Deactivate(fx.other.ID)
	check(fx, err)
	_, err = fx.srv.users.SetDirectoryDeleted(fx.other.ID)
	check(fx, err)
	check(fx, life.PassMailboxesOnHeld(ctx, box))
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
			idp.erased = []suitedir.ErasedSubject{{Sub: "member-a2", OrgID: orgA, Revision: 1}}
			idp.mu.Unlock()
			idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6))
			if err := fx.srv.restoreReads(ctx, epoch, new(erasedPosition), time.Now()); !errors.Is(err, errMembersUnconfirmed) {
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
			check(fx, fx.srv.restoreReads(ctx, epoch, new(erasedPosition), time.Now()))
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

// TestARestoresRepairPassesASharedMailboxOn: the owner was deleted after the backup, and only the
// evidence of a recovery run says so. The mailbox passes on once staff have confirmed its members,
// before or after the repair, and the release still goes through. A disabled owner keeps it.
func TestARestoresRepairPassesASharedMailboxOn(t *testing.T) {
	for name, tc := range map[string]struct{ deleted, before, update bool }{
		"confirmed before the repair": {deleted: true, before: true},
		"disabled by an update":       {deleted: true, before: true, update: true},
		"confirmed after the repair":  {deleted: true},
		"only disabled":               {before: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newRecoveryCell(t)
			srv, box := c.srv, c.other.extra
			confirm := func() {
				c.want(c.staffCall(c.staff, http.MethodPost, "/api/admin/mailboxes/"+box+"/members", `{"members":["`+c.a.ID+`"]}`, orgA), http.StatusOK)
			}
			owned := func(when string, want users.User, kept string) {
				t.Helper()
				a, ok, err := srv.ssoLifecycle.NativeMailboxAssignment(box)
				if err != nil || !ok || a.UserID() != want.ID || a.Kept != kept {
					t.Fatalf("%s: owner %s, kept %q, want %s, %q: %v", when, a.UserID(), a.Kept, want.ID, kept, err)
				}
			}
			run := c.begin()
			c.kid.people["member-a2"] = map[string]any{"id": "member-a2", "org_id": orgA, "active": false, "ky_reason": "access_ended"}
			c.kid.gone["member-a2"] = tc.deleted
			if tc.before {
				confirm()
			}
			signed := c.kid.part(run.Requests[0])
			c.want(c.call("part", signed), http.StatusOK)
			if tc.update { // with the evidence's own number: the entry stays, only the account changes
				body, err := base64.StdEncoding.DecodeString(signed["bodyBase64"].(string))
				check(c.orgFixture, err)
				var part struct {
					Subjects []struct {
						ID       string
						Revision int
					}
				}
				check(c.orgFixture, json.Unmarshal(body, &part))
				for _, p := range part.Subjects {
					if p.ID == "member-a2" {
						directoryStatus(t, postDirectory(t, srv, testSyncKey, "user.updated", "ev-disabled", p.Revision, orgUser("member-a2", orgA, false)))
					}
				}
				owned("before the repair", c.other.User, sso.MembersOpen)
			}
			c.repair()
			heir, kept := c.a.User, ""
			if !tc.deleted {
				heir, kept = c.other.User, sso.MembersOpen
			}
			if !tc.before {
				owned("after the repair", c.other.User, sso.MembersOpen)
				c.fullStatus() // signs the administrator in again
				confirm()
			}
			owned("before the release", heir, kept)
			c.want(c.call("release", map[string]any{"statement": c.kid.statement(run.Nonce, true, nil)}), http.StatusOK, `"released":true`)
			owned("after the release", heir, kept)
			if w := c.purgeFixture.call(c.a, http.MethodGet, "/api/inbox", "", map[string]string{mailboxHeader: box}); w.Code != http.StatusOK {
				t.Fatal("the member can't open the mailbox", w.Code, w.Body)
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

// TestAHandOverStoppedAnywhereIsFinished: the ledger names the new owner first. Whichever step
// after it fails, or the process with it, the mailbox works for them at once, the org poll does
// the rest, and the erasure of the new owner waits for it. The mailbox, its documents and
// its mail outlive them all.
func TestAHandOverStoppedAnywhereIsFinished(t *testing.T) { runStoppedHandOver(t, false) }

func TestTableDocumentsAHandOverStoppedAnywhereIsFinished(t *testing.T) {
	dbbackend.RequirePostgres(t)
	runStoppedHandOver(t, true)
}

func runStoppedHandOver(t *testing.T, tableMode bool) {
	for step := 1; step <= 5; step++ {
		t.Run(strconv.Itoa(step), func(t *testing.T) {
			hx, ctx := newHandoverFixture(t, tableMode), context.Background()
			first := hx.a.User
			hx.members(first.ID)
			early := hx.deliver("before")
			handOverHook = func(at int) error {
				if at == step {
					return errKilled
				}
				return nil
			}
			t.Cleanup(func() { handOverHook = nil })
			hx.event("user.deleted", "member-a2", false)
			hx.owned(first)
			hx.owed(step < 5) // 4 is after the last of them, and 5 stops nothing
			if !hx.reads(first, early) {
				t.Fatal("the new owner can't read")
			}
			// Their own erasure doesn't begin before the hand-over to them is finished.
			late := hx.join("member-a5")
			if w := postDirectory(t, hx.srv, testSyncKey, "user.erased", "ev-early", 900, orgUser("member-a", orgA, false)); (w.Code == http.StatusOK) != (step == 5) {
				t.Fatal("the new owner's erasure", w.Code, w.Body)
			}
			if live, err := tenancy.LivePurges(ctx, hx.db); err != nil || (len(live) != 0) != (step == 5) {
				t.Fatal("purges", live, err)
			}
			if step == 5 {
				return
			}
			// The mail is the new owner's from the commit on, however late the rest is done.
			theirs := hx.deliver("after the change")
			handOverHook = nil
			entries := 1
			if step == 4 { // written, and then not noted: every further try writes it again
				entries = len(hx.audited()) + 1
			}
			hx.passedTimes(hx.other.User, first, entries)
			if hx.grants(hx.other.User) != 1 {
				t.Fatal("the former owner has the way back to earlier mail, and to no later mail:", hx.grants(hx.other.User))
			}
			if !hx.reads(first, theirs) {
				t.Fatal("the new owner can't read their first mail")
			}
			// staff add somebody, and then the new owner is erased.
			if members, err := tenancy.MailboxMembers(ctx, hx.db, hx.box); err != nil || !slices.Contains(members, hx.other.ID) {
				t.Fatal("the former owner is no member", members, err)
			}
			hx.members(first.ID, late.ID)
			between := hx.deliver("between")
			w := postDirectory(t, hx.srv, testSyncKey, "user.erased", "ev-early", 900, orgUser("member-a", orgA, false))
			if w.Code != http.StatusOK {
				t.Fatal("the repeated erasure", w.Code, w.Body)
			}
			check(hx.orgFixture, hx.srv.runPurges(ctx, time.Now()))
			if live, err := tenancy.LivePurges(ctx, hx.db); err != nil || len(live) != 0 {
				t.Fatal("the erasure did not finish", live, err)
			}
			hx.owned(late)
			if !hx.reads(late, between) || !hx.reads(late, hx.deliver("after")) {
				t.Fatal("the mailbox lost its mail with its second owner")
			}
		})
	}
}

// owned asserts that the mailbox is want's, open, and that its documents say so once nothing is
// owed: another account's erasure takes only its own.
func (hx *handoverFixture) owned(want users.User) {
	hx.t.Helper()
	hx.holds(want, true)
	if !users.TableMode(hx.srv.configDir) {
		return
	}
	if owed, err := hx.srv.ssoLifecycle.HandOversOwed(context.Background()); err != nil || owed {
		check(hx.orgFixture, err)
		return
	}
	db, err := volumes.Open(hx.srv.stateDir, false)
	check(hx.orgFixture, err)
	defer db.Close()
	var all, theirs int
	check(hx.orgFixture, db.QueryRow(`SELECT count(*), count(CASE WHEN owner = ? THEN 1 END) FROM documents WHERE path LIKE ?`, want.ID, "mailboxes/"+hx.box+"/%").Scan(&all, &theirs))
	if all == 0 || all != theirs {
		hx.t.Fatalf("%d of the mailbox's %d documents are its owner's", theirs, all)
	}
}

// TestAnErasureWithOneUnconfirmedMailboxChangesNothing: every mailbox is checked before the first
// one passes on.
func TestAnErasureWithOneUnconfirmedMailboxChangesNothing(t *testing.T) {
	fx, _, staff := staffFixture(t)
	px, ctx, life := &purgeFixture{orgFixture: fx, db: fx.srv.tenancy}, context.Background(), fx.srv.ssoLifecycle
	m, err := life.CreateNativeMailbox(ctx, fx.srv.stateDir, fx.other.ID, "second@example.test")
	check(fx, err)
	boxes := []string{fx.other.extra, m.ID}
	epoch := heldAfterRestore(t, px)
	idp := newOrgsIdP(t)
	pointAtOrgs(t, fx.srv, idp, "suite-secret")
	idp.set(0, listed(orgA, suitedir.OrgActive, 5), listed(orgB, suitedir.OrgActive, 6))
	check(fx, fx.srv.restoreReads(ctx, epoch, new(erasedPosition), time.Now()))
	_, err = px.db.Exec(`DELETE FROM mailbox_members`)
	check(fx, err)
	confirm := func(box string) {
		t.Helper()
		if w := fx.staffCall(staff, "POST", "/api/admin/mailboxes/"+box+"/members", `{"members":["`+fx.a.ID+`"]}`, orgA); w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body)
		}
	}
	erase := func() error {
		return fx.srv.beginPurge(ctx, tenancy.PurgeScope{Org: orgA, Subject: "member-a2"}, time.Now())
	}
	state := func() (out []string) {
		for _, box := range boxes {
			owner, err := fx.srv.extraMailboxOwner(box)
			check(fx, err)
			list, err := tenancy.MailboxMembers(ctx, px.db, box)
			check(fx, err)
			out = append(out, owner+" "+strings.Join(list, ","))
		}
		return out
	}
	for i, box := range boxes { // whichever is looked at first
		confirm(box)
		if i == 1 {
			break
		}
		before := state()
		if err := erase(); !errors.Is(err, errMembersUnconfirmed) {
			t.Fatal("the erasure did not wait:", err)
		}
		if after := state(); !slices.Equal(before, after) {
			t.Fatal("changed", before, after)
		}
		if owed, err := life.HandOversOwed(ctx); err != nil || owed {
			t.Fatal("a hand-over was committed", err)
		}
	}
	check(fx, erase())
	for _, box := range boxes {
		if owner, err := fx.srv.extraMailboxOwner(box); err != nil || owner != fx.a.ID {
			t.Fatal("not passed on", owner, err)
		}
	}
	snap, err := tenancy.PurgeMembers(ctx, px.db, tenancy.PurgeScope{Org: orgA, Subject: "member-a2"})
	if err != nil || slices.Contains(snap.Mailboxes, boxes[0]) || slices.Contains(snap.Mailboxes, boxes[1]) {
		t.Fatal("the purge's list", snap.Mailboxes, err)
	}
}

// TestAPurgeSparesDocumentsOfOtherMailboxes: whoever they name, a mailbox that isn't in the
// purge's list keeps them, and they can still be given to its owner when the account is gone.
func TestAPurgeSparesDocumentsOfOtherMailboxes(t *testing.T) {
	dbbackend.RequirePostgres(t)
	hx, ctx := newHandoverFixture(t, true), context.Background()
	manifest := vol.OpenDocument(filepath.Join(hx.srv.stateDir, "mailboxes", hx.box, "native-mailbox.json"))
	before, err := manifest.ReadContext(ctx)
	check(hx.orgFixture, err)
	check(hx.orgFixture, volumes.PurgeDocuments(ctx, hx.srv.stateDir, []string{hx.other.ID}, []string{hx.other.ID}))
	if n, err := tenancy.DocumentRows(ctx, hx.srv.stateDir, []string{hx.other.ID}, nil); err != nil || n == 0 {
		t.Fatal("the final check finds nothing", n, err)
	}
	if after, err := manifest.ReadContext(ctx); err != nil || !bytes.Equal(before, after) {
		t.Fatal("the mailbox lost its document", err)
	}
	if _, err := hx.srv.users.RemoveUsers([]string{hx.other.ID}); err != nil {
		t.Fatal(err)
	}
	dir := vol.OpenDocument(filepath.Join(hx.srv.stateDir, "mailboxes", hx.box))
	check(hx.orgFixture, dir.ChangeOwner(ctx, hx.a.ID, true))
	if n, err := tenancy.DocumentRows(ctx, hx.srv.stateDir, []string{hx.other.ID}, nil); err != nil || n == 0 {
		t.Fatal("the check changed something", n, err)
	}
	check(hx.orgFixture, dir.ChangeOwner(ctx, hx.a.ID, false))
	if after, err := manifest.ReadContext(ctx); err != nil || !bytes.Equal(before, after) {
		t.Fatal("the mailbox lost its document", err)
	}
	if err := dir.ChangeOwner(ctx, hx.b.ID, true); err == nil {
		t.Fatal("another organisation's account can get them")
	}
	check(hx.orgFixture, volumes.PurgeDocuments(ctx, hx.srv.stateDir, []string{hx.a.ID}, []string{hx.box}))
	if _, err := manifest.ReadContext(ctx); err == nil {
		t.Fatal("a purge that has the mailbox left its document")
	}
}

// TestMembersCannotBeAddedOnceAnErasureBegan: the answer before the lock is asked again under it.
func TestMembersCannotBeAddedOnceAnErasureBegan(t *testing.T) {
	fx, _, _ := staffFixture(t)
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), staffOrgKey{}, orgA))
	try := func() int {
		status, _, err := fx.srv.changeMailboxMembers(r, fx.other.extra, fx.other.User, []string{fx.a.ID}, func(context.Context) error { return nil })
		check(fx, err)
		return status
	}
	if got := try(); got != 0 {
		t.Fatal("refused", got)
	}
	for subject, want := range map[string]int{"member-a": http.StatusBadRequest, "member-a2": http.StatusNotFound} {
		scope := tenancy.PurgeScope{Org: orgA, Subject: subject}
		_, err := tenancy.StartPurge(context.Background(), fx.srv.tenancy, scope, tenancy.PurgeSnapshot{}, time.Now())
		check(fx, err)
		if got := try(); got != want {
			t.Fatal("while", subject, "is being erased:", got)
		}
		_, err = fx.srv.tenancy.Exec(`DELETE FROM org_purges WHERE org_id = ? AND subject = ?`, orgA, subject)
		check(fx, err)
	}
}

// TestAHandOverSendsNothingOfTheFormerOwner: two accounts without keys can hold the very same
// send authority, so a queued job names its account. An automatic answer is dropped, a
// scheduled message goes to the mailbox's Drafts.
func TestAHandOverSendsNothingOfTheFormerOwner(t *testing.T) {
	t.Setenv(config.InternalEncryptionEnv, "report") // these accounts have no keys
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

// TestAStoppedErasureLeavesNobodyOnTheList: an erased owner of two mailboxes is no member of the
// one that has passed on completely, although the other is stopped and the erasure with it. That
// includes the list and the access that an earlier hand-over, before anybody asked for the
// erasure, had given them.
func TestAStoppedErasureLeavesNobodyOnTheList(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		t.Run(map[bool]string{false: "erased", true: "deleted before"}[deleted], func(t *testing.T) {
			hx, ctx := newHandoverFixture(t, false), context.Background()
			m, err := hx.srv.ssoLifecycle.CreateNativeMailbox(ctx, hx.srv.stateDir, hx.other.ID, "second@example.test")
			check(hx.orgFixture, err)
			boxes := []string{hx.box, m.ID}
			for _, box := range boxes {
				check(hx.orgFixture, tenancy.SetMailboxMembers(ctx, hx.db, box, []string{hx.a.ID}))
			}
			on := func() (out []string) {
				for _, box := range boxes {
					list, err := tenancy.MailboxMembers(ctx, hx.db, box)
					check(hx.orgFixture, err)
					if slices.Contains(list, hx.other.ID) {
						out = append(out, box)
					}
				}
				return out
			}
			t.Cleanup(func() { handOverHook = nil })
			if deleted { // both stop once the former owner is on the list
				handOverHook = func(step int) error {
					if step == 3 {
						return errKilled
					}
					return nil
				}
				hx.event("user.deleted", "member-a2", false)
				if got := on(); len(got) != 2 {
					t.Fatal("a former owner who is only deleted is a member of", got)
				}
			}
			first := true
			handOverHook = func(step int) error {
				if step == 1 && !first { // the second mailbox
					return errKilled
				}
				first = first && step != 1
				return nil
			}
			erase := func() int {
				return postDirectory(t, hx.srv, testSyncKey, "user.erased", "ev-erase", 900, orgUser("member-a2", orgA, false)).Code
			}
			if code := erase(); code == http.StatusOK {
				t.Fatal("the erasure began")
			}
			hx.owed(true)
			waits, err := hx.srv.ssoLifecycle.WaitingHandOvers(ctx, hx.srv.ssoStore.Load().IssuerURL, "member-a2")
			if err != nil || len(waits) != 1 {
				t.Fatal("still owed", waits, err)
			}
			if got := on(); len(got) != 0 && !slices.Equal(got, waits) || !deleted && len(got) != 0 {
				t.Fatal("an erased owner is still a member of", got, "while only", waits, "waits")
			}
			// Staff see what it waits for, and only while it does.
			status := func() (int, string) {
				w := httptest.NewRecorder()
				hx.srv.handlePurgeStatus(w, httptest.NewRequest(http.MethodGet, purgeStatusPath+"?subject=member-a2&org="+orgA, nil))
				return w.Code, w.Body.String()
			}
			if code, body := status(); code != http.StatusNotFound || !strings.Contains(body, "waiting_for_hand_over") || !strings.Contains(body, waits[0]) || strings.Contains(body, "@") || strings.Contains(body, "member-a2") {
				t.Fatal("the status of the erasure that waits:", code, body)
			}
			// Whoever finishes it knows that they are being erased.
			handOverHook = nil
			check(hx.orgFixture, hx.srv.finishHandOvers(ctx))
			hx.owed(false)
			if got := on(); len(got) != 0 {
				t.Fatal("the poll made an erased owner a member of", got)
			}
			if code, body := status(); code != http.StatusNotFound || strings.Contains(body, "waiting") {
				t.Fatal("the status once nothing is owed:", code, body)
			}
			if hx.grants(hx.other.User) != 0 {
				t.Fatal("an erased owner may read")
			}
			if code := erase(); code != http.StatusOK {
				t.Fatal("the repeated erasure", code)
			}
			if code, body := status(); code != http.StatusOK {
				t.Fatal("the status of the erasure:", code, body)
			}
		})
	}
}

// TestAHandOverNeedsNoSecondTransaction: with the smallest pool, which has three places for
// transactions, two of them taken for good: whatever ran inside another transaction would wait
// for a place until its time is up. Then the same work at once from many requests.
func TestAHandOverNeedsNoSecondTransaction(t *testing.T) {
	dbbackend.RequirePostgres(t)
	t.Setenv(dbbackend.EnvPoolSize, "6")
	hx, ctx := newHandoverFixture(t, true), context.Background()
	hx.members(hx.a.ID)
	early := hx.deliver("before")
	var taken []*sql.Tx
	for range 2 {
		tx, err := hx.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		check(hx.orgFixture, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.Exec(`SELECT 1`)
		check(hx.orgFixture, err)
		taken = append(taken, tx)
	}
	life := hx.srv.ssoLifecycle
	hx.event("user.updated", "member-a2", false) // kept for its member
	check(hx.orgFixture, life.ReconcileNativeAddresses(ctx))
	hx.event("user.deleted", "member-a2", false) // passes on
	hx.owned(hx.a.User)
	hx.passed(hx.other.User, hx.a.User)
	for _, tx := range taken {
		check(hx.orgFixture, tx.Rollback())
	}
	hx.event("user.updated", "member-a2", true)
	var wg sync.WaitGroup
	codes := make(chan string, 12)
	for i := range 6 { // one after the other under the directory lock, whose wait has a limit
		wg.Go(func() {
			active := i%2 == 0
			w := postDirectory(t, hx.srv, testSyncKey, "user.updated", "ev-many-"+strconv.Itoa(i), 100+i, orgUser("member-a2", orgA, active))
			if w.Code != http.StatusOK && w.Code != http.StatusUnprocessableEntity { // an older number after a newer one
				codes <- strconv.Itoa(w.Code) + " " + w.Body.String()
			}
		})
		wg.Go(func() {
			fctx, release, err := life.LockDirectoryContext(ctx)
			if err == nil {
				err = life.PassMailboxesOnHeld(fctx, hx.box)
				release()
			}
			if err != nil {
				codes <- err.Error()
			}
		})
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		t.Error(code)
	}
	hx.owned(hx.a.User)
	if !hx.reads(hx.a.User, early) {
		t.Fatal("the new owner can't read")
	}
}

// TestAMailboxWithoutAnOwnersAccountCloses: with no account there is no organisation, so nobody
// is known to be a member of it, and it isn't kept open for ever.
func TestAMailboxWithoutAnOwnersAccountCloses(t *testing.T) {
	hx, ctx := newHandoverFixture(t, false), context.Background()
	hx.members(hx.a.ID)
	hx.event("user.updated", "member-a2", false)
	hx.kept(hx.other.User, sso.MembersOpen)
	_, err := hx.srv.users.RemoveUsers([]string{hx.other.ID})
	check(hx.orgFixture, err)
	check(hx.orgFixture, hx.srv.ssoLifecycle.ReconcileNativeAddresses(ctx))
	if a, _, err := hx.srv.ssoLifecycle.NativeMailboxAssignment(hx.box); err != nil || a.Kept != "" || a.UserID() != hx.other.ID {
		t.Fatalf("kept %q for the members of nobody's mailbox: %v", a.Kept, err)
	}
}

// TestADeletedPersonIsNotReactivatedHere: only the directory brings them back.
func TestADeletedPersonIsNotReactivatedHere(t *testing.T) {
	fx, _, staff := staffFixture(t)
	path := "/api/users/" + fx.other.ID + "/reactivate"
	if w := postDirectory(t, fx.srv, testSyncKey, "user.deleted", "ev-off", 2, orgUser("member-a2", orgA, false)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if w := fx.staffCall(staff, http.MethodPost, path, "{}", orgA); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "deleted_in_directory") {
		t.Fatal("reactivated", w.Code, w.Body)
	}
	if u, err := fx.srv.users.Get(fx.other.ID); err != nil || u.Active || !u.DirectoryDeleted {
		t.Fatalf("changed: %+v %v", u, err)
	}
	if w := postDirectory(t, fx.srv, testSyncKey, "user.updated", "ev-on", 3, orgUser("member-a2", orgA, true)); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	if u, err := fx.srv.users.Get(fx.other.ID); err != nil || !u.Active || u.DirectoryDeleted {
		t.Fatalf("not back: %+v %v", u, err)
	}
}
