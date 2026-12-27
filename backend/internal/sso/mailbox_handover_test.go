package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kypost-server/backend/internal/dbbackend"
	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

// A hand-over row must name an extra mailbox of the ledger and an account: also the founder's,
// once a mailbox came back on the shared_v2 layout. Anything else refuses the whole ledger, and the mailbox itself on every read.
func TestHandOverRows(t *testing.T) {
	ctx := context.Background()
	row := func(id, value string) string {
		return "INSERT INTO meta(key, value) VALUES('handover:" + id + "', '" + value + "')"
	}
	to := func(subject string) string { return `["` + nativeIssuer + `","` + subject + `"]` }
	for name, tc := range map[string]struct {
		id, value string
		owner     string // none: the row is damaged
	}{
		"another account": {"BOX", to("two"), "two"},
		"the founder":     {"BOX", to("one"), "one"},
		"no account":      {"BOX", to("nobody"), ""},
		"not a pair":      {"BOX", `["one"]`, ""},
		"not JSON":        {"BOX", `two`, ""},
		"no mailbox":      {"mbx-none", to("two"), ""},
		"a primary":       {"PRIMARY", to("two"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAddressFixture(t, "one", "two")
			box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
			if err != nil {
				t.Fatal(err)
			}
			id := strings.NewReplacer("BOX", box.ID, "PRIMARY", f.ids["one"]).Replace(tc.id)
			if err := ssotest.DamageAuthority(f.config, row(id, tc.value)); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := f.life.historicalAuthority(); (err == nil) != (tc.owner != "") {
				t.Fatal("the whole ledger", err)
			}
			a, ok, err := f.life.NativeMailboxAssignment(box.ID)
			if tc.owner != "" {
				if err != nil || !ok || a.UserID() != f.ids[tc.owner] || a.Owner.Subject != "one" || a.Address != "box@example.test" {
					t.Fatalf("the handed-over mailbox: %+v %v", a, err)
				}
				// It counts for its owner alone, and for nobody where only one that never passed
				// on does.
				for _, subject := range []string{"one", "two"} {
					want := 1
					if subject == tc.owner {
						want = 2
					}
					if got, err := f.life.NativePurgeMailboxes(ctx, []PurgeOwner{{Issuer: nativeIssuer, Subject: subject}}); err != nil || len(got) != want {
						t.Fatalf("%s owns %v: %v", subject, got, err)
					}
					if got, err := f.life.NativePurgeMailboxes(ctx, []PurgeOwner{{nativeIssuer, subject, true}}); err != nil || !slices.Equal(got, []string{f.ids[subject]}) {
						t.Fatalf("%s founded %v: %v", subject, got, err)
					}
				}
			} else if tc.id == "BOX" && ok && err == nil {
				t.Fatalf("a damaged hand-over read as %+v", a)
			}
		})
	}
}

// TestKeptRows: a kept: row names an extra mailbox and one of the two states.
func TestKeptRows(t *testing.T) {
	for name, tc := range map[string]struct {
		id, value string
		readable  bool
	}{
		"open":       {"BOX", MembersOpen, true},
		"paused":     {"BOX", MembersPaused, true},
		"unknown":    {"BOX", "yes", false},
		"empty":      {"BOX", "", false},
		"no mailbox": {"mbx-none", MembersOpen, false},
		"a primary":  {"PRIMARY", MembersOpen, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAddressFixture(t, "one")
			box, err := f.life.CreateNativeMailbox(context.Background(), f.root, f.ids["one"], "box@example.test")
			if err != nil {
				t.Fatal(err)
			}
			id := strings.NewReplacer("BOX", box.ID, "PRIMARY", f.ids["one"]).Replace(tc.id)
			if err := ssotest.DamageAuthority(f.config, "INSERT INTO meta(key, value) VALUES('kept:"+id+"', '"+tc.value+"')"); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := f.life.historicalAuthority(); (err == nil) != tc.readable {
				t.Fatal("the whole ledger", err)
			}
			if a, _, err := f.life.NativeMailboxAssignment(box.ID); tc.readable && (err != nil || a.Kept != tc.value) {
				t.Fatalf("the kept mailbox: %+v %v", a, err)
			}
			if a, ok, err := f.life.NativeMailboxAssignment(f.ids["one"]); tc.id == "PRIMARY" && ok && err == nil {
				t.Fatalf("a primary mailbox read as kept: %+v", a)
			}
		})
	}
}

// TestPassedRows: a passed: row names an extra mailbox and an account that no longer owns it.
func TestPassedRows(t *testing.T) {
	for name, tc := range map[string]struct {
		id, value string
		readable  bool
	}{
		"the founder":     {"BOX", `["one",""]`, true},
		"who is erased":   {"BOX", `["one","erased"]`, true},
		"the owner":       {"BOX", `["two",""]`, false},
		"no account":      {"BOX", `["nobody",""]`, false},
		"unknown":         {"BOX", `["one","maybe"]`, false},
		"no mailbox":      {"mbx-none", `["one",""]`, false},
		"a primary":       {"PRIMARY", `["one",""]`, false},
		"another prefix:": {"BOX:x", `["one",""]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAddressFixture(t, "one", "two")
			box, err := f.life.CreateNativeMailbox(context.Background(), f.root, f.ids["one"], "box@example.test")
			if err != nil {
				t.Fatal(err)
			}
			f.pass(t, box.ID, "two")
			id := strings.NewReplacer("BOX", box.ID, "PRIMARY", f.ids["one"]).Replace(tc.id)
			value := strings.NewReplacer(`"one"`, `"`+f.ids["one"]+`"`, `"two"`, `"`+f.ids["two"]+`"`).Replace(tc.value)
			if err := ssotest.DamageAuthority(f.config, "INSERT INTO meta(key, value) VALUES('passed:"+id+"', '"+value+"')"); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := f.life.historicalAuthority(); (err == nil) != tc.readable {
				t.Fatal("the whole ledger", err)
			}
			if owed, err := f.life.owedHandOvers(context.Background()); tc.readable && (err != nil || len(owed) != 1 || owed[0].fromUser != f.ids["one"] || owed[0].toUser != f.ids["two"] || owed[0].erased != strings.Contains(value, "erased")) {
				t.Fatalf("owed %+v %v", owed, err)
			}
		})
	}
}

// pass writes a hand-over of box to subject straight into the ledger.
func (f addressFixture) pass(t *testing.T, box, subject string) {
	t.Helper()
	if err := ssotest.DamageAuthority(f.config, "INSERT INTO meta(key, value) VALUES('handover:"+box+"', '"+`["`+nativeIssuer+`","`+subject+`"]`+"')"); err != nil {
		t.Fatal(err)
	}
}

// fakeMembers has member in every mailbox's list, and the accounts' standings. The pointers,
// where set, record what was asked and done.
type fakeMembers struct {
	member              string
	standings           map[string]Standing
	noList, noStandings error
	notReady, stuck     error
	looks               *[][]string
	done                *[]string
	tried               *int
}

func (f fakeMembers) Of(context.Context, string) ([]string, error) { return nil, nil }

func (f fakeMembers) Look(_ context.Context, owners map[string]string) (map[string]MailboxMembers, map[string]Standing, error) {
	if f.looks != nil {
		*f.looks = append(*f.looks, slices.Sorted(maps.Keys(owners)))
	}
	if f.noStandings != nil {
		return nil, nil, f.noStandings
	}
	out := map[string]MailboxMembers{}
	for box := range owners {
		out[box] = MailboxMembers{Accounts: []string{f.member}, Err: f.noList}
	}
	return out, f.standings, nil
}
func (f fakeMembers) Ready(context.Context, string, string, string, bool) error { return f.notReady }
func (f fakeMembers) HandOver(_ context.Context, mailbox, from, to string, erased bool) error {
	if f.tried != nil {
		*f.tried++
	}
	if f.done != nil && f.stuck == nil {
		*f.done = append(*f.done, fmt.Sprint(mailbox, " ", from, " ", to, " ", erased))
	}
	return f.stuck
}

// held runs fn under the directory fence.
func held(t *testing.T, life *LifecycleStore, fn func(context.Context) error) error {
	t.Helper()
	ctx, release, err := life.LockDirectoryContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	return fn(ctx)
}

// TestAHandOverOwesUntilItIsFinished: the ledger commits first. What an error leaves undone
// outside it is owed, across a restart too, until somebody finishes it once; meanwhile the
// mailbox cannot pass on again, and the new owner's erasure cannot begin.
func TestAHandOverOwesUntilItIsFinished(t *testing.T) {
	ctx, f := context.Background(), newAddressFixture(t, "one", "two")
	box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
	if err != nil {
		t.Fatal(err)
	}
	var done []string
	var tried int
	broken := errors.New("broken")
	members := fakeMembers{member: f.ids["two"], standings: map[string]Standing{f.ids["two"]: StandingOpen}, done: &done, tried: &tried, notReady: broken}
	owns := func(subject, kept string) {
		t.Helper()
		if a, _, err := f.life.NativeMailboxAssignment(box.ID); err != nil || a.UserID() != f.ids[subject] || a.Kept != kept {
			t.Fatalf("owner %s, kept %q: %v", a.UserID(), a.Kept, err)
		}
	}
	// Not ready: nothing is written, and an erasure doesn't begin.
	f.life.Shared = members
	nativeDesired(t, f.life, "one", "one@example.test", 2, false)
	owns("one", MembersOpen)
	erase := func(subject string) error {
		return held(t, f.life, func(ctx context.Context) error { return f.life.HandOverBeforeErasureHeld(ctx, nativeIssuer, subject) })
	}
	if err := erase("one"); !errors.Is(err, broken) {
		t.Fatal("an erasure went on", err)
	}
	owns("one", MembersOpen)
	if owed, err := f.life.HandOversOwed(ctx); err != nil || owed {
		t.Fatal("something is owed for a hand-over that did not happen", err)
	}
	// Ready, and then it fails: the worker's pass commits it, and it stays owed.
	members.notReady, members.stuck = nil, broken
	f.life.Shared = members
	if err := f.life.ReconcileNativeAddresses(ctx); err != nil {
		t.Fatal(err)
	}
	owns("two", "")
	members.member, members.standings = f.ids["one"], map[string]Standing{f.ids["one"]: StandingOpen}
	f.life.Shared = members
	if err := erase("two"); !errors.Is(err, broken) {
		t.Fatal("an erasure of the new owner went on", err)
	}
	owns("two", "")
	if waits, err := f.life.WaitingHandOvers(ctx, nativeIssuer, "two"); err != nil || !slices.Equal(waits, []string{box.ID}) {
		t.Fatal("what the erasure waits for:", waits, err)
	}
	// Nobody else waits for it or tries it: neither an erasure, nor an event, nor the worker.
	tried = 0
	if err := erase("nobody"); err != nil {
		t.Fatal("somebody else's erasure:", err)
	}
	if waits, err := f.life.WaitingHandOvers(ctx, nativeIssuer, "nobody"); err != nil || len(waits) != 0 {
		t.Fatal("somebody else waits for", waits, err)
	}
	nativeDesired(t, f.life, "two", "two@example.test", 2, true)
	if err := f.life.ReconcileNativeAddresses(ctx); err != nil || tried != 0 {
		t.Fatalf("an old hand-over was tried %d times: %v", tried, err)
	}
	// The same after a restart, by whoever comes next.
	f.life = NewLifecycleStore(f.config)
	members.stuck = nil
	f.life.Shared = members
	for range 2 {
		if err := held(t, f.life, func(ctx context.Context) error { return f.life.FinishHandOversHeld(ctx, "") }); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{fmt.Sprint(box.ID, " ", f.ids["one"], " ", f.ids["two"], " false")}; !slices.Equal(done, want) {
		t.Fatalf("finished %q, want %q", done, want)
	}
	// Now it can pass on, and an erasure's hand-over is finished before it returns.
	nativeDesired(t, f.life, "one", "one@example.test", 3, true)
	if err := erase("two"); err != nil {
		t.Fatal(err)
	}
	owns("one", "")
	if owed, err := f.life.HandOversOwed(ctx); err != nil || owed || len(done) != 2 || !strings.HasSuffix(done[1], " true") {
		t.Fatal("after the erasure's hand-over", owed, done, err)
	}
}

// TestNobodyWhoseAccessHasEndedInherits: an erasure passes a mailbox to a member who is only
// disabled, and to nobody the directory has deleted: then it goes with its owner.
func TestNobodyWhoseAccessHasEndedInherits(t *testing.T) {
	for standing, want := range map[Standing]string{StandingClosed: "two", StandingEnded: "one"} {
		ctx, f := context.Background(), newAddressFixture(t, "one", "two")
		box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
		if err != nil {
			t.Fatal(err)
		}
		f.life.Shared = fakeMembers{member: f.ids["two"], standings: map[string]Standing{f.ids["one"]: StandingOpen, f.ids["two"]: standing}}
		if err := held(t, f.life, func(ctx context.Context) error { return f.life.HandOverBeforeErasureHeld(ctx, nativeIssuer, "one") }); err != nil {
			t.Fatal(err)
		}
		if a, _, err := f.life.NativeMailboxAssignment(box.ID); err != nil || a.UserID() != f.ids[want] {
			t.Fatalf("with standing %d it is not %s's: %v", standing, want, err)
		}
	}
}

// TestAHandedOverMailboxKeepsItsLimits: they can differ from the new owner's, and a backup of
// that is valid.
func TestAHandedOverMailboxKeepsItsLimits(t *testing.T) {
	dbbackend.SkipOnPostgres(t, "simulates restore staging, which stays SQLite files on Postgres")
	ctx, f := context.Background(), newAddressFixture(t, "one")
	box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
	if err != nil {
		t.Fatal(err)
	}
	other := nativeLimits
	other.Records++
	nativeDesired(t, f.life, "two", "two@example.test", 1, true)
	two, err := f.life.AllocateNativeAccount(ctx, f.root, nativeIssuer, "two", f.domains, f.accounts, other, "")
	if err != nil {
		t.Fatal(err)
	}
	f.pass(t, box.ID, "two")
	if a, _, err := f.life.NativeMailboxAssignment(box.ID); err != nil || a.UserID() != two.ID || a.Limits != nativeLimits {
		t.Fatal(a.UserID(), a.Limits, err)
	}
	list, err := f.accounts.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.life.ValidateNativeSnapshot(f.root, list); err != nil {
		t.Fatal("the backup is refused", err)
	}
}

// TestAMailboxKeptByMistakeCloses: an error while the owner's access ended keeps the mailbox,
// as nobody knows its members. The worker's pass, or the end of a restore, corrects it; and an
// owner who may not own a mailbox at all never gets it kept.
func TestAMailboxKeptByMistakeCloses(t *testing.T) {
	ctx, f := context.Background(), newAddressFixture(t, "one", "two")
	box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
	if err != nil {
		t.Fatal(err)
	}
	is := func(when, kept, state string) {
		t.Helper()
		a, _, err := f.life.NativeMailboxAssignment(box.ID)
		if x := f.address(t, "box@example.test"); err != nil || a.Kept != kept || x.State != state {
			t.Fatalf("%s: kept %q and %s: %v", when, a.Kept, x.State, err)
		}
	}
	unknown := fakeMembers{noList: errors.New("not confirmed")}
	nobody := fakeMembers{member: f.ids["two"], standings: map[string]Standing{f.ids["one"]: StandingClosed}} // two has ended
	for i, correct := range []func() error{
		func() error { return f.life.ReconcileNativeAddresses(ctx) },
		func() error { return held(t, f.life, f.life.PassAllMailboxesOnHeld) },
	} {
		f.life.Shared = unknown
		nativeDesired(t, f.life, "one", "one@example.test", 2*i+2, false)
		is("unknown members", MembersOpen, "active")
		f.life.Shared = nobody
		if err := correct(); err != nil {
			t.Fatal(err)
		}
		is("corrected", "", "disabled")
		f.life.Shared = nil
		nativeDesired(t, f.life, "one", "one@example.test", 2*i+3, true)
	}
	f.life.Shared = unknown
	promoted := DirectoryUser{Schemas: []string{scimUserSchema}, ID: "one", ExternalID: "one", UserName: "one", Active: new(true), Roles: json.RawMessage(`["kypost.admin"]`)}
	promoted.Meta.Version = `W/"6"`
	if _, err := f.life.ApplyDirectoryUser(nativeIssuer, syncauth.Event{ID: "promoted", Type: "user.updated", At: time.Now()}, promoted, "promoted", func() (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	is("an administrator's", "", "disabled")
}

// TestAnEventLooksAtItsOwnMailboxesOnly: those the person owns or may be a member of.
func TestAnEventLooksAtItsOwnMailboxesOnly(t *testing.T) {
	ctx, f := context.Background(), newAddressFixture(t, "one", "two", "three")
	var boxes []string
	for _, sub := range []string{"one", "two"} {
		box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids[sub], sub+"-box@example.test")
		if err != nil {
			t.Fatal(err)
		}
		boxes = append(boxes, box.ID)
	}
	var looks [][]string
	f.life.Shared = fakeMembers{member: f.ids["three"], looks: &looks, standings: map[string]Standing{f.ids["one"]: StandingOpen}}
	nativeDesired(t, f.life, "one", "one@example.test", 2, true)
	nativeDesired(t, f.life, "three", "three@example.test", 2, true)
	if len(looks) != 1 || !slices.Equal(looks[0], boxes[:1]) {
		t.Fatal("looked at", looks, "want only", boxes[0])
	}
}

// TestLocalDeliveryToAKeptMailbox: mail between accounts of one cell reaches a shared mailbox
// whose owner is disabled while a member has access, waits while all are paused, and is refused
// like an unknown address when there is nobody.
func TestLocalDeliveryToAKeptMailbox(t *testing.T) {
	ctx, fx := context.Background(), newLocalPairFixture(t, nativeLimits)
	box, err := fx.life.CreateNativeMailbox(ctx, fx.stateRoot, fx.bob.ID, "team@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.sender.Accounts.Deactivate(fx.bob.ID); err != nil {
		t.Fatal(err)
	}
	raw := makeRaw("alice@example.test", "team@example.test", "hello", "body")
	for i, tc := range []struct {
		alice Standing
		code  int
	}{{StandingOpen, 0}, {StandingPaused, 451}, {StandingOpen, 0}, {StandingClosed, 550}} {
		fx.life.Shared = fakeMembers{member: fx.alice.ID, standings: map[string]Standing{fx.bob.ID: StandingClosed, fx.alice.ID: tc.alice}}
		if err := held(t, fx.life, func(ctx context.Context) error { return fx.life.PassMailboxesOnHeld(ctx, box.ID) }); err != nil {
			t.Fatal(err)
		}
		err = fx.sender.deliverLocal(ctx, nativeOutboundClaim{id: "00000000-0000-4000-8000-00000000000" + string(rune('0'+i)), from: "alice@example.test",
			delivery: mailbox.OutboundDelivery{Recipients: []string{"team@example.test"}, Raw: raw, Local: true}}, raw)
		var refused *textproto.Error
		if errors.As(err, &refused); tc.code == 0 && err != nil || tc.code != 0 && (refused == nil || refused.Code != tc.code) {
			t.Fatalf("delivery %d with the member's standing %d: %v, want %d", i, tc.alice, err, tc.code)
		}
		// Whatever the members have, nothing is open to the owner.
		if _, err := fx.life.AdmitNativeMailbox(ctx, fx.stateRoot, nativeIssuer, fx.bob.ID, box.ID, fx.sender.Accounts); err == nil {
			t.Fatal("the disabled owner is admitted")
		}
	}
	a, _, err := fx.life.NativeMailboxAssignment(box.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := inboxCountAndBody(t, openBox(t, fx.stateRoot, a), "INBOX"); n != 2 {
		t.Fatal("messages in the mailbox:", n)
	}
}

// TestAnUnreadableMemberListClosesNothing: an event that disables the owner is never held up,
// and a mailbox whose members can't be read then stays as open as it was until the next event.
func TestAnUnreadableMemberListClosesNothing(t *testing.T) {
	for name, broken := range map[string]fakeMembers{"members": {noList: errors.New("unreadable")}, "accounts": {noStandings: errors.New("unreadable")}} {
		t.Run(name, func(t *testing.T) {
			ctx, fx := context.Background(), newLocalPairFixture(t, nativeLimits)
			box, err := fx.life.CreateNativeMailbox(ctx, fx.stateRoot, fx.bob.ID, "team@example.test")
			if err != nil {
				t.Fatal(err)
			}
			is := func(kept, state string) {
				t.Helper()
				a, _, err := fx.life.NativeMailboxAssignment(box.ID)
				x, xerr := fx.life.NativeAddress("team@example.test")
				if err != nil || xerr != nil || a.Kept != kept || x.State != state {
					t.Fatalf("kept %q and %s, want %q and %s: %v %v", a.Kept, x.State, kept, state, err, xerr)
				}
			}
			broken.member, broken.standings = fx.alice.ID, map[string]Standing{fx.bob.ID: StandingClosed}
			fx.life.Shared = broken
			nativeDesired(t, fx.life, "bob", "bob@example.test", 2, false)
			is(MembersOpen, "active")
			fx.life.Shared = fakeMembers{member: fx.alice.ID, standings: broken.standings} // alice has ended
			nativeDesired(t, fx.life, "bob", "bob@example.test", 3, false)
			is("", "disabled")
			fx.life.Shared = broken
			nativeDesired(t, fx.life, "bob", "bob@example.test", 4, false)
			is("", "disabled") // and opens nothing
		})
	}
}

// TestAForgottenMailboxOpens: one whose owner has no access and that nobody ever decided about,
// because of an error, opens for its members with the worker's next pass, and at once when
// staff switch it on.
func TestAForgottenMailboxOpens(t *testing.T) {
	ctx, f := context.Background(), newAddressFixture(t, "one", "two")
	box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
	if err != nil {
		t.Fatal(err)
	}
	members := fakeMembers{member: f.ids["two"], standings: map[string]Standing{f.ids["one"]: StandingClosed, f.ids["two"]: StandingOpen}}
	is := func(when, kept, state string) {
		t.Helper()
		if a, _, err := f.life.NativeMailboxAssignment(box.ID); err != nil || a.Kept != kept || f.address(t, "box@example.test").State != state {
			t.Fatalf("%s: kept %q and %s: %v", when, a.Kept, f.address(t, "box@example.test").State, err)
		}
	}
	revision := 1
	event := func(active bool) {
		t.Helper()
		revision++
		nativeDesired(t, f.life, "one", "one@example.test", revision, active)
	}
	for i, open := range []func() error{
		func() error { return f.life.ReconcileNativeAddresses(ctx) },
		func() error {
			if _, err := f.life.SetNativeMailboxState(ctx, f.root, box.ID, false); err != nil {
				return err
			}
			f.life.Shared = members
			_, err := f.life.SetNativeMailboxState(ctx, f.root, box.ID, true)
			return err
		},
	} {
		f.life.Shared = nil // nobody decides
		event(false)
		is("forgotten", "", "disabled")
		if i == 0 {
			f.life.Shared = members
		}
		if err := open(); err != nil {
			t.Fatal(err)
		}
		is("remembered", MembersOpen, "active")
		members.standings[f.ids["one"]] = StandingOpen
		event(true)
		is("with its owner back", "", "active")
		members.standings[f.ids["one"]] = StandingClosed
	}
}

// TestAnAccountTheDirectoryNeverDescribedOwnsNothing: nobody knows whether they are an
// administrator, so nothing is kept for their mailbox's members or passes to them.
func TestAnAccountTheDirectoryNeverDescribedOwnsNothing(t *testing.T) {
	ctx, f := context.Background(), newAddressFixture(t, "one", "two")
	box, err := f.life.CreateNativeMailbox(ctx, f.root, f.ids["one"], "box@example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.life.Shared = fakeMembers{member: f.ids["two"], standings: map[string]Standing{f.ids["one"]: StandingClosed, f.ids["two"]: StandingOpen}}
	nativeDesired(t, f.life, "one", "one@example.test", 2, false)
	unknown := func(subject string) func(nativeAssignments, map[string]DirectoryState) {
		return func(_ nativeAssignments, directory map[string]DirectoryState) {
			directory[directoryKey(nativeIssuer, subject)] = DirectoryState{Revision: 1, Active: true}
		}
	}
	for _, subject := range []string{"one", "two"} {
		decided, err := f.life.decide(ctx, "", allMailboxes, unknown(subject))
		if row := decided[box.ID]; err != nil || row[0].Kept != MembersOpen || row[1].Kept != "" || row[1].HandedTo != "" {
			t.Fatalf("%s undescribed: %+v %v", subject, decided, err)
		}
	}
}
