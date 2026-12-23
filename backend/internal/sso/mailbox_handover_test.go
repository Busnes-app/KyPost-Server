package sso

import (
	"context"
	"errors"
	"net/textproto"
	"strings"
	"testing"

	"github.com/Busnes-app/kypost-server/backend/internal/mailbox"
	"github.com/Busnes-app/kypost-server/backend/internal/sso/ssotest"
)

// A hand-over row must name an extra mailbox of the ledger and an account besides the founder.
// Anything else refuses the whole ledger, and the mailbox itself on every read.
func TestHandOverRows(t *testing.T) {
	ctx := context.Background()
	row := func(id, value string) string {
		return "INSERT INTO meta(key, value) VALUES('handover:" + id + "', '" + value + "')"
	}
	to := func(subject string) string { return `["` + nativeIssuer + `","` + subject + `"]` }
	for name, tc := range map[string]struct {
		id, value string
		readable  bool
	}{
		"another account": {"BOX", to("two"), true},
		"the founder":     {"BOX", to("one"), false},
		"no account":      {"BOX", to("nobody"), false},
		"not a pair":      {"BOX", `["one"]`, false},
		"not JSON":        {"BOX", `two`, false},
		"no mailbox":      {"mbx-none", to("two"), false},
		"a primary":       {"PRIMARY", to("two"), false},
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
			if _, _, _, err := f.life.historicalAuthority(); (err == nil) != tc.readable {
				t.Fatal("the whole ledger", err)
			}
			a, ok, err := f.life.NativeMailboxAssignment(box.ID)
			if tc.readable {
				if err != nil || !ok || a.UserID() != f.ids["two"] || a.Owner.Subject != "one" || a.Address != "box@example.test" {
					t.Fatalf("the handed-over mailbox: %+v %v", a, err)
				}
				// It counts for its new owner and no longer for its founder.
				for subject, want := range map[string]int{"one": 1, "two": 2} {
					if got, err := f.life.NativePurgeMailboxes(ctx, []PurgeOwner{{Issuer: nativeIssuer, Subject: subject}}); err != nil || len(got) != want {
						t.Fatalf("%s owns %v: %v", subject, got, err)
					}
				}
			} else if tc.id == "BOX" && tc.value != to("one") && ok && err == nil {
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
		})
	}
}

// fakeMembers is every mailbox's member list with the accounts' standings.
type fakeMembers struct {
	member              string
	standings           map[string]Standing
	noList, noStandings error
}

func (f fakeMembers) Members(context.Context, string, string) ([]string, error) {
	return []string{f.member}, f.noList
}
func (f fakeMembers) Standings(context.Context, []string) (map[string]Standing, error) {
	return f.standings, f.noStandings
}
func (f fakeMembers) HandOver(context.Context, string, string, string, bool) error { return nil }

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
		held, release, err := fx.life.LockDirectoryContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = fx.life.HandOverMailboxesHeld(held, "", "")
		release()
		if err != nil {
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
